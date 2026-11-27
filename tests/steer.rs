//! eBPF return-path steering across real network namespaces.
//!
//! Topology (one bridge, four namespaces):
//!
//! ```text
//!   node a  10.10.0.1  lo: 203.0.113.10 ─┐
//!   node b  10.10.0.2  lo: 203.0.113.10 ─┼─ br0
//!   server  10.10.0.3  lo: 198.51.100.1 ─┘   route 203.0.113.10 via node b
//! ```
//!
//! Flows opened by node a get their replies at node b (the "nearest anycast
//! node"); they only complete if b's TC program forwards them to a over GRE.
//!
//! Needs root (namespaces, TC, BPF): run `scripts/test-steering.sh`.
#![cfg(target_os = "linux")]

mod common;

use std::fs::File;
use std::net::SocketAddr;
use std::os::fd::AsRawFd;
use std::process::Command;
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

use anyproxy::control::{self, ControlConfig};
use anyproxy::node::{Node, NodeConfig};
use anyproxy::proto::{Route, RouteTable};
use common::*;
use serde::de::DeserializeOwned;
use tokio::net::TcpListener;
use tokio::time::{Instant, sleep};

const EGRESS: &str = "203.0.113.10";
const SERVER: &str = "198.51.100.1";
const CONTROL: &str = "10.10.0.3:7700";
const ADMIN: &str = "admin";
const NODE: &str = "node";

fn ip(args: &[&str]) {
    let status = Command::new("ip").args(args).status().expect("running ip");
    assert!(status.success(), "ip {}", args.join(" "));
}

fn sysctl(ns: &str, key: &str, value: &str) {
    ip(&["netns", "exec", ns, "sh", "-c", &format!("echo {value} > /proc/sys/{key}")]);
}

struct Topology {
    lan: String,
    a: String,
    b: String,
    server: String,
}

impl Topology {
    fn build() -> Self {
        let id = std::process::id();
        let t = Topology {
            lan: format!("apx{id}-lan"),
            a: format!("apx{id}-a"),
            b: format!("apx{id}-b"),
            server: format!("apx{id}-s"),
        };
        for ns in t.all() {
            ip(&["netns", "add", ns]);
        }
        ip(&["-n", &t.lan, "link", "add", "br0", "type", "bridge"]);
        ip(&["-n", &t.lan, "link", "set", "br0", "up"]);
        for (i, (ns, addr)) in [(&t.a, "10.10.0.1/24"), (&t.b, "10.10.0.2/24"), (&t.server, "10.10.0.3/24")]
            .into_iter()
            .enumerate()
        {
            let port = format!("port{i}");
            ip(&["link", "add", "eth0", "netns", ns, "type", "veth", "peer", "name", &port, "netns", &t.lan]);
            ip(&["-n", &t.lan, "link", "set", &port, "master", "br0", "up"]);
            ip(&["-n", ns, "addr", "add", addr, "dev", "eth0"]);
            ip(&["-n", ns, "link", "set", "eth0", "up"]);
            ip(&["-n", ns, "link", "set", "lo", "up"]);
        }
        for ns in [&t.a, &t.b] {
            ip(&["-n", ns, "addr", "add", &format!("{EGRESS}/32"), "dev", "lo"]);
            ip(&["-n", ns, "route", "add", &format!("{SERVER}/32"), "via", "10.10.0.3"]);
            sysctl(ns, "net/ipv4/conf/all/rp_filter", "0");
        }
        ip(&["-n", &t.server, "addr", "add", &format!("{SERVER}/32"), "dev", "lo"]);
        ip(&["-n", &t.server, "route", "add", &format!("{EGRESS}/32"), "via", "10.10.0.2"]);
        t
    }

    fn all(&self) -> [&String; 4] {
        [&self.lan, &self.a, &self.b, &self.server]
    }
}

impl Drop for Topology {
    fn drop(&mut self) {
        for ns in self.all() {
            let _ = Command::new("ip").args(["netns", "del", ns]).status();
        }
    }
}

/// Runs `f` on a new thread inside network namespace `ns`, on its own
/// current-thread runtime so every socket it opens lives in that namespace.
fn spawn_in<F, Fut>(ns: &str, f: F) -> thread::JoinHandle<Fut::Output>
where
    F: FnOnce() -> Fut + Send + 'static,
    Fut: Future,
    Fut::Output: Send + 'static,
{
    let path = format!("/var/run/netns/{ns}");
    thread::spawn(move || {
        let fd = File::open(&path).unwrap_or_else(|e| panic!("{path}: {e}"));
        // SAFETY: valid namespace fd; setns only affects the calling thread.
        let rc = unsafe { libc::setns(fd.as_raw_fd(), libc::CLONE_NEWNET) };
        assert_eq!(rc, 0, "setns {path}: {}", std::io::Error::last_os_error());
        tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(f())
    })
}

fn start_node(ns: &str, id: &'static str, addr: &'static str) {
    let cfg: NodeConfig = toml::from_str(&format!(
        "node_id = \"{id}\"\ncontrol_url = \"http://{CONTROL}\"\ntoken = \"{NODE}\"\naddr = \"{addr}\"\n\
         heartbeat_secs = 0.2\ndeny_private = false\n\
         [[listen]]\nproto = \"socks5\"\naddr = \"127.0.0.1:1080\"\n\
         [steering]\ninterfaces = [\"eth0\"]\nresync_secs = 1\n"
    ))
    .unwrap();
    let (tx, rx) = mpsc::channel();
    spawn_in(ns, move || async move {
        match Node::bind(cfg).await {
            Ok(node) => {
                tx.send(Ok(())).unwrap();
                node.run(std::future::pending()).await.unwrap();
            }
            Err(e) => tx.send(Err(format!("{e:#}"))).unwrap(),
        }
    });
    if let Err(e) = rx.recv_timeout(Duration::from_secs(30)).expect("node start timed out") {
        panic!("node {id} failed to start: {e}");
    }
}

async fn admin_get<T: DeserializeOwned>(path: &str) -> reqwest::Result<T> {
    reqwest::Client::new()
        .get(format!("http://{CONTROL}{path}"))
        .bearer_auth(ADMIN)
        .send()
        .await?
        .error_for_status()?
        .json()
        .await
}

fn steer_stat(nodes: &serde_json::Value, id: &str, field: &str) -> Option<u64> {
    nodes.as_array()?.iter().find(|n| n["id"] == id)?["steer"][field].as_u64()
}

/// Waits until both nodes hold ports and have installed the current table.
async fn converge() -> Vec<Route> {
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        if let (Ok(table), Ok(nodes)) =
            (admin_get::<RouteTable>("/v1/routes").await, admin_get::<serde_json::Value>("/v1/nodes").await)
        {
            let ready = ["a", "b"].iter().all(|id| {
                table.routes.iter().any(|r| r.node == *id)
                    && steer_stat(&nodes, id, "generation") == Some(table.generation)
            });
            if ready && table.routes.iter().all(|r| !r.draining) {
                return table.routes;
            }
        }
        assert!(Instant::now() < deadline, "steering did not converge");
        sleep(Duration::from_millis(200)).await;
    }
}

#[test]
#[ignore = "needs root: run scripts/test-steering.sh"]
fn replies_landing_on_another_node_are_steered_home() {
    // SAFETY: trivial libc call.
    assert_eq!(unsafe { libc::geteuid() }, 0, "run as root (scripts/test-steering.sh)");
    let _ = tracing_subscriber::fmt().with_env_filter("info").with_test_writer().try_init();
    let topo = Topology::build();

    let (tx, rx) = mpsc::channel();
    spawn_in(&topo.server, move || async move {
        let cfg: ControlConfig = toml::from_str(&format!(
            "admin_token = \"{ADMIN}\"\nnode_token = \"{NODE}\"\ndrain_secs = 0\nreserve_ratio = 0.0\n\
             port_range = [20000, 23999]\nblock_size = 500\n[[egress]]\nip = \"{EGRESS}\"\n"
        ))
        .unwrap();
        let listener = TcpListener::bind(CONTROL).await.unwrap();
        tokio::spawn(control::serve(cfg, listener, std::future::pending()));
        let tcp = tcp_peer_echo(&format!("{SERVER}:9000")).await;
        let udp = udp_peer_echo(&format!("{SERVER}:9001")).await;
        tx.send((tcp, udp)).unwrap();
        std::future::pending::<()>().await
    });
    let (tcp_echo, udp_echo) = rx.recv_timeout(Duration::from_secs(10)).unwrap();

    start_node(&topo.a, "a", "10.10.0.1");
    start_node(&topo.b, "b", "10.10.0.2");

    let driver = spawn_in(&topo.a, move || async move {
        let routes = converge().await;
        let proxy: SocketAddr = "127.0.0.1:1080".parse().unwrap();

        for _ in 0..5 {
            let egress = tokio::time::timeout(Duration::from_secs(5), socks5_peer(proxy, tcp_echo))
                .await
                .expect("TCP flow stalled: replies were not steered to node a");
            assert!(owned_by(&routes, "a", egress), "{egress} not in a's slice");
        }
        let egress = socks5_udp_peer(proxy, udp_echo).await;
        assert!(owned_by(&routes, "a", egress), "{egress} not in a's slice");

        // Node b reports what it forwarded.
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let nodes: serde_json::Value = admin_get("/v1/nodes").await.unwrap();
            let steered = steer_stat(&nodes, "b", "steered").unwrap_or(0);
            if steered >= 6 {
                assert_eq!(steer_stat(&nodes, "b", "errors"), Some(0));
                assert_eq!(steer_stat(&nodes, "a", "steered"), Some(0), "nothing to forward from a");
                break;
            }
            assert!(Instant::now() < deadline, "b reported {steered} steered packets");
            sleep(Duration::from_millis(100)).await;
        }
    });
    if let Err(panic) = driver.join() {
        std::panic::resume_unwind(panic);
    }
}
