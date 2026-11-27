//! End to end: control plane + nodes in-process, egress IPs on loopback.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use anyproxy::control::{self, ControlConfig};
use anyproxy::node::{EgressTable, Node, NodeConfig, Proto};
use anyproxy::proto::Route;
use serde::de::DeserializeOwned;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::time::{Instant, sleep, timeout};

const ADMIN: &str = "admin-secret";
const NODE: &str = "node-secret";

async fn start_control(extra: &str, shutdown: impl Future<Output = ()> + Send + 'static) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let cfg: ControlConfig = toml::from_str(&format!(
        "admin_token = \"{ADMIN}\"\nnode_token = \"{NODE}\"\ndrain_secs = 0\nreserve_ratio = 0.0\n{extra}"
    ))
    .unwrap();
    tokio::spawn(control::serve(cfg, listener, shutdown));
    addr
}

struct TestNode {
    id: String,
    table: Arc<EgressTable>,
    socks: SocketAddr,
    http: SocketAddr,
}

async fn start_node(ctl: SocketAddr, id: &str, extra: &str) -> TestNode {
    let cfg: NodeConfig = toml::from_str(&format!(
        "node_id = \"{id}\"\ncontrol_url = \"http://{ctl}\"\ntoken = \"{NODE}\"\nheartbeat_secs = 0.1\n{extra}\n\
         [[listen]]\nproto = \"socks5\"\naddr = \"127.0.0.1:0\"\n\
         [[listen]]\nproto = \"http\"\naddr = \"127.0.0.1:0\"\n"
    ))
    .unwrap();
    let node = Node::bind(cfg).await.unwrap();
    let addr = |proto| node.local_addrs().into_iter().find(|(p, _)| *p == proto).unwrap().1;
    let started = TestNode { id: id.into(), table: node.table(), socks: addr(Proto::Socks5), http: addr(Proto::Http) };
    tokio::spawn(node.run(std::future::pending()));
    started
}

async fn admin_get<T: DeserializeOwned>(ctl: SocketAddr, path: &str) -> T {
    reqwest::Client::new()
        .get(format!("http://{ctl}{path}"))
        .bearer_auth(ADMIN)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap()
}

/// Waits until every node holds `ports` active ports of every IP and has
/// installed the control plane's latest allocation.
async fn converge(ctl: SocketAddr, nodes: &[&TestNode], ips: &[IpAddr], ports: u32) -> Vec<Route> {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let routes: Vec<Route> = admin_get(ctl, "/v1/routes").await;
        let state: serde_json::Value = admin_get(ctl, "/v1/state").await;
        let generation = state["generation"].as_u64().unwrap();
        let settled = nodes.iter().all(|n| {
            n.table.generation() >= generation
                && ips.iter().all(|ip| {
                    let held: u32 = routes
                        .iter()
                        .filter(|r| r.node == n.id && r.ip == *ip && !r.draining)
                        .map(|r| r.range.size())
                        .sum();
                    held == ports
                })
        });
        if settled {
            return routes;
        }
        assert!(Instant::now() < deadline, "allocation did not converge: {routes:#?}");
        sleep(Duration::from_millis(50)).await;
    }
}

fn owned_by(routes: &[Route], node: &str, egress: SocketAddr) -> bool {
    routes.iter().any(|r| r.node == node && r.ip == egress.ip() && r.range.contains(egress.port()) && !r.draining)
}

/// TCP server answering each connection with the peer address it saw.
async fn tcp_peer_echo() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (mut s, peer) = listener.accept().await.unwrap();
            tokio::spawn(async move {
                let _ = s.write_all(peer.to_string().as_bytes()).await;
                let _ = s.shutdown().await;
            });
        }
    });
    addr
}

/// HTTP origin answering with `request line|peer`.
async fn http_origin() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (mut s, peer) = listener.accept().await.unwrap();
            tokio::spawn(async move {
                let head = read_head(&mut s).await;
                let line = head.lines().next().unwrap_or_default().to_owned();
                let leaked = head.to_ascii_lowercase().contains("proxy-authorization");
                let body = format!("{line}|{peer}|leaked={leaked}");
                let resp = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}", body.len());
                let _ = s.write_all(resp.as_bytes()).await;
                let _ = s.shutdown().await;
            });
        }
    });
    addr
}

/// UDP server answering each datagram with the peer address it saw.
async fn udp_peer_echo() -> SocketAddr {
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = sock.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = [0u8; 1500];
        loop {
            let (_, from) = sock.recv_from(&mut buf).await.unwrap();
            sock.send_to(from.to_string().as_bytes(), from).await.unwrap();
        }
    });
    addr
}

async fn read_head(s: &mut TcpStream) -> String {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        head.push(s.read_u8().await.unwrap());
    }
    String::from_utf8(head).unwrap()
}

fn v4_addr(a: SocketAddr) -> Vec<u8> {
    let IpAddr::V4(ip) = a.ip() else { panic!("IPv4 only") };
    let mut out = vec![1];
    out.extend_from_slice(&ip.octets());
    out.extend_from_slice(&a.port().to_be_bytes());
    out
}

/// SOCKS5 request without auth; returns the stream and the reply code.
async fn socks5_request(proxy: SocketAddr, cmd: u8, target: SocketAddr) -> (TcpStream, u8, SocketAddr) {
    let mut s = TcpStream::connect(proxy).await.unwrap();
    s.write_all(&[5, 1, 0]).await.unwrap();
    let mut method = [0u8; 2];
    s.read_exact(&mut method).await.unwrap();
    assert_eq!(method, [5, 0]);
    let mut req = vec![5, cmd, 0];
    req.extend(v4_addr(target));
    s.write_all(&req).await.unwrap();
    let mut rep = [0u8; 10];
    s.read_exact(&mut rep).await.unwrap();
    let bound = SocketAddr::from(([rep[4], rep[5], rep[6], rep[7]], u16::from_be_bytes([rep[8], rep[9]])));
    (s, rep[1], bound)
}

async fn socks5_peer(proxy: SocketAddr, target: SocketAddr) -> SocketAddr {
    let (mut s, code, bound) = socks5_request(proxy, 1, target).await;
    assert_eq!(code, 0);
    let mut seen = String::new();
    s.read_to_string(&mut seen).await.unwrap();
    let seen: SocketAddr = seen.parse().unwrap();
    assert_eq!(seen, bound, "BND.ADDR is the egress address");
    seen
}

#[tokio::test(flavor = "multi_thread")]
async fn flows_leave_from_the_owning_nodes_slice() {
    let ctl = start_control(
        "port_range = [20000, 23999]\nblock_size = 500\n\
         [[egress]]\nip = \"127.0.0.1\"\n[[egress]]\nip = \"127.0.0.2\"\n",
        std::future::pending(),
    )
    .await;
    let a = start_node(ctl, "a", "deny_private = false\nbalance = \"round_robin\"").await;
    let b = start_node(ctl, "b", "deny_private = false\nbalance = \"hash\"").await;
    let ips: Vec<IpAddr> = vec!["127.0.0.1".parse().unwrap(), "127.0.0.2".parse().unwrap()];
    let routes = converge(ctl, &[&a, &b], &ips, 2000).await;

    let echo = tcp_peer_echo().await;
    // SOCKS5 CONNECT through a: round-robin across both IPs, a's ports only.
    let mut seen_ips = Vec::new();
    for _ in 0..4 {
        let egress = socks5_peer(a.socks, echo).await;
        assert!(owned_by(&routes, "a", egress), "{egress} not in a's slice");
        seen_ips.push(egress.ip());
    }
    assert!(ips.iter().all(|ip| seen_ips.contains(ip)), "round-robin used {seen_ips:?}");

    // HTTP CONNECT through b.
    let mut s = TcpStream::connect(b.http).await.unwrap();
    s.write_all(format!("CONNECT {echo} HTTP/1.1\r\nHost: {echo}\r\n\r\n").as_bytes()).await.unwrap();
    assert!(read_head(&mut s).await.starts_with("HTTP/1.1 200"));
    let mut seen = String::new();
    s.read_to_string(&mut seen).await.unwrap();
    let egress: SocketAddr = seen.parse().unwrap();
    assert!(owned_by(&routes, "b", egress), "{egress} not in b's slice");

    // Plain HTTP (absolute-form) through a: origin-form request line upstream.
    let origin = http_origin().await;
    let mut s = TcpStream::connect(a.http).await.unwrap();
    s.write_all(
        format!("GET http://{origin}/hello?x=1 HTTP/1.1\r\nHost: {origin}\r\nProxy-Connection: keep-alive\r\n\r\n")
            .as_bytes(),
    )
    .await
    .unwrap();
    let mut resp = String::new();
    s.read_to_string(&mut resp).await.unwrap();
    let body = resp.split("\r\n\r\n").nth(1).unwrap();
    let mut parts = body.split('|');
    assert_eq!(parts.next(), Some("GET /hello?x=1 HTTP/1.1"));
    let egress: SocketAddr = parts.next().unwrap().parse().unwrap();
    assert!(owned_by(&routes, "a", egress), "{egress} not in a's slice");
    assert_eq!(parts.next(), Some("leaked=false"));

    // SOCKS5 UDP ASSOCIATE through a.
    let udp_echo = udp_peer_echo().await;
    let (_ctrl, code, relay) = socks5_request(a.socks, 3, SocketAddr::from(([0, 0, 0, 0], 0))).await;
    assert_eq!(code, 0);
    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut pkt = vec![0, 0, 0];
    pkt.extend(v4_addr(udp_echo));
    pkt.extend_from_slice(b"ping");
    client.send_to(&pkt, relay).await.unwrap();
    let mut buf = [0u8; 1500];
    let (n, _) = timeout(Duration::from_secs(5), client.recv_from(&mut buf)).await.unwrap().unwrap();
    assert_eq!(&buf[..3], &[0, 0, 0]);
    assert_eq!(&buf[3..10], v4_addr(udp_echo).as_slice(), "reply carries the remote's address");
    let egress: SocketAddr = std::str::from_utf8(&buf[10..n]).unwrap().parse().unwrap();
    assert!(owned_by(&routes, "a", egress), "{egress} not in a's slice");

    // Counters reach the control plane through heartbeats.
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let nodes: serde_json::Value = admin_get(ctl, "/v1/nodes").await;
        let node_a = nodes.as_array().unwrap().iter().find(|n| n["id"] == "a").unwrap();
        let total: u64 = node_a["stats"].as_array().unwrap().iter().map(|s| s["tcp_total"].as_u64().unwrap()).sum();
        if total >= 5 {
            break;
        }
        assert!(Instant::now() < deadline, "stats never arrived: {node_a}");
        sleep(Duration::from_millis(50)).await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn auth_and_destination_policy_are_enforced() {
    let ctl =
        start_control("port_range = [24000, 24999]\nblock_size = 500\n[[egress]]\nip = \"127.0.0.1\"\n", std::future::pending())
            .await;
    let n = start_node(ctl, "guarded", "[[users]]\nusername = \"alice\"\npassword = \"s3cret\"").await;
    converge(ctl, &[&n], &["127.0.0.1".parse().unwrap()], 1000).await;
    let echo = tcp_peer_echo().await;

    // No acceptable method without credentials.
    let mut s = TcpStream::connect(n.socks).await.unwrap();
    s.write_all(&[5, 1, 0]).await.unwrap();
    let mut rep = [0u8; 2];
    s.read_exact(&mut rep).await.unwrap();
    assert_eq!(rep, [5, 0xff]);

    // Wrong password rejected; right one authenticates, then loopback is denied.
    for (pass, auth_status) in [(&b"wrong"[..], 1u8), (&b"s3cret"[..], 0u8)] {
        let mut s = TcpStream::connect(n.socks).await.unwrap();
        s.write_all(&[5, 1, 2]).await.unwrap();
        s.read_exact(&mut rep).await.unwrap();
        assert_eq!(rep, [5, 2]);
        let mut auth = vec![1, 5];
        auth.extend_from_slice(b"alice");
        auth.push(pass.len() as u8);
        auth.extend_from_slice(pass);
        s.write_all(&auth).await.unwrap();
        s.read_exact(&mut rep).await.unwrap();
        assert_eq!(rep, [1, auth_status]);
        if auth_status == 0 {
            let mut req = vec![5, 1, 0];
            req.extend(v4_addr(echo));
            s.write_all(&req).await.unwrap();
            let mut reply = [0u8; 10];
            s.read_exact(&mut reply).await.unwrap();
            assert_eq!(reply[1], 0x02, "loopback destination must be refused");
        }
    }

    // HTTP proxy demands credentials.
    let mut s = TcpStream::connect(n.http).await.unwrap();
    s.write_all(format!("CONNECT {echo} HTTP/1.1\r\n\r\n").as_bytes()).await.unwrap();
    assert!(read_head(&mut s).await.starts_with("HTTP/1.1 407"));

    // With credentials, the policy answers 403 for loopback.
    let mut s = TcpStream::connect(n.http).await.unwrap();
    s.write_all(format!("CONNECT {echo} HTTP/1.1\r\nProxy-Authorization: Basic YWxpY2U6czNjcmV0\r\n\r\n").as_bytes())
        .await
        .unwrap();
    assert!(read_head(&mut s).await.starts_with("HTTP/1.1 403"));
}

#[tokio::test(flavor = "multi_thread")]
async fn node_fails_closed_when_its_lease_expires() {
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let ctl = start_control(
        "node_ttl_secs = 0.5\nport_range = [25000, 25999]\nblock_size = 500\n[[egress]]\nip = \"127.0.0.1\"\n",
        async move {
            let _ = stop_rx.await;
        },
    )
    .await;
    let n = start_node(ctl, "lonely", "deny_private = false").await;
    converge(ctl, &[&n], &["127.0.0.1".parse().unwrap()], 1000).await;
    let echo = tcp_peer_echo().await;
    socks5_peer(n.socks, echo).await;

    stop_tx.send(()).unwrap();
    sleep(Duration::from_millis(1200)).await;
    assert!(!n.table.lease_valid());
    let (_s, code, _) = socks5_request(n.socks, 1, echo).await;
    assert_eq!(code, 0x01, "no flows without a valid lease");
}

#[tokio::test(flavor = "multi_thread")]
async fn kernel_port_mode_stays_inside_the_slice() {
    let Ok(sys) = anyproxy::node::dial::kernel_port_range() else {
        eprintln!("skipping: IP_LOCAL_PORT_RANGE unsupported");
        return;
    };
    let (start, end) = (sys.start + 100, sys.start + 1099);
    assert!(end <= sys.end, "ip_local_port_range too narrow for this test");
    let ctl = start_control(
        &format!("port_range = [{start}, {end}]\nblock_size = 250\n[[egress]]\nip = \"127.0.0.3\"\n"),
        std::future::pending(),
    )
    .await;
    let n = start_node(ctl, "k", "deny_private = false\nport_mode = \"kernel\"").await;
    let routes = converge(ctl, &[&n], &["127.0.0.3".parse().unwrap()], 1000).await;
    let echo = tcp_peer_echo().await;
    for _ in 0..5 {
        let egress = socks5_peer(n.socks, echo).await;
        assert!(owned_by(&routes, "k", egress), "{egress} outside {routes:?}");
    }
}
