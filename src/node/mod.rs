//! Egress node: SOCKS5/HTTP proxy listeners sourcing flows from leased egress IPs.

mod agent;
pub mod balance;
pub mod dial;
pub mod egress;
mod http;
mod socks5;
pub mod steer;
mod udp;

use std::fmt;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Context;
use serde::Deserialize;
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinSet;
use tracing::{debug, info, warn};

pub use balance::Balance;
pub use egress::EgressTable;

use dial::Dialer;
use egress::Claim;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodeConfig {
    /// Defaults to the hostname.
    #[serde(default)]
    pub node_id: Option<String>,
    pub control_url: String,
    #[serde(default)]
    pub token: Option<String>,
    #[serde(default = "default_weight")]
    pub weight: u32,
    /// Unicast address published in `/v1/routes` for return-path steering.
    #[serde(default)]
    pub addr: Option<String>,
    #[serde(default = "default_heartbeat")]
    pub heartbeat_secs: f64,
    #[serde(default)]
    pub balance: Balance,
    #[serde(default)]
    pub port_mode: PortMode,
    /// Refuse destinations that are not globally routable.
    #[serde(default = "default_true")]
    pub deny_private: bool,
    #[serde(default = "default_connect_timeout")]
    pub connect_timeout_secs: f64,
    #[serde(default = "default_udp_idle")]
    pub udp_idle_secs: f64,
    /// MSS advertised on outbound TCP flows. Set it to leave room for the
    /// steering tunnel header (uplink MTU - 40 - 28 for IPv4 over GRE) so
    /// forwarded replies are not fragmented on the underlay.
    #[serde(default)]
    pub tcp_mss: Option<u32>,
    #[serde(default)]
    pub listen: Vec<Listen>,
    /// Proxy credentials; empty means no authentication.
    #[serde(default)]
    pub users: Vec<User>,
    /// eBPF return-path steering (Linux).
    #[serde(default)]
    pub steering: Option<steer::SteerConfig>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PortMode {
    /// Userspace allocation: one leased port per flow. Portable.
    #[default]
    Exclusive,
    /// Kernel picks the port within a leased range (IP_LOCAL_PORT_RANGE,
    /// Linux 6.3+) and shares it across destinations.
    Kernel,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Proto {
    Socks5,
    Http,
}

impl fmt::Display for Proto {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Proto::Socks5 => "socks5",
            Proto::Http => "http",
        })
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Listen {
    pub proto: Proto,
    pub addr: SocketAddr,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct User {
    pub username: String,
    pub password: String,
}

fn default_weight() -> u32 {
    1
}
fn default_heartbeat() -> f64 {
    3.0
}
fn default_true() -> bool {
    true
}
fn default_connect_timeout() -> f64 {
    10.0
}
fn default_udp_idle() -> f64 {
    120.0
}

fn duration(name: &str, secs: f64) -> anyhow::Result<Duration> {
    Duration::try_from_secs_f64(secs)
        .ok()
        .filter(|d| !d.is_zero())
        .with_context(|| format!("{name} must be a positive number of seconds"))
}

/// Shared by every proxy session.
pub struct Ctx {
    pub dialer: Dialer,
    pub users: Vec<User>,
    pub udp_idle: Duration,
    pub handshake_timeout: Duration,
}

impl Ctx {
    fn check_user(&self, user: &[u8], pass: &[u8]) -> bool {
        // Evaluate every entry so timing does not reveal which user matched.
        self.users.iter().fold(false, |ok, u| {
            let user_ok = crate::ct_eq(u.username.as_bytes(), user);
            let pass_ok = crate::ct_eq(u.password.as_bytes(), pass);
            ok | (user_ok & pass_ok)
        })
    }
}

pub struct Node {
    node_id: String,
    agent: agent::Agent,
    ctx: Arc<Ctx>,
    table: Arc<EgressTable>,
    listeners: Vec<(Proto, TcpListener)>,
}

impl Node {
    /// Validates the config and binds the listeners. No flows are served
    /// until the first lease arrives in [`Node::run`].
    pub async fn bind(cfg: NodeConfig) -> anyhow::Result<Self> {
        anyhow::ensure!(!cfg.listen.is_empty(), "at least one [[listen]] entry is required");
        let node_id = match cfg.node_id.clone() {
            Some(id) => id,
            None => hostname().context("node_id is not set and the hostname is unavailable")?,
        };
        let heartbeat = duration("heartbeat_secs", cfg.heartbeat_secs)?;
        let kernel = match cfg.port_mode {
            PortMode::Exclusive => None,
            PortMode::Kernel => {
                let sys = dial::kernel_port_range()
                    .context("port_mode = \"kernel\" needs Linux 6.3+ (IP_LOCAL_PORT_RANGE)")?;
                info!(start = sys.start, end = sys.end, "kernel port selection; leased ranges are clamped to ip_local_port_range");
                Some(sys)
            }
        };
        if !cfg.deny_private {
            warn!("deny_private = false: clients can reach private and loopback destinations");
        }
        if cfg.users.is_empty() {
            warn!("no [[users]] configured: the proxy accepts unauthenticated clients");
        }
        let steering = match &cfg.steering {
            Some(sc) => {
                if cfg.addr.is_none() {
                    warn!("steering is on but addr is unset: other nodes cannot forward replies to this node");
                }
                let resync = duration("steering.resync_secs", sc.resync_secs)?;
                Some((steer::Steering::start(sc, &node_id).context("starting return-path steering")?, resync))
            }
            None => None,
        };

        let table = Arc::new(EgressTable::default());
        let ctx = Arc::new(Ctx {
            dialer: Dialer::new(
                table.clone(),
                cfg.balance,
                kernel,
                cfg.deny_private,
                duration("connect_timeout_secs", cfg.connect_timeout_secs)?,
                cfg.tcp_mss,
            ),
            users: cfg.users.clone(),
            udp_idle: duration("udp_idle_secs", cfg.udp_idle_secs)?,
            handshake_timeout: Duration::from_secs(10),
        });
        let agent = agent::Agent::new(&cfg, &node_id, heartbeat, table.clone(), steering)?;
        let mut listeners = Vec::with_capacity(cfg.listen.len());
        for l in &cfg.listen {
            let listener = TcpListener::bind(l.addr).await.with_context(|| format!("binding {} {}", l.proto, l.addr))?;
            listeners.push((l.proto, listener));
        }
        Ok(Self { node_id, agent, ctx, table, listeners })
    }

    pub fn node_id(&self) -> &str {
        &self.node_id
    }

    pub fn local_addrs(&self) -> Vec<(Proto, SocketAddr)> {
        self.listeners.iter().filter_map(|(p, l)| l.local_addr().ok().map(|a| (*p, a))).collect()
    }

    pub fn table(&self) -> Arc<EgressTable> {
        self.table.clone()
    }

    /// Serves until `shutdown` resolves, then leaves the control plane.
    pub async fn run(self, shutdown: impl Future<Output = ()>) -> anyhow::Result<()> {
        info!(node = %self.node_id, "node starting");
        let agent = Arc::new(self.agent);
        let mut tasks = JoinSet::new();
        tasks.spawn({
            let agent = agent.clone();
            async move { agent.run().await }
        });
        for (proto, listener) in self.listeners {
            info!(%proto, addr = %listener.local_addr()?, "listening");
            tasks.spawn(accept_loop(self.ctx.clone(), proto, listener));
        }
        shutdown.await;
        info!("shutting down");
        tasks.abort_all();
        agent.leave().await;
        Ok(())
    }
}

async fn accept_loop(ctx: Arc<Ctx>, proto: Proto, listener: TcpListener) {
    loop {
        let (stream, peer) = match listener.accept().await {
            Ok(conn) => conn,
            Err(e) => {
                warn!(%proto, error = %e, "accept failed");
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let _ = stream.set_nodelay(true);
        let ctx = ctx.clone();
        tokio::spawn(async move {
            let res = match proto {
                Proto::Socks5 => socks5::serve(ctx, stream, peer).await,
                Proto::Http => http::serve(ctx, stream, peer).await,
            };
            if let Err(e) = res {
                debug!(%proto, %peer, error = %e, "session ended with error");
            }
        });
    }
}

/// Splices client and upstream until both sides close; records traffic on the claim.
async fn relay(mut client: TcpStream, mut upstream: TcpStream, claim: Claim) -> io::Result<()> {
    let (up, down) = tokio::io::copy_bidirectional(&mut client, &mut upstream).await?;
    claim.add_traffic(up, down);
    Ok(())
}

fn hostname() -> Option<String> {
    std::env::var("HOSTNAME")
        .ok()
        .or_else(|| std::fs::read_to_string("/proc/sys/kernel/hostname").ok())
        .or_else(|| std::fs::read_to_string("/etc/hostname").ok())
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
}
