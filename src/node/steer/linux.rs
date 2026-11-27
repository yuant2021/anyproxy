//! Loads the TC program, owns its maps, and keeps them in sync with the plan.

use std::collections::{BTreeSet, HashMap};
use std::ffi::CString;
use std::process::Command;

use anyhow::{Context, bail};
use aya::maps::{Array, HashMap as BpfHashMap, MapData, MapError, PerCpuArray};
use aya::programs::{SchedClassifier, TcAttachType, tc};
use aya::{Ebpf, include_bytes_aligned};
use tracing::{info, warn};

use super::{SteerConfig, SteerKey, SteerTarget, plan};
use crate::proto::{Layout, RouteTable, SteerStats};

static OBJECT: &[u8] = include_bytes_aligned!(concat!(env!("OUT_DIR"), "/steer.bpf.o"));

/// Tunnel devices only carry redirected packets that already fit the
/// uplink they arrived on; a large MTU keeps the tunnel from rejecting them
/// (outer packets are fragmented on the underlay instead, DF is not set).
const TUNNEL_MTU: &str = "65000";

const STAT_STEERED: u32 = 0;
const STAT_ICMP: u32 = 1;
const STAT_ERROR: u32 = 2;

/// Mirrors `struct config` in bpf/steer.bpf.c.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Config {
    enabled: u32,
    port_start: u32,
    port_end: u32,
    block_size: u32,
    tun4_ifindex: u32,
    tun6_ifindex: u32,
}

// SAFETY: #[repr(C)] structs of integers and byte arrays without padding,
// laid out exactly like their C counterparts.
unsafe impl aya::Pod for Config {}
unsafe impl aya::Pod for SteerKey {}
unsafe impl aya::Pod for SteerTarget {}

pub struct Steering {
    node_id: String,
    config: Array<MapData, Config>,
    steer: BpfHashMap<MapData, SteerKey, SteerTarget>,
    stats: PerCpuArray<MapData, u64>,
    /// Tunnel ifindexes; the layout is filled in per route table.
    base: Config,
    /// Mirror of the kernel map, updated only after each successful syscall.
    installed: HashMap<SteerKey, SteerTarget>,
    layout: Option<Layout>,
    generation: Option<u64>,
    unreachable: BTreeSet<String>,
    /// Owns the program and its links. TCX links (Linux 6.6+) detach when
    /// the process exits, so a crashed node stops steering instead of
    /// forwarding with a stale table.
    _bpf: Ebpf,
}

impl Steering {
    pub fn start(cfg: &SteerConfig, node_id: &str) -> anyhow::Result<Self> {
        anyhow::ensure!(!cfg.interfaces.is_empty(), "steering.interfaces must list at least one uplink");
        raise_memlock();
        let tun4 = ensure_tunnel(&cfg.tunnel_v4, "gre").with_context(|| format!("setting up {}", cfg.tunnel_v4))?;
        let tun6 = match ensure_tunnel(&cfg.tunnel_v6, "ip6gre") {
            Ok(i) => i,
            Err(e) => {
                warn!(device = %cfg.tunnel_v6, error = %e, "no IPv6 underlay: packets for nodes with IPv6 addr are dropped");
                0
            }
        };
        if std::fs::read_to_string("/proc/sys/net/ipv4/conf/all/rp_filter").is_ok_and(|v| v.trim() == "1") {
            warn!("net.ipv4.conf.all.rp_filter = 1 drops forwarded packets on the tunnel device; use 0 or 2");
        }

        let mut bpf = Ebpf::load(OBJECT).context("loading the steering eBPF object")?;
        let prog: &mut SchedClassifier =
            bpf.program_mut("steer_ingress").context("steer_ingress missing from the eBPF object")?.try_into()?;
        prog.load().context("loading steer_ingress (needs CAP_BPF and CAP_NET_ADMIN)")?;
        for name in &cfg.interfaces {
            ifindex(name)?;
            // TCX on 6.6+; older kernels attach through a clsact qdisc.
            if prog.attach(name, TcAttachType::Ingress).is_err() {
                let _ = tc::qdisc_add_clsact(name);
                prog.attach(name, TcAttachType::Ingress).with_context(|| format!("attaching to {name} ingress"))?;
            }
        }

        let config = Array::try_from(bpf.take_map("config").context("map config missing")?)?;
        let steer = BpfHashMap::try_from(bpf.take_map("steer").context("map steer missing")?)?;
        let stats = PerCpuArray::try_from(bpf.take_map("stats").context("map stats missing")?)?;
        info!(interfaces = ?cfg.interfaces, tun4 = %cfg.tunnel_v4, tun6 = %cfg.tunnel_v6, "return-path steering attached");
        Ok(Self {
            node_id: node_id.to_owned(),
            config,
            steer,
            stats,
            base: Config { tun4_ifindex: tun4, tun6_ifindex: tun6, ..Config::default() },
            installed: HashMap::new(),
            layout: None,
            generation: None,
            unreachable: BTreeSet::new(),
            _bpf: bpf,
        })
    }

    /// Route-table generation currently installed.
    pub fn generation(&self) -> Option<u64> {
        self.generation
    }

    /// Brings the data plane to `table`, touching only changed entries.
    pub fn apply(&mut self, table: &RouteTable) -> anyhow::Result<()> {
        let (want, unreachable) = plan(table, &self.node_id);
        if unreachable != self.unreachable {
            if !unreachable.is_empty() {
                warn!(nodes = ?unreachable, "nodes without a parseable addr: their return traffic cannot be steered");
            }
            self.unreachable = unreachable;
        }

        if self.layout != Some(table.layout) {
            // Block numbers change meaning: stop steering, then rebuild.
            self.config.set(0, self.base, 0)?;
            self.generation = None;
            let keys: Vec<SteerKey> = self.installed.keys().copied().collect();
            for key in keys {
                self.remove(&key)?;
            }
            self.layout = Some(table.layout);
        }

        let stale: Vec<SteerKey> = self.installed.keys().filter(|k| !want.contains_key(k)).copied().collect();
        for key in &stale {
            self.remove(key)?;
        }
        let mut changed = stale.len();
        for (key, target) in &want {
            if self.installed.get(key) != Some(target) {
                self.steer.insert(key, target, 0).context("updating the steering map")?;
                self.installed.insert(*key, *target);
                changed += 1;
            }
        }

        let layout = table.layout;
        let config = Config {
            enabled: 1,
            port_start: layout.start.into(),
            port_end: layout.end.into(),
            block_size: layout.block_size.into(),
            ..self.base
        };
        self.config.set(0, config, 0)?;
        if changed > 0 || self.generation.is_none() {
            info!(generation = table.generation, entries = self.installed.len(), changed, "steering table updated");
        }
        self.generation = Some(table.generation);
        Ok(())
    }

    fn remove(&mut self, key: &SteerKey) -> anyhow::Result<()> {
        match self.steer.remove(key) {
            Ok(()) => {}
            Err(MapError::SyscallError(e)) if e.io_error.raw_os_error() == Some(libc::ENOENT) => {}
            Err(e) => return Err(e).context("updating the steering map"),
        }
        self.installed.remove(key);
        Ok(())
    }

    pub fn stats(&self) -> SteerStats {
        let sum = |i: u32| self.stats.get(&i, 0).map_or(0, |v| v.iter().sum());
        SteerStats {
            generation: self.generation.unwrap_or(0),
            entries: self.installed.len() as u64,
            steered: sum(STAT_STEERED),
            icmp_steered: sum(STAT_ICMP),
            errors: sum(STAT_ERROR),
        }
    }
}

/// Creates (if missing) and brings up a collect_md tunnel device.
fn ensure_tunnel(name: &str, kind: &str) -> anyhow::Result<u32> {
    if ifindex(name).is_err() {
        ip(&["link", "add", name, "type", kind, "external"])?;
        info!(device = name, kind, "created collect_md tunnel device");
    }
    ip(&["link", "set", name, "mtu", TUNNEL_MTU, "up"])?;
    // Decapsulated packets come from sources routed via the uplink.
    let _ = std::fs::write(format!("/proc/sys/net/ipv4/conf/{name}/rp_filter"), "0");
    ifindex(name)
}

fn ip(args: &[&str]) -> anyhow::Result<()> {
    let out = Command::new("ip").args(args).output().context("running ip (iproute2)")?;
    if !out.status.success() {
        bail!("ip {}: {}", args.join(" "), String::from_utf8_lossy(&out.stderr).trim());
    }
    Ok(())
}

/// Resolved in the calling thread's network namespace.
fn ifindex(name: &str) -> anyhow::Result<u32> {
    let cname = CString::new(name)?;
    // SAFETY: valid NUL-terminated string.
    let index = unsafe { libc::if_nametoindex(cname.as_ptr()) };
    if index == 0 {
        bail!("no network interface named {name}");
    }
    Ok(index)
}

/// Kernels before 5.11 charge BPF maps against RLIMIT_MEMLOCK.
fn raise_memlock() {
    let limit = libc::rlimit { rlim_cur: libc::RLIM_INFINITY, rlim_max: libc::RLIM_INFINITY };
    // SAFETY: plain syscall with a valid pointer; failure only matters on old kernels.
    if unsafe { libc::setrlimit(libc::RLIMIT_MEMLOCK, &limit) } != 0 {
        warn!("could not raise RLIMIT_MEMLOCK; map creation may fail on kernels before 5.11");
    }
}
