//! Return-path steering: replies to an anycast egress IP land on whichever
//! node is nearest, so every node forwards packets for other nodes' port
//! blocks to their owner. Data plane: eBPF at TC ingress plus a collect_md
//! GRE device (`bpf/steer.bpf.c`); this module plans and installs its table.

use std::collections::{BTreeSet, HashMap};
use std::net::IpAddr;

use serde::Deserialize;

use crate::proto::RouteTable;

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
pub use linux::Steering;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SteerConfig {
    /// Ethernet uplinks where return traffic for the egress IPs arrives.
    pub interfaces: Vec<String>,
    /// collect_md GRE device for IPv4 underlay; created when missing.
    #[serde(default = "default_tunnel_v4")]
    pub tunnel_v4: String,
    /// collect_md ip6gre device for IPv6 underlay; created when missing.
    #[serde(default = "default_tunnel_v6")]
    pub tunnel_v6: String,
    /// Full route-table refresh period, on top of refreshes on allocation changes.
    #[serde(default = "default_resync")]
    pub resync_secs: f64,
}

fn default_tunnel_v4() -> String {
    "apx-gre4".into()
}
fn default_tunnel_v6() -> String {
    "apx-gre6".into()
}
fn default_resync() -> f64 {
    30.0
}

/// Mirrors `struct steer_key` in bpf/steer.bpf.c.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SteerKey {
    /// Egress IP, IPv4 as `::ffff:a.b.c.d`.
    pub addr: [u8; 16],
    pub block: u32,
}

/// Mirrors `struct steer_target` in bpf/steer.bpf.c.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SteerTarget {
    /// Owner's underlay address, IPv4 as `::ffff:a.b.c.d`.
    pub addr: [u8; 16],
    /// 1 when the underlay address is IPv6.
    pub ipv6: u32,
}

fn mapped(ip: IpAddr) -> [u8; 16] {
    match ip {
        IpAddr::V4(v4) => v4.to_ipv6_mapped().octets(),
        IpAddr::V6(v6) => v6.octets(),
    }
}

/// Data-plane entries for `table`: every block another node holds (active
/// or draining, since draining blocks still carry that node's flows).
/// Also returns the nodes skipped for lacking a parseable `addr`.
pub fn plan(table: &RouteTable, self_id: &str) -> (HashMap<SteerKey, SteerTarget>, BTreeSet<String>) {
    let mut entries = HashMap::new();
    let mut unreachable = BTreeSet::new();
    for r in table.routes.iter().filter(|r| r.node != self_id) {
        let Some(owner) = r.addr.as_deref().and_then(|a| a.parse::<IpAddr>().ok()) else {
            unreachable.insert(r.node.clone());
            continue;
        };
        let owner = owner.to_canonical();
        let target = SteerTarget { addr: mapped(owner), ipv6: u32::from(owner.is_ipv6()) };
        let (Some(first), Some(last)) = (table.layout.block_of(r.range.start), table.layout.block_of(r.range.end))
        else {
            continue;
        };
        for block in first..=last {
            entries.insert(SteerKey { addr: mapped(r.ip), block: block as u32 }, target);
        }
    }
    (entries, unreachable)
}

#[cfg(not(target_os = "linux"))]
pub struct Steering(std::convert::Infallible);

#[cfg(not(target_os = "linux"))]
impl Steering {
    pub fn start(_: &SteerConfig, _: &str) -> anyhow::Result<Self> {
        anyhow::bail!("return-path steering requires Linux")
    }
    pub fn generation(&self) -> Option<u64> {
        match self.0 {}
    }
    pub fn apply(&mut self, _: &RouteTable) -> anyhow::Result<()> {
        match self.0 {}
    }
    pub fn stats(&self) -> crate::proto::SteerStats {
        match self.0 {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proto::{Layout, PortRange, Route};

    fn route(ip: &str, start: u16, end: u16, node: &str, addr: Option<&str>, draining: bool) -> Route {
        Route {
            ip: ip.parse().unwrap(),
            range: PortRange { start, end },
            node: node.into(),
            addr: addr.map(Into::into),
            draining,
        }
    }

    #[test]
    fn plan_covers_other_nodes_blocks_only() {
        let table = RouteTable {
            generation: 7,
            layout: Layout::new(10_000, 10_999, 100).unwrap(),
            routes: vec![
                route("203.0.113.10", 10_000, 10_199, "self", Some("10.0.0.1"), false),
                route("203.0.113.10", 10_200, 10_399, "b", Some("10.0.0.2"), false),
                route("203.0.113.10", 10_400, 10_499, "b", Some("10.0.0.2"), true),
                route("2001:db8::10", 10_900, 10_999, "c", Some("2001:db8:1::3"), false),
                route("203.0.113.10", 10_500, 10_599, "d", None, false),
            ],
        };
        let (entries, unreachable) = plan(&table, "self");
        assert_eq!(entries.len(), 3 + 1);
        let v4 = |block| SteerKey { addr: mapped("203.0.113.10".parse().unwrap()), block };
        let b = SteerTarget { addr: mapped("10.0.0.2".parse().unwrap()), ipv6: 0 };
        for block in 2..=4 {
            assert_eq!(entries[&v4(block)], b, "block {block}, draining included");
        }
        assert!(!entries.contains_key(&v4(0)) && !entries.contains_key(&v4(5)));
        let c = entries[&SteerKey { addr: mapped("2001:db8::10".parse().unwrap()), block: 9 }];
        assert_eq!(c.ipv6, 1);
        assert_eq!(unreachable.into_iter().collect::<Vec<_>>(), vec!["d".to_owned()]);
    }

    #[test]
    fn mapped_v6_underlay_counts_as_ipv4() {
        let table = RouteTable {
            generation: 1,
            layout: Layout::new(1000, 1099, 100).unwrap(),
            routes: vec![route("203.0.113.10", 1000, 1099, "b", Some("::ffff:10.0.0.2"), false)],
        };
        let (entries, _) = plan(&table, "a");
        let target = entries.values().next().unwrap();
        assert_eq!(target.ipv6, 0);
        assert_eq!(target.addr, mapped("10.0.0.2".parse().unwrap()));
    }
}
