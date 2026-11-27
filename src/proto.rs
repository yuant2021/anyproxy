//! Wire types shared by the control plane and nodes.

use std::net::IpAddr;

use serde::{Deserialize, Serialize};

/// Inclusive port range.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortRange {
    pub start: u16,
    pub end: u16,
}

impl PortRange {
    /// Number of ports in the range.
    pub fn size(&self) -> u32 {
        u32::from(self.end) - u32::from(self.start) + 1
    }

    pub fn contains(&self, port: u16) -> bool {
        (self.start..=self.end).contains(&port)
    }

    pub fn intersect(&self, other: &PortRange) -> Option<PortRange> {
        let start = self.start.max(other.start);
        let end = self.end.min(other.end);
        (start <= end).then_some(PortRange { start, end })
    }
}

/// Sorts ranges and coalesces adjacent or overlapping ones.
pub fn merge_ranges(mut ranges: Vec<PortRange>) -> Vec<PortRange> {
    ranges.sort_by_key(|r| r.start);
    let mut out: Vec<PortRange> = Vec::with_capacity(ranges.len());
    for r in ranges {
        match out.last_mut() {
            Some(last) if u32::from(r.start) <= u32::from(last.end) + 1 => {
                last.end = last.end.max(r.end);
            }
            _ => out.push(r),
        }
    }
    out
}

fn one() -> u32 {
    1
}

/// `POST /v1/nodes/{id}/heartbeat` body. Registers the node on first use.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct HeartbeatRequest {
    /// Random per-process id; detects two live processes sharing one node id.
    pub instance: String,
    /// Relative capacity; the node's share of every egress IP's port blocks.
    #[serde(default = "one")]
    pub weight: u32,
    /// Unicast address of the node, published in `/v1/routes` for return-path steering.
    #[serde(default)]
    pub addr: Option<String>,
    #[serde(default)]
    pub version: String,
    #[serde(default)]
    pub stats: Vec<EgressStats>,
}

/// Per-egress-IP counters reported by a node.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EgressStats {
    pub ip: IpAddr,
    pub tcp_active: u64,
    pub tcp_total: u64,
    pub tcp_failed: u64,
    pub udp_active: u64,
    pub bytes_up: u64,
    pub bytes_down: u64,
    pub tcp_ports_used: u32,
    pub udp_ports_used: u32,
}

/// Heartbeat response. Valid for `ttl_ms` from when the heartbeat was sent;
/// a node must not open new flows once its lease has expired.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Lease {
    pub node_id: String,
    pub generation: u64,
    pub ttl_ms: u64,
    pub egress: Vec<EgressLease>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EgressLease {
    pub ip: IpAddr,
    pub weight: u32,
    pub enabled: bool,
    /// Ports the node may use for new flows.
    pub active: Vec<PortRange>,
    /// Ports being handed to another node: keep existing flows, open no new ones.
    pub draining: Vec<PortRange>,
}

/// `PUT /v1/egress/{ip}` body; creates the egress IP when missing.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct EgressUpdate {
    pub weight: Option<u32>,
    pub enabled: Option<bool>,
}

/// `PUT /v1/nodes/{id}` body.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct NodeUpdate {
    /// Hand all of the node's ports to other nodes (maintenance).
    pub drain: Option<bool>,
}

/// Return-path steering entry: packets to `ip` with destination port in
/// `range` belong to `node`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Route {
    pub ip: IpAddr,
    pub range: PortRange,
    pub node: String,
    pub addr: Option<String>,
    pub draining: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn r(start: u16, end: u16) -> PortRange {
        PortRange { start, end }
    }

    #[test]
    fn merge_coalesces_adjacent_and_overlapping() {
        let merged = merge_ranges(vec![r(300, 399), r(100, 199), r(200, 250), r(500, 600), r(550, 700)]);
        assert_eq!(merged, vec![r(100, 250), r(300, 399), r(500, 700)]);
    }

    #[test]
    fn merge_handles_port_65535() {
        assert_eq!(merge_ranges(vec![r(65000, 65535), r(64000, 64999)]), vec![r(64000, 65535)]);
    }
}
