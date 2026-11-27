//! Port-block allocation state machine. Pure: no I/O, wall-clock time is passed in.

use std::cmp::Reverse;
use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use crate::proto::{
    EgressLease, EgressStats, EgressUpdate, HeartbeatRequest, Lease, PortRange, Route, merge_ranges,
};

/// Ownership state of one port block of one egress IP.
///
/// A block only changes owner through `Draining` (old owner keeps existing
/// flows, opens no new ones) or `Quarantine` (owner gone; wait for its lease
/// and in-flight flows to lapse), so two nodes never source new flows from the
/// same `(ip, port)`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum Block {
    Free,
    Owned { node: String },
    Draining { node: String, until_ms: u64 },
    Quarantine { until_ms: u64 },
}

/// How each egress IP's port space is cut into blocks.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Layout {
    pub start: u16,
    pub end: u16,
    pub block_size: u16,
}

impl Layout {
    pub fn new(start: u16, end: u16, block_size: u16) -> anyhow::Result<Self> {
        anyhow::ensure!(start > 0 && start <= end, "port_range must satisfy 1 <= start <= end");
        anyhow::ensure!(block_size > 0, "block_size must be positive");
        Ok(Self { start, end, block_size })
    }

    pub fn block_count(&self) -> usize {
        (usize::from(self.end - self.start) + 1).div_ceil(usize::from(self.block_size))
    }

    pub fn block_range(&self, i: usize) -> PortRange {
        let start = u32::from(self.start) + i as u32 * u32::from(self.block_size);
        let end = (start + u32::from(self.block_size) - 1).min(u32::from(self.end));
        PortRange { start: start as u16, end: end as u16 }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Timing {
    /// A node silent this long is dropped. Also the lease TTL handed to nodes.
    pub node_ttl_ms: u64,
    /// Blocks of a dropped node stay unassigned this long.
    pub grace_ms: u64,
    /// Blocks taken from a live node stay with it (existing flows only) this long.
    pub drain_ms: u64,
    /// Share of blocks kept free so a joining node gets ports immediately.
    pub reserve_ratio: f64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Node {
    pub instance: String,
    pub weight: u32,
    #[serde(default)]
    pub addr: Option<String>,
    #[serde(default)]
    pub version: String,
    /// Operator-requested drain: the node's target share is zero.
    #[serde(default)]
    pub drain: bool,
    pub joined_ms: u64,
    pub last_seen_ms: u64,
    #[serde(default)]
    pub stats: Vec<EgressStats>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Egress {
    pub weight: u32,
    pub enabled: bool,
    pub blocks: Vec<Block>,
}

/// Authoritative control-plane state; persisted as JSON.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct State {
    pub layout: Layout,
    /// Bumped on every change worth persisting (membership, allocation, egress set).
    pub generation: u64,
    pub egress: BTreeMap<IpAddr, Egress>,
    pub nodes: BTreeMap<String, Node>,
}

/// The node id is held by another instance that is still alive.
#[derive(Debug, PartialEq, Eq)]
pub struct InstanceConflict;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
pub struct PortCount {
    pub active: u32,
    pub draining: u32,
}

#[derive(Clone, Debug, Serialize)]
pub struct EgressView {
    pub ip: IpAddr,
    pub weight: u32,
    pub enabled: bool,
    pub free_ports: u32,
    pub quarantined_ports: u32,
    pub nodes: BTreeMap<String, PortCount>,
}

impl State {
    pub fn new(layout: Layout) -> Self {
        Self { layout, generation: 0, egress: BTreeMap::new(), nodes: BTreeMap::new() }
    }

    /// Switches to a new layout. Every block is quarantined: nodes may still
    /// hold leases cut along the old block boundaries.
    pub fn set_layout(&mut self, layout: Layout, quarantine_until_ms: u64) -> bool {
        if self.layout == layout {
            return false;
        }
        self.layout = layout;
        let blocks = layout.block_count();
        for e in self.egress.values_mut() {
            e.blocks = vec![Block::Quarantine { until_ms: quarantine_until_ms }; blocks];
        }
        self.generation += 1;
        true
    }

    pub fn upsert_egress(&mut self, ip: IpAddr, update: &EgressUpdate) {
        let blocks = self.layout.block_count();
        let e = self
            .egress
            .entry(ip)
            .or_insert_with(|| Egress { weight: 1, enabled: true, blocks: vec![Block::Free; blocks] });
        if let Some(weight) = update.weight {
            e.weight = weight;
        }
        if let Some(enabled) = update.enabled {
            e.enabled = enabled;
        }
        self.generation += 1;
    }

    pub fn remove_egress(&mut self, ip: &IpAddr) -> bool {
        let removed = self.egress.remove(ip).is_some();
        if removed {
            self.generation += 1;
        }
        removed
    }

    /// Records a heartbeat. Returns `Ok(true)` when the node joined.
    pub fn heartbeat(
        &mut self,
        id: &str,
        req: &HeartbeatRequest,
        t: &Timing,
        now: u64,
    ) -> Result<bool, InstanceConflict> {
        if let Some(n) = self.nodes.get(id)
            && n.instance != req.instance
        {
            if now.saturating_sub(n.last_seen_ms) <= t.node_ttl_ms {
                return Err(InstanceConflict);
            }
            // The previous instance is dead but not yet reaped: its ports must
            // go through quarantine, not straight to the new instance.
            self.remove_node(id, now + t.grace_ms);
        }
        match self.nodes.get_mut(id) {
            Some(n) => {
                if n.weight != req.weight || n.addr != req.addr {
                    self.generation += 1;
                }
                n.weight = req.weight;
                n.addr.clone_from(&req.addr);
                n.version.clone_from(&req.version);
                n.stats.clone_from(&req.stats);
                n.last_seen_ms = now;
                Ok(false)
            }
            None => {
                self.nodes.insert(
                    id.to_owned(),
                    Node {
                        instance: req.instance.clone(),
                        weight: req.weight,
                        addr: req.addr.clone(),
                        version: req.version.clone(),
                        drain: false,
                        joined_ms: now,
                        last_seen_ms: now,
                        stats: req.stats.clone(),
                    },
                );
                self.generation += 1;
                Ok(true)
            }
        }
    }

    pub fn set_drain(&mut self, id: &str, drain: bool) -> bool {
        let Some(n) = self.nodes.get_mut(id) else { return false };
        if n.drain != drain {
            n.drain = drain;
            self.generation += 1;
        }
        true
    }

    /// Drops a node; its blocks are quarantined until `until_ms`.
    pub fn remove_node(&mut self, id: &str, until_ms: u64) -> bool {
        if self.nodes.remove(id).is_none() {
            return false;
        }
        for e in self.egress.values_mut() {
            for b in &mut e.blocks {
                if let Block::Owned { node } | Block::Draining { node, .. } = b
                    && node == id
                {
                    *b = Block::Quarantine { until_ms };
                }
            }
        }
        self.generation += 1;
        true
    }

    /// Restarts every node's liveness clock (after loading persisted state, so
    /// a control-plane restart does not reap the whole fleet).
    pub fn touch_all(&mut self, now: u64) {
        for n in self.nodes.values_mut() {
            n.last_seen_ms = now;
        }
    }

    /// Reaps silent nodes, expires timers and moves blocks toward each live
    /// node's weighted share. Returns whether anything changed.
    pub fn reconcile(&mut self, t: &Timing, now: u64) -> bool {
        let mut changed = false;
        let dead: Vec<String> = self
            .nodes
            .iter()
            .filter(|(_, n)| now.saturating_sub(n.last_seen_ms) > t.node_ttl_ms)
            .map(|(id, _)| id.clone())
            .collect();
        for id in dead {
            tracing::warn!(node = %id, "node missed its heartbeats; quarantining its ports");
            self.remove_node(&id, now + t.grace_ms);
            changed = true;
        }
        let members: Vec<(String, u32)> = self
            .nodes
            .iter()
            .map(|(id, n)| (id.clone(), if n.drain { 0 } else { n.weight }))
            .collect();
        for (k, e) in self.egress.values_mut().enumerate() {
            changed |= rebalance(&mut e.blocks, &members, k, t, now);
        }
        if changed {
            self.generation += 1;
        }
        changed
    }

    pub fn lease(&self, id: &str, ttl_ms: u64) -> Lease {
        let egress = self
            .egress
            .iter()
            .map(|(ip, e)| {
                let (mut active, mut draining) = (Vec::new(), Vec::new());
                for (i, b) in e.blocks.iter().enumerate() {
                    match b {
                        Block::Owned { node } if node == id => active.push(self.layout.block_range(i)),
                        Block::Draining { node, .. } if node == id => {
                            draining.push(self.layout.block_range(i))
                        }
                        _ => {}
                    }
                }
                EgressLease {
                    ip: *ip,
                    weight: e.weight,
                    enabled: e.enabled,
                    active: merge_ranges(active),
                    draining: merge_ranges(draining),
                }
            })
            .collect();
        Lease { node_id: id.to_owned(), generation: self.generation, ttl_ms, egress }
    }

    /// Port → node map for return-path steering, coalesced into runs.
    pub fn routes(&self) -> Vec<Route> {
        let mut out = Vec::new();
        for (ip, e) in &self.egress {
            let mut run: Option<Route> = None;
            for (i, b) in e.blocks.iter().enumerate() {
                let (node, draining) = match b {
                    Block::Owned { node } => (node, false),
                    Block::Draining { node, .. } => (node, true),
                    _ => {
                        out.extend(run.take());
                        continue;
                    }
                };
                let range = self.layout.block_range(i);
                if let Some(r) = &mut run
                    && r.node == *node
                    && r.draining == draining
                {
                    r.range.end = range.end;
                    continue;
                }
                out.extend(run.replace(Route {
                    ip: *ip,
                    range,
                    node: node.clone(),
                    addr: self.nodes.get(node).and_then(|n| n.addr.clone()),
                    draining,
                }));
            }
            out.extend(run);
        }
        out
    }

    pub fn ports_of(&self, id: &str) -> BTreeMap<IpAddr, PortCount> {
        self.egress
            .iter()
            .map(|(ip, e)| {
                let mut c = PortCount::default();
                for (i, b) in e.blocks.iter().enumerate() {
                    match b {
                        Block::Owned { node } if node == id => c.active += self.layout.block_range(i).size(),
                        Block::Draining { node, .. } if node == id => {
                            c.draining += self.layout.block_range(i).size()
                        }
                        _ => {}
                    }
                }
                (*ip, c)
            })
            .collect()
    }

    pub fn egress_views(&self) -> Vec<EgressView> {
        self.egress
            .iter()
            .map(|(ip, e)| {
                let mut v = EgressView {
                    ip: *ip,
                    weight: e.weight,
                    enabled: e.enabled,
                    free_ports: 0,
                    quarantined_ports: 0,
                    nodes: BTreeMap::new(),
                };
                for (i, b) in e.blocks.iter().enumerate() {
                    let n = self.layout.block_range(i).size();
                    match b {
                        Block::Free => v.free_ports += n,
                        Block::Quarantine { .. } => v.quarantined_ports += n,
                        Block::Owned { node } => v.nodes.entry(node.clone()).or_default().active += n,
                        Block::Draining { node, .. } => {
                            v.nodes.entry(node.clone()).or_default().draining += n
                        }
                    }
                }
                v
            })
            .collect()
    }
}

/// Weighted share of `total` blocks per member (largest-remainder method).
/// `rotate` shifts remainder tie-breaks so one node does not win them on every IP.
fn apportion(total: usize, members: &[(String, u32)], rotate: usize) -> Vec<usize> {
    let n = members.len();
    let wsum: u64 = members.iter().map(|(_, w)| u64::from(*w)).sum();
    let mut out = vec![0usize; n];
    if wsum == 0 {
        return out;
    }
    let mut given = 0;
    let mut rem = Vec::with_capacity(n);
    for (i, (_, w)) in members.iter().enumerate() {
        let num = total as u64 * u64::from(*w);
        out[i] = (num / wsum) as usize;
        given += out[i];
        rem.push((num % wsum, i));
    }
    rem.sort_by_key(|&(r, i)| (Reverse(r), (i + n - rotate % n) % n));
    for &(_, i) in rem.iter().take(total - given) {
        out[i] += 1;
    }
    out
}

fn rebalance(blocks: &mut [Block], members: &[(String, u32)], rotate: usize, t: &Timing, now: u64) -> bool {
    let mut changed = false;
    let index: HashMap<&str, usize> = members.iter().enumerate().map(|(i, (id, _))| (id.as_str(), i)).collect();

    for b in blocks.iter_mut() {
        let next = match b {
            Block::Draining { until_ms, .. } | Block::Quarantine { until_ms } if *until_ms <= now => Block::Free,
            Block::Owned { node } | Block::Draining { node, .. } if !index.contains_key(node.as_str()) => {
                Block::Quarantine { until_ms: now + t.grace_ms }
            }
            _ => continue,
        };
        *b = next;
        changed = true;
    }

    let total = blocks.len();
    let reserve = ((total as f64 * t.reserve_ratio).ceil() as usize).min(total);
    let targets = apportion(total - reserve, members, rotate);
    let mut owned = vec![0usize; members.len()];
    for b in blocks.iter() {
        if let Block::Owned { node } = b {
            owned[index[node.as_str()]] += 1;
        }
    }

    // Shed excess from the top so every node keeps its low, contiguous run.
    for b in blocks.iter_mut().rev() {
        if let Block::Owned { node } = b {
            let m = index[node.as_str()];
            if owned[m] > targets[m] {
                owned[m] -= 1;
                *b = if t.drain_ms == 0 {
                    Block::Free
                } else {
                    Block::Draining { node: std::mem::take(node), until_ms: now + t.drain_ms }
                };
                changed = true;
            }
        }
    }

    // A node under its share takes back blocks it is still draining.
    for b in blocks.iter_mut() {
        if let Block::Draining { node, .. } = b {
            let m = index[node.as_str()];
            if owned[m] < targets[m] {
                owned[m] += 1;
                *b = Block::Owned { node: std::mem::take(node) };
                changed = true;
            }
        }
    }

    let mut free = blocks.iter().filter(|b| **b == Block::Free).count();
    let total_need: usize = targets.iter().zip(&owned).map(|(t, o)| t.saturating_sub(*o)).sum();
    if free == 0 || total_need == 0 {
        return changed;
    }
    // When free blocks are scarce, split them in proportion to each deficit.
    let available = free;
    for (m, (id, _)) in members.iter().enumerate() {
        let need = targets[m].saturating_sub(owned[m]);
        let grant = if available >= total_need { need } else { (need * available).div_ceil(total_need) };
        for _ in 0..grant {
            if free == 0 {
                return true;
            }
            let i = pick_free(blocks, id);
            blocks[i] = Block::Owned { node: id.clone() };
            owned[m] += 1;
            free -= 1;
            changed = true;
        }
    }
    changed
}

/// Picks a free block for `node`: one extending a run it already owns, else
/// the start of the longest free run. Keeps leases (and steering rules) few
/// and contiguous. Requires at least one free block.
fn pick_free(blocks: &[Block], node: &str) -> usize {
    let owns = |i: usize| matches!(&blocks[i], Block::Owned { node: n } if n == node);
    for i in 0..blocks.len() {
        if blocks[i] == Block::Free && ((i > 0 && owns(i - 1)) || (i + 1 < blocks.len() && owns(i + 1))) {
            return i;
        }
    }
    let (mut best, mut best_len, mut run_start, mut run_len) = (0, 0, 0, 0);
    for (i, b) in blocks.iter().enumerate() {
        if *b == Block::Free {
            if run_len == 0 {
                run_start = i;
            }
            run_len += 1;
            if run_len > best_len {
                best = run_start;
                best_len = run_len;
            }
        } else {
            run_len = 0;
        }
    }
    best
}

#[cfg(test)]
mod tests {
    use super::*;

    const T: Timing = Timing { node_ttl_ms: 1_000, grace_ms: 500, drain_ms: 2_000, reserve_ratio: 0.0 };
    const IP: &str = "192.0.2.1";

    fn ip() -> IpAddr {
        IP.parse().unwrap()
    }

    /// `blocks` blocks of 100 ports starting at 10000, one egress IP.
    fn state(blocks: u16) -> State {
        let mut st = State::new(Layout::new(10_000, 10_000 + blocks * 100 - 1, 100).unwrap());
        st.upsert_egress(ip(), &EgressUpdate::default());
        st
    }

    fn beat(st: &mut State, t: &Timing, id: &str, weight: u32, now: u64) {
        let req = HeartbeatRequest { instance: id.into(), weight, ..Default::default() };
        st.heartbeat(id, &req, t, now).unwrap();
        st.reconcile(t, now);
    }

    fn lease(st: &State, id: &str) -> EgressLease {
        st.lease(id, 0).egress.into_iter().next().unwrap()
    }

    fn ports(ranges: &[PortRange]) -> u32 {
        ranges.iter().map(PortRange::size).sum()
    }

    fn overlaps(a: &[PortRange], b: &[PortRange]) -> bool {
        a.iter().any(|x| b.iter().any(|y| x.intersect(y).is_some()))
    }

    #[test]
    fn first_node_gets_everything_but_the_reserve() {
        let t = Timing { reserve_ratio: 0.25, ..T };
        let mut st = state(8);
        beat(&mut st, &t, "a", 1, 0);
        let l = lease(&st, "a");
        assert_eq!(l.active, vec![PortRange { start: 10_000, end: 10_599 }]);
        assert!(l.draining.is_empty());
    }

    #[test]
    fn joining_node_gets_ports_only_after_the_drain() {
        let mut st = state(8);
        beat(&mut st, &T, "a", 1, 0);
        assert_eq!(ports(&lease(&st, "a").active), 800);

        beat(&mut st, &T, "b", 1, 100);
        let (a, b) = (lease(&st, "a"), lease(&st, "b"));
        assert_eq!(ports(&a.active), 400);
        assert_eq!(ports(&a.draining), 400);
        assert!(b.active.is_empty(), "no free blocks until a's drain ends");

        beat(&mut st, &T, "a", 1, 1_000);
        beat(&mut st, &T, "b", 1, 1_000);
        beat(&mut st, &T, "a", 1, 2_000);
        beat(&mut st, &T, "b", 1, 2_000);
        assert!(lease(&st, "b").active.is_empty(), "drain not over yet at 2000");

        beat(&mut st, &T, "a", 1, 2_100);
        let (a, b) = (lease(&st, "a"), lease(&st, "b"));
        assert_eq!(ports(&a.active), 400);
        assert_eq!(ports(&b.active), 400);
        assert!(a.draining.is_empty());
        assert!(!overlaps(&a.active, &b.active));
        assert_eq!(b.active.len(), 1, "b's blocks are contiguous");
    }

    #[test]
    fn reserve_gives_a_joining_node_ports_at_once() {
        let t = Timing { reserve_ratio: 0.25, ..T };
        let mut st = state(8);
        beat(&mut st, &t, "a", 1, 0);
        beat(&mut st, &t, "b", 1, 10);
        let (a, b) = (lease(&st, "a"), lease(&st, "b"));
        assert_eq!(ports(&b.active), 200);
        assert!(!overlaps(&b.active, &a.active) && !overlaps(&b.active, &a.draining));
    }

    #[test]
    fn dead_node_ports_are_quarantined_then_reassigned() {
        let mut st = state(4);
        let t = Timing { drain_ms: 0, ..T };
        beat(&mut st, &t, "a", 1, 0);
        beat(&mut st, &t, "b", 1, 0);
        let b_ports = lease(&st, "b").active;
        assert_eq!(ports(&b_ports), 200);

        // b goes silent; a keeps beating.
        beat(&mut st, &t, "a", 1, 900);
        beat(&mut st, &t, "a", 1, 1_100);
        assert!(!st.nodes.contains_key("b"));
        assert_eq!(ports(&lease(&st, "a").active), 200, "b's ports are quarantined, not reassigned");

        beat(&mut st, &t, "a", 1, 1_600);
        assert_eq!(ports(&lease(&st, "a").active), 400);
    }

    #[test]
    fn weights_and_drain_flag_shape_shares() {
        let mut st = state(8);
        let t = Timing { drain_ms: 0, ..T };
        beat(&mut st, &t, "a", 1, 0);
        beat(&mut st, &t, "b", 3, 0);
        beat(&mut st, &t, "a", 1, 1);
        assert_eq!(ports(&lease(&st, "a").active), 200);
        assert_eq!(ports(&lease(&st, "b").active), 600);

        assert!(st.set_drain("b", true));
        st.reconcile(&t, 2);
        assert!(lease(&st, "b").active.is_empty());
        assert_eq!(ports(&lease(&st, "a").active), 800);
    }

    #[test]
    fn second_live_instance_is_rejected_until_the_first_expires() {
        let mut st = state(4);
        beat(&mut st, &T, "a", 1, 0);
        let other = HeartbeatRequest { instance: "other".into(), weight: 1, ..Default::default() };
        assert_eq!(st.heartbeat("a", &other, &T, 500), Err(InstanceConflict));

        // Old instance silent past the TTL: the new one joins, old ports quarantined.
        assert_eq!(st.heartbeat("a", &other, &T, 1_500), Ok(true));
        st.reconcile(&T, 1_500);
        assert!(lease(&st, "a").active.is_empty());
        st.reconcile(&T, 2_000);
        assert_eq!(ports(&lease(&st, "a").active), 400);
    }

    #[test]
    fn layout_change_quarantines_every_block() {
        let mut st = state(4);
        beat(&mut st, &T, "a", 1, 0);
        assert!(st.set_layout(Layout::new(10_000, 10_399, 200).unwrap(), 700));
        st.reconcile(&T, 600);
        assert!(lease(&st, "a").active.is_empty());
        st.reconcile(&T, 700);
        assert_eq!(lease(&st, "a").active, vec![PortRange { start: 10_000, end: 10_399 }]);
    }

    #[test]
    fn routes_coalesce_runs_per_node() {
        let mut st = state(4);
        let t = Timing { drain_ms: 0, ..T };
        beat(&mut st, &t, "a", 1, 0);
        beat(&mut st, &t, "b", 1, 0);
        let routes = st.routes();
        assert_eq!(routes.len(), 2);
        assert_eq!(ports(&[routes[0].range]) + ports(&[routes[1].range]), 400);
        assert_ne!(routes[0].node, routes[1].node);
    }

    #[test]
    fn state_round_trips_through_json() {
        let mut st = state(4);
        st.upsert_egress("2001:db8::1".parse().unwrap(), &EgressUpdate::default());
        beat(&mut st, &T, "a", 1, 0);
        let json = serde_json::to_string(&st).unwrap();
        let back: State = serde_json::from_str(&json).unwrap();
        assert_eq!(back.egress.len(), 2);
        assert_eq!(back.lease("a", 0), st.lease("a", 0));
    }

    #[test]
    fn apportion_is_exact_and_ignores_zero_weights() {
        let m = |ws: &[u32]| ws.iter().enumerate().map(|(i, w)| (i.to_string(), *w)).collect::<Vec<_>>();
        assert_eq!(apportion(10, &m(&[1, 1, 1]), 0), vec![4, 3, 3]);
        assert_eq!(apportion(10, &m(&[1, 1, 1]), 1), vec![3, 4, 3]);
        assert_eq!(apportion(7, &m(&[1, 0, 2]), 0), vec![2, 0, 5]);
        assert_eq!(apportion(5, &m(&[0, 0]), 0), vec![0, 0]);
    }
}
