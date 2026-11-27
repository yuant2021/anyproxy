//! Node-side view of the lease: egress IPs, their port slices, and in-use ports.

use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Instant;

use crate::proto::{EgressLease, EgressStats, Lease, PortRange};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Transport {
    Tcp,
    Udp,
}

/// One bit per port.
struct PortBitmap(Box<[u64; 1024]>);

impl PortBitmap {
    fn new() -> Self {
        Self(Box::new([0; 1024]))
    }
    fn test(&self, p: u16) -> bool {
        self.0[usize::from(p >> 6)] & (1 << (p & 63)) != 0
    }
    fn set(&mut self, p: u16) {
        self.0[usize::from(p >> 6)] |= 1 << (p & 63);
    }
    fn clear(&mut self, p: u16) {
        self.0[usize::from(p >> 6)] &= !(1 << (p & 63));
    }
}

struct Ports {
    weight: u32,
    enabled: bool,
    active: Vec<PortRange>,
    draining: Vec<PortRange>,
    active_size: u32,
    tcp: PortBitmap,
    udp: PortBitmap,
    tcp_used: u32,
    udp_used: u32,
}

/// One egress IP as leased to this node.
pub struct EgressSlot {
    pub ip: IpAddr,
    ports: Mutex<Ports>,
    tcp_active: AtomicU64,
    tcp_total: AtomicU64,
    tcp_failed: AtomicU64,
    udp_active: AtomicU64,
    bytes_up: AtomicU64,
    bytes_down: AtomicU64,
}

impl EgressSlot {
    fn new(ip: IpAddr) -> Self {
        Self {
            ip,
            ports: Mutex::new(Ports {
                weight: 0,
                enabled: false,
                active: Vec::new(),
                draining: Vec::new(),
                active_size: 0,
                tcp: PortBitmap::new(),
                udp: PortBitmap::new(),
                tcp_used: 0,
                udp_used: 0,
            }),
            tcp_active: AtomicU64::new(0),
            tcp_total: AtomicU64::new(0),
            tcp_failed: AtomicU64::new(0),
            udp_active: AtomicU64::new(0),
            bytes_up: AtomicU64::new(0),
            bytes_down: AtomicU64::new(0),
        }
    }

    fn update(&self, e: &EgressLease) -> bool {
        let mut p = self.ports.lock().unwrap();
        let changed =
            p.weight != e.weight || p.enabled != e.enabled || p.active != e.active || p.draining != e.draining;
        p.weight = e.weight;
        p.enabled = e.enabled;
        p.active.clone_from(&e.active);
        p.draining.clone_from(&e.draining);
        p.active_size = e.active.iter().map(PortRange::size).sum();
        changed
    }

    /// Stops new flows; ports held by existing flows are released as they end.
    fn retire(&self) {
        let mut p = self.ports.lock().unwrap();
        p.enabled = false;
        p.active.clear();
        p.draining.clear();
        p.active_size = 0;
    }

    /// Balancing weight, or `None` if the slot cannot take new flows.
    pub fn usable_weight(&self) -> Option<u32> {
        let p = self.ports.lock().unwrap();
        (p.enabled && p.weight > 0 && p.active_size > 0).then_some(p.weight)
    }

    pub fn active_ranges(&self) -> Vec<PortRange> {
        self.ports.lock().unwrap().active.clone()
    }

    /// Flows currently using this IP.
    pub fn load(&self) -> u64 {
        self.tcp_active.load(Relaxed) + self.udp_active.load(Relaxed)
    }

    pub fn note_failure(&self) {
        self.tcp_failed.fetch_add(1, Relaxed);
    }

    /// Reserves a free port from the active slice, starting at a random offset
    /// so a just-released port is unlikely to be reused at once.
    pub fn acquire(&self, transport: Transport) -> Option<u16> {
        let mut guard = self.ports.lock().unwrap();
        let p = &mut *guard;
        if !p.enabled || p.active_size == 0 {
            return None;
        }
        let (map, used) = match transport {
            Transport::Tcp => (&mut p.tcp, &mut p.tcp_used),
            Transport::Udp => (&mut p.udp, &mut p.udp_used),
        };
        let mut skip = fastrand::u32(..p.active_size);
        let (mut ri, mut off) = (0, 0);
        for (i, r) in p.active.iter().enumerate() {
            if skip < r.size() {
                (ri, off) = (i, skip);
                break;
            }
            skip -= r.size();
        }
        for _ in 0..p.active_size {
            let r = p.active[ri];
            let port = (u32::from(r.start) + off) as u16;
            if !map.test(port) {
                map.set(port);
                *used += 1;
                return Some(port);
            }
            off += 1;
            if off == r.size() {
                off = 0;
                ri = (ri + 1) % p.active.len();
            }
        }
        None
    }

    fn release(&self, transport: Transport, port: u16) {
        let mut guard = self.ports.lock().unwrap();
        let p = &mut *guard;
        let (map, used) = match transport {
            Transport::Tcp => (&mut p.tcp, &mut p.tcp_used),
            Transport::Udp => (&mut p.udp, &mut p.udp_used),
        };
        if map.test(port) {
            map.clear(port);
            *used -= 1;
        }
    }

    fn active_counter(&self, transport: Transport) -> &AtomicU64 {
        match transport {
            Transport::Tcp => &self.tcp_active,
            Transport::Udp => &self.udp_active,
        }
    }

    fn stats(&self) -> EgressStats {
        let p = self.ports.lock().unwrap();
        EgressStats {
            ip: self.ip,
            tcp_active: self.tcp_active.load(Relaxed),
            tcp_total: self.tcp_total.load(Relaxed),
            tcp_failed: self.tcp_failed.load(Relaxed),
            udp_active: self.udp_active.load(Relaxed),
            bytes_up: self.bytes_up.load(Relaxed),
            bytes_down: self.bytes_down.load(Relaxed),
            tcp_ports_used: p.tcp_used,
            udp_ports_used: p.udp_used,
        }
    }
}

/// A flow's hold on an egress IP (and on a port, when allocated in userspace).
/// Dropping it releases both.
pub struct Claim {
    slot: Arc<EgressSlot>,
    transport: Transport,
    port: Option<u16>,
}

impl Claim {
    pub fn new(slot: Arc<EgressSlot>, transport: Transport, port: Option<u16>) -> Self {
        slot.active_counter(transport).fetch_add(1, Relaxed);
        Self { slot, transport, port }
    }

    pub fn established(&self) {
        if self.transport == Transport::Tcp {
            self.slot.tcp_total.fetch_add(1, Relaxed);
        }
    }

    pub fn add_traffic(&self, up: u64, down: u64) {
        self.slot.bytes_up.fetch_add(up, Relaxed);
        self.slot.bytes_down.fetch_add(down, Relaxed);
    }
}

impl Drop for Claim {
    fn drop(&mut self) {
        if let Some(port) = self.port {
            self.slot.release(self.transport, port);
        }
        self.slot.active_counter(self.transport).fetch_sub(1, Relaxed);
    }
}

#[derive(Default)]
struct Table {
    slots: Vec<Arc<EgressSlot>>,
    deadline: Option<Instant>,
    generation: u64,
}

impl Table {
    fn valid(&self) -> bool {
        self.deadline.is_some_and(|d| Instant::now() < d)
    }
}

/// The current lease. Empty (no candidates) until the first heartbeat succeeds
/// and again once the lease expires.
#[derive(Default)]
pub struct EgressTable {
    inner: RwLock<Table>,
}

impl EgressTable {
    /// Installs a lease valid until `deadline`. Returns whether this node's
    /// slices or weights changed.
    pub fn apply(&self, lease: &Lease, deadline: Instant) -> bool {
        let mut t = self.inner.write().unwrap();
        let mut changed = t.slots.len() != lease.egress.len();
        let mut next = Vec::with_capacity(lease.egress.len());
        for e in &lease.egress {
            let slot = match t.slots.iter().find(|s| s.ip == e.ip) {
                Some(s) => s.clone(),
                None => Arc::new(EgressSlot::new(e.ip)),
            };
            changed |= slot.update(e);
            next.push(slot);
        }
        for s in &t.slots {
            if !next.iter().any(|n| Arc::ptr_eq(n, s)) {
                s.retire();
            }
        }
        t.slots = next;
        t.deadline = Some(deadline);
        t.generation = lease.generation;
        changed
    }

    pub fn lease_valid(&self) -> bool {
        self.inner.read().unwrap().valid()
    }

    pub fn generation(&self) -> u64 {
        self.inner.read().unwrap().generation
    }

    /// Slots of the given family that can take a new flow, with their weights.
    pub fn candidates(&self, ipv4: bool) -> Vec<(Arc<EgressSlot>, u32)> {
        let t = self.inner.read().unwrap();
        if !t.valid() {
            return Vec::new();
        }
        t.slots
            .iter()
            .filter(|s| s.ip.is_ipv4() == ipv4)
            .filter_map(|s| s.usable_weight().map(|w| (s.clone(), w)))
            .collect()
    }

    /// Active port ranges of `ip` in the current lease.
    pub fn active_ranges(&self, ip: IpAddr) -> Vec<PortRange> {
        let t = self.inner.read().unwrap();
        t.slots.iter().find(|s| s.ip == ip).map(|s| s.active_ranges()).unwrap_or_default()
    }

    pub fn stats(&self) -> Vec<EgressStats> {
        self.inner.read().unwrap().slots.iter().map(|s| s.stats()).collect()
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    fn lease(active: Vec<PortRange>, draining: Vec<PortRange>) -> Lease {
        Lease {
            node_id: "n".into(),
            generation: 1,
            ttl_ms: 10_000,
            egress: vec![EgressLease { ip: "192.0.2.1".parse().unwrap(), weight: 1, enabled: true, active, draining }],
        }
    }

    fn table(active: Vec<PortRange>, draining: Vec<PortRange>) -> (EgressTable, Arc<EgressSlot>) {
        let t = EgressTable::default();
        t.apply(&lease(active, draining), Instant::now() + Duration::from_secs(60));
        let slot = t.candidates(true).pop().unwrap().0;
        (t, slot)
    }

    #[test]
    fn acquire_uses_only_active_ports_until_exhausted() {
        let active = vec![PortRange { start: 100, end: 102 }, PortRange { start: 200, end: 201 }];
        let (_t, slot) = table(active.clone(), vec![PortRange { start: 103, end: 199 }]);
        let mut got: Vec<u16> = (0..5).map(|_| slot.acquire(Transport::Tcp).unwrap()).collect();
        got.sort_unstable();
        assert_eq!(got, vec![100, 101, 102, 200, 201]);
        assert_eq!(slot.acquire(Transport::Tcp), None);
        // UDP has its own port space.
        assert!(slot.acquire(Transport::Udp).is_some());
    }

    #[test]
    fn claim_drop_releases_port() {
        let (_t, slot) = table(vec![PortRange { start: 100, end: 100 }], vec![]);
        let port = slot.acquire(Transport::Tcp).unwrap();
        let claim = Claim::new(slot.clone(), Transport::Tcp, Some(port));
        assert_eq!(slot.load(), 1);
        assert_eq!(slot.acquire(Transport::Tcp), None);
        drop(claim);
        assert_eq!(slot.load(), 0);
        assert_eq!(slot.acquire(Transport::Tcp), Some(100));
    }

    #[test]
    fn expired_or_withdrawn_lease_yields_no_candidates() {
        let t = EgressTable::default();
        assert!(t.candidates(true).is_empty(), "no lease yet");
        t.apply(&lease(vec![PortRange { start: 1, end: 9 }], vec![]), Instant::now());
        assert!(t.candidates(true).is_empty(), "expired lease");

        let (t, slot) = table(vec![PortRange { start: 1, end: 9 }], vec![]);
        let mut withdrawn = lease(vec![], vec![]);
        withdrawn.egress.clear();
        t.apply(&withdrawn, Instant::now() + Duration::from_secs(60));
        assert!(t.candidates(true).is_empty());
        assert_eq!(slot.acquire(Transport::Tcp), None, "retired slot hands out no ports");
    }
}
