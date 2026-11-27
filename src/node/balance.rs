//! Egress-IP selection across the IPs leased to this node.

use std::collections::HashMap;
use std::hash::{DefaultHasher, Hash, Hasher};
use std::net::IpAddr;
use std::sync::{Arc, Mutex};

use serde::Deserialize;

use super::egress::EgressSlot;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Balance {
    /// Smooth weighted round-robin.
    RoundRobin,
    /// Fewest active flows per unit of weight.
    LeastConn,
    /// Weighted rendezvous hash of the client IP: a client keeps its egress IP
    /// while that IP stays available, and only clients of a removed IP move.
    #[default]
    Hash,
    /// Weighted random.
    Random,
}

pub struct Balancer {
    strategy: Balance,
    /// Smooth-WRR running scores, keyed by egress IP.
    rr: Mutex<HashMap<IpAddr, i64>>,
}

impl Balancer {
    pub fn new(strategy: Balance) -> Self {
        Self { strategy, rr: Mutex::new(HashMap::new()) }
    }

    /// Orders candidates by preference: the first is the pick, the rest are
    /// fallbacks for when its ports run out.
    pub fn order(&self, mut cands: Vec<(Arc<EgressSlot>, u32)>, client: IpAddr) -> Vec<Arc<EgressSlot>> {
        if cands.len() > 1 {
            match self.strategy {
                Balance::Hash => {
                    cands.sort_by(|a, b| hrw(client, b.0.ip, b.1).total_cmp(&hrw(client, a.0.ip, a.1)));
                }
                Balance::LeastConn => {
                    fastrand::shuffle(&mut cands);
                    cands.sort_by_key(|(s, w)| LoadKey(s.load(), *w));
                }
                Balance::Random => {
                    fastrand::shuffle(&mut cands);
                    let total: u64 = cands.iter().map(|(_, w)| u64::from(*w)).sum();
                    let mut x = fastrand::u64(..total);
                    let pick = cands
                        .iter()
                        .position(|(_, w)| {
                            let w = u64::from(*w);
                            if x < w {
                                return true;
                            }
                            x -= w;
                            false
                        })
                        .unwrap_or(0);
                    cands.swap(0, pick);
                }
                Balance::RoundRobin => {
                    let pick = self.smooth_wrr(&cands);
                    cands[..=pick].rotate_right(1);
                }
            }
        }
        cands.into_iter().map(|(s, _)| s).collect()
    }

    fn smooth_wrr(&self, cands: &[(Arc<EgressSlot>, u32)]) -> usize {
        let mut scores = self.rr.lock().unwrap();
        let total: i64 = cands.iter().map(|(_, w)| i64::from(*w)).sum();
        let mut best = (0, i64::MIN);
        for (i, (s, w)) in cands.iter().enumerate() {
            let score = scores.entry(s.ip).or_insert(0);
            *score += i64::from(*w);
            if *score > best.1 {
                best = (i, *score);
            }
        }
        *scores.get_mut(&cands[best.0].0.ip).unwrap() -= total;
        best.0
    }
}

/// `load / weight`, compared without division.
#[derive(PartialEq, Eq)]
struct LoadKey(u64, u32);

impl PartialOrd for LoadKey {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for LoadKey {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        (u128::from(self.0) * u128::from(other.1)).cmp(&(u128::from(other.0) * u128::from(self.1)))
    }
}

/// Weighted rendezvous score (higher wins).
fn hrw(client: IpAddr, egress: IpAddr, weight: u32) -> f64 {
    let mut h = DefaultHasher::new();
    (client, egress).hash(&mut h);
    let u = ((h.finish() >> 11) as f64 + 0.5) / (1u64 << 53) as f64;
    f64::from(weight) / -u.ln()
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use super::*;
    use crate::node::egress::{Claim, EgressTable, Transport};
    use crate::proto::{EgressLease, Lease, PortRange};

    fn slots(weights: &[u32]) -> (EgressTable, Vec<(Arc<EgressSlot>, u32)>) {
        let egress = weights
            .iter()
            .enumerate()
            .map(|(i, w)| EgressLease {
                ip: IpAddr::from([192, 0, 2, i as u8 + 1]),
                weight: *w,
                enabled: true,
                active: vec![PortRange { start: 1000, end: 1999 }],
                draining: vec![],
            })
            .collect();
        let t = EgressTable::default();
        t.apply(&Lease { node_id: "n".into(), generation: 1, ttl_ms: 0, egress }, Instant::now() + Duration::from_secs(60));
        let c = t.candidates(true);
        (t, c)
    }

    fn client(i: u32) -> IpAddr {
        IpAddr::from(i.to_be_bytes())
    }

    #[test]
    fn hash_is_sticky_and_weighted() {
        let (_t, c) = slots(&[1, 3]);
        let b = Balancer::new(Balance::Hash);
        let mut heavy = 0;
        for i in 0..4000 {
            let first = b.order(c.clone(), client(i))[0].ip;
            assert_eq!(first, b.order(c.clone(), client(i))[0].ip, "same client, same egress");
            heavy += usize::from(first == c[1].0.ip);
        }
        assert!((2800..3200).contains(&heavy), "weight 3 of 4 should win ~3000 times, got {heavy}");
    }

    #[test]
    fn hash_moves_only_clients_of_a_removed_ip() {
        let (_t, c) = slots(&[1, 1, 1]);
        let b = Balancer::new(Balance::Hash);
        let without_last: Vec<_> = c[..2].to_vec();
        for i in 0..1000 {
            let before = b.order(c.clone(), client(i))[0].ip;
            let after = b.order(without_last.clone(), client(i))[0].ip;
            if before != c[2].0.ip {
                assert_eq!(before, after);
            }
        }
    }

    #[test]
    fn round_robin_follows_weights() {
        let (_t, c) = slots(&[1, 2]);
        let b = Balancer::new(Balance::RoundRobin);
        let picks: Vec<_> = (0..6).map(|_| b.order(c.clone(), client(0))[0].ip).collect();
        let (light, heavy) = (c[0].0.ip, c[1].0.ip);
        assert_eq!(picks, vec![heavy, light, heavy, heavy, light, heavy], "interleaved 1:2");
    }

    #[test]
    fn least_conn_prefers_the_idle_ip() {
        let (_t, c) = slots(&[1, 1]);
        let _busy = Claim::new(c[0].0.clone(), Transport::Tcp, None);
        let b = Balancer::new(Balance::LeastConn);
        for _ in 0..10 {
            assert_eq!(b.order(c.clone(), client(0))[0].ip, c[1].0.ip);
        }
    }
}
