//! anyproxy: an egress proxy for anycast networks.
//!
//! Every node announces the same egress IPs. The control plane splits each
//! IP's source-port space into blocks and leases disjoint blocks to nodes, so
//! a reply addressed to `(egress_ip, port)` can be steered to the node that
//! opened the flow (see `GET /v1/routes`).

pub mod control;
pub mod node;
pub mod proto;

/// Constant-time byte comparison for secrets.
pub(crate) fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}
