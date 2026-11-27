//! Heartbeat loop: reports stats, receives and installs the lease.

use std::sync::Arc;
use std::time::Duration;

use tokio::time::{Instant, MissedTickBehavior};
use tracing::{error, info, warn};

use super::egress::EgressTable;
use crate::proto::{HeartbeatRequest, Lease};

pub struct Agent {
    client: reqwest::Client,
    node_id: String,
    instance: String,
    heartbeat_url: String,
    leave_url: String,
    token: Option<String>,
    interval: Duration,
    weight: u32,
    addr: Option<String>,
    table: Arc<EgressTable>,
}

impl Agent {
    pub fn new(
        control_url: &str,
        node_id: &str,
        token: Option<String>,
        interval: Duration,
        weight: u32,
        addr: Option<String>,
        table: Arc<EgressTable>,
    ) -> anyhow::Result<Self> {
        let base = control_url.trim_end_matches('/');
        Ok(Self {
            client: reqwest::Client::builder().timeout(interval.max(Duration::from_secs(1))).build()?,
            node_id: node_id.to_owned(),
            instance: format!("{:016x}", fastrand::u64(..)),
            heartbeat_url: format!("{base}/v1/nodes/{node_id}/heartbeat"),
            leave_url: format!("{base}/v1/nodes/{node_id}/leave"),
            token,
            interval,
            weight,
            addr,
            table,
        })
    }

    pub async fn run(&self) {
        let mut tick = tokio::time::interval(self.interval);
        tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
        let mut expired_reported = false;
        loop {
            tick.tick().await;
            // The lease counts from when the request left, never from when the
            // reply arrived: the control plane's clock for us started no earlier.
            let sent = Instant::now();
            match self.heartbeat().await {
                Ok(lease) => {
                    let deadline = sent + Duration::from_millis(lease.ttl_ms);
                    if self.table.apply(&lease, deadline.into_std()) {
                        for e in &lease.egress {
                            let active: u32 = e.active.iter().map(|r| r.size()).sum();
                            let draining: u32 = e.draining.iter().map(|r| r.size()).sum();
                            info!(ip = %e.ip, enabled = e.enabled, weight = e.weight, active, draining, ranges = ?e.active, "lease updated");
                        }
                    }
                    expired_reported = false;
                }
                Err(e) => {
                    warn!(error = %e, "heartbeat failed");
                    if !expired_reported && !self.table.lease_valid() {
                        error!("no valid lease: refusing new flows until the control plane answers");
                        expired_reported = true;
                    }
                }
            }
        }
    }

    async fn heartbeat(&self) -> anyhow::Result<Lease> {
        let req = HeartbeatRequest {
            instance: self.instance.clone(),
            weight: self.weight,
            addr: self.addr.clone(),
            version: env!("CARGO_PKG_VERSION").to_owned(),
            stats: self.table.stats(),
        };
        let mut rb = self.client.post(&self.heartbeat_url).json(&req);
        if let Some(token) = &self.token {
            rb = rb.bearer_auth(token);
        }
        let lease: Lease = rb.send().await?.error_for_status()?.json().await?;
        anyhow::ensure!(lease.node_id == self.node_id, "control plane answered for node {:?}", lease.node_id);
        Ok(lease)
    }

    /// Tells the control plane we are gone so our ports enter quarantine now
    /// instead of after the TTL.
    pub async fn leave(&self) {
        let mut rb = self.client.post(&self.leave_url);
        if let Some(token) = &self.token {
            rb = rb.bearer_auth(token);
        }
        match rb.send().await.and_then(|r| r.error_for_status()) {
            Ok(_) => info!("left the control plane"),
            Err(e) => warn!(error = %e, "leave failed; ports return after the node TTL"),
        }
    }
}
