//! Control plane: owns the egress-IP list and leases port blocks to nodes over HTTP.

mod alloc;

use std::net::{IpAddr, SocketAddr};
use std::path::{Path as FsPath, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::Context;
use axum::extract::{Path, State as Shared};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use tokio::net::TcpListener;
use tokio::sync::watch;
use tracing::{error, info, warn};

pub use alloc::{Block, Egress, EgressView, InstanceConflict, Node, PortCount, State, Timing};

use crate::proto::{EgressUpdate, HeartbeatRequest, Layout, Lease, NodeUpdate, RouteTable};

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ControlConfig {
    #[serde(default = "default_listen")]
    pub listen: SocketAddr,
    /// Allocation state survives restarts here. Without it a restart reshuffles ports.
    #[serde(default)]
    pub state_file: Option<PathBuf>,
    /// Bearer token nodes present on heartbeat/leave.
    #[serde(default)]
    pub node_token: Option<String>,
    /// Bearer token for the admin API.
    #[serde(default)]
    pub admin_token: Option<String>,
    #[serde(default = "default_node_ttl")]
    pub node_ttl_secs: f64,
    #[serde(default = "default_grace")]
    pub grace_secs: f64,
    #[serde(default = "default_drain")]
    pub drain_secs: f64,
    #[serde(default = "default_reserve")]
    pub reserve_ratio: f64,
    /// Source ports handed to nodes, inclusive.
    #[serde(default = "default_port_range")]
    pub port_range: [u16; 2],
    #[serde(default = "default_block_size")]
    pub block_size: u16,
    /// Egress IPs created on first start; later changes go through the API.
    #[serde(default)]
    pub egress: Vec<EgressSeed>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EgressSeed {
    pub ip: IpAddr,
    #[serde(default = "default_weight")]
    pub weight: u32,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

fn default_listen() -> SocketAddr {
    SocketAddr::from(([0, 0, 0, 0], 7700))
}
fn default_node_ttl() -> f64 {
    15.0
}
fn default_grace() -> f64 {
    60.0
}
fn default_drain() -> f64 {
    300.0
}
fn default_reserve() -> f64 {
    0.1
}
fn default_port_range() -> [u16; 2] {
    [10240, 65535]
}
fn default_block_size() -> u16 {
    256
}
fn default_weight() -> u32 {
    1
}
fn default_true() -> bool {
    true
}

impl ControlConfig {
    pub fn layout(&self) -> anyhow::Result<Layout> {
        Layout::new(self.port_range[0], self.port_range[1], self.block_size)
    }

    pub fn timing(&self) -> anyhow::Result<Timing> {
        anyhow::ensure!(self.node_ttl_secs > 0.0, "node_ttl_secs must be positive");
        anyhow::ensure!(self.grace_secs >= 0.0, "grace_secs must not be negative");
        anyhow::ensure!(self.drain_secs >= 0.0, "drain_secs must not be negative");
        anyhow::ensure!((0.0..1.0).contains(&self.reserve_ratio), "reserve_ratio must be in [0, 1)");
        Ok(Timing {
            node_ttl_ms: secs_to_ms(self.node_ttl_secs),
            grace_ms: secs_to_ms(self.grace_secs),
            drain_ms: secs_to_ms(self.drain_secs),
            reserve_ratio: self.reserve_ratio,
        })
    }
}

fn secs_to_ms(secs: f64) -> u64 {
    (secs * 1000.0).round() as u64
}

fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_millis() as u64)
}

struct Control {
    state: Mutex<State>,
    timing: Timing,
    node_token: Option<String>,
    admin_token: Option<String>,
    /// Latest `(generation, json)` snapshot for the persister; `None` without a state file.
    persist: Option<watch::Sender<Option<(u64, String)>>>,
    /// Generation last written to disk; serializes writes and drops stale snapshots.
    written: tokio::sync::Mutex<Option<u64>>,
}

#[derive(Clone, Copy)]
enum Role {
    Node,
    Admin,
    /// Either token (route consumers may be nodes or operators).
    Any,
}

struct ApiError(StatusCode, &'static str);

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.0, Json(serde_json::json!({ "error": self.1 }))).into_response()
    }
}

impl Control {
    fn authorize(&self, headers: &HeaderMap, role: Role) -> Result<(), ApiError> {
        let accepted: Vec<&Option<String>> = match role {
            Role::Node => vec![&self.node_token],
            Role::Admin => vec![&self.admin_token],
            Role::Any => vec![&self.node_token, &self.admin_token],
        };
        if accepted.iter().any(|t| t.is_none()) {
            return Ok(());
        }
        let presented = headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer "))
            .ok_or(ApiError(StatusCode::UNAUTHORIZED, "missing bearer token"))?;
        if accepted.iter().filter_map(|t| t.as_deref()).any(|t| crate::ct_eq(t.as_bytes(), presented.as_bytes())) {
            Ok(())
        } else {
            Err(ApiError(StatusCode::UNAUTHORIZED, "invalid token"))
        }
    }

    fn save(&self, st: &State) {
        let Some(tx) = &self.persist else { return };
        match serde_json::to_string_pretty(st) {
            Ok(json) => {
                tx.send_replace(Some((st.generation, json)));
            }
            Err(e) => error!(error = %e, "serializing state failed"),
        }
    }

    async fn write_state(&self, path: &FsPath, generation: u64, json: &str) {
        let mut written = self.written.lock().await;
        if written.is_some_and(|w| w >= generation) {
            return;
        }
        let tmp = path.with_extension("tmp");
        let res = async {
            tokio::fs::write(&tmp, json).await?;
            tokio::fs::rename(&tmp, path).await
        }
        .await;
        match res {
            Ok(()) => *written = Some(generation),
            Err(e) => error!(path = %path.display(), error = %e, "writing state failed"),
        }
    }
}

fn load_state(cfg: &ControlConfig, timing: &Timing, now: u64) -> anyhow::Result<State> {
    let layout = cfg.layout()?;
    let mut st = match &cfg.state_file {
        Some(path) if path.exists() => {
            let text = std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
            let st: State = serde_json::from_str(&text).with_context(|| format!("parsing {}", path.display()))?;
            info!(path = %path.display(), nodes = st.nodes.len(), egress = st.egress.len(), "state restored");
            st
        }
        _ => State::new(layout),
    };
    if st.set_layout(layout, now + timing.grace_ms) {
        warn!("port layout changed; all blocks quarantined for the grace period");
    }
    for seed in &cfg.egress {
        if !st.egress.contains_key(&seed.ip) {
            st.upsert_egress(seed.ip, &EgressUpdate { weight: Some(seed.weight), enabled: Some(seed.enabled) });
        }
    }
    st.touch_all(now);
    Ok(st)
}

/// Serves the control plane on `listener` until `shutdown` resolves.
pub async fn serve(
    cfg: ControlConfig,
    listener: TcpListener,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> anyhow::Result<()> {
    let timing = cfg.timing()?;
    let state = load_state(&cfg, &timing, now_ms())?;
    if cfg.node_token.is_none() {
        warn!("node_token is not set: anyone can register as a node");
    }
    if cfg.admin_token.is_none() {
        warn!("admin_token is not set: the admin API is unauthenticated");
    }
    if state.egress.is_empty() {
        warn!("no egress IPs configured; add [[egress]] or PUT /v1/egress/{{ip}}");
    }

    let (tx, rx) = watch::channel(None);
    let app = Arc::new(Control {
        state: Mutex::new(state),
        timing,
        node_token: cfg.node_token.clone(),
        admin_token: cfg.admin_token.clone(),
        persist: cfg.state_file.as_ref().map(|_| tx),
        written: tokio::sync::Mutex::new(None),
    });
    if let Some(path) = cfg.state_file.clone() {
        app.save(&app.state.lock().unwrap());
        tokio::spawn(persist_loop(app.clone(), path, rx));
    }
    let ticker = tokio::spawn(reconcile_loop(app.clone()));

    info!(addr = %listener.local_addr()?, "control plane listening");
    axum::serve(listener, router(app.clone())).with_graceful_shutdown(shutdown).await?;
    ticker.abort();

    if let Some(path) = &cfg.state_file {
        let (generation, json) = {
            let st = app.state.lock().unwrap();
            (st.generation, serde_json::to_string_pretty(&*st)?)
        };
        app.write_state(path, generation, &json).await;
    }
    Ok(())
}

async fn persist_loop(app: Arc<Control>, path: PathBuf, mut rx: watch::Receiver<Option<(u64, String)>>) {
    while rx.changed().await.is_ok() {
        let Some((generation, json)) = rx.borrow_and_update().clone() else { continue };
        app.write_state(&path, generation, &json).await;
    }
}

async fn reconcile_loop(app: Arc<Control>) {
    let period = Duration::from_millis((app.timing.node_ttl_ms / 4).clamp(100, 1000));
    let mut tick = tokio::time::interval(period);
    loop {
        tick.tick().await;
        let mut st = app.state.lock().unwrap();
        if st.reconcile(&app.timing, now_ms()) {
            app.save(&st);
        }
    }
}

fn router(app: Arc<Control>) -> Router {
    Router::new()
        .route("/healthz", get(|| async { "ok" }))
        .route("/v1/nodes/{id}/heartbeat", post(heartbeat))
        .route("/v1/nodes/{id}/leave", post(leave))
        .route("/v1/nodes", get(list_nodes))
        .route("/v1/nodes/{id}", put(update_node).delete(delete_node))
        .route("/v1/egress", get(list_egress))
        .route("/v1/egress/{ip}", put(upsert_egress).delete(delete_egress))
        .route("/v1/routes", get(routes))
        .route("/v1/state", get(dump_state))
        .with_state(app)
}

type App = Shared<Arc<Control>>;

fn validate_id(id: &str) -> Result<(), ApiError> {
    let ok = !id.is_empty()
        && id.len() <= 64
        && id.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
    if ok { Ok(()) } else { Err(ApiError(StatusCode::BAD_REQUEST, "node id must be 1-64 chars of [A-Za-z0-9._-]")) }
}

async fn heartbeat(
    Shared(app): App,
    Path(id): Path<String>,
    headers: HeaderMap,
    Json(req): Json<HeartbeatRequest>,
) -> Result<Json<Lease>, ApiError> {
    app.authorize(&headers, Role::Node)?;
    validate_id(&id)?;
    let now = now_ms();
    let mut st = app.state.lock().unwrap();
    let before = st.generation;
    match st.heartbeat(&id, &req, &app.timing, now) {
        Ok(true) => info!(node = %id, instance = %req.instance, addr = ?req.addr, "node joined"),
        Ok(false) => {}
        Err(InstanceConflict) => {
            warn!(node = %id, instance = %req.instance, "rejected heartbeat: node id held by another live instance");
            return Err(ApiError(StatusCode::CONFLICT, "node id is held by another live instance"));
        }
    }
    st.reconcile(&app.timing, now);
    if st.generation != before {
        app.save(&st);
    }
    Ok(Json(st.lease(&id, app.timing.node_ttl_ms)))
}

async fn leave(Shared(app): App, Path(id): Path<String>, headers: HeaderMap) -> Result<StatusCode, ApiError> {
    app.authorize(&headers, Role::Node)?;
    let now = now_ms();
    let mut st = app.state.lock().unwrap();
    if st.remove_node(&id, now + app.timing.grace_ms) {
        info!(node = %id, "node left");
        st.reconcile(&app.timing, now);
        app.save(&st);
    }
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Serialize)]
struct NodeView {
    id: String,
    #[serde(flatten)]
    node: Node,
    last_seen_ago_ms: u64,
    ports: std::collections::BTreeMap<IpAddr, PortCount>,
}

async fn list_nodes(Shared(app): App, headers: HeaderMap) -> Result<Json<Vec<NodeView>>, ApiError> {
    app.authorize(&headers, Role::Admin)?;
    let now = now_ms();
    let st = app.state.lock().unwrap();
    let views = st
        .nodes
        .iter()
        .map(|(id, n)| NodeView {
            id: id.clone(),
            node: n.clone(),
            last_seen_ago_ms: now.saturating_sub(n.last_seen_ms),
            ports: st.ports_of(id),
        })
        .collect();
    Ok(Json(views))
}

async fn update_node(
    Shared(app): App,
    Path(id): Path<String>,
    headers: HeaderMap,
    Json(update): Json<NodeUpdate>,
) -> Result<StatusCode, ApiError> {
    app.authorize(&headers, Role::Admin)?;
    let mut st = app.state.lock().unwrap();
    if !st.nodes.contains_key(&id) {
        return Err(ApiError(StatusCode::NOT_FOUND, "unknown node"));
    }
    if let Some(drain) = update.drain {
        st.set_drain(&id, drain);
        info!(node = %id, drain, "node drain updated");
    }
    st.reconcile(&app.timing, now_ms());
    app.save(&st);
    Ok(StatusCode::NO_CONTENT)
}

async fn delete_node(Shared(app): App, Path(id): Path<String>, headers: HeaderMap) -> Result<StatusCode, ApiError> {
    app.authorize(&headers, Role::Admin)?;
    let now = now_ms();
    let mut st = app.state.lock().unwrap();
    if !st.remove_node(&id, now + app.timing.grace_ms) {
        return Err(ApiError(StatusCode::NOT_FOUND, "unknown node"));
    }
    info!(node = %id, "node removed by operator");
    st.reconcile(&app.timing, now);
    app.save(&st);
    Ok(StatusCode::NO_CONTENT)
}

async fn list_egress(Shared(app): App, headers: HeaderMap) -> Result<Json<Vec<EgressView>>, ApiError> {
    app.authorize(&headers, Role::Admin)?;
    Ok(Json(app.state.lock().unwrap().egress_views()))
}

async fn upsert_egress(
    Shared(app): App,
    Path(ip): Path<IpAddr>,
    headers: HeaderMap,
    Json(update): Json<EgressUpdate>,
) -> Result<StatusCode, ApiError> {
    app.authorize(&headers, Role::Admin)?;
    let mut st = app.state.lock().unwrap();
    st.upsert_egress(ip, &update);
    info!(%ip, weight = ?update.weight, enabled = ?update.enabled, "egress IP updated");
    st.reconcile(&app.timing, now_ms());
    app.save(&st);
    Ok(StatusCode::NO_CONTENT)
}

async fn delete_egress(Shared(app): App, Path(ip): Path<IpAddr>, headers: HeaderMap) -> Result<StatusCode, ApiError> {
    app.authorize(&headers, Role::Admin)?;
    let mut st = app.state.lock().unwrap();
    if !st.remove_egress(&ip) {
        return Err(ApiError(StatusCode::NOT_FOUND, "unknown egress IP"));
    }
    info!(%ip, "egress IP removed");
    app.save(&st);
    Ok(StatusCode::NO_CONTENT)
}

async fn routes(Shared(app): App, headers: HeaderMap) -> Result<Json<RouteTable>, ApiError> {
    app.authorize(&headers, Role::Any)?;
    Ok(Json(app.state.lock().unwrap().route_table()))
}

async fn dump_state(Shared(app): App, headers: HeaderMap) -> Result<Json<State>, ApiError> {
    app.authorize(&headers, Role::Admin)?;
    Ok(Json(app.state.lock().unwrap().clone()))
}
