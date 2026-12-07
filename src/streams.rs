//! L4 TCP & UDP port forwarding (streams) with hot reload, IP access control,
//! active connection tracking, and access logging.

use crate::{
    access::LoadedAccessList,
    auth::AuthUser,
    logs::{clip, now_ms, submit, LogEntry, LogSender},
    AppState,
};
use axum::{
    extract::{Path, State},
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::get,
    Json, Router,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sqlx::Row;
use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    str::FromStr,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, Mutex,
    },
    time::{Duration, Instant},
};
use tokio::{
    net::{TcpListener, TcpStream, UdpSocket},
    sync::watch,
};

const UDP_IDLE_SECS: u64 = 60;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Clone, PartialEq, Eq)]
struct StreamSpec {
    id: i64,
    name: String,
    protocol: String, // "tcp" | "udp" | "tcp+udp"
    listen_addr: String,
    listen_port: u16,
    forward_host: String,
    forward_port: u16,
    access_list_id: Option<i64>,
    enabled: bool,
}

struct RunningStream {
    spec: StreamSpec,
    access: Arc<Mutex<Option<Arc<LoadedAccessList>>>>,
    active_conns: Arc<AtomicUsize>,
    bind_error: Arc<Mutex<String>>,
    stop_tx: watch::Sender<bool>,
}

#[derive(Default)]
pub struct StreamManager {
    running: Mutex<HashMap<i64, RunningStream>>,
    reserved_ports: Vec<u16>,
    log_tx: Option<LogSender>,
}

impl StreamManager {
    pub fn new(reserved_ports: Vec<u16>, log_tx: LogSender) -> Self {
        Self {
            running: Mutex::new(HashMap::new()),
            reserved_ports,
            log_tx: Some(log_tx),
        }
    }

    pub fn status(&self, id: i64) -> (usize, String) {
        let map = self.running.lock().unwrap();
        match map.get(&id) {
            Some(r) => (
                r.active_conns.load(Ordering::Relaxed),
                r.bind_error.lock().unwrap().clone(),
            ),
            None => (0, String::new()),
        }
    }
}

/// Synchronize running TCP/UDP listeners with the database without disturbing unchanged streams.
pub async fn reload(st: &AppState) -> Result<(), sqlx::Error> {
    let rows = sqlx::query(
        "SELECT id, name, protocol, listen_addr, listen_port, forward_host, forward_port, access_list_id, enabled
         FROM streams ORDER BY id",
    )
    .fetch_all(&st.db)
    .await?;
    let acls = crate::access::load_all(&st.db).await?;

    let mut desired: HashMap<i64, (StreamSpec, Option<Arc<LoadedAccessList>>)> = HashMap::new();
    for r in rows {
        let enabled: bool = r.get("enabled");
        if !enabled {
            continue;
        }
        let access_list_id: Option<i64> = r.get("access_list_id");
        let acl = access_list_id.and_then(|id| acls.get(&id).cloned());
        let spec = StreamSpec {
            id: r.get("id"),
            name: r.get("name"),
            protocol: r.get("protocol"),
            listen_addr: r.get("listen_addr"),
            listen_port: r.get::<i64, _>("listen_port") as u16,
            forward_host: r.get("forward_host"),
            forward_port: r.get::<i64, _>("forward_port") as u16,
            access_list_id,
            enabled,
        };
        desired.insert(spec.id, (spec, acl));
    }

    let mut to_spawn = Vec::new();
    {
        let mut running = st.streams.running.lock().unwrap();
        // Stop removed or modified streams.
        let ids: Vec<i64> = running.keys().copied().collect();
        for id in ids {
            let keep = match (running.get(&id), desired.get(&id)) {
                (Some(cur), Some((spec, acl))) if cur.spec == *spec => {
                    // Only ACL rules may have changed; update in place without rebinding sockets.
                    *cur.access.lock().unwrap() = acl.clone();
                    true
                }
                _ => false,
            };
            if !keep {
                if let Some(old) = running.remove(&id) {
                    let _ = old.stop_tx.send(true);
                }
            }
        }
        // Start newly added or reconfigured streams.
        for (id, (spec, acl)) in desired {
            if running.contains_key(&id) {
                continue;
            }
            let (stop_tx, stop_rx) = watch::channel(false);
            let access = Arc::new(Mutex::new(acl));
            let active_conns = Arc::new(AtomicUsize::new(0));
            let bind_error = Arc::new(Mutex::new(String::new()));
            running.insert(
                id,
                RunningStream {
                    spec: spec.clone(),
                    access: access.clone(),
                    active_conns: active_conns.clone(),
                    bind_error: bind_error.clone(),
                    stop_tx,
                },
            );
            to_spawn.push((spec, access, active_conns, bind_error, stop_rx));
        }
    }

    let log_tx = st.streams.log_tx.clone();
    for (spec, access, active_conns, bind_error, stop_rx) in to_spawn {
        if spec.protocol == "tcp" || spec.protocol == "tcp+udp" {
            tokio::spawn(run_tcp_listener(
                spec.clone(),
                access.clone(),
                active_conns.clone(),
                bind_error.clone(),
                stop_rx.clone(),
                log_tx.clone(),
            ));
        }
        if spec.protocol == "udp" || spec.protocol == "tcp+udp" {
            tokio::spawn(run_udp_listener(
                spec,
                access,
                active_conns,
                bind_error,
                stop_rx,
                log_tx.clone(),
            ));
        }
    }
    Ok(())
}

async fn run_tcp_listener(
    spec: StreamSpec,
    access: Arc<Mutex<Option<Arc<LoadedAccessList>>>>,
    active_conns: Arc<AtomicUsize>,
    bind_error: Arc<Mutex<String>>,
    mut stop_rx: watch::Receiver<bool>,
    log_tx: Option<LogSender>,
) {
    let bind_addr = format!("{}:{}", spec.listen_addr, spec.listen_port);
    // Give any just-stopped listener a brief moment to release the port on rapid edits.
    let mut listener = None;
    for attempt in 0..5 {
        match TcpListener::bind(&bind_addr).await {
            Ok(l) => {
                listener = Some(l);
                break;
            }
            Err(e) => {
                if attempt == 4 {
                    let msg = format!("TCP bind {bind_addr} failed: {e}");
                    tracing::error!("stream {}: {msg}", spec.id);
                    *bind_error.lock().unwrap() = msg;
                    return;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }
    }
    let listener = listener.unwrap();
    tracing::info!(
        "stream {} ({}) listening on tcp://{} -> {}:{}",
        spec.id,
        spec.name,
        bind_addr,
        spec.forward_host,
        spec.forward_port
    );

    loop {
        tokio::select! {
            _ = stop_rx.changed() => {
                if *stop_rx.borrow() {
                    break;
                }
            }
            res = listener.accept() => {
                let (mut client, peer) = match res {
                    Ok(v) => v,
                    Err(e) => {
                        tracing::warn!("stream {} accept error: {e}", spec.id);
                        tokio::time::sleep(Duration::from_millis(100)).await;
                        continue;
                    }
                };
                let acl = access.lock().unwrap().clone();
                if let Some(acl) = &acl {
                    if !acl.check_ip(Some(peer.ip())) {
                        if let Some(tx) = &log_tx {
                            submit(tx, LogEntry {
                                ts_ms: now_ms(),
                                host: format!("tcp://{}:{}", spec.listen_addr, spec.listen_port),
                                client_ip: peer.ip().to_string(),
                                method: "TCP".into(),
                                path: clip(&spec.name, 256),
                                scheme: "tcp".into(),
                                status: 403,
                                duration_ms: 0,
                                bytes_sent: 0,
                                upstream: format!("{}:{}", spec.forward_host, spec.forward_port),
                                user_agent: String::new(),
                                error: "denied by access list".into(),
                            });
                        }
                        continue;
                    }
                }
                let target = format!("{}:{}", spec.forward_host, spec.forward_port);
                let host_label = format!("tcp://{}:{}", spec.listen_addr, spec.listen_port);
                let name = spec.name.clone();
                let conns = active_conns.clone();
                let mut conn_stop = stop_rx.clone();
                let log_tx = log_tx.clone();
                tokio::spawn(async move {
                    let start = Instant::now();
                    conns.fetch_add(1, Ordering::Relaxed);
                    let _ = client.set_nodelay(true);
                    let res = tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(&target)).await;
                    let (status, bytes_sent, err_msg) = match res {
                        Ok(Ok(mut up)) => {
                            let _ = up.set_nodelay(true);
                            tokio::select! {
                                r = tokio::io::copy_bidirectional(&mut client, &mut up) => {
                                    match r {
                                        Ok((c2u, u2c)) => (200u16, (c2u + u2c) as i64, String::new()),
                                        Err(e) => (200u16, 0, e.to_string()),
                                    }
                                }
                                _ = conn_stop.changed() => (200u16, 0, "stopped".into()),
                            }
                        }
                        Ok(Err(e)) => (502u16, 0, e.to_string()),
                        Err(_) => (504u16, 0, "connect timeout".into()),
                    };
                    conns.fetch_sub(1, Ordering::Relaxed);
                    if let Some(tx) = &log_tx {
                        submit(tx, LogEntry {
                            ts_ms: now_ms(),
                            host: host_label,
                            client_ip: peer.ip().to_string(),
                            method: "TCP".into(),
                            path: clip(&name, 256),
                            scheme: "tcp".into(),
                            status,
                            duration_ms: start.elapsed().as_millis() as i64,
                            bytes_sent,
                            upstream: target,
                            user_agent: String::new(),
                            error: clip(&err_msg, 256),
                        });
                    }
                });
            }
        }
    }
}

struct UdpSession {
    upstream: Arc<UdpSocket>,
    last_active: Arc<Mutex<Instant>>,
}

async fn run_udp_listener(
    spec: StreamSpec,
    access: Arc<Mutex<Option<Arc<LoadedAccessList>>>>,
    active_conns: Arc<AtomicUsize>,
    bind_error: Arc<Mutex<String>>,
    mut stop_rx: watch::Receiver<bool>,
    log_tx: Option<LogSender>,
) {
    let bind_addr = format!("{}:{}", spec.listen_addr, spec.listen_port);
    let mut sock = None;
    for attempt in 0..5 {
        match UdpSocket::bind(&bind_addr).await {
            Ok(s) => {
                sock = Some(Arc::new(s));
                break;
            }
            Err(e) => {
                if attempt == 4 {
                    let msg = format!("UDP bind {bind_addr} failed: {e}");
                    tracing::error!("stream {}: {msg}", spec.id);
                    let mut err = bind_error.lock().unwrap();
                    if err.is_empty() {
                        *err = msg;
                    } else {
                        err.push_str(&format!("; {msg}"));
                    }
                    return;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }
    }
    let sock = sock.unwrap();
    tracing::info!(
        "stream {} ({}) listening on udp://{} -> {}:{}",
        spec.id,
        spec.name,
        bind_addr,
        spec.forward_host,
        spec.forward_port
    );

    let sessions: Arc<Mutex<HashMap<SocketAddr, UdpSession>>> = Arc::new(Mutex::new(HashMap::new()));
    let mut buf = vec![0u8; 65535];
    let mut cleanup_tick = tokio::time::interval(Duration::from_secs(15));

    loop {
        tokio::select! {
            _ = stop_rx.changed() => {
                if *stop_rx.borrow() {
                    break;
                }
            }
            _ = cleanup_tick.tick() => {
                let mut map = sessions.lock().unwrap();
                let before = map.len();
                map.retain(|_, s| s.last_active.lock().unwrap().elapsed().as_secs() < UDP_IDLE_SECS);
                let removed = before.saturating_sub(map.len());
                if removed > 0 {
                    active_conns.fetch_sub(removed, Ordering::Relaxed);
                }
            }
            res = sock.recv_from(&mut buf) => {
                let (n, peer) = match res {
                    Ok(v) => v,
                    Err(_) => continue,
                };
                let acl = access.lock().unwrap().clone();
                if let Some(acl) = &acl {
                    if !acl.check_ip(Some(peer.ip())) {
                        if let Some(tx) = &log_tx {
                            submit(tx, LogEntry {
                                ts_ms: now_ms(),
                                host: format!("udp://{}:{}", spec.listen_addr, spec.listen_port),
                                client_ip: peer.ip().to_string(),
                                method: "UDP".into(),
                                path: clip(&spec.name, 256),
                                scheme: "udp".into(),
                                status: 403,
                                duration_ms: 0,
                                bytes_sent: 0,
                                upstream: format!("{}:{}", spec.forward_host, spec.forward_port),
                                user_agent: String::new(),
                                error: "denied by access list".into(),
                            });
                        }
                        continue;
                    }
                }

                let existing = {
                    let map = sessions.lock().unwrap();
                    map.get(&peer).map(|s| {
                        *s.last_active.lock().unwrap() = Instant::now();
                        s.upstream.clone()
                    })
                };
                let upstream = match existing {
                    Some(u) => u,
                    None => {
                        let target = format!("{}:{}", spec.forward_host, spec.forward_port);
                        let bind_local = if peer.is_ipv6() { "[::]:0" } else { "0.0.0.0:0" };
                        let Ok(up) = UdpSocket::bind(bind_local).await else { continue };
                        if up.connect(&target).await.is_err() {
                            continue;
                        }
                        let up = Arc::new(up);
                        let last_active = Arc::new(Mutex::new(Instant::now()));
                        sessions.lock().unwrap().insert(peer, UdpSession {
                            upstream: up.clone(),
                            last_active: last_active.clone(),
                        });
                        active_conns.fetch_add(1, Ordering::Relaxed);

                        let down = sock.clone();
                        let up_reader = up.clone();
                        let sessions_ref = sessions.clone();
                        let conns_ref = active_conns.clone();
                        let mut session_stop = stop_rx.clone();
                        let log_tx_session = log_tx.clone();
                        let host_label = format!("udp://{}:{}", spec.listen_addr, spec.listen_port);
                        let name = spec.name.clone();
                        tokio::spawn(async move {
                            let start = Instant::now();
                            let mut rbuf = vec![0u8; 65535];
                            let mut total_bytes: i64 = 0;
                            loop {
                                tokio::select! {
                                    _ = session_stop.changed() => break,
                                    r = tokio::time::timeout(Duration::from_secs(UDP_IDLE_SECS), up_reader.recv(&mut rbuf)) => {
                                        match r {
                                            Ok(Ok(len)) => {
                                                *last_active.lock().unwrap() = Instant::now();
                                                if let Ok(sent) = down.send_to(&rbuf[..len], peer).await {
                                                    total_bytes += sent as i64;
                                                }
                                            }
                                            _ => break,
                                        }
                                    }
                                }
                            }
                            if sessions_ref.lock().unwrap().remove(&peer).is_some() {
                                conns_ref.fetch_sub(1, Ordering::Relaxed);
                            }
                            if let Some(tx) = &log_tx_session {
                                submit(tx, LogEntry {
                                    ts_ms: now_ms(),
                                    host: host_label,
                                    client_ip: peer.ip().to_string(),
                                    method: "UDP".into(),
                                    path: clip(&name, 256),
                                    scheme: "udp".into(),
                                    status: 200,
                                    duration_ms: start.elapsed().as_millis() as i64,
                                    bytes_sent: total_bytes,
                                    upstream: target,
                                    user_agent: String::new(),
                                    error: String::new(),
                                });
                            }
                        });
                        up
                    }
                };
                let _ = upstream.send(&buf[..n]).await;
            }
        }
    }
}

// ---------------- REST API ----------------

pub struct ApiError(StatusCode, String);
impl ApiError {
    fn bad(m: impl Into<String>) -> Self {
        Self(StatusCode::BAD_REQUEST, m.into())
    }
}
impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.0, Json(json!({ "error": self.1 }))).into_response()
    }
}
impl From<sqlx::Error> for ApiError {
    fn from(e: sqlx::Error) -> Self {
        tracing::error!("db error: {e}");
        Self(StatusCode::INTERNAL_SERVER_ERROR, "database error".into())
    }
}

#[derive(Serialize, Deserialize)]
pub struct StreamInput {
    #[serde(default)]
    pub name: String,
    #[serde(default = "default_proto")]
    pub protocol: String,
    #[serde(default = "default_listen_addr")]
    pub listen_addr: String,
    pub listen_port: u16,
    pub forward_host: String,
    pub forward_port: u16,
    #[serde(default)]
    pub access_list_id: Option<i64>,
    #[serde(default = "yes")]
    pub enabled: bool,
}
fn default_proto() -> String {
    "tcp".into()
}
fn default_listen_addr() -> String {
    "0.0.0.0".into()
}
fn yes() -> bool {
    true
}

#[derive(Serialize)]
struct StreamOut {
    id: i64,
    #[serde(flatten)]
    input: StreamInput,
    note: String,
    active_conns: usize,
    bind_error: String,
    created_at: String,
    updated_at: String,
}

fn normalize(mut i: StreamInput, reserved: &[u16]) -> Result<StreamInput, ApiError> {
    i.name = i.name.trim().to_string();
    i.protocol = i.protocol.trim().to_ascii_lowercase();
    if !matches!(i.protocol.as_str(), "tcp" | "udp" | "tcp+udp") {
        return Err(ApiError::bad("protocol must be tcp, udp, or tcp+udp"));
    }
    i.listen_addr = i.listen_addr.trim().to_string();
    if i.listen_addr.is_empty() {
        i.listen_addr = "0.0.0.0".into();
    }
    if IpAddr::from_str(&i.listen_addr).is_err() {
        return Err(ApiError::bad("invalid listen_addr IP"));
    }
    if i.listen_port == 0 {
        return Err(ApiError::bad("invalid listen_port"));
    }
    if reserved.contains(&i.listen_port) {
        return Err(ApiError::bad(format!(
            "listen_port {} is reserved by gateway HTTP/HTTPS/Admin service",
            i.listen_port
        )));
    }
    i.forward_host = i.forward_host.trim().to_string();
    if i.forward_host.is_empty()
        || i.forward_host.len() > 253
        || !i
            .forward_host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "-._:".contains(c))
    {
        return Err(ApiError::bad("invalid forward_host"));
    }
    if i.forward_port == 0 {
        return Err(ApiError::bad("invalid forward_port"));
    }
    Ok(i)
}

fn proto_overlaps(a: &str, b: &str) -> bool {
    a == b || a == "tcp+udp" || b == "tcp+udp"
}

fn addr_overlaps(a: &str, b: &str) -> bool {
    a == b || a == "0.0.0.0" || b == "0.0.0.0" || a == "::" || b == "::"
}

async fn check_conflict_and_acl(st: &AppState, i: &StreamInput, except: Option<i64>) -> Result<(), ApiError> {
    if let Some(aid) = i.access_list_id {
        let n: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM access_lists WHERE id = ?")
            .bind(aid)
            .fetch_one(&st.db)
            .await?;
        if n == 0 {
            return Err(ApiError::bad("access list not found"));
        }
    }
    let rows = sqlx::query("SELECT id, protocol, listen_addr, listen_port FROM streams")
        .fetch_all(&st.db)
        .await?;
    for r in rows {
        if Some(r.get::<i64, _>("id")) == except {
            continue;
        }
        let port = r.get::<i64, _>("listen_port") as u16;
        let proto: &str = r.get("protocol");
        let addr: &str = r.get("listen_addr");
        if port == i.listen_port && proto_overlaps(proto, &i.protocol) && addr_overlaps(addr, &i.listen_addr) {
            return Err(ApiError(
                StatusCode::CONFLICT,
                format!("port {} ({}) is already in use by another stream", i.listen_port, i.protocol),
            ));
        }
    }
    if i.protocol != "udp" {
        let tf_dup: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM tunnel_forwards WHERE listen_port = ?")
            .bind(i.listen_port as i64)
            .fetch_one(&st.db)
            .await?;
        if tf_dup > 0 {
            return Err(ApiError(
                StatusCode::CONFLICT,
                format!("port {} is already in use by a tunnel forward rule", i.listen_port),
            ));
        }
    }
    Ok(())
}

fn row_to_out(st: &AppState, r: &sqlx::sqlite::SqliteRow) -> StreamOut {
    let id: i64 = r.get("id");
    let (active_conns, bind_error) = st.streams.status(id);
    StreamOut {
        id,
        input: StreamInput {
            name: r.get("name"),
            protocol: r.get("protocol"),
            listen_addr: r.get("listen_addr"),
            listen_port: r.get::<i64, _>("listen_port") as u16,
            forward_host: r.get("forward_host"),
            forward_port: r.get::<i64, _>("forward_port") as u16,
            access_list_id: r.get("access_list_id"),
            enabled: r.get("enabled"),
        },
        note: r.try_get("note").unwrap_or_default(),
        active_conns,
        bind_error,
        created_at: r.get("created_at"),
        updated_at: r.get("updated_at"),
    }
}

async fn list(State(st): State<AppState>, _u: AuthUser) -> Result<Json<Vec<StreamOut>>, ApiError> {
    let rows = sqlx::query("SELECT * FROM streams ORDER BY id").fetch_all(&st.db).await?;
    Ok(Json(rows.iter().map(|r| row_to_out(&st, r)).collect()))
}

async fn get_one(State(st): State<AppState>, _u: AuthUser, Path(id): Path<i64>) -> Result<Json<StreamOut>, ApiError> {
    let r = sqlx::query("SELECT * FROM streams WHERE id = ?")
        .bind(id)
        .fetch_optional(&st.db)
        .await?
        .ok_or_else(|| ApiError(StatusCode::NOT_FOUND, "not found".into()))?;
    Ok(Json(row_to_out(&st, &r)))
}

async fn create(
    State(st): State<AppState>,
    u: AuthUser,
    Json(i): Json<StreamInput>,
) -> Result<Json<StreamOut>, ApiError> {
    let i = normalize(i, &st.streams.reserved_ports)?;
    check_conflict_and_acl(&st, &i, None).await?;
    let id = sqlx::query(
        "INSERT INTO streams (name, protocol, listen_addr, listen_port, forward_host, forward_port, access_list_id, enabled)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(&i.name)
    .bind(&i.protocol)
    .bind(&i.listen_addr)
    .bind(i.listen_port as i64)
    .bind(&i.forward_host)
    .bind(i.forward_port as i64)
    .bind(i.access_list_id)
    .bind(i.enabled)
    .execute(&st.db)
    .await?
    .last_insert_rowid();
    reload(&st).await?;
    // Allow spawned listener a brief moment to bind so any bind error is immediately visible in the response.
    tokio::time::sleep(Duration::from_millis(20)).await;
    crate::db::audit(
        &st.db,
        &u.username,
        "stream_create",
        &format!("{}:{}->{}:{}", i.listen_port, i.protocol, i.forward_host, i.forward_port),
    )
    .await;
    get_one(State(st), u, Path(id)).await
}

async fn update(
    State(st): State<AppState>,
    u: AuthUser,
    Path(id): Path<i64>,
    Json(i): Json<StreamInput>,
) -> Result<Json<StreamOut>, ApiError> {
    let i = normalize(i, &st.streams.reserved_ports)?;
    check_conflict_and_acl(&st, &i, Some(id)).await?;
    let n = sqlx::query(
        "UPDATE streams SET name=?, protocol=?, listen_addr=?, listen_port=?, forward_host=?, forward_port=?, access_list_id=?, enabled=?,
         updated_at=CURRENT_TIMESTAMP WHERE id=?",
    )
    .bind(&i.name)
    .bind(&i.protocol)
    .bind(&i.listen_addr)
    .bind(i.listen_port as i64)
    .bind(&i.forward_host)
    .bind(i.forward_port as i64)
    .bind(i.access_list_id)
    .bind(i.enabled)
    .bind(id)
    .execute(&st.db)
    .await?
    .rows_affected();
    if n == 0 {
        return Err(ApiError(StatusCode::NOT_FOUND, "not found".into()));
    }
    reload(&st).await?;
    tokio::time::sleep(Duration::from_millis(20)).await;
    crate::db::audit(
        &st.db,
        &u.username,
        "stream_update",
        &format!("{}:{}->{}:{}", i.listen_port, i.protocol, i.forward_host, i.forward_port),
    )
    .await;
    get_one(State(st), u, Path(id)).await
}

async fn delete(
    State(st): State<AppState>,
    u: AuthUser,
    Path(id): Path<i64>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let n = sqlx::query("DELETE FROM streams WHERE id = ?")
        .bind(id)
        .execute(&st.db)
        .await?
        .rows_affected();
    if n == 0 {
        return Err(ApiError(StatusCode::NOT_FOUND, "not found".into()));
    }
    reload(&st).await?;
    crate::db::audit(&st.db, &u.username, "stream_delete", &id.to_string()).await;
    Ok(Json(json!({ "ok": true })))
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/", get(list).post(create))
        .route("/{id}", get(get_one).put(update).delete(delete))
}
