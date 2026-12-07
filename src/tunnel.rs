//! Built-in Reverse Tunnel (FRP-like NAT traversal) — Server & Client in a single binary.
//!
//! - **Server mode**:
//!   - Listens on `GW_TUNNEL_ADDR` (default `0.0.0.0:28083`) for tunnel client control & data connections.
//!   - Dynamically binds local/public TCP ports (`tunnel_forwards`) and bridges incoming connections
//!     over the authenticated client's reverse tunnel to the internal `remote_host:remote_port`.
//! - **Client mode** (`./rust-web-gw client --server <host:port> --token <token>`):
//!   - Lightweight Tokio daemon that maintains a persistent control connection to the gateway and
//!     opens on-demand data streams to internal services without any client-side config changes.

use crate::{
    access::LoadedAccessList,
    auth::AuthUser,
    logs::{clip, now_ms, submit, LogEntry, LogSender},
    AppState,
};
use arc_swap::ArcSwap;
use axum::{
    extract::{Path, State},
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::{get, post, put},
    Json, Router,
};
use openssl::{
    hash::MessageDigest,
    pkey::PKey,
    ssl::{Ssl, SslAcceptor, SslConnector, SslMethod, SslVerifyMode},
    x509::X509,
};
use rand::RngExt;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sqlx::{Row, SqlitePool};
use std::{
    collections::HashMap,
    net::SocketAddr,
    pin::Pin,
    sync::{
        atomic::{AtomicU64, AtomicUsize, Ordering},
        Arc, Mutex,
    },
    task::{Context, Poll},
    time::{Duration, Instant},
};
use subtle::ConstantTimeEq;
use tokio::{
    io::{AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader, ReadBuf},
    net::{TcpListener, TcpStream},
    sync::{mpsc, oneshot, watch},
};
use tokio_openssl::SslStream;

const MAX_CTRL_LINE_BYTES: usize = 4096;

pub enum TunnelStream {
    Plain(TcpStream),
    Tls(Box<SslStream<TcpStream>>),
}

impl AsyncRead for TunnelStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            TunnelStream::Plain(s) => Pin::new(s).poll_read(cx, buf),
            TunnelStream::Tls(s) => Pin::new(s.as_mut()).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for TunnelStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match self.get_mut() {
            TunnelStream::Plain(s) => Pin::new(s).poll_write(cx, buf),
            TunnelStream::Tls(s) => Pin::new(s.as_mut()).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            TunnelStream::Plain(s) => Pin::new(s).poll_flush(cx),
            TunnelStream::Tls(s) => Pin::new(s.as_mut()).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            TunnelStream::Plain(s) => Pin::new(s).poll_shutdown(cx),
            TunnelStream::Tls(s) => Pin::new(s.as_mut()).poll_shutdown(cx),
        }
    }
}

/// Read a single `\n`-terminated line up to `max_bytes`, preventing unbounded memory growth.
async fn read_line_limited<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    max_bytes: usize,
) -> std::io::Result<Option<String>> {
    let mut out = Vec::new();
    loop {
        let buf = reader.fill_buf().await?;
        if buf.is_empty() {
            return if out.is_empty() {
                Ok(None)
            } else {
                Ok(Some(String::from_utf8_lossy(&out).into_owned()))
            };
        }
        if let Some(pos) = buf.iter().position(|&b| b == b'\n') {
            let take = pos + 1;
            if out.len() + take > max_bytes {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "control line exceeds maximum length",
                ));
            }
            out.extend_from_slice(&buf[..take]);
            reader.consume(take);
            return Ok(Some(String::from_utf8_lossy(&out).into_owned()));
        }
        let len = buf.len();
        if out.len() + len > max_bytes {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "control line exceeds maximum length",
            ));
        }
        out.extend_from_slice(buf);
        reader.consume(len);
    }
}

const TLS_SETTINGS_KEY: &str = "tunnel_tls_config";

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct TunnelTlsConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub certificate_id: Option<i64>,
    #[serde(default)]
    pub domain: String,
}

#[derive(Clone)]
pub struct ServerTls {
    pub acceptor: Arc<SslAcceptor>,
}

async fn load_tls_config(pool: &SqlitePool) -> TunnelTlsConfig {
    let raw: Option<String> = sqlx::query_scalar("SELECT value FROM settings WHERE key = ?")
        .bind(TLS_SETTINGS_KEY)
        .fetch_optional(pool)
        .await
        .ok()
        .flatten();
    raw.and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default()
}

/// Build the live TLS acceptor from SQLite `tunnel_tls_config` and the selected certificate.
async fn build_server_tls(pool: &SqlitePool, cfg: &TunnelTlsConfig) -> anyhow::Result<Option<ServerTls>> {
    if !cfg.enabled {
        return Ok(None);
    }
    let Some(cid) = cfg.certificate_id else {
        return Ok(None);
    };
    let row = sqlx::query("SELECT cert_pem, key_pem FROM certificates WHERE id = ? AND cert_pem != ''")
        .bind(cid)
        .fetch_optional(pool)
        .await?;
    let Some(r) = row else {
        tracing::warn!("tunnel TLS certificate #{cid} not found or not ready; tunnel TLS disabled");
        return Ok(None);
    };
    let cert_pem: String = r.get("cert_pem");
    let key_pem: String = r.get("key_pem");

    let mut certs = X509::stack_from_pem(cert_pem.as_bytes())?;
    if certs.is_empty() {
        anyhow::bail!("no certificate found in tunnel TLS PEM");
    }
    let leaf = certs.remove(0);
    let key = PKey::private_key_from_pem(key_pem.as_bytes())?;

    let mut builder = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls_server())?;
    builder.set_certificate(&leaf)?;
    for extra in certs {
        builder.add_extra_chain_cert(extra)?;
    }
    builder.set_private_key(&key)?;
    builder.check_private_key()?;

    Ok(Some(ServerTls {
        acceptor: Arc::new(builder.build()),
    }))
}

/// Reload tunnel TLS configuration and certificates into memory (safe to call on startup, UI save, or ACME renewal).
pub async fn reload_tls(state: &AppState) -> anyhow::Result<()> {
    let cfg = load_tls_config(&state.db).await;
    let built = build_server_tls(&state.db, &cfg).await?;
    state.tunnels.tls.store(Arc::new(built));
    *state.tunnels.tls_config.lock().unwrap() = cfg;
    Ok(())
}

#[derive(Clone)]
pub struct LoadedNode {
    pub id: i64,
    pub name: String,
    pub token: String,
    pub enabled: bool,
}

pub struct ActiveClient {
    pub session_id: u64,
    pub remote_addr: String,
    pub connected_at_ms: i64,
    pub cmd_tx: mpsc::UnboundedSender<String>,
    pub active_conns: Arc<AtomicUsize>,
}

struct RunningForward {
    stop_tx: watch::Sender<bool>,
    active_conns: Arc<AtomicUsize>,
    bind_error: Option<String>,
}

pub struct TunnelManager {
    pub tunnel_port: u16,
    tls: ArcSwap<Option<ServerTls>>,
    tls_config: Mutex<TunnelTlsConfig>,
    reserved_ports: Vec<u16>,
    log_tx: LogSender,
    nodes_by_id: Mutex<HashMap<i64, LoadedNode>>,
    nodes_by_token: Mutex<HashMap<String, LoadedNode>>,
    clients: Mutex<HashMap<i64, ActiveClient>>,
    pending_streams: Mutex<HashMap<String, (i64, oneshot::Sender<Result<TunnelStream, String>>)>>,
    running_forwards: Mutex<HashMap<i64, RunningForward>>,
    next_id: AtomicU64,
}

impl TunnelManager {
    pub fn new(tunnel_port: u16, reserved_ports: Vec<u16>, log_tx: LogSender) -> Self {
        Self {
            tunnel_port,
            tls: ArcSwap::from_pointee(None),
            tls_config: Mutex::new(TunnelTlsConfig::default()),
            reserved_ports,
            log_tx,
            nodes_by_id: Default::default(),
            nodes_by_token: Default::default(),
            clients: Default::default(),
            pending_streams: Default::default(),
            running_forwards: Default::default(),
            next_id: AtomicU64::new(1),
        }
    }

    pub fn is_port_reserved(&self, port: u16) -> bool {
        port == self.tunnel_port || self.reserved_ports.contains(&port)
    }

    /// Open a reverse data stream through the specified tunnel node to `remote_host:remote_port`.
    pub async fn open_stream(
        self: &Arc<Self>,
        node_id: i64,
        remote_host: &str,
        remote_port: u16,
    ) -> Result<(TunnelStream, Arc<AtomicUsize>), String> {
        let (cmd_tx, node_conns) = {
            let clients = self.clients.lock().unwrap();
            let c = clients.get(&node_id).ok_or_else(|| "tunnel client is offline".to_string())?;
            (c.cmd_tx.clone(), c.active_conns.clone())
        };

        let seq = self.next_id.fetch_add(1, Ordering::Relaxed);
        let rand_part: u64 = rand::rng().random();
        let req_id = format!("{seq:x}{rand_part:016x}");

        let (tx, rx) = oneshot::channel();
        self.pending_streams.lock().unwrap().insert(req_id.clone(), (node_id, tx));

        let cmd = format!("OPEN {req_id} {remote_host} {remote_port}\n");
        if cmd_tx.send(cmd).is_err() {
            self.pending_streams.lock().unwrap().remove(&req_id);
            return Err("tunnel control channel closed".into());
        }

        match tokio::time::timeout(Duration::from_secs(10), rx).await {
            Ok(Ok(Ok(stream))) => Ok((stream, node_conns)),
            Ok(Ok(Err(remote_err))) => Err(remote_err),
            Ok(Err(_)) => Err("tunnel stream canceled".into()),
            Err(_) => {
                self.pending_streams.lock().unwrap().remove(&req_id);
                Err("timeout waiting for tunnel client data stream".into())
            }
        }
    }
}

/// Start the tunnel server listener on `tunnel_addr` (runs on the control-plane Tokio runtime).
pub async fn serve_tunnel_listener(mgr: Arc<TunnelManager>, tunnel_addr: String) {
    let listener = match TcpListener::bind(&tunnel_addr).await {
        Ok(l) => l,
        Err(e) => {
            tracing::error!("cannot bind tunnel listener {tunnel_addr}: {e}");
            return;
        }
    };
    if mgr.tls.load().is_some() {
        tracing::info!("tunnel server listening on tls://{tunnel_addr}");
    } else {
        tracing::info!("tunnel server listening on tcp://{tunnel_addr}");
    }
    loop {
        let Ok((stream, peer)) = listener.accept().await else { continue };
        let _ = stream.set_nodelay(true);
        let mgr_conn = mgr.clone();
        tokio::spawn(async move {
            let tls_conn = mgr_conn.tls.load_full();
            let tunnel_stream = if let Some(ref t) = *tls_conn {
                let Ok(ssl) = Ssl::new(t.acceptor.context()) else { return };
                let Ok(mut ssl_stream) = SslStream::new(ssl, stream) else { return };
                match tokio::time::timeout(Duration::from_secs(10), Pin::new(&mut ssl_stream).accept()).await {
                    Ok(Ok(())) => TunnelStream::Tls(Box::new(ssl_stream)),
                    _ => return,
                }
            } else {
                TunnelStream::Plain(stream)
            };
            let _ = handle_tunnel_conn(mgr_conn, tunnel_stream, peer).await;
        });
    }
}

async fn handle_tunnel_conn(
    mgr: Arc<TunnelManager>,
    stream: TunnelStream,
    peer: SocketAddr,
) -> std::io::Result<()> {
    let mut reader = BufReader::new(stream);
    let first_line = match tokio::time::timeout(
        Duration::from_secs(10),
        read_line_limited(&mut reader, MAX_CTRL_LINE_BYTES),
    )
    .await
    {
        Ok(Ok(Some(line))) => line,
        _ => return Ok(()),
    };
    let parts: Vec<&str> = first_line.trim().split_whitespace().collect();
    match parts.as_slice() {
        ["CTRL", token] => {
            let node = mgr.nodes_by_token.lock().unwrap().get(*token).cloned();
            let Some(node) = node.filter(|n| n.enabled) else {
                let mut s = reader.into_inner();
                let _ = s.write_all(b"ERR invalid or disabled token\n").await;
                return Ok(());
            };

            let (cmd_tx, mut cmd_rx) = mpsc::unbounded_channel::<String>();
            let session_id = mgr.next_id.fetch_add(1, Ordering::Relaxed);
            let active_conns = Arc::new(AtomicUsize::new(0));
            {
                let mut clients = mgr.clients.lock().unwrap();
                clients.insert(
                    node.id,
                    ActiveClient {
                        session_id,
                        remote_addr: peer.ip().to_string(),
                        connected_at_ms: now_ms(),
                        cmd_tx: cmd_tx.clone(),
                        active_conns,
                    },
                );
            }
            tracing::info!("tunnel client '{}' (id={}) connected from {peer}", node.name, node.id);

            let (read_half, mut write_half) = tokio::io::split(reader.into_inner());
            if write_half.write_all(format!("OK {}\n", node.name).as_bytes()).await.is_err() {
                cleanup_session(&mgr, node.id, session_id);
                return Ok(());
            }

            let writer_task = tokio::spawn(async move {
                let mut ping_interval = tokio::time::interval(Duration::from_secs(15));
                ping_interval.tick().await;
                loop {
                    tokio::select! {
                        biased;
                        Some(msg) = cmd_rx.recv() => {
                            if write_half.write_all(msg.as_bytes()).await.is_err() {
                                break;
                            }
                        }
                        _ = ping_interval.tick() => {
                            if write_half.write_all(b"PING\n").await.is_err() {
                                break;
                            }
                        }
                    }
                }
            });

            let mut lines = BufReader::new(read_half);
            while let Ok(Ok(Some(line))) = tokio::time::timeout(
                Duration::from_secs(45),
                read_line_limited(&mut lines, MAX_CTRL_LINE_BYTES),
            )
            .await
            {
                let line = line.trim();
                if line == "PING" {
                    let _ = cmd_tx.send("PONG\n".into());
                }
            }

            writer_task.abort();
            cleanup_session(&mgr, node.id, session_id);
            tracing::info!("tunnel client '{}' (id={}) disconnected", node.name, node.id);
        }
        ["DATA", token, req_id] => {
            let node = mgr.nodes_by_token.lock().unwrap().get(*token).cloned();
            let Some(node) = node.filter(|n| n.enabled) else { return Ok(()) };
            let entry = mgr.pending_streams.lock().unwrap().remove(*req_id);
            if let Some((expected_nid, tx)) = entry {
                if expected_nid == node.id {
                    let buffered = reader.buffer().to_vec();
                    let inner = reader.into_inner();
                    // No bytes follow the DATA header from the client until bridging starts,
                    // so `buffered` is empty; deliver `inner` directly.
                    let _ = buffered;
                    let _ = tx.send(Ok(inner));
                }
            }
        }
        ["FAIL", token, req_id, rest @ ..] => {
            let node = mgr.nodes_by_token.lock().unwrap().get(*token).cloned();
            let Some(node) = node.filter(|n| n.enabled) else { return Ok(()) };
            let entry = mgr.pending_streams.lock().unwrap().remove(*req_id);
            if let Some((expected_nid, tx)) = entry {
                if expected_nid == node.id {
                    let reason = if rest.is_empty() { "remote connect failed".into() } else { rest.join(" ") };
                    let _ = tx.send(Err(reason));
                }
            }
        }
        _ => {}
    }
    Ok(())
}

fn cleanup_session(mgr: &TunnelManager, node_id: i64, session_id: u64) {
    let mut clients = mgr.clients.lock().unwrap();
    if clients.get(&node_id).is_some_and(|c| c.session_id == session_id) {
        clients.remove(&node_id);
    }
}

#[derive(Clone)]
struct ForwardSpec {
    id: i64,
    node_id: i64,
    node_name: String,
    listen_addr: String,
    listen_port: u16,
    remote_host: String,
    remote_port: u16,
    access: Option<Arc<LoadedAccessList>>,
}

/// Reload all tunnel nodes and port-forwarding rules from SQLite.
pub async fn reload(state: &AppState) -> Result<(), sqlx::Error> {
    let node_rows = sqlx::query("SELECT id, name, token, enabled FROM tunnel_nodes")
        .fetch_all(&state.db)
        .await?;
    let mut by_id = HashMap::new();
    let mut by_token = HashMap::new();
    for r in node_rows {
        let n = LoadedNode {
            id: r.get("id"),
            name: r.get("name"),
            token: r.get("token"),
            enabled: r.get("enabled"),
        };
        by_id.insert(n.id, n.clone());
        by_token.insert(n.token.clone(), n);
    }

    {
        let mut m_id = state.tunnels.nodes_by_id.lock().unwrap();
        let mut m_tok = state.tunnels.nodes_by_token.lock().unwrap();
        *m_id = by_id.clone();
        *m_tok = by_token;
    }

    // Disconnect any client whose node was deleted or disabled.
    {
        let mut clients = state.tunnels.clients.lock().unwrap();
        clients.retain(|nid, _| by_id.get(nid).is_some_and(|n| n.enabled));
    }

    let acls = crate::access::load_all(&state.db).await?;
    let fwd_rows = sqlx::query(
        "SELECT id, node_id, listen_addr, listen_port, remote_host, remote_port, access_list_id
         FROM tunnel_forwards WHERE enabled = 1",
    )
    .fetch_all(&state.db)
    .await?;

    // Stop previous forward listeners.
    let old: Vec<RunningForward> = {
        let mut running = state.tunnels.running_forwards.lock().unwrap();
        running.drain().map(|(_, v)| v).collect()
    };
    for rf in old {
        let _ = rf.stop_tx.send(true);
    }
    tokio::time::sleep(Duration::from_millis(25)).await;

    for r in fwd_rows {
        let node_id: i64 = r.get("node_id");
        let Some(node) = by_id.get(&node_id).filter(|n| n.enabled) else { continue };
        let spec = ForwardSpec {
            id: r.get("id"),
            node_id,
            node_name: node.name.clone(),
            listen_addr: r.get("listen_addr"),
            listen_port: r.get::<i64, _>("listen_port") as u16,
            remote_host: r.get("remote_host"),
            remote_port: r.get::<i64, _>("remote_port") as u16,
            access: r.get::<Option<i64>, _>("access_list_id").and_then(|id| acls.get(&id).cloned()),
        };
        let rf = spawn_forward(state.tunnels.clone(), spec).await;
        state.tunnels.running_forwards.lock().unwrap().insert(r.get("id"), rf);
    }

    Ok(())
}

async fn spawn_forward(mgr: Arc<TunnelManager>, spec: ForwardSpec) -> RunningForward {
    let (stop_tx, stop_rx) = watch::channel(false);
    let active_conns = Arc::new(AtomicUsize::new(0));
    let bind_addr = format!("{}:{}", spec.listen_addr, spec.listen_port);

    match TcpListener::bind(&bind_addr).await {
        Ok(listener) => {
            tracing::info!(
                "tunnel forward #{} listening on tcp://{} -> [{}] {}:{}",
                spec.id,
                bind_addr,
                spec.node_name,
                spec.remote_host,
                spec.remote_port
            );
            tokio::spawn(run_forward_loop(
                mgr,
                listener,
                spec,
                active_conns.clone(),
                stop_rx,
            ));
            RunningForward {
                stop_tx,
                active_conns,
                bind_error: None,
            }
        }
        Err(e) => {
            let msg = format!("TCP bind {bind_addr} failed: {e}");
            tracing::error!("tunnel forward #{}: {msg}", spec.id);
            RunningForward {
                stop_tx,
                active_conns,
                bind_error: Some(msg),
            }
        }
    }
}

async fn run_forward_loop(
    mgr: Arc<TunnelManager>,
    listener: TcpListener,
    spec: ForwardSpec,
    active: Arc<AtomicUsize>,
    mut stop_rx: watch::Receiver<bool>,
) {
    let host_label = format!("{}:{}", spec.listen_addr, spec.listen_port);
    let upstream_label = format!("tunnel://{}/{}:{}", spec.node_name, spec.remote_host, spec.remote_port);

    loop {
        let accepted = tokio::select! {
            biased;
            _ = stop_rx.changed() => break,
            res = listener.accept() => res,
        };
        let (mut client_stream, client_addr) = match accepted {
            Ok(v) => v,
            Err(_) => continue,
        };

        if let Some(acl) = &spec.access {
            if !acl.check_ip(Some(client_addr.ip())) {
                submit(
                    &mgr.log_tx,
                    LogEntry {
                        ts_ms: now_ms(),
                        host: host_label.clone(),
                        client_ip: client_addr.ip().to_string(),
                        method: "TUNNEL".into(),
                        path: format!("/{}", spec.listen_port),
                        scheme: "tcp".into(),
                        status: 403,
                        duration_ms: 0,
                        bytes_sent: 0,
                        upstream: upstream_label.clone(),
                        user_agent: String::new(),
                        error: "denied by access list IP rule".into(),
                    },
                );
                continue;
            }
        }

        let mgr_conn = mgr.clone();
        let active_conn = active.clone();
        let host_label_c = host_label.clone();
        let upstream_label_c = upstream_label.clone();
        let remote_host = spec.remote_host.clone();
        let remote_port = spec.remote_port;
        let node_id = spec.node_id;
        let listen_port = spec.listen_port;
        let mut stop_conn = stop_rx.clone();

        active_conn.fetch_add(1, Ordering::Relaxed);
        tokio::spawn(async move {
            let start = Instant::now();
            let _ = client_stream.set_nodelay(true);
            let (status, bytes, err_msg) = match mgr_conn.open_stream(node_id, &remote_host, remote_port).await {
                Ok((mut tun_stream, node_conns)) => {
                    node_conns.fetch_add(1, Ordering::Relaxed);
                    let res = tokio::select! {
                        _ = stop_conn.changed() => Ok((0u64, 0u64)),
                        r = tokio::io::copy_bidirectional(&mut client_stream, &mut tun_stream) => r,
                    };
                    node_conns.fetch_sub(1, Ordering::Relaxed);
                    match res {
                        Ok((up_bytes, down_bytes)) => (200, (up_bytes + down_bytes) as i64, String::new()),
                        Err(e) => (200, 0, clip(&e.to_string(), 256)),
                    }
                }
                Err(e) => (502, 0, clip(&e, 256)),
            };

            active_conn.fetch_sub(1, Ordering::Relaxed);
            submit(
                &mgr_conn.log_tx,
                LogEntry {
                    ts_ms: now_ms(),
                    host: host_label_c,
                    client_ip: client_addr.ip().to_string(),
                    method: "TUNNEL".into(),
                    path: format!("/{listen_port}"),
                    scheme: "tcp".into(),
                    status,
                    duration_ms: start.elapsed().as_millis() as i64,
                    bytes_sent: bytes,
                    upstream: upstream_label_c,
                    user_agent: String::new(),
                    error: err_msg,
                },
            );
        });
    }
}

// ---------------- Single-Binary Client Mode (`./rust-web-gw client ...`) ----------------

#[derive(Clone, Default)]
struct ClientTls {
    enabled: bool,
    insecure: bool,
    ca_path: String,
    fingerprint: String,
}

fn normalize_fingerprint(s: &str) -> String {
    s.trim()
        .chars()
        .filter(|c| c.is_ascii_hexdigit())
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

fn extract_host(server: &str) -> &str {
    if server.starts_with('[') {
        server.split(']').next().map(|s| &s[1..]).unwrap_or(server)
    } else {
        server.rsplit_once(':').map(|(h, _)| h).unwrap_or(server)
    }
}

async fn connect_tunnel(server: &str, tls: &ClientTls, timeout_secs: u64) -> anyhow::Result<TunnelStream> {
    let tcp = tokio::time::timeout(Duration::from_secs(timeout_secs), TcpStream::connect(server)).await??;
    let _ = tcp.set_nodelay(true);
    if !tls.enabled {
        return Ok(TunnelStream::Plain(tcp));
    }

    let mut builder = SslConnector::builder(SslMethod::tls_client())?;
    if !tls.fingerprint.is_empty() || tls.insecure {
        builder.set_verify(SslVerifyMode::NONE);
    } else if !tls.ca_path.is_empty() {
        builder.set_ca_file(&tls.ca_path)?;
    }
    let connector = builder.build();
    let host = extract_host(server);
    let mut cfg = connector.configure()?;
    if !tls.fingerprint.is_empty() || tls.insecure {
        cfg.set_verify_hostname(false);
    }
    let ssl = cfg.into_ssl(host)?;
    let mut ssl_stream = SslStream::new(ssl, tcp)?;
    tokio::time::timeout(Duration::from_secs(timeout_secs), Pin::new(&mut ssl_stream).connect()).await??;

    if !tls.fingerprint.is_empty() {
        let cert = ssl_stream
            .ssl()
            .peer_certificate()
            .ok_or_else(|| anyhow::anyhow!("server did not present a TLS certificate"))?;
        let actual = hex::encode(cert.digest(MessageDigest::sha256())?);
        let expected = &tls.fingerprint;
        if actual.len() != expected.len() || !bool::from(actual.as_bytes().ct_eq(expected.as_bytes())) {
            anyhow::bail!("TLS certificate fingerprint mismatch: got {actual}, expected {expected}");
        }
    }

    Ok(TunnelStream::Tls(Box::new(ssl_stream)))
}

pub fn run_client_cli(args: Vec<String>) -> anyhow::Result<()> {
    let mut server = std::env::var("GW_TUNNEL_SERVER").unwrap_or_default();
    let mut token = std::env::var("GW_TUNNEL_TOKEN").unwrap_or_default();
    let mut tls = ClientTls::default();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-s" | "--server" => {
                if i + 1 < args.len() {
                    server = args[i + 1].clone();
                    i += 1;
                }
            }
            "-t" | "--token" => {
                if i + 1 < args.len() {
                    token = args[i + 1].clone();
                    i += 1;
                }
            }
            "--tls" => {
                tls.enabled = true;
            }
            "--tls-insecure" => {
                tls.enabled = true;
                tls.insecure = true;
            }
            "--ca" => {
                if i + 1 < args.len() {
                    tls.enabled = true;
                    tls.ca_path = args[i + 1].clone();
                    i += 1;
                }
            }
            "--tls-fingerprint" => {
                if i + 1 < args.len() {
                    tls.enabled = true;
                    tls.fingerprint = normalize_fingerprint(&args[i + 1]);
                    i += 1;
                }
            }
            "-h" | "--help" => {
                println!("Usage: rust-web-gw client --server <HOST:PORT> --token <TOKEN> [TLS OPTIONS]");
                println!("Options:");
                println!("  -s, --server <HOST:PORT>        Gateway tunnel server address (e.g. 1.2.3.4:28083)");
                println!("  -t, --token <TOKEN>             Node authentication token from the admin UI");
                println!("  --tls                           Enable TLS encryption for the tunnel connection");
                println!("  --ca <CA_PEM_PATH>              Custom CA certificate to verify the server (implies --tls)");
                println!("  --tls-fingerprint <SHA256_HEX>  Pin server certificate SHA-256 fingerprint (implies --tls)");
                println!("  --tls-insecure                  Skip server certificate verification (implies --tls)");
                return Ok(());
            }
            _ => {}
        }
        i += 1;
    }

    if server.trim().is_empty() || token.trim().is_empty() {
        eprintln!("Error: --server <HOST:PORT> and --token <TOKEN> are required.");
        eprintln!("Run `rust-web-gw client --help` for usage.");
        std::process::exit(1);
    }

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    rt.block_on(client_supervisor_loop(server.trim().to_string(), token.trim().to_string(), tls))
}

async fn client_supervisor_loop(server: String, token: String, tls: ClientTls) -> anyhow::Result<()> {
    let mode = if tls.enabled { "tls" } else { "tcp" };
    if tls.insecure && tls.fingerprint.is_empty() {
        tracing::warn!("tunnel TLS certificate verification is disabled (--tls-insecure); prefer --tls-fingerprint or --ca");
    }
    tracing::info!("starting rust-web-gw tunnel client -> {mode}://{server}");
    loop {
        match run_client_session(&server, &token, &tls).await {
            Ok(()) => {
                tracing::warn!("tunnel control connection closed, reconnecting in 3s...");
            }
            Err(e) => {
                tracing::error!("tunnel connection error: {e}, reconnecting in 3s...");
            }
        }
        tokio::time::sleep(Duration::from_secs(3)).await;
    }
}

async fn run_client_session(server: &str, token: &str, tls: &ClientTls) -> anyhow::Result<()> {
    let stream = connect_tunnel(server, tls, 10).await?;
    let mut reader = BufReader::new(stream);
    reader
        .get_mut()
        .write_all(format!("CTRL {token}\n").as_bytes())
        .await?;

    let resp = tokio::time::timeout(
        Duration::from_secs(10),
        read_line_limited(&mut reader, MAX_CTRL_LINE_BYTES),
    )
    .await??
    .unwrap_or_default();
    let resp = resp.trim();
    if let Some(err) = resp.strip_prefix("ERR ") {
        anyhow::bail!("server rejected token: {err}");
    }
    let node_name = resp.strip_prefix("OK ").unwrap_or("node");
    tracing::info!("connected and authenticated as tunnel node '{node_name}'");

    let (read_half, mut write_half) = tokio::io::split(reader.into_inner());
    let (pong_tx, mut pong_rx) = mpsc::unbounded_channel::<&'static [u8]>();
    let writer = tokio::spawn(async move {
        while let Some(msg) = pong_rx.recv().await {
            if write_half.write_all(msg).await.is_err() {
                break;
            }
        }
    });

    let mut lines = BufReader::new(read_half);
    while let Some(line) = tokio::time::timeout(
        Duration::from_secs(45),
        read_line_limited(&mut lines, MAX_CTRL_LINE_BYTES),
    )
    .await??
    {
        let parts: Vec<&str> = line.trim().split_whitespace().collect();
        match parts.as_slice() {
            ["PING"] => {
                let _ = pong_tx.send(b"PONG\n");
            }
            ["OPEN", req_id, target_host, target_port] => {
                let Ok(port) = target_port.parse::<u16>() else { continue };
                let server_c = server.to_string();
                let token_c = token.to_string();
                let tls_c = tls.clone();
                let req_id_c = (*req_id).to_string();
                let host_c = (*target_host).to_string();
                tokio::spawn(async move {
                    handle_client_open(&server_c, &token_c, &tls_c, &req_id_c, &host_c, port).await;
                });
            }
            _ => {}
        }
    }
    writer.abort();
    Ok(())
}

async fn handle_client_open(
    server: &str,
    token: &str,
    tls: &ClientTls,
    req_id: &str,
    target_host: &str,
    target_port: u16,
) {
    let target_addr = format!("{target_host}:{target_port}");
    match tokio::time::timeout(Duration::from_secs(8), TcpStream::connect(&target_addr)).await {
        Ok(Ok(mut local_stream)) => {
            let _ = local_stream.set_nodelay(true);
            if let Ok(mut data_stream) = connect_tunnel(server, tls, 8).await {
                let hdr = format!("DATA {token} {req_id}\n");
                if data_stream.write_all(hdr.as_bytes()).await.is_ok() {
                    let _ = tokio::io::copy_bidirectional(&mut local_stream, &mut data_stream).await;
                }
            }
        }
        Ok(Err(e)) => {
            send_client_fail(server, token, tls, req_id, &e.to_string()).await;
        }
        Err(_) => {
            send_client_fail(server, token, tls, req_id, "connect timeout").await;
        }
    }
}

async fn send_client_fail(server: &str, token: &str, tls: &ClientTls, req_id: &str, reason: &str) {
    if let Ok(mut s) = connect_tunnel(server, tls, 5).await {
        let msg = format!("FAIL {token} {req_id} {}\n", reason.replace('\n', " "));
        let _ = s.write_all(msg.as_bytes()).await;
    }
}

// ---------------- REST API (`/api/tunnels`) ----------------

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

#[derive(Serialize)]
struct NodeOut {
    id: i64,
    name: String,
    token: String,
    note: String,
    enabled: bool,
    online: bool,
    remote_addr: String,
    connected_at_ms: i64,
    active_conns: usize,
    created_at: String,
}

#[derive(Serialize)]
struct ForwardOut {
    id: i64,
    node_id: i64,
    node_name: String,
    node_online: bool,
    name: String,
    listen_addr: String,
    listen_port: u16,
    remote_host: String,
    remote_port: u16,
    access_list_id: Option<i64>,
    note: String,
    enabled: bool,
    active_conns: usize,
    bind_error: Option<String>,
    created_at: String,
}

fn generate_token() -> String {
    let mut b = [0u8; 16];
    rand::rng().fill(&mut b);
    format!("gwt_{}", hex::encode(b))
}

async fn overview(State(st): State<AppState>, _u: AuthUser) -> Result<Json<serde_json::Value>, ApiError> {
    let node_rows = sqlx::query("SELECT * FROM tunnel_nodes ORDER BY id")
        .fetch_all(&st.db)
        .await?;
    let fwd_rows = sqlx::query("SELECT * FROM tunnel_forwards ORDER BY id")
        .fetch_all(&st.db)
        .await?;

    let mut nodes = Vec::new();
    let mut node_map: HashMap<i64, (String, bool)> = HashMap::new();
    {
        let clients = st.tunnels.clients.lock().unwrap();
        for r in node_rows {
            let id: i64 = r.get("id");
            let name: String = r.get("name");
            let (online, remote_addr, connected_at_ms, active_conns) = match clients.get(&id) {
                Some(c) => (
                    true,
                    c.remote_addr.clone(),
                    c.connected_at_ms,
                    c.active_conns.load(Ordering::Relaxed),
                ),
                None => (false, String::new(), 0, 0),
            };
            node_map.insert(id, (name.clone(), online));
            nodes.push(NodeOut {
                id,
                name,
                token: r.get("token"),
                note: r.try_get("note").unwrap_or_default(),
                enabled: r.get("enabled"),
                online,
                remote_addr,
                connected_at_ms,
                active_conns,
                created_at: r.get("created_at"),
            });
        }
    }

    let mut forwards = Vec::new();
    {
        let running = st.tunnels.running_forwards.lock().unwrap();
        for r in fwd_rows {
            let id: i64 = r.get("id");
            let node_id: i64 = r.get("node_id");
            let (node_name, node_online) = node_map.get(&node_id).cloned().unwrap_or_default();
            let (active_conns, bind_error) = match running.get(&id) {
                Some(rf) => (rf.active_conns.load(Ordering::Relaxed), rf.bind_error.clone()),
                None => (0, None),
            };
            forwards.push(ForwardOut {
                id,
                node_id,
                node_name,
                node_online,
                name: r.get("name"),
                listen_addr: r.get("listen_addr"),
                listen_port: r.get::<i64, _>("listen_port") as u16,
                remote_host: r.get("remote_host"),
                remote_port: r.get::<i64, _>("remote_port") as u16,
                access_list_id: r.get("access_list_id"),
                note: r.try_get("note").unwrap_or_default(),
                enabled: r.get("enabled"),
                active_conns,
                bind_error,
                created_at: r.get("created_at"),
            });
        }
    }

    let tls_cfg = st.tunnels.tls_config.lock().unwrap().clone();
    let tls_active = st.tunnels.tls.load().is_some();

    Ok(Json(json!({
        "tunnel_port": st.tunnels.tunnel_port,
        "tls": {
            "enabled": tls_cfg.enabled && tls_active,
            "certificate_id": tls_cfg.certificate_id,
            "domain": tls_cfg.domain,
        },
        "nodes": nodes,
        "forwards": forwards,
    })))
}

async fn update_tls_config(
    State(st): State<AppState>,
    u: AuthUser,
    Json(mut cfg): Json<TunnelTlsConfig>,
) -> Result<Json<serde_json::Value>, ApiError> {
    cfg.domain = cfg.domain.trim().to_ascii_lowercase();
    if cfg.domain.len() > 253 || cfg.domain.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(ApiError::bad("invalid tunnel TLS domain"));
    }
    if cfg.enabled {
        let Some(cid) = cfg.certificate_id else {
            return Err(ApiError::bad("a certificate must be selected to enable TLS"));
        };
        let ok: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM certificates WHERE id = ? AND cert_pem != ''")
            .bind(cid)
            .fetch_one(&st.db)
            .await?;
        if ok == 0 {
            return Err(ApiError::bad("selected certificate not found or not yet issued"));
        }
    } else {
        cfg.certificate_id = None;
        cfg.domain.clear();
    }

    let prev_enabled = st.tunnels.tls.load().is_some();
    sqlx::query("INSERT OR REPLACE INTO settings (key, value) VALUES (?, ?)")
        .bind(TLS_SETTINGS_KEY)
        .bind(serde_json::to_string(&cfg).unwrap())
        .execute(&st.db)
        .await?;

    reload_tls(&st)
        .await
        .map_err(|e| ApiError(StatusCode::INTERNAL_SERVER_ERROR, format!("failed to load tunnel TLS: {e}")))?;

    if prev_enabled != cfg.enabled {
        // Disconnect active clients so they reconnect using the new transport mode.
        st.tunnels.clients.lock().unwrap().clear();
    }

    let detail = if cfg.enabled {
        format!("enabled (cert #{})", cfg.certificate_id.unwrap_or(0))
    } else {
        "disabled".into()
    };
    crate::db::audit(&st.db, &u.username, "tunnel_tls_update", &detail).await;
    Ok(Json(json!({ "ok": true })))
}

#[derive(Deserialize)]
struct NodeReq {
    name: String,
    #[serde(default = "yes")]
    enabled: bool,
    #[serde(default)]
    rotate_token: bool,
}
fn yes() -> bool {
    true
}

async fn create_node(
    State(st): State<AppState>,
    u: AuthUser,
    Json(r): Json<NodeReq>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let name = r.name.trim().to_string();
    if name.is_empty() || name.len() > 64 {
        return Err(ApiError::bad("node name must not be empty and must be at most 64 characters"));
    }
    let token = generate_token();
    let id = sqlx::query("INSERT INTO tunnel_nodes (name, token, enabled) VALUES (?, ?, ?)")
        .bind(&name)
        .bind(&token)
        .bind(r.enabled)
        .execute(&st.db)
        .await?
        .last_insert_rowid();
    reload(&st).await?;
    crate::db::audit(&st.db, &u.username, "tunnel_node_create", &name).await;
    Ok(Json(json!({ "id": id, "token": token })))
}

async fn update_node(
    State(st): State<AppState>,
    u: AuthUser,
    Path(id): Path<i64>,
    Json(r): Json<NodeReq>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let name = r.name.trim().to_string();
    if name.is_empty() || name.len() > 64 {
        return Err(ApiError::bad("node name must not be empty and must be at most 64 characters"));
    }
    if r.rotate_token {
        let token = generate_token();
        sqlx::query("UPDATE tunnel_nodes SET name=?, enabled=?, token=? WHERE id=?")
            .bind(&name)
            .bind(r.enabled)
            .bind(&token)
            .bind(id)
            .execute(&st.db)
            .await?;
        st.tunnels.clients.lock().unwrap().remove(&id);
    } else {
        sqlx::query("UPDATE tunnel_nodes SET name=?, enabled=? WHERE id=?")
            .bind(&name)
            .bind(r.enabled)
            .bind(id)
            .execute(&st.db)
            .await?;
    }
    reload(&st).await?;
    crate::db::audit(&st.db, &u.username, "tunnel_node_update", &name).await;
    Ok(Json(json!({ "ok": true })))
}

async fn delete_node(
    State(st): State<AppState>,
    u: AuthUser,
    Path(id): Path<i64>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let n = sqlx::query("DELETE FROM tunnel_nodes WHERE id = ?")
        .bind(id)
        .execute(&st.db)
        .await?
        .rows_affected();
    if n == 0 {
        return Err(ApiError(StatusCode::NOT_FOUND, "not found".into()));
    }
    reload(&st).await?;
    crate::db::audit(&st.db, &u.username, "tunnel_node_delete", &id.to_string()).await;
    Ok(Json(json!({ "ok": true })))
}

#[derive(Deserialize)]
struct ForwardReq {
    node_id: i64,
    #[serde(default)]
    name: String,
    #[serde(default = "default_listen")]
    listen_addr: String,
    listen_port: u16,
    #[serde(default = "default_remote")]
    remote_host: String,
    remote_port: u16,
    #[serde(default)]
    access_list_id: Option<i64>,
    #[serde(default = "yes")]
    enabled: bool,
}
fn default_listen() -> String {
    "0.0.0.0".into()
}
fn default_remote() -> String {
    "127.0.0.1".into()
}

async fn validate_forward(st: &AppState, mut f: ForwardReq, except_id: Option<i64>) -> Result<ForwardReq, ApiError> {
    f.name = f.name.trim().to_string();
    f.listen_addr = f.listen_addr.trim().to_string();
    if f.listen_addr.is_empty() {
        f.listen_addr = "0.0.0.0".into();
    }
    if f.listen_addr.parse::<std::net::IpAddr>().is_err() {
        return Err(ApiError::bad("listen address must be a valid IP (e.g. 0.0.0.0 or 127.0.0.1)"));
    }
    if f.listen_port == 0 {
        return Err(ApiError::bad("invalid listen port"));
    }
    if st.tunnels.is_port_reserved(f.listen_port) {
        return Err(ApiError::bad(format!(
            "port {} is reserved by the gateway",
            f.listen_port
        )));
    }
    f.remote_host = f.remote_host.trim().to_string();
    if f.remote_host.is_empty() {
        f.remote_host = "127.0.0.1".into();
    }
    if f.remote_host.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(ApiError::bad("invalid target host"));
    }
    if f.remote_port == 0 {
        return Err(ApiError::bad("invalid target port"));
    }

    let node_exists: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM tunnel_nodes WHERE id = ?")
        .bind(f.node_id)
        .fetch_one(&st.db)
        .await?;
    if node_exists == 0 {
        return Err(ApiError::bad("selected tunnel node not found"));
    }

    // Check port conflicts against other tunnel_forwards and L4 streams
    let dup_tf: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM tunnel_forwards WHERE listen_port = ? AND id != ?",
    )
    .bind(f.listen_port as i64)
    .bind(except_id.unwrap_or(-1))
    .fetch_one(&st.db)
    .await?;
    if dup_tf > 0 {
        return Err(ApiError(
            StatusCode::CONFLICT,
            format!("listen port {} is already in use by another tunnel forward", f.listen_port),
        ));
    }
    let dup_s: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM streams WHERE listen_port = ?")
        .bind(f.listen_port as i64)
        .fetch_one(&st.db)
        .await?;
    if dup_s > 0 {
        return Err(ApiError(
            StatusCode::CONFLICT,
            format!("listen port {} is already in use by a stream rule", f.listen_port),
        ));
    }
    Ok(f)
}

async fn create_forward(
    State(st): State<AppState>,
    u: AuthUser,
    Json(r): Json<ForwardReq>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let f = validate_forward(&st, r, None).await?;
    let id = sqlx::query(
        "INSERT INTO tunnel_forwards (node_id, name, listen_addr, listen_port, remote_host, remote_port, access_list_id, enabled)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(f.node_id)
    .bind(&f.name)
    .bind(&f.listen_addr)
    .bind(f.listen_port as i64)
    .bind(&f.remote_host)
    .bind(f.remote_port as i64)
    .bind(f.access_list_id)
    .bind(f.enabled)
    .execute(&st.db)
    .await?
    .last_insert_rowid();
    reload(&st).await?;
    crate::db::audit(
        &st.db,
        &u.username,
        "tunnel_forward_create",
        &format!(":{} -> {}:{}", f.listen_port, f.remote_host, f.remote_port),
    )
    .await;
    Ok(Json(json!({ "id": id })))
}

async fn update_forward(
    State(st): State<AppState>,
    u: AuthUser,
    Path(id): Path<i64>,
    Json(r): Json<ForwardReq>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let f = validate_forward(&st, r, Some(id)).await?;
    let n = sqlx::query(
        "UPDATE tunnel_forwards SET node_id=?, name=?, listen_addr=?, listen_port=?, remote_host=?, remote_port=?, access_list_id=?, enabled=?,
         updated_at=CURRENT_TIMESTAMP WHERE id=?",
    )
    .bind(f.node_id)
    .bind(&f.name)
    .bind(&f.listen_addr)
    .bind(f.listen_port as i64)
    .bind(&f.remote_host)
    .bind(f.remote_port as i64)
    .bind(f.access_list_id)
    .bind(f.enabled)
    .bind(id)
    .execute(&st.db)
    .await?
    .rows_affected();
    if n == 0 {
        return Err(ApiError(StatusCode::NOT_FOUND, "not found".into()));
    }
    reload(&st).await?;
    crate::db::audit(
        &st.db,
        &u.username,
        "tunnel_forward_update",
        &format!(":{} -> {}:{}", f.listen_port, f.remote_host, f.remote_port),
    )
    .await;
    Ok(Json(json!({ "ok": true })))
}

async fn delete_forward(
    State(st): State<AppState>,
    u: AuthUser,
    Path(id): Path<i64>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let n = sqlx::query("DELETE FROM tunnel_forwards WHERE id = ?")
        .bind(id)
        .execute(&st.db)
        .await?
        .rows_affected();
    if n == 0 {
        return Err(ApiError(StatusCode::NOT_FOUND, "not found".into()));
    }
    reload(&st).await?;
    crate::db::audit(&st.db, &u.username, "tunnel_forward_delete", &id.to_string()).await;
    Ok(Json(json!({ "ok": true })))
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/", get(overview))
        .route("/tls", put(update_tls_config))
        .route("/nodes", post(create_node))
        .route("/nodes/{id}", put(update_node).delete(delete_node))
        .route("/forwards", post(create_forward))
        .route("/forwards/{id}", put(update_forward).delete(delete_forward))
}
