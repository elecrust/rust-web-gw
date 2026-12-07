//! Access logs: the data plane pushes entries into a channel (non-blocking),
//! a background task writes them to SQLite in batches, and a retention loop
//! prunes old access/audit rows. Also exposes the query API.

use crate::{auth::AuthUser, AppState};
use axum::{
    extract::{Query, State},
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::get,
    Json, Router,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sqlx::SqlitePool;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::mpsc;

pub const DEFAULT_RETENTION_DAYS: i64 = 30;
const BATCH: usize = 500;
const CHANNEL_CAP: usize = 20_000;

// ---------- errors ----------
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

pub fn now_ms() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_millis() as i64
}

/// Truncate by character count (keeps UTF-8 valid).
pub fn clip(s: &str, max: usize) -> String {
    s.chars().take(max).collect()
}

// ---------- producer side (data plane) ----------
#[derive(Debug, Clone)]
pub struct LogEntry {
    pub ts_ms: i64,
    pub host: String,
    pub client_ip: String,
    pub method: String,
    pub path: String,
    pub scheme: String,
    pub status: u16,
    pub duration_ms: i64,
    pub bytes_sent: i64,
    pub upstream: String,
    pub user_agent: String,
    pub error: String,
}

pub type LogSender = mpsc::Sender<LogEntry>;

pub fn channel() -> (LogSender, mpsc::Receiver<LogEntry>) {
    mpsc::channel(CHANNEL_CAP)
}

static DROPPED: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Never blocks the proxy: if the writer falls behind, the entry is dropped.
pub fn submit(tx: &LogSender, e: LogEntry) {
    if tx.try_send(e).is_err() {
        let n = DROPPED.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1;
        if n % 1000 == 1 {
            tracing::warn!("access log channel full, dropped {n} entries so far");
        }
    }
}

// ---------- consumer side ----------
fn resolve_region(ip_s: &str, geo: &crate::geoip::GeoManager) -> (String, String) {
    let Ok(ip) = ip_s.parse::<std::net::IpAddr>() else {
        return (String::new(), String::new());
    };
    if crate::ip_ban::is_private_or_loopback(ip) {
        return ("LAN".into(), String::new());
    }
    match geo.lookup_city(ip) {
        Some(pt) => (pt.country, pt.city),
        None => (String::new(), String::new()),
    }
}

/// Receives entries and writes them in batches (one transaction per batch).
pub async fn writer(pool: SqlitePool, mut rx: mpsc::Receiver<LogEntry>, geo: std::sync::Arc<crate::geoip::GeoManager>) {
    let mut batch = Vec::with_capacity(BATCH);
    while let Some(first) = rx.recv().await {
        batch.push(first);
        while batch.len() < BATCH {
            match rx.try_recv() {
                Ok(e) => batch.push(e),
                Err(_) => break,
            }
        }
        if let Err(e) = insert_batch(&pool, &batch, &geo).await {
            tracing::error!("access log write failed ({} entries): {e}", batch.len());
        }
        batch.clear();
    }
}

async fn insert_batch(pool: &SqlitePool, batch: &[LogEntry], geo: &crate::geoip::GeoManager) -> Result<(), sqlx::Error> {
    let mut tx = pool.begin().await?;
    for e in batch {
        let (country, city) = resolve_region(&e.client_ip, geo);
        sqlx::query(
            "INSERT INTO access_logs (ts, host, client_ip, method, path, scheme, status, duration_ms, bytes_sent, upstream, user_agent, error, country, city)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(e.ts_ms)
        .bind(&e.host)
        .bind(&e.client_ip)
        .bind(&e.method)
        .bind(&e.path)
        .bind(&e.scheme)
        .bind(e.status as i64)
        .bind(e.duration_ms)
        .bind(e.bytes_sent)
        .bind(&e.upstream)
        .bind(&e.user_agent)
        .bind(&e.error)
        .bind(&country)
        .bind(&city)
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await
}

pub async fn retention_days(pool: &SqlitePool) -> i64 {
    sqlx::query_scalar::<_, String>("SELECT value FROM settings WHERE key = 'log_retention_days'")
        .fetch_optional(pool)
        .await
        .ok()
        .flatten()
        .and_then(|v| v.parse().ok())
        .unwrap_or(DEFAULT_RETENTION_DAYS)
}

/// Delete access and audit rows older than the retention window (0 = keep forever).
pub async fn purge(pool: &SqlitePool) -> Result<(), sqlx::Error> {
    let days = retention_days(pool).await;
    if days <= 0 {
        return Ok(());
    }
    let cutoff_ms = now_ms() - days * 86_400_000;
    let access = sqlx::query("DELETE FROM access_logs WHERE ts < ?").bind(cutoff_ms).execute(pool).await?;
    // audit_logs.ts is CURRENT_TIMESTAMP text ('YYYY-MM-DD HH:MM:SS', UTC)
    sqlx::query("DELETE FROM audit_logs WHERE CAST(strftime('%s', ts) AS INTEGER) < ?")
        .bind(cutoff_ms / 1000)
        .execute(pool)
        .await?;
    if access.rows_affected() > 0 {
        tracing::info!("log retention: removed {} access log rows", access.rows_affected());
    }
    Ok(())
}

pub async fn retention_loop(pool: SqlitePool) {
    let mut tick = tokio::time::interval(Duration::from_secs(3600));
    loop {
        tick.tick().await;
        if let Err(e) = purge(&pool).await {
            tracing::warn!("log purge failed: {e}");
        }
    }
}

// ---------- query API ----------
enum Bind {
    S(String),
    I(i64),
}

/// Bind a list of dynamically-collected values onto a sqlx query.
macro_rules! bind_all {
    ($q:expr, $binds:expr) => {{
        let mut q = $q;
        for b in $binds.iter() {
            q = match b {
                Bind::S(s) => q.bind(s.clone()),
                Bind::I(i) => q.bind(*i),
            };
        }
        q
    }};
}

fn paging(page: Option<i64>, per_page: Option<i64>) -> (i64, i64) {
    (page.unwrap_or(1).max(1), per_page.unwrap_or(50).clamp(10, 200))
}

#[derive(Deserialize)]
pub struct AccessQuery {
    pub host: Option<String>,
    /// 1..=5 = status class (2xx..5xx); 100..=599 = exact status code
    pub status: Option<i64>,
    /// substring match on path
    pub q: Option<String>,
    /// start timestamp (unix ms, inclusive)
    pub from_ts: Option<i64>,
    /// end timestamp (unix ms, inclusive)
    pub to_ts: Option<i64>,
    /// substring match on country code or city name (e.g. CN, LAN, Beijing)
    pub region: Option<String>,
    pub page: Option<i64>,
    pub per_page: Option<i64>,
}

#[derive(Serialize, sqlx::FromRow)]
pub struct AccessRow {
    pub id: i64,
    pub ts: i64,
    pub host: String,
    pub client_ip: String,
    pub method: String,
    pub path: String,
    pub scheme: String,
    pub status: i64,
    pub duration_ms: i64,
    pub bytes_sent: i64,
    pub upstream: String,
    pub user_agent: String,
    pub error: String,
    pub country: String,
    pub city: String,
}

async fn list_access(State(st): State<AppState>, _u: AuthUser, Query(q): Query<AccessQuery>) -> Result<Json<serde_json::Value>, ApiError> {
    let mut conds: Vec<&str> = Vec::new();
    let mut binds: Vec<Bind> = Vec::new();
    if let Some(h) = q.host.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        conds.push("instr(lower(host), lower(?)) > 0");
        binds.push(Bind::S(h.to_string()));
    }
    if let Some(p) = q.q.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        conds.push("instr(lower(path), lower(?)) > 0");
        binds.push(Bind::S(p.to_string()));
    }
    if let Some(ts) = q.from_ts {
        conds.push("ts >= ?");
        binds.push(Bind::I(ts));
    }
    if let Some(ts) = q.to_ts {
        conds.push("ts <= ?");
        binds.push(Bind::I(ts));
    }
    if let Some(reg) = q.region.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        conds.push("(instr(lower(country), lower(?)) > 0 OR instr(lower(city), lower(?)) > 0)");
        binds.push(Bind::S(reg.to_string()));
        binds.push(Bind::S(reg.to_string()));
    }
    match q.status {
        Some(c @ 1..=5) => {
            conds.push("status >= ? AND status < ?");
            binds.push(Bind::I(c * 100));
            binds.push(Bind::I(c * 100 + 100));
        }
        Some(c @ 100..=599) => {
            conds.push("status = ?");
            binds.push(Bind::I(c));
        }
        _ => {}
    }
    let (page, per_page) = paging(q.page, q.per_page);
    let where_sql = if conds.is_empty() { String::new() } else { format!("WHERE {}", conds.join(" AND ")) };

    let count_sql = format!("SELECT COUNT(*) FROM access_logs {where_sql}");
    let total: i64 = bind_all!(sqlx::query_scalar::<_, i64>(sqlx::AssertSqlSafe(count_sql.as_str())), binds)
        .fetch_one(&st.db)
        .await?;

    let items_sql = format!(
        "SELECT id, ts, host, client_ip, method, path, scheme, status, duration_ms, bytes_sent, upstream, user_agent, error, country, city
         FROM access_logs {where_sql} ORDER BY id DESC LIMIT ? OFFSET ?"
    );
    binds.push(Bind::I(per_page));
    binds.push(Bind::I((page - 1) * per_page));
    let mut items: Vec<AccessRow> = bind_all!(sqlx::query_as::<_, AccessRow>(sqlx::AssertSqlSafe(items_sql.as_str())), binds)
        .fetch_all(&st.db)
        .await?;
    for row in &mut items {
        if row.country.is_empty() && !row.client_ip.is_empty() {
            let (c, city) = resolve_region(&row.client_ip, &st.geo);
            row.country = c;
            row.city = city;
        }
    }
    Ok(Json(json!({ "total": total, "page": page, "per_page": per_page, "items": items })))
}

async fn clear_access(State(st): State<AppState>, u: AuthUser) -> Result<Json<serde_json::Value>, ApiError> {
    sqlx::query("DELETE FROM access_logs").execute(&st.db).await?;
    crate::db::audit(&st.db, &u.username, "access_logs_clear", "").await;
    Ok(Json(json!({ "ok": true })))
}

#[derive(Deserialize)]
pub struct PageQuery {
    pub page: Option<i64>,
    pub per_page: Option<i64>,
}

#[derive(Serialize, sqlx::FromRow)]
pub struct AuditRow {
    pub id: i64,
    pub ts: String,
    pub username: Option<String>,
    pub action: String,
    pub detail: Option<String>,
}

async fn list_audit(State(st): State<AppState>, _u: AuthUser, Query(q): Query<PageQuery>) -> Result<Json<serde_json::Value>, ApiError> {
    let (page, per_page) = paging(q.page, q.per_page);
    let total: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM audit_logs").fetch_one(&st.db).await?;
    let items = sqlx::query_as::<_, AuditRow>(
        "SELECT id, ts, username, action, detail FROM audit_logs ORDER BY id DESC LIMIT ? OFFSET ?",
    )
    .bind(per_page)
    .bind((page - 1) * per_page)
    .fetch_all(&st.db)
    .await?;
    Ok(Json(json!({ "total": total, "page": page, "per_page": per_page, "items": items })))
}

async fn get_settings(State(st): State<AppState>, _u: AuthUser) -> Json<serde_json::Value> {
    Json(json!({ "retention_days": retention_days(&st.db).await }))
}

#[derive(Deserialize)]
struct RetentionIn {
    retention_days: i64,
}

async fn put_settings(State(st): State<AppState>, u: AuthUser, Json(i): Json<RetentionIn>) -> Result<Json<serde_json::Value>, ApiError> {
    if !(0..=3650).contains(&i.retention_days) {
        return Err(ApiError::bad("retention_days must be between 0 and 3650 (0 = keep forever)"));
    }
    sqlx::query(
        "INSERT INTO settings (key, value) VALUES ('log_retention_days', ?)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value",
    )
    .bind(i.retention_days.to_string())
    .execute(&st.db)
    .await?;
    crate::db::audit(&st.db, &u.username, "log_retention", &i.retention_days.to_string()).await;
    if let Err(e) = purge(&st.db).await {
        tracing::warn!("log purge failed: {e}");
    }
    Ok(Json(json!({ "retention_days": i.retention_days })))
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/access", get(list_access).delete(clear_access))
        .route("/audit", get(list_audit))
        .route("/settings", get(get_settings).put(put_settings))
}
