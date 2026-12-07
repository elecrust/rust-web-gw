//! CRUD API for proxy hosts. Every mutation reloads the in-memory route table.

use crate::{
    auth::AuthUser,
    headers::{self, ProxyOptions, ReqEnv},
    routes::{self, HeaderRule, Location},
    AppState,
};
use pingora::prelude::RequestHeader;
use axum::{
    extract::{Path, State},
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sqlx::Row;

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
pub struct HostInput {
    /// Display name only (for identification); has no effect on routing.
    #[serde(default)]
    pub name: String,
    pub domains: Vec<String>,
    pub forward_scheme: String,
    pub forward_host: String,
    pub forward_port: u16,
    #[serde(default)]
    pub locations: Vec<Location>,
    #[serde(default)]
    pub block_exploits: bool,
    #[serde(default)]
    pub cache_assets: bool,
    /// Legacy header rules; new clients use `advanced.headers`.
    #[serde(default)]
    pub custom_headers: Vec<HeaderRule>,
    /// Advanced proxy options (forwarded headers, XFF trust, timeouts, ...).
    #[serde(default)]
    pub advanced: ProxyOptions,
    #[serde(default = "yes")]
    pub enabled: bool,
    #[serde(default)]
    pub certificate_id: Option<i64>,
    #[serde(default)]
    pub force_ssl: bool,
    #[serde(default)]
    pub access_list_id: Option<i64>,
}
fn yes() -> bool {
    true
}

#[derive(Serialize)]
struct HostOut {
    id: i64,
    #[serde(flatten)]
    input: HostInput,
    note: String,
    created_at: String,
    updated_at: String,
}

pub fn valid_domain(d: &str) -> bool {
    let d = d.strip_prefix("*.").unwrap_or(d);
    !d.is_empty()
        && d.len() <= 253
        && d.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
        })
}

fn valid_static_id(host: &str) -> Result<(), ApiError> {
    if host.parse::<i64>().map_or(true, |n| n <= 0) {
        return Err(ApiError::bad("static page id is invalid"));
    }
    Ok(())
}

fn valid_upstream(scheme: &str, host: &str, port: u16) -> Result<(), ApiError> {
    if scheme != "http" && scheme != "https" {
        return Err(ApiError::bad("forward_scheme must be http or https"));
    }
    if host.is_empty() || host.len() > 253 || !host.chars().all(|c| c.is_ascii_alphanumeric() || "-._:".contains(c)) {
        return Err(ApiError::bad("invalid forward_host"));
    }
    if port == 0 {
        return Err(ApiError::bad("invalid forward_port"));
    }
    Ok(())
}

fn normalize(mut i: HostInput) -> Result<HostInput, ApiError> {
    i.name = i.name.trim().to_string();
    if i.name.chars().count() > 64 {
        return Err(ApiError::bad("service name must be at most 64 characters"));
    }
    i.domains = i.domains.iter().map(|d| d.trim().to_ascii_lowercase()).filter(|d| !d.is_empty()).collect();
    if i.domains.is_empty() {
        return Err(ApiError::bad("at least one domain is required"));
    }
    for d in &i.domains {
        if !valid_domain(d) {
            return Err(ApiError::bad(format!("invalid domain: {d}")));
        }
    }
    i.forward_host = i.forward_host.trim().to_string();
    if i.forward_scheme == "static" {
        valid_static_id(&i.forward_host)?;
        i.forward_port = 0;
    } else {
        valid_upstream(&i.forward_scheme, &i.forward_host, i.forward_port)?;
    }
    for l in &mut i.locations {
        if l.access_inherit {
            l.access_list_id = None;
        }
        l.path = l.path.trim().to_string();
        if !l.path.starts_with('/') {
            return Err(ApiError::bad("location path must start with /"));
        }
        l.forward_host = l.forward_host.trim().to_string();
        if l.forward_scheme == "static" {
            valid_static_id(&l.forward_host)?;
            l.forward_port = 0;
            l.strip_prefix = false;
            l.rewrite_prefix.clear();
            l.pass_prefix = false;
            l.subpath = "off".into();
            l.subpath_shim = false;
            l.subpath_js = false;
            continue;
        }
        valid_upstream(&l.forward_scheme, &l.forward_host, l.forward_port)?;
        l.rewrite_prefix = l.rewrite_prefix.trim().to_string();
        if l.strip_prefix {
            if !l.rewrite_prefix.is_empty() {
                if l.rewrite_prefix.chars().any(|c| c.is_control() || c.is_whitespace()) {
                    return Err(ApiError::bad("invalid location rewrite_prefix"));
                }
                if !l.rewrite_prefix.starts_with('/') {
                    l.rewrite_prefix = format!("/{}", l.rewrite_prefix);
                }
            }
        } else {
            l.rewrite_prefix.clear();
            l.pass_prefix = false;
        }
        l.subpath = l.subpath.trim().to_ascii_lowercase();
        if l.subpath.is_empty() {
            l.subpath = "off".into();
        }
        match l.subpath.as_str() {
            "off" => {
                l.subpath_shim = false;
                l.subpath_js = false;
            }
            "basic" | "rewrite" => {
                let p = l.path.trim_end_matches('/');
                if p.is_empty() {
                    return Err(ApiError::bad("subpath adaptation requires a non-root prefix (e.g. /abc)"));
                }
                if !p.chars().all(|c| c.is_ascii_alphanumeric() || "/_.~%-".contains(c)) {
                    return Err(ApiError::bad("subpath prefix may only contain letters, digits, and / _ . ~ % -"));
                }
                // The prefix must be stripped for the upstream and announced to it.
                l.strip_prefix = true;
                l.pass_prefix = true;
                if l.subpath == "basic" {
                    l.subpath_shim = false;
                    l.subpath_js = false;
                }
            }
            _ => return Err(ApiError::bad("invalid location subpath mode")),
        }
    }
    headers::validate(&i.advanced, None).map_err(ApiError::bad)?;
    for l in &i.locations {
        headers::validate(&l.advanced, Some(&i.advanced)).map_err(ApiError::bad)?;
    }
    for h in &mut i.custom_headers {
        h.action = h.action.trim().to_ascii_lowercase();
        if !matches!(h.action.as_str(), "req_set" | "req_del" | "resp_set" | "resp_del") {
            return Err(ApiError::bad("invalid custom header action"));
        }
        h.name = h.name.trim().to_string();
        if h.name.is_empty()
            || h.name.len() > 128
            || !h.name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(ApiError::bad(format!("invalid header name: {}", h.name)));
        }
        h.value = h.value.trim().to_string();
        if h.value.contains('\r') || h.value.contains('\n') || h.value.contains('\0') {
            return Err(ApiError::bad("invalid header value"));
        }
        if matches!(h.action.as_str(), "req_del" | "resp_del") {
            h.value.clear();
        }
    }
    Ok(i)
}

fn row_to_out(r: &sqlx::sqlite::SqliteRow) -> HostOut {
    HostOut {
        id: r.get("id"),
        input: HostInput {
            name: r.try_get("name").unwrap_or_default(),
            domains: serde_json::from_str(r.get::<&str, _>("domains")).unwrap_or_default(),
            forward_scheme: r.get("forward_scheme"),
            forward_host: r.get("forward_host"),
            forward_port: r.get::<i64, _>("forward_port") as u16,
            locations: serde_json::from_str(r.get::<&str, _>("locations")).unwrap_or_default(),
            block_exploits: r.get("block_exploits"),
            cache_assets: r.get("cache_assets"),
            custom_headers: serde_json::from_str(r.get::<&str, _>("custom_headers")).unwrap_or_default(),
            advanced: serde_json::from_str(r.get::<&str, _>("advanced")).unwrap_or_default(),
            enabled: r.get("enabled"),
            certificate_id: r.get("certificate_id"),
            force_ssl: r.get("force_ssl"),
            access_list_id: r.get("access_list_id"),
        },
        note: r.try_get("note").unwrap_or_default(),
        created_at: r.get("created_at"),
        updated_at: r.get("updated_at"),
    }
}

/// Reject domains already used by another proxy host or redirection host.
async fn check_conflict(st: &AppState, domains: &[String], except: Option<i64>) -> Result<(), ApiError> {
    let rows = sqlx::query("SELECT id, domains FROM proxy_hosts").fetch_all(&st.db).await?;
    for r in rows {
        if Some(r.get::<i64, _>("id")) == except {
            continue;
        }
        let existing: Vec<String> = serde_json::from_str(r.get::<&str, _>("domains")).unwrap_or_default();
        if let Some(d) = domains.iter().find(|d| existing.contains(d)) {
            return Err(ApiError(StatusCode::CONFLICT, format!("domain already in use by another proxy host: {d}")));
        }
    }
    let red_rows = sqlx::query("SELECT domains FROM redirection_hosts").fetch_all(&st.db).await?;
    for r in red_rows {
        let existing: Vec<String> = serde_json::from_str(r.get::<&str, _>("domains")).unwrap_or_default();
        if let Some(d) = domains.iter().find(|d| existing.contains(d)) {
            return Err(ApiError(StatusCode::CONFLICT, format!("domain already in use by a redirection rule: {d}")));
        }
    }
    Ok(())
}

async fn check_cert(st: &AppState, i: &HostInput) -> Result<(), ApiError> {
    crate::static_pages::check_refs(st, &i.forward_scheme, &i.forward_host, &i.locations)
        .await
        .map_err(ApiError::bad)?;
    match i.certificate_id {
        Some(cid) => {
            let n: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM certificates WHERE id = ? AND cert_pem != ''")
                .bind(cid)
                .fetch_one(&st.db)
                .await?;
            if n == 0 {
                return Err(ApiError::bad("certificate not found or not issued yet"));
            }
        }
        None if i.force_ssl => return Err(ApiError::bad("force_ssl requires a certificate")),
        None => {}
    }
    if let Some(aid) = i.access_list_id {
        let n: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM access_lists WHERE id = ?")
            .bind(aid)
            .fetch_one(&st.db)
            .await?;
        if n == 0 {
            return Err(ApiError::bad("access list not found"));
        }
    }
    for l in &i.locations {
        if let Some(aid) = l.access_list_id.filter(|_| !l.access_inherit) {
            let n: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM access_lists WHERE id = ?")
                .bind(aid)
                .fetch_one(&st.db)
                .await?;
            if n == 0 {
                return Err(ApiError::bad(format!("location {} access list not found", l.path)));
            }
        }
    }
    Ok(())
}

async fn list(State(st): State<AppState>, _u: AuthUser) -> Result<Json<Vec<HostOut>>, ApiError> {
    let rows = sqlx::query("SELECT * FROM proxy_hosts ORDER BY id").fetch_all(&st.db).await?;
    Ok(Json(rows.iter().map(row_to_out).collect()))
}

async fn get_one(State(st): State<AppState>, _u: AuthUser, Path(id): Path<i64>) -> Result<Json<HostOut>, ApiError> {
    let r = sqlx::query("SELECT * FROM proxy_hosts WHERE id = ?")
        .bind(id)
        .fetch_optional(&st.db)
        .await?
        .ok_or(ApiError(StatusCode::NOT_FOUND, "not found".into()))?;
    Ok(Json(row_to_out(&r)))
}

async fn create(State(st): State<AppState>, u: AuthUser, Json(i): Json<HostInput>) -> Result<Json<HostOut>, ApiError> {
    let i = normalize(i)?;
    check_conflict(&st, &i.domains, None).await?;
    check_cert(&st, &i).await?;
    let id = sqlx::query(
        "INSERT INTO proxy_hosts (name, domains, forward_scheme, forward_host, forward_port, locations,
                                  block_exploits, cache_assets, custom_headers, advanced,
                                  enabled, certificate_id, force_ssl, access_list_id)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(&i.name)
    .bind(serde_json::to_string(&i.domains).unwrap())
    .bind(&i.forward_scheme)
    .bind(&i.forward_host)
    .bind(i.forward_port as i64)
    .bind(serde_json::to_string(&i.locations).unwrap())
    .bind(i.block_exploits)
    .bind(i.cache_assets)
    .bind(serde_json::to_string(&i.custom_headers).unwrap())
    .bind(serde_json::to_string(&i.advanced).unwrap())
    .bind(i.enabled)
    .bind(i.certificate_id)
    .bind(i.force_ssl)
    .bind(i.access_list_id)
    .execute(&st.db)
    .await?
    .last_insert_rowid();
    crate::routes::reload(&st).await?;
    crate::db::audit(&st.db, &u.username, "host_create", &i.domains.join(",")).await;
    get_one(State(st), u, Path(id)).await
}

async fn update(
    State(st): State<AppState>,
    u: AuthUser,
    Path(id): Path<i64>,
    Json(i): Json<HostInput>,
) -> Result<Json<HostOut>, ApiError> {
    let i = normalize(i)?;
    check_conflict(&st, &i.domains, Some(id)).await?;
    check_cert(&st, &i).await?;
    let n = sqlx::query(
        "UPDATE proxy_hosts SET name=?, domains=?, forward_scheme=?, forward_host=?, forward_port=?, locations=?,
         block_exploits=?, cache_assets=?, custom_headers=?, advanced=?,
         enabled=?, certificate_id=?, force_ssl=?, access_list_id=?,
         updated_at=CURRENT_TIMESTAMP WHERE id=?",
    )
    .bind(&i.name)
    .bind(serde_json::to_string(&i.domains).unwrap())
    .bind(&i.forward_scheme)
    .bind(&i.forward_host)
    .bind(i.forward_port as i64)
    .bind(serde_json::to_string(&i.locations).unwrap())
    .bind(i.block_exploits)
    .bind(i.cache_assets)
    .bind(serde_json::to_string(&i.custom_headers).unwrap())
    .bind(serde_json::to_string(&i.advanced).unwrap())
    .bind(i.enabled)
    .bind(i.certificate_id)
    .bind(i.force_ssl)
    .bind(i.access_list_id)
    .bind(id)
    .execute(&st.db)
    .await?
    .rows_affected();
    if n == 0 {
        return Err(ApiError(StatusCode::NOT_FOUND, "not found".into()));
    }
    crate::routes::reload(&st).await?;
    crate::db::audit(&st.db, &u.username, "host_update", &i.domains.join(",")).await;
    get_one(State(st), u, Path(id)).await
}

async fn delete(State(st): State<AppState>, u: AuthUser, Path(id): Path<i64>) -> Result<Json<serde_json::Value>, ApiError> {
    let n = sqlx::query("DELETE FROM proxy_hosts WHERE id = ?").bind(id).execute(&st.db).await?.rows_affected();
    if n == 0 {
        return Err(ApiError(StatusCode::NOT_FOUND, "not found".into()));
    }
    crate::routes::reload(&st).await?;
    crate::db::audit(&st.db, &u.username, "host_delete", &id.to_string()).await;
    Ok(Json(json!({ "ok": true })))
}

#[derive(Deserialize)]
struct PreviewInput {
    #[serde(default)]
    domains: Vec<String>,
    #[serde(default = "root_path")]
    path: String,
    #[serde(default = "yes")]
    is_tls: bool,
    #[serde(default)]
    custom_headers: Vec<HeaderRule>,
    #[serde(default)]
    advanced: ProxyOptions,
    #[serde(default)]
    locations: Vec<Location>,
}

fn root_path() -> String {
    "/".into()
}

/// Show the headers the gateway would send upstream for a sample request.
/// Nothing is forwarded; this uses the same code path as the data plane.
async fn preview(_u: AuthUser, Json(p): Json<PreviewInput>) -> Result<Json<serde_json::Value>, ApiError> {
    headers::validate(&p.advanced, None).map_err(ApiError::bad)?;
    for l in &p.locations {
        headers::validate(&l.advanced, Some(&p.advanced)).map_err(ApiError::bad)?;
    }
    let path = if p.path.starts_with('/') { p.path.clone() } else { format!("/{}", p.path) };
    let loc = p
        .locations
        .iter()
        .filter(|l| routes::path_has_prefix(&path, &l.path))
        .max_by_key(|l| l.path.trim_end_matches('/').len());
    let eff = headers::resolve(&p.custom_headers, &p.advanced, loc.map(|l| &l.advanced));
    let host = p
        .domains
        .iter()
        .map(|d| d.trim().to_ascii_lowercase())
        .find(|d| !d.is_empty())
        .unwrap_or_else(|| "example.com".into());

    let bad = |e: Box<pingora::Error>| ApiError::bad(e.to_string());
    let mut up = RequestHeader::build("GET", path.as_bytes(), None).map_err(bad)?;
    up.insert_header("Host", host.as_str()).map_err(bad)?;
    up.insert_header("User-Agent", "gateway-preview").map_err(bad)?;
    up.insert_header("Accept", "*/*").map_err(bad)?;
    let env = ReqEnv {
        // Sample client address from the documentation range (RFC 5737).
        client_ip: Some(std::net::IpAddr::from([203, 0, 113, 10])),
        is_tls: p.is_tls,
        original_host: host.as_str(),
        http_port: 80,
        https_port: 443,
    };
    headers::apply_request(&mut up, &eff, &env).map_err(bad)?;

    let list: Vec<_> = up
        .headers
        .iter()
        .map(|(k, v)| json!({ "name": k.as_str(), "value": v.to_str().unwrap_or("") }))
        .collect();
    Ok(Json(json!({ "location": loc.map(|l| l.path.clone()), "headers": list })))
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/", get(list).post(create))
        .route("/preview", post(preview))
        .route("/{id}", get(get_one).put(update).delete(delete))
}

