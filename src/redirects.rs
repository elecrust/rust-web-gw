//! CRUD API for Redirection Hosts (`redirection_hosts`), similar to Nginx Proxy Manager's
//! Redirection Hosts. Every mutation reloads the in-memory route table.

use crate::{auth::AuthUser, hosts::valid_domain, AppState};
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
pub struct RedirectInput {
    pub domains: Vec<String>,
    #[serde(default = "default_scheme")]
    pub forward_scheme: String,
    pub forward_domain: String,
    #[serde(default = "yes")]
    pub preserve_path: bool,
    #[serde(default = "default_code")]
    pub status_code: u16,
    #[serde(default)]
    pub certificate_id: Option<i64>,
    #[serde(default)]
    pub force_ssl: bool,
    #[serde(default = "yes")]
    pub enabled: bool,
}

fn default_scheme() -> String {
    "auto".into()
}
fn default_code() -> u16 {
    301
}
fn yes() -> bool {
    true
}

#[derive(Serialize)]
struct RedirectOut {
    id: i64,
    #[serde(flatten)]
    input: RedirectInput,
    note: String,
    created_at: String,
    updated_at: String,
}

fn normalize(mut i: RedirectInput) -> Result<RedirectInput, ApiError> {
    i.domains = i
        .domains
        .iter()
        .map(|d| d.trim().to_ascii_lowercase())
        .filter(|d| !d.is_empty())
        .collect();
    if i.domains.is_empty() {
        return Err(ApiError::bad("at least one source domain is required"));
    }
    for d in &i.domains {
        if !valid_domain(d) {
            return Err(ApiError::bad(format!("invalid source domain: {d}")));
        }
    }

    i.forward_scheme = i.forward_scheme.trim().to_ascii_lowercase();
    if i.forward_scheme.is_empty() {
        i.forward_scheme = "auto".into();
    }
    if !matches!(i.forward_scheme.as_str(), "auto" | "http" | "https") {
        return Err(ApiError::bad("forward_scheme must be auto, http, or https"));
    }

    let mut target = i.forward_domain.trim().to_string();
    if let Some(rest) = target.strip_prefix("https://") {
        if i.forward_scheme == "auto" {
            i.forward_scheme = "https".into();
        }
        target = rest.to_string();
    } else if let Some(rest) = target.strip_prefix("http://") {
        if i.forward_scheme == "auto" {
            i.forward_scheme = "http".into();
        }
        target = rest.to_string();
    }
    if target.is_empty()
        || target.len() > 512
        || target.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(ApiError::bad("invalid target domain or address"));
    }
    i.forward_domain = target;

    if !matches!(i.status_code, 301 | 302 | 307 | 308) {
        return Err(ApiError::bad("HTTP status code must be 301, 302, 307, or 308"));
    }
    Ok(i)
}

async fn check_conflict(st: &AppState, domains: &[String], except: Option<i64>) -> Result<(), ApiError> {
    let red_rows = sqlx::query("SELECT id, domains FROM redirection_hosts")
        .fetch_all(&st.db)
        .await?;
    for r in red_rows {
        if Some(r.get::<i64, _>("id")) == except {
            continue;
        }
        let existing: Vec<String> = serde_json::from_str(r.get::<&str, _>("domains")).unwrap_or_default();
        if let Some(d) = domains.iter().find(|d| existing.contains(d)) {
            return Err(ApiError(
                StatusCode::CONFLICT,
                format!("domain already in use by another redirection rule: {d}"),
            ));
        }
    }
    let host_rows = sqlx::query("SELECT domains FROM proxy_hosts")
        .fetch_all(&st.db)
        .await?;
    for r in host_rows {
        let existing: Vec<String> = serde_json::from_str(r.get::<&str, _>("domains")).unwrap_or_default();
        if let Some(d) = domains.iter().find(|d| existing.contains(d)) {
            return Err(ApiError(
                StatusCode::CONFLICT,
                format!("domain already in use by a proxy host: {d}"),
            ));
        }
    }
    Ok(())
}

async fn check_cert(st: &AppState, i: &RedirectInput) -> Result<(), ApiError> {
    match i.certificate_id {
        Some(cid) => {
            let n: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM certificates WHERE id = ? AND cert_pem != ''")
                .bind(cid)
                .fetch_one(&st.db)
                .await?;
            if n == 0 {
                return Err(ApiError::bad("selected certificate not found or not yet issued"));
            }
        }
        None if i.force_ssl => return Err(ApiError::bad("a certificate must be selected when force SSL is enabled")),
        None => {}
    }
    Ok(())
}

fn row_to_out(r: &sqlx::sqlite::SqliteRow) -> RedirectOut {
    RedirectOut {
        id: r.get("id"),
        input: RedirectInput {
            domains: serde_json::from_str(r.get::<&str, _>("domains")).unwrap_or_default(),
            forward_scheme: r.get("forward_scheme"),
            forward_domain: r.get("forward_domain"),
            preserve_path: r.get("preserve_path"),
            status_code: r.get::<i64, _>("status_code") as u16,
            certificate_id: r.get("certificate_id"),
            force_ssl: r.get("force_ssl"),
            enabled: r.get("enabled"),
        },
        note: r.try_get("note").unwrap_or_default(),
        created_at: r.get("created_at"),
        updated_at: r.get("updated_at"),
    }
}

async fn list(State(st): State<AppState>, _u: AuthUser) -> Result<Json<Vec<RedirectOut>>, ApiError> {
    let rows = sqlx::query("SELECT * FROM redirection_hosts ORDER BY id")
        .fetch_all(&st.db)
        .await?;
    Ok(Json(rows.iter().map(row_to_out).collect()))
}

async fn get_one(
    State(st): State<AppState>,
    _u: AuthUser,
    Path(id): Path<i64>,
) -> Result<Json<RedirectOut>, ApiError> {
    let r = sqlx::query("SELECT * FROM redirection_hosts WHERE id = ?")
        .bind(id)
        .fetch_optional(&st.db)
        .await?
        .ok_or_else(|| ApiError(StatusCode::NOT_FOUND, "not found".into()))?;
    Ok(Json(row_to_out(&r)))
}

async fn create(
    State(st): State<AppState>,
    u: AuthUser,
    Json(i): Json<RedirectInput>,
) -> Result<Json<RedirectOut>, ApiError> {
    let i = normalize(i)?;
    check_conflict(&st, &i.domains, None).await?;
    check_cert(&st, &i).await?;
    let id = sqlx::query(
        "INSERT INTO redirection_hosts (domains, forward_scheme, forward_domain, preserve_path, status_code, certificate_id, force_ssl, enabled)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(serde_json::to_string(&i.domains).unwrap())
    .bind(&i.forward_scheme)
    .bind(&i.forward_domain)
    .bind(i.preserve_path)
    .bind(i.status_code as i64)
    .bind(i.certificate_id)
    .bind(i.force_ssl)
    .bind(i.enabled)
    .execute(&st.db)
    .await?
    .last_insert_rowid();
    crate::routes::reload(&st).await?;
    crate::db::audit(
        &st.db,
        &u.username,
        "redirect_create",
        &format!("{} -> {}", i.domains.join(","), i.forward_domain),
    )
    .await;
    get_one(State(st), u, Path(id)).await
}

async fn update(
    State(st): State<AppState>,
    u: AuthUser,
    Path(id): Path<i64>,
    Json(i): Json<RedirectInput>,
) -> Result<Json<RedirectOut>, ApiError> {
    let i = normalize(i)?;
    check_conflict(&st, &i.domains, Some(id)).await?;
    check_cert(&st, &i).await?;
    let n = sqlx::query(
        "UPDATE redirection_hosts SET domains=?, forward_scheme=?, forward_domain=?, preserve_path=?, status_code=?, certificate_id=?, force_ssl=?, enabled=?,
         updated_at=CURRENT_TIMESTAMP WHERE id=?",
    )
    .bind(serde_json::to_string(&i.domains).unwrap())
    .bind(&i.forward_scheme)
    .bind(&i.forward_domain)
    .bind(i.preserve_path)
    .bind(i.status_code as i64)
    .bind(i.certificate_id)
    .bind(i.force_ssl)
    .bind(i.enabled)
    .bind(id)
    .execute(&st.db)
    .await?
    .rows_affected();
    if n == 0 {
        return Err(ApiError(StatusCode::NOT_FOUND, "not found".into()));
    }
    crate::routes::reload(&st).await?;
    crate::db::audit(
        &st.db,
        &u.username,
        "redirect_update",
        &format!("{} -> {}", i.domains.join(","), i.forward_domain),
    )
    .await;
    get_one(State(st), u, Path(id)).await
}

async fn delete(
    State(st): State<AppState>,
    u: AuthUser,
    Path(id): Path<i64>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let n = sqlx::query("DELETE FROM redirection_hosts WHERE id = ?")
        .bind(id)
        .execute(&st.db)
        .await?
        .rows_affected();
    if n == 0 {
        return Err(ApiError(StatusCode::NOT_FOUND, "not found".into()));
    }
    crate::routes::reload(&st).await?;
    crate::db::audit(&st.db, &u.username, "redirect_delete", &id.to_string()).await;
    Ok(Json(json!({ "ok": true })))
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/", get(list).post(create))
        .route("/{id}", get(get_one).put(update).delete(delete))
}

