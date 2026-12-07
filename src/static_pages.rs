//! Hand-written static pages (HTML / text / JSON) that a proxy host or location can
//! serve instead of forwarding to an upstream (`forward_scheme = "static"`,
//! `forward_host = <page id>`).

use crate::{auth::AuthUser, routes::Location, AppState};
use axum::{
    extract::{Path, State},
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::{get, put},
    Json, Router,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sqlx::Row;
use std::collections::HashMap;

const MAX_CONTENT: usize = 1024 * 1024;
const TYPES: &[&str] = &["text/html", "text/plain", "text/css", "application/json", "application/javascript"];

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

#[derive(Deserialize)]
struct Input {
    name: String,
    #[serde(default)]
    content: String,
    #[serde(default = "default_type")]
    content_type: String,
}
fn default_type() -> String {
    "text/html".into()
}

#[derive(Serialize)]
struct Out {
    id: i64,
    name: String,
    content: String,
    content_type: String,
    note: String,
    in_use: i64,
    created_at: String,
    updated_at: String,
}

fn normalize(mut i: Input) -> Result<Input, ApiError> {
    i.name = i.name.trim().to_string();
    if i.name.is_empty() || i.name.chars().count() > 100 {
        return Err(ApiError::bad("name is required (max 100 characters)"));
    }
    i.content_type = i.content_type.trim().to_ascii_lowercase();
    if !TYPES.contains(&i.content_type.as_str()) {
        return Err(ApiError::bad("unsupported content type"));
    }
    if i.content.len() > MAX_CONTENT {
        return Err(ApiError::bad("content is too large (max 1 MB)"));
    }
    Ok(i)
}

/// Static page ids referenced by a location list / default upstream.
fn refs(scheme: &str, host: &str, locations: &str) -> Vec<i64> {
    let mut v = Vec::new();
    if scheme == "static" {
        v.extend(host.trim().parse::<i64>().ok());
    }
    if let Ok(locs) = serde_json::from_str::<Vec<Location>>(locations) {
        for l in locs.iter().filter(|l| l.forward_scheme == "static") {
            v.extend(l.forward_host.trim().parse::<i64>().ok());
        }
    }
    v
}

async fn usage(st: &AppState) -> Result<HashMap<i64, i64>, sqlx::Error> {
    let rows = sqlx::query("SELECT forward_scheme, forward_host, locations FROM proxy_hosts").fetch_all(&st.db).await?;
    let mut m = HashMap::new();
    for r in rows {
        for id in refs(r.get("forward_scheme"), r.get("forward_host"), r.get("locations")) {
            *m.entry(id).or_insert(0) += 1;
        }
    }
    Ok(m)
}

async fn list(State(st): State<AppState>, _u: AuthUser) -> Result<Json<Vec<Out>>, ApiError> {
    let used = usage(&st).await?;
    let rows = sqlx::query(
        "SELECT id, name, content, content_type, note, created_at, updated_at FROM static_pages ORDER BY id DESC",
    )
    .fetch_all(&st.db)
    .await?;
    Ok(Json(
        rows.iter()
            .map(|r| {
                let id: i64 = r.get("id");
                Out {
                    id,
                    name: r.get("name"),
                    content: r.get("content"),
                    content_type: r.get("content_type"),
                    note: r.get("note"),
                    in_use: used.get(&id).copied().unwrap_or(0),
                    created_at: r.get("created_at"),
                    updated_at: r.get("updated_at"),
                }
            })
            .collect(),
    ))
}

async fn create(State(st): State<AppState>, u: AuthUser, Json(i): Json<Input>) -> Result<Json<serde_json::Value>, ApiError> {
    let i = normalize(i)?;
    let id = sqlx::query("INSERT INTO static_pages (name, content, content_type) VALUES (?, ?, ?)")
        .bind(&i.name)
        .bind(&i.content)
        .bind(&i.content_type)
        .execute(&st.db)
        .await?
        .last_insert_rowid();
    crate::db::audit(&st.db, &u.username, "static_create", &i.name).await;
    Ok(Json(json!({ "id": id })))
}

async fn update(
    State(st): State<AppState>,
    u: AuthUser,
    Path(id): Path<i64>,
    Json(i): Json<Input>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let i = normalize(i)?;
    let n = sqlx::query(
        "UPDATE static_pages SET name = ?, content = ?, content_type = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?",
    )
    .bind(&i.name)
    .bind(&i.content)
    .bind(&i.content_type)
    .bind(id)
    .execute(&st.db)
    .await?
    .rows_affected();
    if n == 0 {
        return Err(ApiError(StatusCode::NOT_FOUND, "not found".into()));
    }
    crate::routes::reload(&st).await?;
    crate::db::audit(&st.db, &u.username, "static_update", &i.name).await;
    Ok(Json(json!({ "ok": true })))
}

async fn delete(State(st): State<AppState>, u: AuthUser, Path(id): Path<i64>) -> Result<Json<serde_json::Value>, ApiError> {
    if usage(&st).await?.get(&id).copied().unwrap_or(0) > 0 {
        return Err(ApiError(StatusCode::CONFLICT, "page is in use by a proxy host; remove it there first".into()));
    }
    let n = sqlx::query("DELETE FROM static_pages WHERE id = ?").bind(id).execute(&st.db).await?.rows_affected();
    if n == 0 {
        return Err(ApiError(StatusCode::NOT_FOUND, "not found".into()));
    }
    crate::db::audit(&st.db, &u.username, "static_delete", &id.to_string()).await;
    Ok(Json(json!({ "ok": true })))
}

pub fn router() -> Router<AppState> {
    Router::new().route("/", get(list).post(create)).route("/{id}", put(update).delete(delete))
}

/// Verify every static page referenced by a host exists.
pub async fn check_refs(st: &AppState, scheme: &str, host: &str, locations: &[Location]) -> Result<(), String> {
    let json = serde_json::to_string(locations).unwrap_or_default();
    for id in refs(scheme, host, &json) {
        let n: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM static_pages WHERE id = ?")
            .bind(id)
            .fetch_one(&st.db)
            .await
            .map_err(|e| e.to_string())?;
        if n == 0 {
            return Err(format!("static page #{id} not found"));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_input() {
        let ok = |n: &str, ct: &str, c: String| normalize(Input { name: n.into(), content: c, content_type: ct.into() });
        assert!(ok("home", "text/html", "<h1>hi</h1>".into()).is_ok());
        assert!(ok("  ", "text/html", String::new()).is_err());
        assert!(ok("x", "application/x-evil", String::new()).is_err());
        assert!(ok("x", "text/html", "a".repeat(MAX_CONTENT + 1)).is_err());
    }

    #[test]
    fn finds_references() {
        assert_eq!(refs("static", "7", "[]"), vec![7]);
        assert!(refs("http", "7", "[]").is_empty());
        let locs = r#"[{"path":"/a","forward_scheme":"static","forward_host":"3","forward_port":0}]"#;
        assert_eq!(refs("http", "x", locs), vec![3]);
    }
}

