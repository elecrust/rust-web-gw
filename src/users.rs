//! User management CRUD + 2FA management for administrators, plus the in-memory
//! user snapshot read by the Pingora data plane for gateway portal login.

use crate::{
    auth::{build_totp, hash_code, hash_password, verify_password, AuthUser},
    AppState,
};
use axum::{
    extract::{Path, State},
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use rand::RngExt;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sqlx::{Row, SqlitePool};
use std::{collections::HashMap, sync::{Arc, Mutex}};
use totp_rs::Secret;

pub enum SecondFactorResult {
    Invalid,
    Totp,
    Recovery(String),
}

pub struct LoadedUser {
    pub id: i64,
    pub username: String,
    pub display_name: String,
    pub role: String,
    pub enabled: bool,
    pub password_hash: String,
    pub totp_enabled: bool,
    pub totp_secret: Option<String>,
    pub token_version: i64,
    pub recovery_hashes: Mutex<Vec<String>>,
}

impl LoadedUser {
    /// Verify a TOTP code or consume a one-time recovery code from the in-memory set.
    pub fn check_second_factor(&self, code: &str) -> SecondFactorResult {
        let code = code.trim();
        if let Some(sec) = &self.totp_secret {
            if build_totp(sec, &self.username).is_some_and(|t| t.check_current(code).is_some()) {
                return SecondFactorResult::Totp;
            }
        }
        let h = hash_code(code);
        let mut hashes = self.recovery_hashes.lock().unwrap();
        if let Some(pos) = hashes.iter().position(|r| r == &h) {
            hashes.swap_remove(pos);
            return SecondFactorResult::Recovery(h);
        }
        SecondFactorResult::Invalid
    }
}

pub async fn load_all(pool: &SqlitePool) -> Result<HashMap<i64, Arc<LoadedUser>>, sqlx::Error> {
    let rows = sqlx::query(
        "SELECT id, username, display_name, role, enabled, password_hash, totp_enabled, totp_secret, token_version FROM users",
    )
    .fetch_all(pool)
    .await?;
    let codes = sqlx::query("SELECT user_id, code_hash FROM recovery_codes WHERE used = 0")
        .fetch_all(pool)
        .await?;
    let mut code_map: HashMap<i64, Vec<String>> = HashMap::new();
    for c in codes {
        code_map
            .entry(c.get("user_id"))
            .or_default()
            .push(c.get("code_hash"));
    }
    let mut map = HashMap::new();
    for r in rows {
        let id: i64 = r.get("id");
        map.insert(
            id,
            Arc::new(LoadedUser {
                id,
                username: r.get("username"),
                display_name: r.get("display_name"),
                role: r.get("role"),
                enabled: r.get("enabled"),
                password_hash: r.get("password_hash"),
                totp_enabled: r.get("totp_enabled"),
                totp_secret: r.get("totp_secret"),
                token_version: r.try_get("token_version").unwrap_or(0),
                recovery_hashes: Mutex::new(code_map.remove(&id).unwrap_or_default()),
            }),
        );
    }
    Ok(map)
}

/// Authenticate a portal login attempt against the in-memory route table's user snapshot.
pub fn find_by_username<'a>(
    users: &'a HashMap<i64, Arc<LoadedUser>>,
    username: &str,
) -> Option<&'a Arc<LoadedUser>> {
    let u_lower = username.trim().to_ascii_lowercase();
    users.values().find(|u| u.username.to_ascii_lowercase() == u_lower)
}

pub fn verify_dummy_password(pw: &str) {
    let _ = verify_password(
        pw,
        "$argon2id$v=19$m=19456,t=2,p=1$c29tZXNhbHRzb21lc2FsdA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
    );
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

#[derive(Serialize)]
struct UserOut {
    id: i64,
    username: String,
    display_name: String,
    role: String,
    enabled: bool,
    totp_enabled: bool,
    note: String,
    created_at: String,
}

#[derive(Deserialize)]
struct CreateUserReq {
    username: String,
    #[serde(default)]
    display_name: String,
    #[serde(default = "default_role")]
    role: String,
    password: String,
    #[serde(default = "yes")]
    enabled: bool,
}

#[derive(Deserialize)]
struct UpdateUserReq {
    /// New login name; empty = keep the current one.
    #[serde(default)]
    username: String,
    /// Required when an account renames itself.
    #[serde(default)]
    current_password: String,
    #[serde(default)]
    display_name: String,
    #[serde(default = "default_role")]
    role: String,
    #[serde(default)]
    password: String,
    #[serde(default = "yes")]
    enabled: bool,
}

fn default_role() -> String {
    "member".into()
}
fn yes() -> bool {
    true
}

fn row_to_out(r: &sqlx::sqlite::SqliteRow) -> UserOut {
    UserOut {
        id: r.get("id"),
        username: r.get("username"),
        display_name: r.get("display_name"),
        role: r.get("role"),
        enabled: r.get("enabled"),
        totp_enabled: r.get("totp_enabled"),
        note: r.try_get("note").unwrap_or_default(),
        created_at: r.get("created_at"),
    }
}

async fn list(State(st): State<AppState>, _u: AuthUser) -> Result<Json<Vec<UserOut>>, ApiError> {
    let rows = sqlx::query("SELECT * FROM users ORDER BY id").fetch_all(&st.db).await?;
    Ok(Json(rows.iter().map(row_to_out).collect()))
}

async fn create(
    State(st): State<AppState>,
    u: AuthUser,
    Json(r): Json<CreateUserReq>,
) -> Result<Json<UserOut>, ApiError> {
    let username = r.username.trim().to_string();
    if username.is_empty()
        || username.len() > 64
        || !username
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "-_.".contains(c))
    {
        return Err(ApiError::bad("username may only contain letters, digits, - _ . and at most 64 characters"));
    }
    let role = r.role.trim().to_ascii_lowercase();
    if role != "admin" && role != "member" {
        return Err(ApiError::bad("role must be admin or member"));
    }
    if r.password.chars().count() < 8 {
        return Err(ApiError::bad("password must be at least 8 characters"));
    }
    let exists: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM users WHERE lower(username) = lower(?)")
        .bind(&username)
        .fetch_one(&st.db)
        .await?;
    if exists > 0 {
        return Err(ApiError(StatusCode::CONFLICT, "username already exists".into()));
    }
    let id = sqlx::query(
        "INSERT INTO users (username, display_name, role, password_hash, enabled, must_change_password)
         VALUES (?, ?, ?, ?, ?, 0)",
    )
    .bind(&username)
    .bind(r.display_name.trim())
    .bind(&role)
    .bind(hash_password(&r.password))
    .bind(r.enabled)
    .execute(&st.db)
    .await?
    .last_insert_rowid();
    crate::routes::reload(&st).await?;
    crate::db::audit(&st.db, &u.username, "user_create", &format!("{username} ({role})")).await;
    let row = sqlx::query("SELECT * FROM users WHERE id = ?").bind(id).fetch_one(&st.db).await?;
    Ok(Json(row_to_out(&row)))
}

async fn update(
    State(st): State<AppState>,
    u: AuthUser,
    Path(id): Path<i64>,
    Json(r): Json<UpdateUserReq>,
) -> Result<Json<UserOut>, ApiError> {
    let role = r.role.trim().to_ascii_lowercase();
    if role != "admin" && role != "member" {
        return Err(ApiError::bad("role must be admin or member"));
    }
    let cur = sqlx::query("SELECT username, role, enabled FROM users WHERE id = ?")
        .bind(id)
        .fetch_optional(&st.db)
        .await?
        .ok_or_else(|| ApiError(StatusCode::NOT_FOUND, "not found".into()))?;
    let uname: String = cur.get("username");

    let new_name = r.username.trim().to_string();
    let rename = !new_name.is_empty() && new_name != uname;
    if rename {
        if new_name.len() > 64 || !new_name.chars().all(|c| c.is_ascii_alphanumeric() || "-_.".contains(c)) {
            return Err(ApiError::bad("username may only contain letters, digits, - _ . and at most 64 characters"));
        }
        if id == u.id {
            let h: String = sqlx::query_scalar("SELECT password_hash FROM users WHERE id = ?").bind(id).fetch_one(&st.db).await?;
            if !verify_password(&r.current_password, &h) {
                return Err(ApiError(StatusCode::FORBIDDEN, "current password is required to change your own username".into()));
            }
        }
        let taken: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM users WHERE lower(username) = lower(?) AND id != ?")
            .bind(&new_name)
            .bind(id)
            .fetch_one(&st.db)
            .await?;
        if taken > 0 {
            return Err(ApiError(StatusCode::CONFLICT, "username already exists".into()));
        }
    }

    if id == u.id && (!r.enabled || role != "admin") {
        return Err(ApiError::bad("cannot disable your own account or revoke your own admin role"));
    }
    // Ensure at least one active admin remains.
    if cur.get::<&str, _>("role") == "admin" && (role != "admin" || !r.enabled) {
        let other_admins: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM users WHERE role = 'admin' AND enabled = 1 AND id != ?")
                .bind(id)
                .fetch_one(&st.db)
                .await?;
        if other_admins == 0 {
            return Err(ApiError::bad("at least one enabled admin account must remain"));
        }
    }

    if !r.password.is_empty() {
        if r.password.chars().count() < 8 {
            return Err(ApiError::bad("password must be at least 8 characters"));
        }
        sqlx::query("UPDATE users SET password_hash = ?, must_change_password = 0, token_version = token_version + 1 WHERE id = ?")
            .bind(hash_password(&r.password))
            .bind(id)
            .execute(&st.db)
            .await?;
    }
    if rename {
        sqlx::query("UPDATE users SET username = ? WHERE id = ?").bind(&new_name).bind(id).execute(&st.db).await?;
    }
    let revoke = !r.enabled || role != cur.get::<&str, _>("role");
    if revoke {
        sqlx::query("UPDATE users SET display_name = ?, role = ?, enabled = ?, token_version = token_version + 1 WHERE id = ?")
            .bind(r.display_name.trim())
            .bind(&role)
            .bind(r.enabled)
            .bind(id)
            .execute(&st.db)
            .await?;
    } else {
        sqlx::query("UPDATE users SET display_name = ?, role = ?, enabled = ? WHERE id = ?")
            .bind(r.display_name.trim())
            .bind(&role)
            .bind(r.enabled)
            .bind(id)
            .execute(&st.db)
            .await?;
    }

    crate::routes::reload(&st).await?;
    let audit_target = if rename { format!("{uname} -> {new_name}") } else { uname.clone() };
    crate::db::audit(&st.db, &u.username, "user_update", &audit_target).await;
    let row = sqlx::query("SELECT * FROM users WHERE id = ?").bind(id).fetch_one(&st.db).await?;
    Ok(Json(row_to_out(&row)))
}

async fn delete(
    State(st): State<AppState>,
    u: AuthUser,
    Path(id): Path<i64>,
) -> Result<Json<serde_json::Value>, ApiError> {
    if id == u.id {
        return Err(ApiError::bad("cannot delete the currently signed-in admin account"));
    }
    let row = sqlx::query("SELECT username, role FROM users WHERE id = ?")
        .bind(id)
        .fetch_optional(&st.db)
        .await?
        .ok_or_else(|| ApiError(StatusCode::NOT_FOUND, "not found".into()))?;
    let uname: String = row.get("username");
    sqlx::query("DELETE FROM users WHERE id = ?").bind(id).execute(&st.db).await?;
    crate::routes::reload(&st).await?;
    crate::db::audit(&st.db, &u.username, "user_delete", &uname).await;
    Ok(Json(json!({ "ok": true })))
}

async fn setup_user_2fa(
    State(st): State<AppState>,
    _u: AuthUser,
    Path(id): Path<i64>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let row = sqlx::query("SELECT username, totp_enabled FROM users WHERE id = ?")
        .bind(id)
        .fetch_optional(&st.db)
        .await?
        .ok_or_else(|| ApiError(StatusCode::NOT_FOUND, "not found".into()))?;
    if row.get::<bool, _>("totp_enabled") {
        return Err(ApiError(StatusCode::CONFLICT, "2FA is already enabled for this user".into()));
    }
    let uname: String = row.get("username");
    let secret = Secret::generate().to_base32();
    let totp = build_totp(&secret, &uname)
        .ok_or_else(|| ApiError(StatusCode::INTERNAL_SERVER_ERROR, "totp error".into()))?;
    sqlx::query("UPDATE users SET totp_secret = ? WHERE id = ?")
        .bind(&secret)
        .bind(id)
        .execute(&st.db)
        .await?;
    let qr = totp
        .to_qr_base64()
        .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR, "qr error".into()))?;
    Ok(Json(json!({
        "secret": secret,
        "otpauth_url": totp.to_url().unwrap_or_default(),
        "qr_png_base64": qr,
    })))
}

#[derive(Deserialize)]
struct CodeReq {
    code: String,
}

async fn enable_user_2fa(
    State(st): State<AppState>,
    u: AuthUser,
    Path(id): Path<i64>,
    Json(r): Json<CodeReq>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let row = sqlx::query("SELECT username, totp_secret, totp_enabled FROM users WHERE id = ?")
        .bind(id)
        .fetch_optional(&st.db)
        .await?
        .ok_or_else(|| ApiError(StatusCode::NOT_FOUND, "not found".into()))?;
    if row.get::<bool, _>("totp_enabled") {
        return Err(ApiError(StatusCode::CONFLICT, "2FA is already enabled for this user".into()));
    }
    let uname: String = row.get("username");
    let secret: String = row
        .get::<Option<String>, _>("totp_secret")
        .ok_or_else(|| ApiError::bad("please generate a QR code first"))?;
    if !build_totp(&secret, &uname).is_some_and(|t| t.check_current(r.code.trim()).is_some()) {
        return Err(ApiError::bad("invalid verification code"));
    }
    sqlx::query("DELETE FROM recovery_codes WHERE user_id = ?").bind(id).execute(&st.db).await?;
    let mut codes = Vec::new();
    for _ in 0..10 {
        let raw: [u8; 5] = rand::rng().random();
        let c = hex::encode(raw);
        let c = format!("{}-{}", &c[..5], &c[5..]);
        sqlx::query("INSERT INTO recovery_codes (user_id, code_hash) VALUES (?, ?)")
            .bind(id)
            .bind(hash_code(&c))
            .execute(&st.db)
            .await?;
        codes.push(c);
    }
    sqlx::query("UPDATE users SET totp_enabled = 1 WHERE id = ?").bind(id).execute(&st.db).await?;
    crate::routes::reload(&st).await?;
    crate::db::audit(&st.db, &u.username, "user_2fa_enable", &uname).await;
    Ok(Json(json!({ "recovery_codes": codes })))
}

async fn disable_user_2fa(
    State(st): State<AppState>,
    u: AuthUser,
    Path(id): Path<i64>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let uname: String = sqlx::query_scalar("SELECT username FROM users WHERE id = ?")
        .bind(id)
        .fetch_optional(&st.db)
        .await?
        .ok_or_else(|| ApiError(StatusCode::NOT_FOUND, "not found".into()))?;
    sqlx::query("UPDATE users SET totp_enabled = 0, totp_secret = NULL WHERE id = ?")
        .bind(id)
        .execute(&st.db)
        .await?;
    sqlx::query("DELETE FROM recovery_codes WHERE user_id = ?").bind(id).execute(&st.db).await?;
    crate::routes::reload(&st).await?;
    crate::db::audit(&st.db, &u.username, "user_2fa_disable", &uname).await;
    Ok(Json(json!({ "ok": true })))
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/", get(list).post(create))
        .route("/{id}", axum::routing::put(update).delete(delete))
        .route("/{id}/2fa/setup", post(setup_user_2fa))
        .route("/{id}/2fa/enable", post(enable_user_2fa))
        .route("/{id}/2fa/disable", post(disable_user_2fa))
}

