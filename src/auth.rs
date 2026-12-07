use crate::AppState;
use argon2::{
    password_hash::{phc::PasswordHash, PasswordHasher, PasswordVerifier},
    Argon2,
};
use axum::{
    extract::{ConnectInfo, FromRef, FromRequestParts, State},
    http::{request::Parts, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use std::net::SocketAddr;
use axum_extra::extract::cookie::{Cookie, CookieJar, SameSite};
use jsonwebtoken::{decode, encode, DecodingKey, EncodingKey, Header, Validation};
use rand::RngExt;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use sqlx::Row;
use std::time::{SystemTime, UNIX_EPOCH};
use totp_rs::{Builder, Secret, Totp};

const COOKIE: &str = "gw_session";
const SESSION_TTL: u64 = 7 * 24 * 3600;
const TEMP_TTL: u64 = 5 * 60;
const MAX_FAILS: u32 = 5;
const LOCK_SECS: u64 = 5 * 60;

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs()
}

// ---------- errors ----------
pub struct ApiError(StatusCode, String);
impl ApiError {
    fn new(c: StatusCode, m: &str) -> Self {
        Self(c, m.to_string())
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
        Self::new(StatusCode::INTERNAL_SERVER_ERROR, "database error")
    }
}
type Res<T> = Result<Json<T>, ApiError>;

// ---------- password / jwt ----------
pub fn hash_password(pw: &str) -> String {
    Argon2::default().hash_password(pw.as_bytes()).unwrap().to_string()
}
pub fn verify_password(pw: &str, hash: &str) -> bool {
    hash.parse::<PasswordHash>()
        .map(|h| Argon2::default().verify_password(pw.as_bytes(), &h).is_ok())
        .unwrap_or(false)
}

#[derive(Serialize, Deserialize)]
struct Claims {
    sub: i64,
    kind: String, // "session" | "2fa" | "portal" | "portal_2fa"
    exp: u64,
    #[serde(default)]
    ver: i64,
}
pub fn make_token(secret: &[u8], uid: i64, kind: &str, ttl: u64, ver: i64) -> String {
    let c = Claims { sub: uid, kind: kind.into(), exp: now() + ttl, ver };
    encode(&Header::default(), &c, &EncodingKey::from_secret(secret)).unwrap()
}
pub fn parse_token(secret: &[u8], tok: &str, kind: &str) -> Option<(i64, i64)> {
    let d = decode::<Claims>(tok, &DecodingKey::from_secret(secret), &Validation::default()).ok()?;
    (d.claims.kind == kind).then_some((d.claims.sub, d.claims.ver))
}

fn session_cookie(tok: String) -> Cookie<'static> {
    Cookie::build((COOKIE, tok))
        .http_only(true)
        .same_site(SameSite::Strict)
        .path("/")
        .max_age(time_dur(SESSION_TTL))
        .build()
}
fn time_dur(s: u64) -> time::Duration {
    time::Duration::seconds(s as i64)
}

// ---------- login throttle ----------
pub fn throttled_map(fails: &std::sync::Mutex< std::collections::HashMap<String, (u32, u64)> >, key: &str) -> bool {
    let m = fails.lock().unwrap();
    matches!(m.get(key), Some((n, until)) if *n >= MAX_FAILS && *until > now())
}
const MAX_FAIL_ENTRIES: usize = 10_000;

pub fn record_fail_map(fails: &std::sync::Mutex< std::collections::HashMap<String, (u32, u64)> >, key: &str) {
    let mut m = fails.lock().unwrap();
    let t = now();
    if m.len() >= 1024 {
        m.retain(|_, (_, until)| *until > t);
    }
    if m.len() >= MAX_FAIL_ENTRIES && !m.contains_key(key) {
        if let Some(oldest) = m.iter().min_by_key(|(_, (_, until))| *until).map(|(k, _)| k.clone()) {
            m.remove(&oldest);
        }
    }
    let e = m.entry(key.to_string()).or_insert((0, 0));
    if e.1 <= t && e.0 >= MAX_FAILS {
        *e = (0, 0);
    }
    e.0 += 1;
    e.1 = t + LOCK_SECS;
}
pub fn clear_fails_map(fails: &std::sync::Mutex< std::collections::HashMap<String, (u32, u64)> >, key: &str) {
    fails.lock().unwrap().remove(key);
}
fn throttled(st: &AppState, key: &str) -> bool {
    throttled_map(&st.fails, key)
}
fn record_fail(st: &AppState, key: &str) {
    record_fail_map(&st.fails, key);
}
fn clear_fails(st: &AppState, key: &str) {
    clear_fails_map(&st.fails, key);
}

// ---------- extractor ----------
pub struct AuthUser {
    pub id: i64,
    pub username: String,
}
impl<S> FromRequestParts<S> for AuthUser
where
    AppState: FromRef<S>,
    S: Send + Sync,
{
    type Rejection = ApiError;
    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, ApiError> {
        let st = AppState::from_ref(state);
        let unauth = || ApiError::new(StatusCode::UNAUTHORIZED, "unauthorized");
        let jar = CookieJar::from_headers(&parts.headers);
        let tok = jar.get(COOKIE).ok_or_else(unauth)?;
        let (id, ver) = parse_token(&st.jwt_secret, tok.value(), "session").ok_or_else(unauth)?;
        let row = sqlx::query("SELECT username FROM users WHERE id = ? AND role = 'admin' AND enabled = 1 AND token_version = ?")
            .bind(id)
            .bind(ver)
            .fetch_optional(&st.db)
            .await?
            .ok_or_else(unauth)?;
        Ok(AuthUser { id, username: row.get("username") })
    }
}

// ---------- TOTP helpers ----------
pub fn build_totp(secret: &str, username: &str) -> Option<Totp> {
    Builder::new()
        .with_secret(Secret::try_from_base32(secret).ok()?)
        .with_account_name(username)
        .with_issuer(Some("rust-web-gw"))
        .build()
        .ok()
}
pub fn hash_code(code: &str) -> String {
    hex::encode(Sha256::digest(code.trim().to_lowercase().as_bytes()))
}

/// Verify a TOTP code, or consume a recovery code.
async fn check_second_factor(st: &AppState, uid: i64, username: &str, code: &str) -> Result<bool, ApiError> {
    let row = sqlx::query("SELECT totp_secret FROM users WHERE id = ?").bind(uid).fetch_one(&st.db).await?;
    let secret: Option<String> = row.get("totp_secret");
    if let Some(s) = secret {
        if build_totp(&s, username).is_some_and(|t| t.check_current(code.trim()).is_some()) {
            return Ok(true);
        }
    }
    // recovery code
    let r = sqlx::query("UPDATE recovery_codes SET used = 1 WHERE user_id = ? AND code_hash = ? AND used = 0")
        .bind(uid)
        .bind(hash_code(code))
        .execute(&st.db)
        .await?;
    Ok(r.rows_affected() > 0)
}

// ---------- bootstrap ----------
pub async fn ensure_admin(st: &AppState) -> anyhow::Result<()> {
    let n: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM users").fetch_one(&st.db).await?;
    if n == 0 {
        const CS: &[u8] = b"abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789";
        let pw: String = (0..16).map(|_| CS[rand::rng().random_range(0..CS.len())] as char).collect();
        sqlx::query("INSERT INTO users (username, password_hash, must_change_password) VALUES ('admin', ?, 1)")
            .bind(hash_password(&pw))
            .execute(&st.db)
            .await?;
        tracing::warn!("==========================================================");
        tracing::warn!("Default admin created.  username: admin  password: {pw}");
        tracing::warn!("You will be required to change it on first login.");
        tracing::warn!("==========================================================");
    }
    Ok(())
}

pub async fn load_or_create_secret(pool: &sqlx::SqlitePool) -> anyhow::Result<Vec<u8>> {
    if let Some(v) = sqlx::query_scalar::<_, String>("SELECT value FROM settings WHERE key='jwt_secret'")
        .fetch_optional(pool)
        .await?
    {
        return Ok(hex::decode(v)?);
    }
    let mut b = [0u8; 48];
    rand::rng().fill(&mut b);
    sqlx::query("INSERT INTO settings (key, value) VALUES ('jwt_secret', ?)")
        .bind(hex::encode(b))
        .execute(pool)
        .await?;
    Ok(b.to_vec())
}

// ---------- handlers ----------
#[derive(Deserialize)]
struct LoginReq {
    username: String,
    password: String,
}
#[derive(Deserialize)]
struct TwoFaLoginReq {
    temp_token: String,
    code: String,
}

async fn login(
    State(st): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    jar: CookieJar,
    Json(r): Json<LoginReq>,
) -> Result<(CookieJar, Json<serde_json::Value>), ApiError> {
    let key = format!("login:{}:{}", peer.ip(), r.username.to_lowercase());
    if throttled(&st, &key) {
        return Err(ApiError::new(StatusCode::TOO_MANY_REQUESTS, "too many attempts, try again later"));
    }
    let row = sqlx::query("SELECT id, password_hash, totp_enabled, role, enabled, token_version FROM users WHERE username = ?")
        .bind(&r.username)
        .fetch_optional(&st.db)
        .await?;
    // always run a hash verification to keep timing similar
    let (ok, uid, totp, is_admin, enabled, ver) = match &row {
        Some(row) => (
            verify_password(&r.password, row.get("password_hash")),
            row.get::<i64, _>("id"),
            row.get::<bool, _>("totp_enabled"),
            row.get::<&str, _>("role") == "admin",
            row.get::<bool, _>("enabled"),
            row.get::<i64, _>("token_version"),
        ),
        None => {
            let _ = verify_password(&r.password, "$argon2id$v=19$m=19456,t=2,p=1$c29tZXNhbHRzb21lc2FsdA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA");
            (false, 0, false, false, false, 0)
        }
    };
    if !ok || !enabled {
        record_fail(&st, &key);
        crate::db::audit(&st.db, &r.username, "login_failed", "bad password or disabled").await;
        return Err(ApiError::new(StatusCode::UNAUTHORIZED, "invalid username or password"));
    }
    if !is_admin {
        crate::db::audit(&st.db, &r.username, "login_failed", "not admin").await;
        return Err(ApiError::new(StatusCode::FORBIDDEN, "admin privileges required to sign in to the management console"));
    }
    if totp {
        let t = make_token(&st.jwt_secret, uid, "2fa", TEMP_TTL, ver);
        return Ok((jar, Json(json!({ "requires_2fa": true, "temp_token": t }))));
    }
    clear_fails(&st, &key);
    crate::db::audit(&st.db, &r.username, "login", "").await;
    let tok = make_token(&st.jwt_secret, uid, "session", SESSION_TTL, ver);
    Ok((jar.add(session_cookie(tok)), Json(json!({ "ok": true }))))
}

async fn login_2fa(State(st): State<AppState>, jar: CookieJar, Json(r): Json<TwoFaLoginReq>) -> Result<(CookieJar, Json<serde_json::Value>), ApiError> {
    let bad = || ApiError::new(StatusCode::UNAUTHORIZED, "invalid or expired token");
    let (uid, ver) = parse_token(&st.jwt_secret, &r.temp_token, "2fa").ok_or_else(bad)?;
    let key = format!("2fa:{uid}");
    if throttled(&st, &key) {
        return Err(ApiError::new(StatusCode::TOO_MANY_REQUESTS, "too many attempts, try again later"));
    }
    let username: String = sqlx::query_scalar("SELECT username FROM users WHERE id = ? AND role = 'admin' AND enabled = 1 AND token_version = ?")
        .bind(uid)
        .bind(ver)
        .fetch_optional(&st.db)
        .await?
        .ok_or_else(bad)?;
    if !check_second_factor(&st, uid, &username, &r.code).await? {
        record_fail(&st, &key);
        crate::db::audit(&st.db, &username, "login_failed", "bad 2fa code").await;
        return Err(ApiError::new(StatusCode::UNAUTHORIZED, "invalid verification code"));
    }
    clear_fails(&st, &key);
    crate::db::audit(&st.db, &username, "login", "2fa").await;
    let tok = make_token(&st.jwt_secret, uid, "session", SESSION_TTL, ver);
    Ok((jar.add(session_cookie(tok)), Json(json!({ "ok": true }))))
}

async fn logout(jar: CookieJar) -> (CookieJar, Json<serde_json::Value>) {
    (jar.remove(Cookie::build(COOKIE).path("/").build()), Json(json!({ "ok": true })))
}

async fn me(State(st): State<AppState>, u: AuthUser) -> Res<serde_json::Value> {
    let row = sqlx::query("SELECT must_change_password, totp_enabled, lang FROM users WHERE id = ?")
        .bind(u.id)
        .fetch_one(&st.db)
        .await?;
    let lang = match row.get::<String, _>("lang").as_str() {
        "zh" => "zh",
        _ => "en",
    };
    Ok(Json(json!({
        "username": u.username,
        "version": env!("CARGO_PKG_VERSION"),
        "must_change_password": row.get::<bool, _>("must_change_password"),
        "totp_enabled": row.get::<bool, _>("totp_enabled"),
        "lang": lang,
        "http_port": st.http_port,
        "https_port": st.https_port,
    })))
}

#[derive(Deserialize)]
struct LangReq {
    lang: String,
}
async fn set_lang(State(st): State<AppState>, u: AuthUser, Json(r): Json<LangReq>) -> Res<serde_json::Value> {
    let lang = r.lang.trim();
    if !matches!(lang, "en" | "zh") {
        return Err(ApiError::new(StatusCode::BAD_REQUEST, "lang must be 'en' or 'zh'"));
    }
    sqlx::query("UPDATE users SET lang = ? WHERE id = ?")
        .bind(lang)
        .bind(u.id)
        .execute(&st.db)
        .await?;
    Ok(Json(json!({ "ok": true, "lang": lang })))
}

#[derive(Deserialize)]
struct ChangePwReq {
    old_password: String,
    new_password: String,
}
async fn change_password(
    State(st): State<AppState>,
    u: AuthUser,
    jar: CookieJar,
    Json(r): Json<ChangePwReq>,
) -> Result<(CookieJar, Json<serde_json::Value>), ApiError> {
    if r.new_password.chars().count() < 8 {
        return Err(ApiError::new(StatusCode::BAD_REQUEST, "password must be at least 8 characters"));
    }
    let h: String = sqlx::query_scalar("SELECT password_hash FROM users WHERE id = ?").bind(u.id).fetch_one(&st.db).await?;
    if !verify_password(&r.old_password, &h) {
        return Err(ApiError::new(StatusCode::FORBIDDEN, "current password is incorrect"));
    }
    sqlx::query("UPDATE users SET password_hash = ?, must_change_password = 0, token_version = token_version + 1 WHERE id = ?")
        .bind(hash_password(&r.new_password))
        .bind(u.id)
        .execute(&st.db)
        .await?;
    let new_ver: i64 = sqlx::query_scalar("SELECT token_version FROM users WHERE id = ?").bind(u.id).fetch_one(&st.db).await?;
    crate::routes::reload(&st).await?;
    crate::db::audit(&st.db, &u.username, "change_password", "").await;
    let tok = make_token(&st.jwt_secret, u.id, "session", SESSION_TTL, new_ver);
    Ok((jar.add(session_cookie(tok)), Json(json!({ "ok": true }))))
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/login", post(login))
        .route("/login/2fa", post(login_2fa))
        .route("/logout", post(logout))
        .route("/me", get(me))
        .route("/lang", post(set_lang))
        .route("/password", post(change_password))
}

