//! Access Lists (IP allow/deny CIDR rules + HTTP Basic Auth) and their CRUD API.

use crate::{auth::AuthUser, AppState};
use axum::{
    extract::{Path, State},
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::get,
    Json, Router,
};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use sqlx::{Row, SqlitePool};
use std::{collections::HashMap, net::IpAddr, str::FromStr, sync::Arc};
use subtle::ConstantTimeEq;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct IpRule {
    /// "allow" or "deny"
    pub action: String,
    /// IP address or CIDR, e.g. "192.168.1.0/24", "10.0.0.1", "0.0.0.0/0"
    pub cidr: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BasicUser {
    pub username: String,
    #[serde(default)]
    pub password: String,
    #[serde(default)]
    pub password_hash: String,
}

pub struct LoadedAccessList {
    pub name: String,
    pub satisfy_any: bool,
    pub pass_auth: bool,
    pub ip_rules: Vec<(bool, IpNet)>, // (is_allow, net)
    pub basic_users: HashMap<String, String>, // username -> sha256 hex of password
    /// Allowed user IDs for Gateway Portal Login (`0` means all enabled users; empty means portal auth disabled).
    pub portal_users: Vec<i64>,
    pub portal_session_hours: u64,
    pub portal_title: String,
    /// Inject a floating user/logout button into proxied HTML pages.
    pub portal_bar: bool,
    /// "none" | "allow" | "deny"
    pub geo_mode: String,
    pub geo_countries: Vec<String>,
}

#[derive(PartialEq, Eq)]
pub enum AccessDecision {
    Allow(Option<String>),
    DenyIp,
    NeedPortalLogin,
    NeedBasicAuth,
}

impl LoadedAccessList {
    /// Check IP-only rules (used by L4 TCP/UDP port forwarding where Portal Login and HTTP Basic Auth are ignored).
    pub fn check_ip(&self, client_ip: Option<IpAddr>) -> bool {
        if self.ip_rules.is_empty() {
            return true;
        }
        match client_ip {
            Some(ip) => {
                for (allow, net) in &self.ip_rules {
                    if net.contains(&ip) {
                        return *allow;
                    }
                }
                !self.ip_rules.iter().any(|(allow, _)| *allow)
            }
            None => false,
        }
    }

    pub fn can_user_access(&self, u: &crate::users::LoadedUser) -> bool {
        u.enabled && (self.portal_users.contains(&0) || self.portal_users.contains(&u.id))
    }

    pub fn check_geo(&self, country: Option<&str>, client_ip: Option<IpAddr>) -> bool {
        if self.geo_mode == "none" || self.geo_countries.is_empty() {
            return true;
        }
        if client_ip.is_some_and(crate::ip_ban::is_private_or_loopback) {
            return true;
        }
        let matched = country.is_some_and(|c| self.geo_countries.iter().any(|x| x.eq_ignore_ascii_case(c)));
        match self.geo_mode.as_str() {
            "allow" => matched,
            "deny" => !matched,
            _ => true,
        }
    }

    pub fn check(
        &self,
        client_ip: Option<IpAddr>,
        geo_country: Option<&str>,
        auth_header: Option<&str>,
        portal_tok: Option<(i64, i64)>,
        users: &HashMap<i64, Arc<crate::users::LoadedUser>>,
    ) -> AccessDecision {
        if !self.check_geo(geo_country, client_ip) {
            return AccessDecision::DenyIp;
        }
        let has_ip = !self.ip_rules.is_empty();
        let has_portal = !self.portal_users.is_empty();
        let has_basic = !self.basic_users.is_empty();
        if !has_ip && !has_portal && !has_basic {
            return AccessDecision::Allow(None);
        }

        let ip_ok = self.check_ip(client_ip);

        let portal_user = if has_portal {
            portal_tok
                .and_then(|(uid, ver)| users.get(&uid).filter(|u| u.token_version == ver))
                .filter(|u| self.can_user_access(u))
                .map(|u| u.username.clone())
        } else {
            None
        };
        let portal_ok = if has_portal { portal_user.is_some() } else { true };

        let basic_ok = if has_basic {
            self.verify_basic(auth_header)
        } else {
            true
        };

        if self.satisfy_any {
            if (has_ip && ip_ok) || (has_portal && portal_ok) || (has_basic && basic_ok) {
                AccessDecision::Allow(portal_user)
            } else if has_portal {
                AccessDecision::NeedPortalLogin
            } else if has_basic {
                AccessDecision::NeedBasicAuth
            } else {
                AccessDecision::DenyIp
            }
        } else {
            if !ip_ok {
                return AccessDecision::DenyIp;
            }
            if !portal_ok {
                return AccessDecision::NeedPortalLogin;
            }
            if !basic_ok {
                return AccessDecision::NeedBasicAuth;
            }
            AccessDecision::Allow(portal_user)
        }
    }

    fn verify_basic(&self, header: Option<&str>) -> bool {
        let Some(h) = header else { return false };
        let Some(b64) = h.strip_prefix("Basic ").or_else(|| h.strip_prefix("basic ")) else {
            return false;
        };
        let Ok(bytes) = B64.decode(b64.trim()) else { return false };
        let Ok(s) = std::str::from_utf8(&bytes) else { return false };
        let Some((user, pass)) = s.split_once(':') else { return false };
        let Some(expected) = self.basic_users.get(user) else { return false };
        if expected.starts_with("$argon2") {
            crate::auth::verify_password(pass, expected)
        } else {
            // Backward compatibility for legacy SHA-256 hashes (constant-time compare).
            let actual = hex::encode(Sha256::digest(pass.as_bytes()));
            actual.len() == expected.len() && bool::from(actual.as_bytes().ct_eq(expected.as_bytes()))
        }
    }
}

fn hash_pw(pw: &str) -> String {
    crate::auth::hash_password(pw)
}

pub fn parse_cidr(s: &str) -> Result<IpNet, String> {
    let s = s.trim();
    if let Ok(net) = IpNet::from_str(s) {
        return Ok(net);
    }
    if let Ok(ip) = IpAddr::from_str(s) {
        return Ok(IpNet::from(ip));
    }
    Err(format!("invalid IP or CIDR: {s}"))
}

pub async fn load_all(pool: &SqlitePool) -> Result<HashMap<i64, Arc<LoadedAccessList>>, sqlx::Error> {
    let rows = sqlx::query(
        "SELECT id, name, satisfy_any, pass_auth, ip_rules, basic_users, portal_users, portal_session_hours, portal_title, portal_bar, geo_mode, geo_countries FROM access_lists",
    )
    .fetch_all(pool)
    .await?;
    let mut map = HashMap::new();
    for r in rows {
        let id: i64 = r.get("id");
        let raw_ips: Vec<IpRule> = serde_json::from_str(r.get::<&str, _>("ip_rules")).unwrap_or_default();
        let raw_users: Vec<BasicUser> = serde_json::from_str(r.get::<&str, _>("basic_users")).unwrap_or_default();
        let portal_users: Vec<i64> = serde_json::from_str(r.get::<&str, _>("portal_users")).unwrap_or_default();
        let geo_countries: Vec<String> = serde_json::from_str(r.get::<&str, _>("geo_countries")).unwrap_or_default();
        let mut ip_rules = Vec::new();
        for rule in raw_ips {
            if let Ok(net) = parse_cidr(&rule.cidr) {
                ip_rules.push((rule.action == "allow", net));
            }
        }
        let mut basic_users = HashMap::new();
        for u in raw_users {
            if !u.username.is_empty() && !u.password_hash.is_empty() {
                basic_users.insert(u.username, u.password_hash);
            }
        }
        let hours = r.get::<i64, _>("portal_session_hours").clamp(1, 720) as u64;
        map.insert(
            id,
            Arc::new(LoadedAccessList {
                name: r.get("name"),
                satisfy_any: r.get("satisfy_any"),
                pass_auth: r.get("pass_auth"),
                ip_rules,
                basic_users,
                portal_users,
                portal_session_hours: hours,
                portal_title: r.get("portal_title"),
                portal_bar: r.get("portal_bar"),
                geo_mode: r.get("geo_mode"),
                geo_countries,
            }),
        );
    }
    Ok(map)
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

#[derive(Deserialize)]
struct AccessInput {
    name: String,
    #[serde(default)]
    satisfy_any: bool,
    #[serde(default)]
    pass_auth: bool,
    #[serde(default)]
    ip_rules: Vec<IpRule>,
    #[serde(default)]
    basic_users: Vec<BasicUser>,
    #[serde(default)]
    portal_users: Vec<i64>,
    #[serde(default = "default_portal_hours")]
    portal_session_hours: i64,
    #[serde(default)]
    portal_title: String,
    #[serde(default)]
    portal_bar: bool,
    #[serde(default = "def_geo_mode")]
    geo_mode: String,
    #[serde(default)]
    geo_countries: Vec<String>,
}

fn def_geo_mode() -> String {
    "none".into()
}

fn default_portal_hours() -> i64 {
    12
}

#[derive(Serialize)]
struct BasicUserOut {
    username: String,
}

#[derive(Serialize)]
struct AccessOut {
    id: i64,
    name: String,
    satisfy_any: bool,
    pass_auth: bool,
    ip_rules: Vec<IpRule>,
    basic_users: Vec<BasicUserOut>,
    portal_users: Vec<i64>,
    portal_session_hours: i64,
    portal_title: String,
    portal_bar: bool,
    geo_mode: String,
    geo_countries: Vec<String>,
    note: String,
    in_use: i64,
    created_at: String,
    updated_at: String,
}

struct PreparedAccess {
    name: String,
    satisfy_any: bool,
    pass_auth: bool,
    ip_rules: Vec<IpRule>,
    basic_users: Vec<BasicUser>,
    portal_users: Vec<i64>,
    portal_session_hours: i64,
    portal_title: String,
    portal_bar: bool,
    geo_mode: String,
    geo_countries: Vec<String>,
}

fn validate_and_prepare(
    mut input: AccessInput,
    existing_users: Option<&HashMap<String, String>>,
) -> Result<PreparedAccess, ApiError> {
    let name = input.name.trim().to_string();
    if name.is_empty() {
        return Err(ApiError::bad("name is required"));
    }
    for r in &mut input.ip_rules {
        r.action = r.action.trim().to_ascii_lowercase();
        if r.action != "allow" && r.action != "deny" {
            return Err(ApiError::bad("ip_rule action must be allow or deny"));
        }
        let net = parse_cidr(&r.cidr).map_err(ApiError::bad)?;
        r.cidr = net.to_string();
    }
    let mut users = Vec::new();
    for u in input.basic_users {
        let uname = u.username.trim().to_string();
        if uname.is_empty() || uname.contains(':') {
            return Err(ApiError::bad("invalid basic auth username"));
        }
        let hash = if !u.password.is_empty() {
            hash_pw(&u.password)
        } else if let Some(prev) = existing_users.and_then(|m| m.get(&uname)) {
            prev.clone()
        } else {
            return Err(ApiError::bad(format!("password required for user {uname}")));
        };
        users.push(BasicUser {
            username: uname,
            password: String::new(),
            password_hash: hash,
        });
    }
    let mut portal_users: Vec<i64> = if input.portal_users.iter().any(|&id| id <= 0) {
        vec![0]
    } else {
        input.portal_users.into_iter().filter(|&id| id > 0).collect()
    };
    portal_users.sort_unstable();
    portal_users.dedup();
    let portal_bar = input.portal_bar && !portal_users.is_empty();
    let portal_session_hours = input.portal_session_hours.clamp(1, 720);
    let portal_title = input.portal_title.trim().chars().take(120).collect();
    let geo_mode = match input.geo_mode.trim().to_ascii_lowercase().as_str() {
        "allow" => "allow".to_string(),
        "deny" => "deny".to_string(),
        "" | "none" => "none".to_string(),
        _ => return Err(ApiError::bad("geo_mode must be none, allow, or deny")),
    };
    let mut geo_countries: Vec<String> = Vec::new();
    for raw in input.geo_countries {
        let c = raw.trim().to_ascii_uppercase();
        if c.is_empty() {
            continue;
        }
        if c.len() != 2 || !c.chars().all(|ch| ch.is_ascii_alphabetic()) {
            return Err(ApiError::bad(format!("invalid ISO country code: {c}")));
        }
        if !geo_countries.contains(&c) {
            geo_countries.push(c);
        }
    }

    Ok(PreparedAccess {
        name,
        satisfy_any: input.satisfy_any,
        pass_auth: input.pass_auth,
        ip_rules: input.ip_rules,
        basic_users: users,
        portal_users,
        portal_session_hours,
        portal_title,
        portal_bar,
        geo_mode,
        geo_countries,
    })
}

fn row_to_out(r: &sqlx::sqlite::SqliteRow) -> AccessOut {
    let users: Vec<BasicUser> = serde_json::from_str(r.get::<&str, _>("basic_users")).unwrap_or_default();
    AccessOut {
        id: r.get("id"),
        name: r.get("name"),
        satisfy_any: r.get("satisfy_any"),
        pass_auth: r.get("pass_auth"),
        ip_rules: serde_json::from_str(r.get::<&str, _>("ip_rules")).unwrap_or_default(),
        basic_users: users.into_iter().map(|u| BasicUserOut { username: u.username }).collect(),
        portal_users: serde_json::from_str(r.get::<&str, _>("portal_users")).unwrap_or_default(),
        portal_session_hours: r.get("portal_session_hours"),
        portal_title: r.get("portal_title"),
        portal_bar: r.try_get("portal_bar").unwrap_or(false),
        geo_mode: r.try_get("geo_mode").unwrap_or_else(|_| "none".into()),
        geo_countries: r.try_get::<String, _>("geo_countries").ok().and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default(),
        note: r.try_get("note").unwrap_or_default(),
        in_use: r.try_get("in_use").unwrap_or(0),
        created_at: r.get("created_at"),
        updated_at: r.get("updated_at"),
    }
}

async fn list(State(st): State<AppState>, _u: AuthUser) -> Result<Json<Vec<AccessOut>>, ApiError> {
    let rows = sqlx::query(
        "SELECT a.*,
                ((SELECT COUNT(*) FROM proxy_hosts h WHERE h.access_list_id = a.id) +
                 (SELECT COUNT(*) FROM proxy_hosts h, json_each(h.locations) j WHERE json_extract(j.value, '$.access_list_id') = a.id) +
                 (SELECT COUNT(*) FROM streams s WHERE s.access_list_id = a.id) +
                 (SELECT COUNT(*) FROM tunnel_forwards tf WHERE tf.access_list_id = a.id)) AS in_use
         FROM access_lists a ORDER BY a.id",
    )
    .fetch_all(&st.db)
    .await?;
    Ok(Json(rows.iter().map(row_to_out).collect()))
}

async fn get_one(State(st): State<AppState>, _u: AuthUser, Path(id): Path<i64>) -> Result<Json<AccessOut>, ApiError> {
    let r = sqlx::query(
        "SELECT a.*,
                ((SELECT COUNT(*) FROM proxy_hosts h WHERE h.access_list_id = a.id) +
                 (SELECT COUNT(*) FROM proxy_hosts h, json_each(h.locations) j WHERE json_extract(j.value, '$.access_list_id') = a.id) +
                 (SELECT COUNT(*) FROM streams s WHERE s.access_list_id = a.id) +
                 (SELECT COUNT(*) FROM tunnel_forwards tf WHERE tf.access_list_id = a.id)) AS in_use
         FROM access_lists a WHERE a.id = ?",
    )
    .bind(id)
    .fetch_optional(&st.db)
    .await?
    .ok_or_else(|| ApiError(StatusCode::NOT_FOUND, "not found".into()))?;
    Ok(Json(row_to_out(&r)))
}

async fn create(State(st): State<AppState>, u: AuthUser, Json(i): Json<AccessInput>) -> Result<Json<AccessOut>, ApiError> {
    let p = validate_and_prepare(i, None)?;
    let id = sqlx::query(
        "INSERT INTO access_lists (name, satisfy_any, pass_auth, ip_rules, basic_users, portal_users, portal_session_hours, portal_title, portal_bar, geo_mode, geo_countries)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(&p.name)
    .bind(p.satisfy_any)
    .bind(p.pass_auth)
    .bind(serde_json::to_string(&p.ip_rules).unwrap())
    .bind(serde_json::to_string(&p.basic_users).unwrap())
    .bind(serde_json::to_string(&p.portal_users).unwrap())
    .bind(p.portal_session_hours)
    .bind(&p.portal_title)
    .bind(p.portal_bar)
    .bind(&p.geo_mode)
    .bind(serde_json::to_string(&p.geo_countries).unwrap())
    .execute(&st.db)
    .await?
    .last_insert_rowid();
    crate::routes::reload(&st).await?;
    crate::db::audit(&st.db, &u.username, "access_create", &p.name).await;
    get_one(State(st), u, Path(id)).await
}

async fn update(
    State(st): State<AppState>,
    u: AuthUser,
    Path(id): Path<i64>,
    Json(i): Json<AccessInput>,
) -> Result<Json<AccessOut>, ApiError> {
    let row = sqlx::query("SELECT basic_users FROM access_lists WHERE id = ?")
        .bind(id)
        .fetch_optional(&st.db)
        .await?
        .ok_or_else(|| ApiError(StatusCode::NOT_FOUND, "not found".into()))?;
    let prev_list: Vec<BasicUser> = serde_json::from_str(row.get::<&str, _>("basic_users")).unwrap_or_default();
    let prev_map: HashMap<String, String> = prev_list.into_iter().map(|u| (u.username, u.password_hash)).collect();

    let p = validate_and_prepare(i, Some(&prev_map))?;
    sqlx::query(
        "UPDATE access_lists SET name=?, satisfy_any=?, pass_auth=?, ip_rules=?, basic_users=?, portal_users=?, portal_session_hours=?, portal_title=?, portal_bar=?, geo_mode=?, geo_countries=?, updated_at=CURRENT_TIMESTAMP WHERE id=?",
    )
    .bind(&p.name)
    .bind(p.satisfy_any)
    .bind(p.pass_auth)
    .bind(serde_json::to_string(&p.ip_rules).unwrap())
    .bind(serde_json::to_string(&p.basic_users).unwrap())
    .bind(serde_json::to_string(&p.portal_users).unwrap())
    .bind(p.portal_session_hours)
    .bind(&p.portal_title)
    .bind(p.portal_bar)
    .bind(&p.geo_mode)
    .bind(serde_json::to_string(&p.geo_countries).unwrap())
    .bind(id)
    .execute(&st.db)
    .await?;
    crate::routes::reload(&st).await?;
    crate::streams::reload(&st).await?;
    crate::tunnel::reload(&st).await?;
    crate::db::audit(&st.db, &u.username, "access_update", &p.name).await;
    get_one(State(st), u, Path(id)).await
}

async fn delete(State(st): State<AppState>, u: AuthUser, Path(id): Path<i64>) -> Result<Json<serde_json::Value>, ApiError> {
    let used: i64 = sqlx::query_scalar(
        "SELECT (SELECT COUNT(*) FROM proxy_hosts WHERE access_list_id = ?) +
                (SELECT COUNT(*) FROM proxy_hosts h, json_each(h.locations) j WHERE json_extract(j.value, '$.access_list_id') = ?) +
                (SELECT COUNT(*) FROM streams WHERE access_list_id = ?) +
                (SELECT COUNT(*) FROM tunnel_forwards WHERE access_list_id = ?)",
    )
    .bind(id)
    .bind(id)
    .bind(id)
    .bind(id)
    .fetch_one(&st.db)
    .await?;
    if used > 0 {
        return Err(ApiError(StatusCode::CONFLICT, "access list is in use by a proxy host, stream, or tunnel".into()));
    }
    let n = sqlx::query("DELETE FROM access_lists WHERE id = ?").bind(id).execute(&st.db).await?.rows_affected();
    if n == 0 {
        return Err(ApiError(StatusCode::NOT_FOUND, "not found".into()));
    }
    crate::routes::reload(&st).await?;
    crate::db::audit(&st.db, &u.username, "access_delete", &id.to_string()).await;
    Ok(Json(json!({ "ok": true })))
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/", get(list).post(create))
        .route("/{id}", get(get_one).put(update).delete(delete))
}

