//! Automatic 404-frequency IP banning and manual/persistent ban list management.
//!
//! * Tracks 404 responses per client IP in a sliding time window.
//! * Exempts loopback/private IPs (configurable), explicit whitelist CIDRs, benign
//!   probe paths (`/favicon.ico`, `/robots.txt`, `/sitemap.xml`, `/.well-known/`),
//!   and verified search-engine crawlers (FCrDNS: reverse PTR + forward DNS).
//! * Persists active bans and settings in SQLite so bans survive restarts.

use crate::{auth::AuthUser, AppState};
use axum::{
    extract::{Path, State},
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::{delete, get, put},
    Json, Router,
};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sqlx::{Row, SqlitePool};
use std::{
    collections::{HashMap, VecDeque},
    net::IpAddr,
    sync::{Arc, Mutex, RwLock},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

const SETTINGS_KEY: &str = "ip_ban_config";
const BOT_CACHE_TTL_SECS: i64 = 24 * 3600;

fn now_secs() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs() as i64
}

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
        tracing::error!("ip_ban db error: {e}");
        Self(StatusCode::INTERNAL_SERVER_ERROR, "database error".into())
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BanConfig {
    #[serde(default = "yes")]
    pub enabled: bool,
    /// Sliding window in seconds (10..=3600).
    #[serde(default = "def_window")]
    pub window_secs: u64,
    /// Number of 404 responses within `window_secs` before banning (3..=1000).
    #[serde(default = "def_threshold")]
    pub threshold: u32,
    /// Ban duration in minutes; 0 = permanent.
    #[serde(default = "def_ban_mins")]
    pub ban_mins: u64,
    /// Exempt loopback & RFC1918/ULA private IPs from auto-banning.
    #[serde(default = "yes")]
    pub exempt_private: bool,
    /// Exempt verified search engine crawlers (Googlebot, Bingbot, Baiduspider, etc.).
    #[serde(default = "yes")]
    pub exempt_bots: bool,
    /// Whitelisted IPs / CIDRs that are never banned or blocked.
    #[serde(default)]
    pub whitelist: Vec<String>,
}

fn yes() -> bool {
    true
}
fn def_window() -> u64 {
    60
}
fn def_threshold() -> u32 {
    20
}
fn def_ban_mins() -> u64 {
    30
}

impl Default for BanConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            window_secs: def_window(),
            threshold: def_threshold(),
            ban_mins: def_ban_mins(),
            exempt_private: true,
            exempt_bots: true,
            whitelist: Vec::new(),
        }
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct BanEntry {
    pub id: i64,
    pub ip: String,
    pub reason: String,
    pub hit_count: u32,
    pub last_path: String,
    pub banned_at: i64,
    /// 0 = permanent.
    pub expires_at: i64,
}

#[derive(Clone)]
struct CachedBan {
    expires_at: i64, // 0 = permanent
}

struct HitTracker {
    times: VecDeque<i64>,
    last_path: String,
}

struct BotCacheEntry {
    verified: bool,
    checked_at: i64,
}

pub struct BanManager {
    db: SqlitePool,
    cfg: RwLock<(BanConfig, Vec<IpNet>)>,
    bans: RwLock<HashMap<IpAddr, CachedBan>>,
    hits: Mutex<HashMap<IpAddr, HitTracker>>,
    bot_cache: Mutex<HashMap<IpAddr, BotCacheEntry>>,
}

impl BanManager {
    pub fn new(db: SqlitePool) -> Self {
        Self {
            db,
            cfg: RwLock::new((BanConfig::default(), Vec::new())),
            bans: RwLock::new(HashMap::new()),
            hits: Mutex::new(HashMap::new()),
            bot_cache: Mutex::new(HashMap::new()),
        }
    }

    pub async fn load(&self) -> Result<(), sqlx::Error> {
        let cfg_str: Option<String> = sqlx::query_scalar("SELECT value FROM settings WHERE key = ?")
            .bind(SETTINGS_KEY)
            .fetch_optional(&self.db)
            .await?;
        let cfg = cfg_str
            .and_then(|s| serde_json::from_str::<BanConfig>(&s).ok())
            .unwrap_or_default();
        let nets = parse_whitelist(&cfg.whitelist);
        *self.cfg.write().unwrap() = (cfg, nets);

        let now = now_secs();
        let _ = sqlx::query("DELETE FROM ip_bans WHERE expires_at > 0 AND expires_at <= ?")
            .bind(now)
            .execute(&self.db)
            .await;

        let rows = sqlx::query("SELECT ip, expires_at FROM ip_bans WHERE expires_at = 0 OR expires_at > ?")
            .bind(now)
            .fetch_all(&self.db)
            .await?;
        let mut map = HashMap::new();
        for r in rows {
            if let Ok(ip) = r.get::<String, _>("ip").parse::<IpAddr>() {
                map.insert(ip, CachedBan { expires_at: r.get("expires_at") });
            }
        }
        *self.bans.write().unwrap() = map;
        Ok(())
    }

    pub fn config(&self) -> BanConfig {
        self.cfg.read().unwrap().0.clone()
    }

    /// Fast hot-path check in `request_filter`.
    pub fn is_banned(&self, ip: IpAddr) -> bool {
        let (_, nets) = &*self.cfg.read().unwrap();
        if nets.iter().any(|n| n.contains(&ip)) {
            return false;
        }
        let now = now_secs();
        let bans = self.bans.read().unwrap();
        match bans.get(&ip) {
            Some(b) => b.expires_at == 0 || b.expires_at > now,
            None => false,
        }
    }

    /// Record a 404 response from `ip` for `path`. Triggers an automatic ban
    /// if the configured threshold is reached (unless exempt).
    pub async fn record_404(&self, ip: IpAddr, path: &str, user_agent: &str) {
        if is_benign_probe(path) {
            return;
        }
        let (cfg, nets) = {
            let g = self.cfg.read().unwrap();
            (g.0.clone(), g.1.clone())
        };
        if !cfg.enabled {
            return;
        }
        if cfg.exempt_private && is_private_or_loopback(ip) {
            return;
        }
        if nets.iter().any(|n| n.contains(&ip)) {
            return;
        }
        if self.is_banned(ip) {
            return;
        }

        let now = now_secs();
        let cutoff = now - cfg.window_secs as i64;
        let hit_count = {
            let mut hits = self.hits.lock().unwrap();
            if hits.len() > 20_000 {
                hits.retain(|_, v| v.times.back().is_some_and(|&t| t > cutoff));
            }
            let entry = hits.entry(ip).or_insert_with(|| HitTracker {
                times: VecDeque::new(),
                last_path: String::new(),
            });
            while entry.times.front().is_some_and(|&t| t <= cutoff) {
                entry.times.pop_front();
            }
            entry.times.push_back(now);
            entry.last_path = path.chars().take(256).collect();
            entry.times.len() as u32
        };

        if hit_count < cfg.threshold {
            return;
        }

        // Verify search engine crawlers via FCrDNS before banning so legitimate
        // bots (Googlebot, Bingbot, Baiduspider, etc.) are never blocked.
        if cfg.exempt_bots && looks_like_search_bot(user_agent) {
            if self.is_verified_bot(ip).await {
                return;
            }
        }

        // Reset counter so a subsequent unban starts clean.
        self.hits.lock().unwrap().remove(&ip);

        let expires_at = if cfg.ban_mins == 0 {
            0
        } else {
            now + (cfg.ban_mins as i64) * 60
        };
        let reason = format!("auto: {}x 404 in {}s", hit_count, cfg.window_secs);
        self.bans.write().unwrap().insert(ip, CachedBan { expires_at });

        let ip_s = ip.to_string();
        let last_path: String = path.chars().take(256).collect();
        let _ = sqlx::query(
            "INSERT INTO ip_bans (ip, reason, hit_count, last_path, banned_at, expires_at)
             VALUES (?, ?, ?, ?, ?, ?)
             ON CONFLICT(ip) DO UPDATE SET
               reason = excluded.reason,
               hit_count = excluded.hit_count,
               last_path = excluded.last_path,
               banned_at = excluded.banned_at,
               expires_at = excluded.expires_at",
        )
        .bind(&ip_s)
        .bind(&reason)
        .bind(hit_count as i64)
        .bind(&last_path)
        .bind(now)
        .bind(expires_at)
        .execute(&self.db)
        .await;

        crate::db::audit(&self.db, "system", "ip_ban_auto", &format!("{ip_s} ({reason})")).await;
        tracing::warn!("auto-banned {ip_s}: {reason}, last_path={last_path}");
    }

    async fn is_verified_bot(&self, ip: IpAddr) -> bool {
        let now = now_secs();
        {
            let cache = self.bot_cache.lock().unwrap();
            if let Some(e) = cache.get(&ip) {
                if now - e.checked_at < BOT_CACHE_TTL_SECS {
                    return e.verified;
                }
            }
        }
        let verified = verify_fcrdns(ip).await;
        let mut cache = self.bot_cache.lock().unwrap();
        if cache.len() > 5000 {
            cache.retain(|_, v| now - v.checked_at < BOT_CACHE_TTL_SECS);
        }
        cache.insert(ip, BotCacheEntry { verified, checked_at: now });
        verified
    }
}

pub fn is_private_or_loopback(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback() || v4.is_private() || v4.is_link_local(),
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_unique_local()
                || v6.is_unicast_link_local()
                || v6.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback() || v4.is_private())
        }
    }
}

pub fn is_benign_probe(path: &str) -> bool {
    let p = path.to_ascii_lowercase();
    matches!(
        p.as_str(),
        "/favicon.ico" | "/robots.txt" | "/sitemap.xml" | "/sitemap_index.xml" | "/ads.txt" | "/security.txt"
    ) || p.starts_with("/apple-touch-icon")
        || p.starts_with("/.well-known/")
}

pub fn looks_like_search_bot(ua: &str) -> bool {
    let u = ua.to_ascii_lowercase();
    [
        "googlebot",
        "google-inspectiontool",
        "apis-google",
        "mediapartners-google",
        "adsbot-google",
        "bingbot",
        "bingpreview",
        "msnbot",
        "baiduspider",
        "yandexbot",
        "yandeximages",
        "duckduckbot",
        "applebot",
        "slurp",
        "sogou",
        "360spider",
        "bytespider",
        "petalbot",
    ]
    .iter()
    .any(|k| u.contains(k))
}

const BOT_DOMAINS: &[&str] = &[
    ".googlebot.com",
    ".google.com",
    ".search.msn.com",
    ".baidu.com",
    ".baidu.jp",
    ".yandex.com",
    ".yandex.ru",
    ".yandex.net",
    ".applebot.apple.com",
    ".crawl.yahoo.net",
    ".sogou.com",
    ".petalsearch.com",
    ".bytedance.com",
    ".byteoversea.com",
];

fn matches_bot_domain(host: &str) -> bool {
    let h = host.trim_end_matches('.').to_ascii_lowercase();
    BOT_DOMAINS.iter().any(|suf| h.ends_with(suf))
}

/// Forward-Confirmed Reverse DNS (FCrDNS) check for search engine bots.
async fn verify_fcrdns(ip: IpAddr) -> bool {
    let ip_s = ip.to_string();
    let out = tokio::time::timeout(
        Duration::from_secs(2),
        tokio::process::Command::new("getent")
            .args(["hosts", &ip_s])
            .stdin(std::process::Stdio::null())
            .kill_on_drop(true)
            .output(),
    )
    .await;
    let Ok(Ok(o)) = out else { return false };
    if !o.status.success() {
        return false;
    }
    let stdout = String::from_utf8_lossy(&o.stdout);
    let hostnames: Vec<&str> = stdout
        .lines()
        .flat_map(|l| l.split_whitespace().skip(1))
        .filter(|h| matches_bot_domain(h))
        .collect();
    for host in hostnames {
        let host_clean = host.trim_end_matches('.');
        if let Ok(Ok(addrs)) = tokio::time::timeout(Duration::from_secs(2), tokio::net::lookup_host((host_clean, 0))).await {
            if addrs.into_iter().any(|sa| sa.ip() == ip) {
                return true;
            }
        }
    }
    false
}

fn parse_whitelist(list: &[String]) -> Vec<IpNet> {
    list.iter()
        .filter_map(|s| crate::access::parse_cidr(s.trim()).ok())
        .collect()
}

/// Periodically removes expired bans from memory and SQLite.
pub async fn cleanup_loop(bans: Arc<BanManager>) {
    let mut tick = tokio::time::interval(Duration::from_secs(60));
    loop {
        tick.tick().await;
        let now = now_secs();
        bans.bans.write().unwrap().retain(|_, b| b.expires_at == 0 || b.expires_at > now);
        let _ = sqlx::query("DELETE FROM ip_bans WHERE expires_at > 0 AND expires_at <= ?")
            .bind(now)
            .execute(&bans.db)
            .await;
    }
}

// ---------------- Admin API ----------------

async fn list_bans(State(st): State<AppState>, _u: AuthUser) -> Result<Json<serde_json::Value>, ApiError> {
    let now = now_secs();
    let _ = sqlx::query("DELETE FROM ip_bans WHERE expires_at > 0 AND expires_at <= ?")
        .bind(now)
        .execute(&st.db)
        .await;
    let rows = sqlx::query(
        "SELECT id, ip, reason, hit_count, last_path, banned_at, expires_at
         FROM ip_bans WHERE expires_at = 0 OR expires_at > ? ORDER BY banned_at DESC",
    )
    .bind(now)
    .fetch_all(&st.db)
    .await?;

    let bans: Vec<BanEntry> = rows
        .iter()
        .map(|r| BanEntry {
            id: r.get("id"),
            ip: r.get("ip"),
            reason: r.get("reason"),
            hit_count: r.get::<i64, _>("hit_count") as u32,
            last_path: r.get("last_path"),
            banned_at: r.get("banned_at"),
            expires_at: r.get("expires_at"),
        })
        .collect();

    Ok(Json(json!({
        "config": st.bans.config(),
        "bans": bans,
    })))
}

async fn update_config(
    State(st): State<AppState>,
    u: AuthUser,
    Json(mut cfg): Json<BanConfig>,
) -> Result<Json<serde_json::Value>, ApiError> {
    if !(10..=3600).contains(&cfg.window_secs) {
        return Err(ApiError::bad("window_secs must be between 10 and 3600"));
    }
    if !(3..=1000).contains(&cfg.threshold) {
        return Err(ApiError::bad("threshold must be between 3 and 1000"));
    }
    if cfg.ban_mins > 43_200 {
        return Err(ApiError::bad("ban_mins must be between 0 and 43200"));
    }
    let mut cleaned = Vec::new();
    for raw in &cfg.whitelist {
        let t = raw.trim();
        if t.is_empty() {
            continue;
        }
        crate::access::parse_cidr(t).map_err(|_| ApiError::bad(format!("invalid whitelist IP/CIDR: {t}")))?;
        cleaned.push(t.to_string());
    }
    cfg.whitelist = cleaned;

    let json_val = serde_json::to_string(&cfg).unwrap();
    sqlx::query(
        "INSERT INTO settings (key, value) VALUES (?, ?)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value",
    )
    .bind(SETTINGS_KEY)
    .bind(&json_val)
    .execute(&st.db)
    .await?;

    st.bans.load().await?;
    crate::db::audit(&st.db, &u.username, "ip_ban_config", &json_val).await;
    Ok(Json(json!({ "ok": true, "config": st.bans.config() })))
}

#[derive(Deserialize)]
struct ManualBanReq {
    ip: String,
    #[serde(default)]
    reason: String,
    /// Duration in minutes; 0 = permanent.
    #[serde(default)]
    ban_mins: u64,
}

async fn manual_ban(
    State(st): State<AppState>,
    u: AuthUser,
    Json(r): Json<ManualBanReq>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let ip: IpAddr = r.ip.trim().parse().map_err(|_| ApiError::bad("invalid IP address"))?;
    if r.ban_mins > 43_200 {
        return Err(ApiError::bad("ban_mins must be between 0 and 43200"));
    }
    let now = now_secs();
    let expires_at = if r.ban_mins == 0 {
        0
    } else {
        now + (r.ban_mins as i64) * 60
    };
    let reason = {
        let t = r.reason.trim();
        if t.is_empty() {
            format!("manual by {}", u.username)
        } else {
            t.chars().take(200).collect()
        }
    };
    let ip_s = ip.to_string();
    sqlx::query(
        "INSERT INTO ip_bans (ip, reason, hit_count, last_path, banned_at, expires_at)
         VALUES (?, ?, 0, '', ?, ?)
         ON CONFLICT(ip) DO UPDATE SET
           reason = excluded.reason,
           banned_at = excluded.banned_at,
           expires_at = excluded.expires_at",
    )
    .bind(&ip_s)
    .bind(&reason)
    .bind(now)
    .bind(expires_at)
    .execute(&st.db)
    .await?;

    st.bans.bans.write().unwrap().insert(ip, CachedBan { expires_at });
    st.bans.hits.lock().unwrap().remove(&ip);
    crate::db::audit(&st.db, &u.username, "ip_ban_add", &format!("{ip_s}: {reason}")).await;
    Ok(Json(json!({ "ok": true })))
}

async fn unban(State(st): State<AppState>, u: AuthUser, Path(id): Path<i64>) -> Result<Json<serde_json::Value>, ApiError> {
    let ip_s: Option<String> = sqlx::query_scalar("SELECT ip FROM ip_bans WHERE id = ?")
        .bind(id)
        .fetch_optional(&st.db)
        .await?;
    let Some(ip_s) = ip_s else {
        return Err(ApiError(StatusCode::NOT_FOUND, "not found".into()));
    };
    sqlx::query("DELETE FROM ip_bans WHERE id = ?").bind(id).execute(&st.db).await?;
    if let Ok(ip) = ip_s.parse::<IpAddr>() {
        st.bans.bans.write().unwrap().remove(&ip);
        st.bans.hits.lock().unwrap().remove(&ip);
    }
    crate::db::audit(&st.db, &u.username, "ip_ban_remove", &ip_s).await;
    Ok(Json(json!({ "ok": true })))
}

async fn clear_bans(State(st): State<AppState>, u: AuthUser) -> Result<Json<serde_json::Value>, ApiError> {
    sqlx::query("DELETE FROM ip_bans").execute(&st.db).await?;
    st.bans.bans.write().unwrap().clear();
    st.bans.hits.lock().unwrap().clear();
    crate::db::audit(&st.db, &u.username, "ip_ban_clear", "all").await;
    Ok(Json(json!({ "ok": true })))
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/", get(list_bans).post(manual_ban).delete(clear_bans))
        .route("/config", put(update_config))
        .route("/{id}", delete(unban))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recognizes_search_bots_and_domains() {
        assert!(looks_like_search_bot("Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"));
        assert!(looks_like_search_bot("Mozilla/5.0 (compatible; bingbot/2.0; +http://www.bing.com/bingbot.htm)"));
        assert!(looks_like_search_bot("Mozilla/5.0 (compatible; Baiduspider/2.0; +http://www.baidu.com/search/spider.html)"));
        assert!(!looks_like_search_bot("curl/8.5.0"));

        assert!(matches_bot_domain("crawl-66-249-66-1.googlebot.com."));
        assert!(matches_bot_domain("msnbot-157-55-39-1.search.msn.com"));
        assert!(matches_bot_domain("baiduspider-116-179-32-1.crawl.baidu.com"));
        assert!(!matches_bot_domain("evil-googlebot.com.attacker.net"));
    }

    #[test]
    fn benign_probes_and_private_ips() {
        assert!(is_benign_probe("/favicon.ico"));
        assert!(is_benign_probe("/robots.txt"));
        assert!(is_benign_probe("/.well-known/acme-challenge/abc"));
        assert!(!is_benign_probe("/wp-login.php"));

        assert!(is_private_or_loopback("127.0.0.1".parse().unwrap()));
        assert!(is_private_or_loopback("192.168.1.50".parse().unwrap()));
        assert!(!is_private_or_loopback("8.8.8.8".parse().unwrap()));
    }
}
