//! Pingora data plane: routes requests by Host header using the shared route table.

use crate::access::AccessDecision;
use crate::logs::{clip, now_ms, submit, LogEntry};
use crate::headers::{self, Effective, ReqEnv};
use crate::routes::{RouteTable, Target};
use arc_swap::ArcSwap;
use async_trait::async_trait;
use pingora::listeners::TlsAccept;
use pingora::prelude::*;
use pingora::protocols::l4::socket::SocketAddr as PgAddr;
use pingora::tls::{
    ext,
    ssl::{NameType, SslRef as TlsRef},
};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// HTTP-01 challenge tokens: token -> key authorization.
pub type Challenges = Arc<Mutex<HashMap<String, String>>>;

const MAX_ASSET_SIZE: usize = 1024 * 1024; // 1 MB per static asset
const MAX_CACHE_ENTRIES: usize = 256;
const ASSET_TTL: Duration = Duration::from_secs(600); // 10 minutes

#[derive(Clone)]
pub struct CachedAsset {
    pub content_type: String,
    pub body: bytes::Bytes,
    pub expires_at: Instant,
}

#[derive(Default)]
pub struct AssetCache {
    entries: Mutex<HashMap<String, CachedAsset>>,
}

impl AssetCache {
    pub fn get(&self, key: &str) -> Option<CachedAsset> {
        let mut m = self.entries.lock().unwrap();
        if let Some(v) = m.get(key) {
            if v.expires_at > Instant::now() {
                return Some(v.clone());
            }
            m.remove(key);
        }
        None
    }

    pub fn insert(&self, key: String, content_type: String, body: Vec<u8>) {
        let mut m = self.entries.lock().unwrap();
        let now = Instant::now();
        if m.len() >= MAX_CACHE_ENTRIES {
            m.retain(|_, v| v.expires_at > now);
            if m.len() >= MAX_CACHE_ENTRIES {
                if let Some(oldest_k) = m.keys().next().cloned() {
                    m.remove(&oldest_k);
                }
            }
        }
        m.insert(
            key,
            CachedAsset {
                content_type,
                body: bytes::Bytes::from(body),
                expires_at: now + ASSET_TTL,
            },
        );
    }
}

pub struct GwProxy {
    pub routes: Arc<ArcSwap<RouteTable>>,
    pub challenges: Challenges,
    /// Public HTTP port, used for the `X-Forwarded-Port` header.
    pub http_port: u16,
    /// Public HTTPS port used when building redirect URLs (443 is omitted).
    pub https_port: u16,
    /// Access-log producer; `submit` never blocks the proxy.
    pub log_tx: crate::logs::LogSender,
    /// Shared JWT secret for verifying/issuing `__gw_portal_session` cookies.
    pub jwt_secret: Arc<Vec<u8>>,
    /// Shared login rate-limiter map.
    pub fails: Arc<Mutex<HashMap<String, (u32, u64)>>>,
    /// In-memory cache for static assets when `cache_assets` is enabled on a host.
    pub asset_cache: Arc<AssetCache>,
    /// Automatic 404-frequency IP ban manager.
    pub bans: Arc<crate::ip_ban::BanManager>,
    /// GeoIP database manager.
    pub geo: Arc<crate::geoip::GeoManager>,
    /// SQLite pool for persisting portal 2FA recovery code consumption.
    pub db: sqlx::SqlitePool,
}

/// Serves per-host certificates during the TLS handshake, selected by SNI.
pub struct SniResolver {
    pub routes: Arc<ArcSwap<RouteTable>>,
    pub fallback: Arc<crate::certificates::LoadedCert>,
}

#[async_trait]
impl TlsAccept for SniResolver {
    async fn certificate_callback(&self, ssl: &mut TlsRef) {
        let sni = ssl.servername(NameType::HOST_NAME).map(str::to_string);
        let table = self.routes.load();
        let cert = sni
            .as_deref()
            .and_then(|n| table.lookup(n))
            .and_then(|h| h.cert.clone())
            .unwrap_or_else(|| self.fallback.clone());
        if ext::ssl_use_certificate(ssl, &cert.leaf).is_err() || ext::ssl_use_private_key(ssl, &cert.key).is_err() {
            tracing::error!("failed to install certificate for {sni:?}");
            return;
        }
        for c in &cert.chain {
            let _ = ext::ssl_add_chain_cert(ssl, c);
        }
    }
}

pub struct Ctx {
    target: Option<Target>,
    redirect_to: Option<String>,
    start: Instant,
    strip_auth_header: bool,
    strip_portal_cookie: bool,
    portal_user: Option<String>,
    /// Portal ACL asks for the floating user/logout widget to be injected into HTML pages.
    inject_bar: bool,
    /// The current response body is being buffered for widget injection.
    bar_active: bool,
    /// Resolved advanced options of the selected upstream.
    eff: Option<Arc<Effective>>,
    /// Request body bytes seen so far (for `max_body_size`).
    body_bytes: u64,
    cache_key: Option<String>,
    cache_content_type: Option<String>,
    cache_buf: Vec<u8>,
    /// Active response-body rewriter (sub-path `rewrite` mode) and its buffer.
    rewrite: Option<(Arc<crate::subpath::SubPath>, crate::subpath::Kind)>,
    rewrite_buf: Vec<u8>,
}

fn is_static_asset_path(path: &str) -> bool {
    let p = path.to_ascii_lowercase();
    [
        ".js", ".mjs", ".css", ".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg", ".ico",
        ".woff", ".woff2", ".ttf", ".eot", ".otf", ".map",
    ]
    .iter()
    .any(|ext| p.ends_with(ext))
}

/// Detect common web exploit probes (similar to Nginx Proxy Manager's `block-exploits.conf`).
fn check_common_exploit(req: &RequestHeader) -> Option<&'static str> {
    let raw_pq = req
        .uri
        .path_and_query()
        .map(|p| p.as_str())
        .unwrap_or(req.uri.path());
    let pq = raw_pq.to_ascii_lowercase();
    let path = req.uri.path().to_ascii_lowercase();

    // 1. Directory traversal & null byte injection
    if pq.contains("../") || pq.contains("..\\") || pq.contains("%2e%2e") || pq.contains("%00") || pq.contains('\0') {
        return Some("blocked: path traversal or null byte");
    }

    // 2. Sensitive hidden/vcs/config files
    for pat in [
        "/.git/", "/.env", "/.svn/", "/.hg/", "/.htaccess", "/.htpasswd", "/.ds_store",
        "/wp-config.php.bak", "/etc/passwd", "/proc/self/environ",
    ] {
        if path.contains(pat) || path == pat.trim_end_matches('/') {
            return Some("blocked: sensitive file probe");
        }
    }

    // 3. Common SQLi / XSS / code injection patterns in query string
    if let Some(q) = req.uri.query() {
        let ql = q.to_ascii_lowercase();
        for pat in [
            "union%20select", "union+select", "union select",
            "<script", "%3cscript",
            "base64_decode(", "mosconfig_", "globals[",
        ] {
            if ql.contains(pat) {
                return Some("blocked: exploit query signature");
            }
        }
    }

    // 4. Known aggressive vulnerability scanner User-Agents
    if let Some(ua) = req.headers.get("user-agent").and_then(|v| v.to_str().ok()) {
        let ual = ua.to_ascii_lowercase();
        for scanner in ["sqlmap", "nikto", "masscan", "acunetix", "havij", "dirbuster", "nuclei"] {
            if ual.contains(scanner) {
                return Some("blocked: scanner user-agent");
            }
        }
    }

    None
}

fn request_host(session: &Session) -> Option<String> {
    let req = session.req_header();
    let raw = req
        .headers
        .get("host")
        .and_then(|v| v.to_str().ok())
        .map(str::to_string)
        .or_else(|| req.uri.authority().map(|a| a.to_string()))?;
    Some(strip_port(&raw).to_string())
}

fn strip_port(h: &str) -> &str {
    if h.starts_with('[') {
        // IPv6 literal
        return h.split(']').next().map(|s| &s[1..]).unwrap_or(h);
    }
    h.rsplit_once(':').filter(|(_, p)| p.chars().all(|c| c.is_ascii_digit())).map(|(a, _)| a).unwrap_or(h)
}

#[async_trait]
impl ProxyHttp for GwProxy {
    type CTX = Ctx;
    fn new_ctx(&self) -> Ctx {
        Ctx {
            target: None,
            redirect_to: None,
            start: Instant::now(),
            strip_auth_header: false,
            strip_portal_cookie: false,
            portal_user: None,
            inject_bar: false,
            bar_active: false,
            eff: None,
            body_bytes: 0,
            cache_key: None,
            cache_content_type: None,
            cache_buf: Vec::new(),
            rewrite: None,
            rewrite_buf: Vec::new(),
        }
    }

    async fn request_filter(&self, session: &mut Session, ctx: &mut Ctx) -> Result<bool> {
        // ACME HTTP-01 challenge responder (any host, plain HTTP).
        if let Some(token) = session.req_header().uri.path().strip_prefix("/.well-known/acme-challenge/") {
            let answer = self.challenges.lock().unwrap().get(token).cloned();
            if let Some(body) = answer {
                let mut h = ResponseHeader::build(200, None)?;
                h.insert_header("Content-Type", "text/plain")?;
                h.insert_header("Content-Length", body.len().to_string())?;
                session.write_response_header(Box::new(h), false).await?;
                session.write_response_body(Some(body.into()), true).await?;
                return Ok(true);
            }
        }

        let host = request_host(session);
        if let Some(ip) = session.client_addr().and_then(|a| match a {
            PgAddr::Inet(i) => Some(i.ip()),
            _ => None,
        }) {
            if self.bans.is_banned(ip) {
                ctx.redirect_to = Some("blocked: ip banned".into());
                let mut r = ResponseHeader::build(403, None)?;
                r.insert_header("Content-Type", "text/plain")?;
                r.insert_header("Content-Length", "9")?;
                session.write_response_header(Box::new(r), false).await?;
                session.write_response_body(Some("Forbidden".into()), true).await?;
                return Ok(true);
            }
        }
        let table = self.routes.load();
        let found = host.as_deref().and_then(|h| table.lookup(h));
        match found {
            Some(h) => {
                let is_tls = session.digest().and_then(|d| d.ssl_digest.as_ref()).is_some();

                // Redirection Host: redirect immediately to the configured target domain/URL.
                if let Some(red) = &h.redirect {
                    if h.force_ssl && !is_tls && red.forward_scheme != "http" {
                        // When force_ssl is enabled and scheme is auto/https, redirect directly to https:// target.
                    }
                    let scheme = match red.forward_scheme.as_str() {
                        "http" => "http",
                        "https" => "https",
                        _ => if is_tls || h.force_ssl { "https" } else { "http" },
                    };
                    let base = red.forward_domain.trim_end_matches('/');
                    let loc = if red.preserve_path {
                        let pq = session.req_header().uri.path_and_query().map(|p| p.as_str()).unwrap_or("/");
                        format!("{scheme}://{base}{pq}")
                    } else if red.forward_domain.contains('/') {
                        format!("{scheme}://{}", red.forward_domain)
                    } else {
                        format!("{scheme}://{base}/")
                    };
                    ctx.redirect_to = Some(format!("redirect -> {loc}"));
                    let mut r = ResponseHeader::build(red.status_code, None)?;
                    r.insert_header("Location", loc)?;
                    r.insert_header("Content-Length", "0")?;
                    session.write_response_header(Box::new(r), true).await?;
                    return Ok(true);
                }

                if h.force_ssl && !is_tls {
                    let port = if self.https_port == 443 { String::new() } else { format!(":{}", self.https_port) };
                    let pq = session.req_header().uri.path_and_query().map(|p| p.as_str()).unwrap_or("/");
                    let loc = format!("https://{}{}{}", host.as_deref().unwrap_or(""), port, pq);
                    let mut r = ResponseHeader::build(301, None)?;
                    r.insert_header("Location", loc)?;
                    r.insert_header("Content-Length", "0")?;
                    session.write_response_header(Box::new(r), true).await?;
                    return Ok(true);
                }

                let ip = session.client_addr().and_then(|a| match a {
                    PgAddr::Inet(i) => Some(i.ip()),
                    _ => None,
                });

                // Block Common Exploits (WAF rules).
                if h.block_exploits {
                    if let Some(reason) = check_common_exploit(session.req_header()) {
                        ctx.redirect_to = Some(reason.to_string());
                        let mut r = ResponseHeader::build(403, None)?;
                        r.insert_header("Content-Type", "text/plain")?;
                        r.insert_header("Content-Length", "9")?;
                        session.write_response_header(Box::new(r), false).await?;
                        session.write_response_body(Some("Forbidden".into()), true).await?;
                        return Ok(true);
                    }
                }

                // Built-in Gateway Web Portal endpoints (`/__gw_auth/login` & `/__gw_auth/logout`).
                if session.req_header().uri.path().starts_with("/__gw_auth/") {
                    if let Some(acl) = &h.access {
                        let geo_country = if acl.geo_mode != "none" {
                            ip.and_then(|addr| self.geo.lookup_country(addr))
                        } else {
                            None
                        };
                        if !acl.check_geo(geo_country.as_deref(), ip) || (!acl.satisfy_any && !acl.check_ip(ip)) {
                            let mut r = ResponseHeader::build(403, None)?;
                            r.insert_header("Content-Type", "text/plain")?;
                            r.insert_header("Content-Length", "9")?;
                            session.write_response_header(Box::new(r), false).await?;
                            session.write_response_body(Some("Forbidden".into()), true).await?;
                            return Ok(true);
                        }
                    }
                    let ip_str = ip.map(|i| i.to_string()).unwrap_or_default();
                    return crate::portal::handle_endpoint(
                        session,
                        host.as_deref().unwrap_or(""),
                        h.access.as_ref(),
                        &table,
                        &self.jwt_secret,
                        &self.fails,
                        &self.db,
                        &ip_str,
                        is_tls,
                    )
                    .await;
                }

                // Access List enforcement (IP allow/deny + Gateway Portal Login + HTTP Basic Auth).
                // A location may override the host's list (`access_inherit = false`).
                let req_path = session.req_header().uri.path().to_string();
                if let Some(acl) = h.access_for(&req_path) {
                    let auth_hdr = session
                        .req_header()
                        .headers
                        .get("authorization")
                        .and_then(|v| v.to_str().ok());
                    let basic_throttle_key = if !acl.basic_users.is_empty() && auth_hdr.is_some() {
                        ip.map(|addr| format!("basic:{addr}"))
                    } else {
                        None
                    };
                    if let Some(ref key) = basic_throttle_key {
                        if crate::auth::throttled_map(&self.fails, key) {
                            let mut r = ResponseHeader::build(429, None)?;
                            r.insert_header("Content-Type", "text/plain")?;
                            r.insert_header("Content-Length", "17")?;
                            session.write_response_header(Box::new(r), false).await?;
                            session.write_response_body(Some("Too Many Requests".into()), true).await?;
                            return Ok(true);
                        }
                    }
                    let portal_tok = if !acl.portal_users.is_empty() {
                        crate::portal::extract_portal_token(session, &self.jwt_secret)
                    } else {
                        None
                    };
                    let geo_country = if acl.geo_mode != "none" {
                        ip.and_then(|addr| self.geo.lookup_country(addr))
                    } else {
                        None
                    };
                    match acl.check(ip, geo_country.as_deref(), auth_hdr, portal_tok, &table.users) {
                        AccessDecision::Allow(puser) => {
                            if let Some(ref key) = basic_throttle_key {
                                crate::auth::clear_fails_map(&self.fails, key);
                            }
                            ctx.inject_bar = acl.portal_bar && puser.is_some();
                            ctx.portal_user = puser;
                            if !acl.portal_users.is_empty() {
                                ctx.strip_portal_cookie = true;
                            }
                            if !acl.pass_auth && !acl.basic_users.is_empty() {
                                ctx.strip_auth_header = true;
                            }
                        }
                        AccessDecision::DenyIp => {
                            let mut r = ResponseHeader::build(403, None)?;
                            r.insert_header("Content-Type", "text/plain")?;
                            r.insert_header("Content-Length", "9")?;
                            session.write_response_header(Box::new(r), false).await?;
                            session.write_response_body(Some("Forbidden".into()), true).await?;
                            return Ok(true);
                        }
                        AccessDecision::NeedPortalLogin => {
                            return crate::portal::respond_need_login(session).await;
                        }
                        AccessDecision::NeedBasicAuth => {
                            if let Some(ref key) = basic_throttle_key {
                                crate::auth::record_fail_map(&self.fails, key);
                            }
                            let mut r = ResponseHeader::build(401, None)?;
                            r.insert_header("WWW-Authenticate", "Basic realm=\"Restricted\"")?;
                            r.insert_header("Content-Type", "text/plain")?;
                            r.insert_header("Content-Length", "12")?;
                            session.write_response_header(Box::new(r), false).await?;
                            session.write_response_body(Some("Unauthorized".into()), true).await?;
                            return Ok(true);
                        }
                    }
                }

                // Select the upstream first so location-level options apply to this request.
                let target = h.target_for(session.req_header().uri.path());
                ctx.eff = Some(target.opts.clone());
                ctx.target = Some(target);

                // Hand-written static page instead of an upstream.
                if ctx.target.as_ref().is_some_and(|t| t.is_static) {
                    let page = ctx.target.as_ref().and_then(|t| t.static_page.clone());
                    let method = session.req_header().method.clone();
                    let Some(page) = page else {
                        ctx.redirect_to = Some("static page missing".into());
                        session.respond_error(503).await?;
                        return Ok(true);
                    };
                    if method != "GET" && method != "HEAD" {
                        let mut r = ResponseHeader::build(405, None)?;
                        r.insert_header("Allow", "GET, HEAD")?;
                        r.insert_header("Content-Length", "0")?;
                        session.write_response_header(Box::new(r), true).await?;
                        return Ok(true);
                    }
                    let mut r = ResponseHeader::build(200, None)?;
                    r.insert_header("Content-Type", page.content_type.clone())?;
                    r.insert_header("Cache-Control", "no-cache")?;
                    if let Some(eff) = ctx.eff.clone() {
                        headers::apply_response(&mut r, &eff);
                    }
                    r.insert_header("Content-Length", page.content.len().to_string())?;
                    ctx.redirect_to = Some(format!("static -> {}", page.name));
                    let head = method == "HEAD";
                    session.write_response_header(Box::new(r), head).await?;
                    if !head {
                        session.write_response_body(Some(page.content.clone()), true).await?;
                    }
                    return Ok(true);
                }

                // Sub-path adaptation: `/abc` -> `/abc/` so relative URLs resolve under the prefix.
                if let Some(sp) = ctx.target.as_ref().and_then(|t| t.subpath.clone()) {
                    let req = session.req_header();
                    if req.uri.path() == sp.prefix && (req.method == "GET" || req.method == "HEAD") {
                        let loc = match req.uri.query() {
                            Some(q) if !q.is_empty() => format!("{}/?{}", sp.prefix, q),
                            _ => format!("{}/", sp.prefix),
                        };
                        ctx.redirect_to = Some(format!("redirect -> {loc}"));
                        let mut r = ResponseHeader::build(301, None)?;
                        r.insert_header("Location", loc)?;
                        r.insert_header("Content-Length", "0")?;
                        session.write_response_header(Box::new(r), true).await?;
                        return Ok(true);
                    }
                }

                // Reject oversized bodies early when the client declares the length.
                if let Some(max) = ctx.eff.as_ref().and_then(|e| e.max_body_size) {
                    let declared = session
                        .req_header()
                        .headers
                        .get("content-length")
                        .and_then(|v| v.to_str().ok())
                        .and_then(|s| s.parse::<u64>().ok());
                    if declared.is_some_and(|n| n > max) {
                        let mut r = ResponseHeader::build(413, None)?;
                        r.insert_header("Content-Type", "text/plain")?;
                        r.insert_header("Content-Length", "17")?;
                        session.write_response_header(Box::new(r), false).await?;
                        session.write_response_body(Some("Payload Too Large".into()), true).await?;
                        return Ok(true);
                    }
                }

                // WebSocket policy of the selected location (`websocket` option).
                let is_ws = session
                    .req_header()
                    .headers
                    .get("upgrade")
                    .and_then(|v| v.to_str().ok())
                    .is_some_and(|u| u.eq_ignore_ascii_case("websocket"));
                let ws_mode = ctx.eff.as_ref().map(|e| e.websocket.clone()).unwrap_or_else(|| "allow".into());
                let ws_redirect = ctx.eff.as_ref().and_then(|e| e.websocket_redirect.clone());
                if ws_mode == "deny" && is_ws {
                    ctx.redirect_to = Some("blocked: websocket denied".into());
                    let mut r = ResponseHeader::build(403, None)?;
                    r.insert_header("Content-Type", "text/plain")?;
                    r.insert_header("Content-Length", "18")?;
                    session.write_response_header(Box::new(r), false).await?;
                    session.write_response_body(Some("WebSocket disabled".into()), true).await?;
                    return Ok(true);
                }
                if ws_mode == "only" && !is_ws {
                    if let Some(loc) = ws_redirect {
                        // Plain requests to a WebSocket-only location go to the configured URL (302).
                        ctx.redirect_to = Some(format!("redirect -> {loc}"));
                        let mut r = ResponseHeader::build(302, None)?;
                        r.insert_header("Location", loc)?;
                        r.insert_header("Content-Length", "0")?;
                        session.write_response_header(Box::new(r), true).await?;
                        return Ok(true);
                    }
                }

                // Static Asset Cache check (`cache_assets`). Never serve/store cached assets for authenticated requests.
                if h.cache_assets
                    && ctx.portal_user.is_none()
                    && session.req_header().headers.get("authorization").is_none()
                    && session.req_header().method == "GET"
                    && is_static_asset_path(session.req_header().uri.path())
                {
                    let pq = session
                        .req_header()
                        .uri
                        .path_and_query()
                        .map(|p| p.as_str())
                        .unwrap_or(session.req_header().uri.path());
                    let key = format!("{}:{}", host.as_deref().unwrap_or(""), pq);
                    if let Some(hit) = self.asset_cache.get(&key) {
                        ctx.redirect_to = Some("cache -> HIT".into());
                        let mut r = ResponseHeader::build(200, None)?;
                        r.insert_header("Content-Type", hit.content_type)?;
                        r.insert_header("Cache-Control", "public, max-age=86400")?;
                        r.insert_header("X-Cache-Status", "HIT")?;
                        if let Some(eff) = ctx.eff.clone() {
                            headers::apply_response(&mut r, &eff);
                        }
                        r.insert_header("Content-Length", hit.body.len().to_string())?;
                        session.write_response_header(Box::new(r), false).await?;
                        session.write_response_body(Some(hit.body), true).await?;
                        return Ok(true);
                    }
                    ctx.cache_key = Some(key);
                }

                Ok(false)
            }
            None => {
                session.respond_error(404).await?;
                Ok(true)
            }
        }
    }

    async fn logging(&self, session: &mut Session, e: Option<&Error>, ctx: &mut Ctx) {
        let req = session.req_header();
        let ua = req.headers.get("user-agent").and_then(|v| v.to_str().ok()).unwrap_or("");
        let status = session.response_written().map(|r| r.status.as_u16()).unwrap_or(0);
        let peer_ip = session.client_addr().and_then(|a| match a {
            PgAddr::Inet(i) => Some(i.ip()),
            _ => None,
        });
        if status == 404 {
            if let Some(ip) = peer_ip {
                self.bans.record_404(ip, req.uri.path(), ua).await;
            }
        }
        let entry = LogEntry {
            ts_ms: now_ms(),
            host: clip(&request_host(session).unwrap_or_default(), 253),
            client_ip: peer_ip.map(|ip| ip.to_string()).unwrap_or_default(),
            method: req.method.as_str().to_string(),
            path: clip(req.uri.path(), 512),
            scheme: if session.digest().and_then(|d| d.ssl_digest.as_ref()).is_some() { "https" } else { "http" }.into(),
            // 0 when nothing was written (e.g. the client disconnected)
            status,
            duration_ms: ctx.start.elapsed().as_millis() as i64,
            bytes_sent: session.body_bytes_sent() as i64,
            upstream: ctx
                .target
                .as_ref()
                .map(|t| match (t.is_static, &t.static_page) {
                    (true, Some(p)) => format!("static://{}", p.name),
                    (true, None) => "static://(missing)".to_string(),
                    _ => format!("{}://{}:{}", t.scheme, t.host, t.port),
                })
                .or_else(|| ctx.redirect_to.clone())
                .unwrap_or_default(),
            user_agent: clip(ua, 256),
            error: e.map(|e| clip(&e.to_string(), 512)).unwrap_or_default(),
        };
        submit(&self.log_tx, entry);
    }

    async fn upstream_peer(&self, _session: &mut Session, ctx: &mut Ctx) -> Result<Box<HttpPeer>> {
        let t = ctx.target.as_ref().ok_or_else(|| Error::explain(ErrorType::InternalError, "no target"))?;
        let tls = t.scheme == "https";
        let mut peer = HttpPeer::new((t.host.as_str(), t.port), tls, t.host.clone());
        // Default like NPM: do not verify upstream certificates (often self-signed on LAN).
        // Users can opt in per host or location with `verify_upstream_tls`.
        let eff = &t.opts;
        peer.options.verify_cert = eff.verify_upstream_tls;
        peer.options.verify_hostname = eff.verify_upstream_tls;
        peer.options.connection_timeout = eff.connect_timeout;
        peer.options.read_timeout = eff.read_timeout;
        peer.options.write_timeout = eff.write_timeout;
        Ok(Box::new(peer))
    }

    async fn upstream_request_filter(
        &self,
        session: &mut Session,
        up: &mut RequestHeader,
        ctx: &mut Ctx,
    ) -> Result<()> {
        if let Some(ref t) = ctx.target {
            if let Some((ref matched_prefix, ref target_prefix, pass_prefix)) = t.rewrite {
                let new_uri = crate::routes::rewrite_uri(
                    up.uri.path(),
                    up.uri.query(),
                    matched_prefix,
                    target_prefix,
                );
                if let Ok(parsed) = new_uri.parse() {
                    up.set_uri(parsed);
                }
                if pass_prefix {
                    up.insert_header("X-Forwarded-Prefix", matched_prefix.as_str())?;
                }
            }
        }
        if ctx.inject_bar && wants_document(session.req_header()) {
            // Ask for an uncompressed page so the widget tag can be injected.
            up.remove_header("accept-encoding");
        }
        if ctx.target.as_ref().and_then(|t| t.subpath.as_ref()).is_some_and(|sp| sp.rewrite) {
            // Ask for an uncompressed body so it can be rewritten.
            up.remove_header("accept-encoding");
        }
        // HTTP/2 clients may split cookies into several `cookie` fields; HTTP/1.1 upstreams
        // expect a single header. Merge them with "; " (as nginx does), otherwise backends
        // such as PHP/Apache only see part of the cookies and treat the session as invalid.
        let cookies: Vec<String> = up
            .headers
            .get_all("cookie")
            .iter()
            .filter_map(|v| v.to_str().ok().map(str::to_string))
            .collect();
        if cookies.len() > 1 {
            up.remove_header("cookie");
            up.insert_header("Cookie", cookies.join("; "))?;
        }
        if ctx.strip_auth_header {
            up.remove_header("authorization");
        }
        if ctx.strip_portal_cookie {
            crate::portal::strip_portal_cookie(up);
        }
        // Always strip client-supplied X-Forwarded-User to prevent identity spoofing.
        up.remove_header("x-forwarded-user");
        if let Some(ref u) = ctx.portal_user {
            up.insert_header("X-Forwarded-User", u.as_str())?;
        }
        let client_ip = session.client_addr().and_then(|a| match a {
            PgAddr::Inet(i) => Some(i.ip()),
            _ => None,
        });
        let is_tls = session.digest().and_then(|d| d.ssl_digest.as_ref()).is_some();
        let original_host = request_host(session).unwrap_or_default();
        if let Some(eff) = ctx.eff.clone() {
            let env = ReqEnv {
                client_ip,
                is_tls,
                original_host: &original_host,
                http_port: self.http_port,
                https_port: self.https_port,
            };
            headers::apply_request(up, &eff, &env)?;
        }
        Ok(())
    }

    async fn response_filter(
        &self,
        session: &mut Session,
        upstream_response: &mut ResponseHeader,
        ctx: &mut Ctx,
    ) -> Result<()> {
        if let Some(sp) = ctx.target.as_ref().and_then(|t| t.subpath.clone()) {
            let req_host = session
                .req_header()
                .headers
                .get("host")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_string();
            let is_tls = session.digest().and_then(|d| d.ssl_digest.as_ref()).is_some();
            if let Some(v) = upstream_response.headers.get("location").and_then(|v| v.to_str().ok()).map(str::to_string) {
                if let Some(n) = sp.rewrite_location(&v, &req_host, is_tls) {
                    let _ = upstream_response.insert_header("Location", n);
                }
            }
            let cookies: Vec<String> = upstream_response
                .headers
                .get_all("set-cookie")
                .iter()
                .filter_map(|v| v.to_str().ok().map(str::to_string))
                .collect();
            if !cookies.is_empty() {
                upstream_response.remove_header("set-cookie");
                for c in cookies {
                    let _ = upstream_response.append_header("Set-Cookie", sp.rewrite_set_cookie(&c));
                }
            }
            if sp.rewrite && session.req_header().method != "HEAD" {
                let status = upstream_response.status.as_u16();
                let h = &upstream_response.headers;
                let ct = h.get("content-type").and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
                let encoded = h
                    .get("content-encoding")
                    .and_then(|v| v.to_str().ok())
                    .is_some_and(|v| !v.trim().is_empty() && !v.trim().eq_ignore_ascii_case("identity"));
                let too_big = h
                    .get("content-length")
                    .and_then(|v| v.to_str().ok())
                    .and_then(|s| s.parse::<usize>().ok())
                    .is_some_and(|n| n > crate::subpath::MAX_REWRITE_BYTES);
                let ranged = h.get("content-range").is_some();
                if status >= 200 && !matches!(status, 204 | 206 | 304) && !encoded && !too_big && !ranged {
                    if let Some(kind) = crate::subpath::kind_for(&ct, sp.js) {
                        ctx.rewrite = Some((sp.clone(), kind));
                        ctx.cache_key = None; // never cache the rewritten (or to-be-rewritten) body
                        upstream_response.remove_header("content-length");
                        upstream_response.remove_header("content-md5");
                        if !session.is_http2() {
                            let _ = upstream_response.insert_header("Transfer-Encoding", "chunked");
                        }
                    }
                }
            }
        }
        if ctx.inject_bar && wants_document(session.req_header()) {
            let h = &upstream_response.headers;
            let is_html = h
                .get("content-type")
                .and_then(|v| v.to_str().ok())
                .is_some_and(|ct| {
                    let ct = ct.trim().to_ascii_lowercase();
                    ct.starts_with("text/html") || ct.starts_with("application/xhtml+xml")
                });
            let encoded = h
                .get("content-encoding")
                .and_then(|v| v.to_str().ok())
                .is_some_and(|v| !v.trim().is_empty() && !v.trim().eq_ignore_ascii_case("identity"));
            let too_big = h
                .get("content-length")
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.parse::<usize>().ok())
                .is_some_and(|n| n > crate::subpath::MAX_REWRITE_BYTES);
            if upstream_response.status.as_u16() == 200
                && is_html
                && !encoded
                && !too_big
                && h.get("content-range").is_none()
            {
                ctx.bar_active = true;
                ctx.cache_key = None;
                upstream_response.remove_header("content-length");
                upstream_response.remove_header("content-md5");
                upstream_response.remove_header("etag");
                if !session.is_http2() {
                    let _ = upstream_response.insert_header("Transfer-Encoding", "chunked");
                }
            }
        }
        if ctx.cache_key.is_some() {
            let has_set_cookie = upstream_response.headers.get("set-cookie").is_some();
            let private_cc = upstream_response
                .headers
                .get("cache-control")
                .and_then(|v| v.to_str().ok())
                .is_some_and(|cc| {
                    let l = cc.to_ascii_lowercase();
                    l.contains("private") || l.contains("no-store") || l.contains("no-cache")
                });
            if upstream_response.status.as_u16() == 200 && !has_set_cookie && !private_cc {
                let too_large = upstream_response
                    .headers
                    .get("content-length")
                    .and_then(|v| v.to_str().ok())
                    .and_then(|s| s.parse::<usize>().ok())
                    .is_some_and(|len| len > MAX_ASSET_SIZE);
                if too_large {
                    ctx.cache_key = None;
                } else {
                    let ct = upstream_response
                        .headers
                        .get("content-type")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("application/octet-stream")
                        .to_string();
                    ctx.cache_content_type = Some(ct);
                    let _ = upstream_response.insert_header("X-Cache-Status", "MISS");
                    if upstream_response.headers.get("cache-control").is_none() {
                        let _ = upstream_response.insert_header("Cache-Control", "public, max-age=86400");
                    }
                }
            } else {
                ctx.cache_key = None;
            }
        }

        if let Some(eff) = ctx.eff.clone() {
            headers::apply_response(upstream_response, &eff);
        }
        Ok(())
    }

    async fn request_body_filter(
        &self,
        _session: &mut Session,
        body: &mut Option<bytes::Bytes>,
        _end_of_stream: bool,
        ctx: &mut Ctx,
    ) -> Result<()> {
        let max = ctx.eff.as_ref().and_then(|e| e.max_body_size);
        if let (Some(max), Some(chunk)) = (max, body.as_ref()) {
            ctx.body_bytes += chunk.len() as u64;
            if ctx.body_bytes > max {
                return Err(Error::explain(ErrorType::ReadError, "request body exceeds max_body_size"));
            }
        }
        Ok(())
    }

    fn response_body_filter(
        &self,
        _session: &mut Session,
        body: &mut Option<bytes::Bytes>,
        end_of_stream: bool,
        ctx: &mut Ctx,
    ) -> Result<Option<Duration>> {
        if ctx.bar_active && ctx.rewrite.is_none() {
            // Widget injection only (no sub-path rewriting): buffer, inject, flush.
            if let Some(chunk) = body.take() {
                ctx.rewrite_buf.extend_from_slice(&chunk);
            }
            if ctx.rewrite_buf.len() > crate::subpath::MAX_REWRITE_BYTES {
                ctx.bar_active = false;
                *body = Some(bytes::Bytes::from(std::mem::take(&mut ctx.rewrite_buf)));
            } else if end_of_stream {
                let raw = std::mem::take(&mut ctx.rewrite_buf);
                *body = Some(bytes::Bytes::from(crate::portal::inject_bar(&raw)));
            }
            return Ok(None);
        }
        if let Some((sp, kind)) = ctx.rewrite.clone() {
            if let Some(chunk) = body.take() {
                ctx.rewrite_buf.extend_from_slice(&chunk);
            }
            if ctx.rewrite_buf.len() > crate::subpath::MAX_REWRITE_BYTES {
                // Too large to buffer: flush as-is and stop rewriting.
                ctx.bar_active = false;
                ctx.rewrite = None;
                *body = Some(bytes::Bytes::from(std::mem::take(&mut ctx.rewrite_buf)));
            } else if end_of_stream {
                let raw = std::mem::take(&mut ctx.rewrite_buf);
                let mut out = sp.rewrite_body(kind, &raw);
                if ctx.bar_active && kind == crate::subpath::Kind::Html {
                    out = crate::portal::inject_bar(&out);
                }
                *body = Some(bytes::Bytes::from(out));
            }
            return Ok(None);
        }
        if ctx.cache_key.is_some() {
            if let Some(chunk) = body {
                if ctx.cache_buf.len() + chunk.len() <= MAX_ASSET_SIZE {
                    ctx.cache_buf.extend_from_slice(chunk);
                } else {
                    ctx.cache_key = None;
                    ctx.cache_buf.clear();
                }
            }
            if end_of_stream {
                if let Some(key) = ctx.cache_key.take() {
                    let ct = ctx.cache_content_type.take().unwrap_or_else(|| "application/octet-stream".into());
                    self.asset_cache.insert(key, ct, std::mem::take(&mut ctx.cache_buf));
                }
            }
        }
        Ok(None)
    }
}


/// True for a top-level browser navigation to an HTML page (GET, not a sub-resource / XHR / iframe).
fn wants_document(req: &RequestHeader) -> bool {
    if req.method != "GET" {
        return false;
    }
    if let Some(d) = req.headers.get("sec-fetch-dest").and_then(|v| v.to_str().ok()) {
        return d.eq_ignore_ascii_case("document");
    }
    req.headers
        .get("accept")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|a| a.contains("text/html"))
}
