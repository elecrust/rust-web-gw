//! In-memory routing table shared between the admin API (writer) and the
//! Pingora data plane (reader). Replaced atomically via `ArcSwap`.

use crate::headers::{resolve, Effective, ProxyOptions};
use serde::{Deserialize, Serialize};
use sqlx::{Row, SqlitePool};
use std::collections::HashMap;
use std::sync::Arc;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Location {
    /// Path prefix, e.g. `/api`
    pub path: String,
    pub forward_scheme: String,
    pub forward_host: String,
    pub forward_port: u16,
    /// Strip `path` prefix before forwarding to upstream.
    #[serde(default)]
    pub strip_prefix: bool,
    /// Optional replacement prefix when `strip_prefix` is true (e.g. "" or "/" for pure strip, or "/v2").
    #[serde(default)]
    pub rewrite_prefix: String,
    /// Inject `X-Forwarded-Prefix` header when `strip_prefix` is true.
    #[serde(default)]
    pub pass_prefix: bool,
    /// Advanced options; unset fields inherit from the proxy host.
    #[serde(default)]
    pub advanced: ProxyOptions,
    /// `true` = use the proxy host's access list; `false` = use `access_list_id` (None = public).
    #[serde(default = "default_true")]
    pub access_inherit: bool,
    /// Access list used when `access_inherit` is false.
    #[serde(default)]
    pub access_list_id: Option<i64>,
    /// Sub-path adaptation: "off" | "basic" | "rewrite" (see `subpath.rs`).
    #[serde(default)]
    pub subpath: String,
    /// `rewrite` mode: inject the runtime URL shim into HTML.
    #[serde(default)]
    pub subpath_shim: bool,
    /// `rewrite` mode: also rewrite path string literals in JavaScript files.
    #[serde(default)]
    pub subpath_js: bool,
}

fn default_true() -> bool {
    true
}

/// Legacy header rule (`custom_headers`), kept for API compatibility.
/// Converted into header operations when routes are built.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct HeaderRule {
    /// "req_set" | "req_del" | "resp_set" | "resp_del"
    pub action: String,
    pub name: String,
    #[serde(default)]
    pub value: String,
}

#[derive(Clone, Debug)]
pub struct Target {
    pub scheme: String,
    pub host: String,
    pub port: u16,
    /// `(matched_prefix, rewrite_prefix, pass_prefix)` when prefix stripping/rewriting is active.
    pub rewrite: Option<(String, String, bool)>,
    /// Sub-path adaptation of the matched location, if enabled.
    pub subpath: Option<Arc<crate::subpath::SubPath>>,
    /// `forward_scheme = "static"`: serve a page instead of proxying.
    pub is_static: bool,
    pub static_page: Option<Arc<StaticPage>>,
    /// Resolved advanced options for this upstream.
    pub opts: Arc<Effective>,
}

/// A hand-written page served directly by the gateway.
#[derive(Debug)]
pub struct StaticPage {
    pub name: String,
    pub content: bytes::Bytes,
    /// Full `Content-Type` header value (with charset).
    pub content_type: String,
}

/// A location with its options already resolved against the host.
pub struct LocationRt {
    pub loc: Location,
    pub opts: Arc<Effective>,
    /// Resolved access list when the location overrides the host's list.
    pub access: Option<std::sync::Arc<crate::access::LoadedAccessList>>,
    pub subpath: Option<Arc<crate::subpath::SubPath>>,
    pub static_page: Option<Arc<StaticPage>>,
}

#[derive(Clone, Debug)]
pub struct RedirectRule {
    pub forward_scheme: String, // "auto" | "http" | "https"
    pub forward_domain: String,
    pub preserve_path: bool,
    pub status_code: u16,
}

pub struct Host {
    pub id: i64,
    pub default: Target,
    pub locations: Vec<LocationRt>,
    pub force_ssl: bool,
    pub block_exploits: bool,
    pub cache_assets: bool,
    pub cert: Option<std::sync::Arc<crate::certificates::LoadedCert>>,
    pub access: Option<std::sync::Arc<crate::access::LoadedAccessList>>,
    pub redirect: Option<RedirectRule>,
}

impl Host {
    /// Longest matching location prefix wins.
    fn match_location(&self, path: &str) -> Option<&LocationRt> {
        self.locations
            .iter()
            .filter(|l| path_has_prefix(path, &l.loc.path))
            .max_by_key(|l| l.loc.path.trim_end_matches('/').len())
    }

    /// Access list that applies to a request path: the matched location's own list
    /// when it does not inherit, otherwise the proxy host's list.
    pub fn access_for(&self, path: &str) -> Option<&std::sync::Arc<crate::access::LoadedAccessList>> {
        match self.match_location(path) {
            Some(l) if !l.loc.access_inherit => l.access.as_ref(),
            _ => self.access.as_ref(),
        }
    }

    /// Pick the upstream for a request path (longest matching location prefix wins).
    pub fn target_for(&self, path: &str) -> Target {
        self.match_location(path)
            .map(|l| {
                let p = l.loc.path.trim_end_matches('/').to_string();
                let rewrite = if l.loc.strip_prefix && !p.is_empty() {
                    Some((p, l.loc.rewrite_prefix.clone(), l.loc.pass_prefix))
                } else {
                    None
                };
                Target {
                    scheme: l.loc.forward_scheme.clone(),
                    host: l.loc.forward_host.clone(),
                    port: l.loc.forward_port,
                    rewrite,
                    subpath: l.subpath.clone(),
                    is_static: l.loc.forward_scheme == "static",
                    static_page: l.static_page.clone(),
                    opts: l.opts.clone(),
                }
            })
            .unwrap_or_else(|| self.default.clone())
    }
}

pub fn rewrite_uri(orig_path: &str, orig_query: Option<&str>, matched_prefix: &str, target_prefix: &str) -> String {
    let rest = orig_path.strip_prefix(matched_prefix).unwrap_or(orig_path);
    let tp = target_prefix.trim().trim_end_matches('/');
    let new_path = if tp.is_empty() {
        if rest.is_empty() {
            "/".to_string()
        } else {
            rest.to_string()
        }
    } else {
        let tp = if tp.starts_with('/') {
            tp.to_string()
        } else {
            format!("/{tp}")
        };
        format!("{tp}{rest}")
    };
    match orig_query {
        Some(q) if !q.is_empty() => format!("{new_path}?{q}"),
        _ => new_path,
    }
}

pub fn path_has_prefix(path: &str, prefix: &str) -> bool {
    let p = prefix.trim_end_matches('/');
    p.is_empty() || path == p || path.starts_with(&format!("{p}/"))
}

#[derive(Default)]
pub struct RouteTable {
    exact: HashMap<String, std::sync::Arc<Host>>,
    /// (suffix including leading dot, host), e.g. (".example.com", ..)
    wildcard: Vec<(String, std::sync::Arc<Host>)>,
    /// In-memory user snapshot used by the Pingora data plane for gateway portal login.
    pub users: HashMap<i64, std::sync::Arc<crate::users::LoadedUser>>,
}

impl RouteTable {
    pub fn lookup(&self, host: &str) -> Option<&std::sync::Arc<Host>> {
        let host = host.to_ascii_lowercase();
        if let Some(h) = self.exact.get(&host) {
            return Some(h);
        }
        self.wildcard
            .iter()
            .filter(|(suffix, _)| host.ends_with(suffix.as_str()) && host.len() > suffix.len())
            .max_by_key(|(suffix, _)| suffix.len())
            .map(|(_, h)| h)
    }
}

async fn load_static_pages(pool: &SqlitePool) -> Result<HashMap<i64, Arc<StaticPage>>, sqlx::Error> {
    let rows = sqlx::query("SELECT id, name, content, content_type FROM static_pages").fetch_all(pool).await?;
    Ok(rows
        .iter()
        .map(|r| {
            let ct: String = r.get("content_type");
            let content: String = r.get("content");
            (
                r.get::<i64, _>("id"),
                Arc::new(StaticPage {
                    name: r.get("name"),
                    content: bytes::Bytes::from(content),
                    content_type: format!("{ct}; charset=utf-8"),
                }),
            )
        })
        .collect())
}

fn static_ref(scheme: &str, host: &str, pages: &HashMap<i64, Arc<StaticPage>>) -> Option<Arc<StaticPage>> {
    if scheme != "static" {
        return None;
    }
    host.trim().parse::<i64>().ok().and_then(|id| pages.get(&id).cloned())
}

pub async fn build(pool: &SqlitePool) -> Result<RouteTable, sqlx::Error> {
    let rows = sqlx::query(
        "SELECT id, domains, forward_scheme, forward_host, forward_port, locations,
                force_ssl, block_exploits, cache_assets, custom_headers, advanced,
                certificate_id, access_list_id
         FROM proxy_hosts WHERE enabled = 1",
    )
    .fetch_all(pool)
    .await?;
    let certs = crate::certificates::load_all(pool).await?;
    let access_lists = crate::access::load_all(pool).await?;
    let users = crate::users::load_all(pool).await?;
    let pages = load_static_pages(pool).await?;
    let mut t = RouteTable {
        exact: HashMap::new(),
        wildcard: Vec::new(),
        users,
    };
    for r in rows {
        let domains: Vec<String> = serde_json::from_str(r.get::<&str, _>("domains")).unwrap_or_default();
        let locations: Vec<Location> = serde_json::from_str(r.get::<&str, _>("locations")).unwrap_or_default();
        let legacy: Vec<HeaderRule> = serde_json::from_str(r.get::<&str, _>("custom_headers")).unwrap_or_default();
        let advanced: ProxyOptions = serde_json::from_str(r.get::<&str, _>("advanced")).unwrap_or_default();
        let default_opts = Arc::new(resolve(&legacy, &advanced, None));
        let fscheme: String = r.get("forward_scheme");
        let fhost: String = r.get("forward_host");
        let is_static_default = fscheme == "static";
        let static_default = static_ref(&fscheme, &fhost, &pages);
        let locations = locations
            .into_iter()
            .map(|loc| {
                let opts = Arc::new(resolve(&legacy, &advanced, Some(&loc.advanced)));
                let access = loc.access_list_id.and_then(|id| access_lists.get(&id).cloned());
                let subpath = crate::subpath::SubPath::from_location(&loc).map(Arc::new);
                let static_page = static_ref(&loc.forward_scheme, &loc.forward_host, &pages);
                LocationRt { loc, opts, access, subpath, static_page }
            })
            .collect();
        let host = std::sync::Arc::new(Host {
            id: r.get("id"),
            default: Target {
                scheme: fscheme,
                host: fhost,
                port: r.get::<i64, _>("forward_port") as u16,
                rewrite: None,
                subpath: None,
                is_static: is_static_default,
                static_page: static_default,
                opts: default_opts,
            },
            locations,
            force_ssl: r.get("force_ssl"),
            block_exploits: r.get("block_exploits"),
            cache_assets: r.get("cache_assets"),
            cert: r.get::<Option<i64>, _>("certificate_id").and_then(|id| certs.get(&id).cloned()),
            access: r.get::<Option<i64>, _>("access_list_id").and_then(|id| access_lists.get(&id).cloned()),
            redirect: None,
        });
        for d in domains {
            let d = d.to_ascii_lowercase();
            match d.strip_prefix("*.") {
                Some(rest) => t.wildcard.push((format!(".{rest}"), host.clone())),
                None => {
                    t.exact.insert(d, host.clone());
                }
            }
        }
    }

    let red_rows = sqlx::query(
        "SELECT id, domains, forward_scheme, forward_domain, preserve_path, status_code, certificate_id, force_ssl
         FROM redirection_hosts WHERE enabled = 1",
    )
    .fetch_all(pool)
    .await?;
    for r in red_rows {
        let domains: Vec<String> = serde_json::from_str(r.get::<&str, _>("domains")).unwrap_or_default();
        let host = std::sync::Arc::new(Host {
            id: r.get("id"),
            default: Target {
                scheme: "http".into(),
                host: String::new(),
                port: 80,
                rewrite: None,
                subpath: None,
                is_static: false,
                static_page: None,
                opts: Arc::new(Effective::default()),
            },
            locations: Vec::new(),
            force_ssl: r.get("force_ssl"),
            block_exploits: false,
            cache_assets: false,
            cert: r.get::<Option<i64>, _>("certificate_id").and_then(|id| certs.get(&id).cloned()),
            access: None,
            redirect: Some(RedirectRule {
                forward_scheme: r.get("forward_scheme"),
                forward_domain: r.get("forward_domain"),
                preserve_path: r.get("preserve_path"),
                status_code: r.get::<i64, _>("status_code") as u16,
            }),
        });
        for d in domains {
            let d = d.to_ascii_lowercase();
            match d.strip_prefix("*.") {
                Some(rest) => t.wildcard.push((format!(".{rest}"), host.clone())),
                None => {
                    t.exact.insert(d, host.clone());
                }
            }
        }
    }
    Ok(t)
}

pub async fn reload(state: &crate::AppState) -> Result<(), sqlx::Error> {
    let t = build(&state.db).await?;
    state.routes.store(std::sync::Arc::new(t));
    if let Err(e) = crate::tunnel::reload_tls(state).await {
        tracing::warn!("failed to reload tunnel TLS: {e}");
    }
    Ok(())
}
