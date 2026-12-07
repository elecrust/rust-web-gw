//! Upstream header rules and advanced proxy options.
//!
//! Options are configured on a proxy host and can be overridden per location.
//! `None` means "inherit": a location inherits from its host, and a host falls
//! back to the built-in default. Protocol-level fixes (HTTP/2 cookie merging,
//! hop-by-hop header removal) are not configurable and live in `proxy.rs`.

use crate::access::parse_cidr;
use crate::routes::HeaderRule;
use ipnet::IpNet;
use pingora::prelude::{RequestHeader, ResponseHeader};
use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use std::time::Duration;

/// Headers the gateway manages itself; users may not set or remove them.
const PROTECTED: &[&str] = &[
    "host",
    "content-length",
    "transfer-encoding",
    "connection",
    "keep-alive",
    "te",
    "trailer",
    "upgrade",
    "proxy-connection",
];

/// One header operation, applied to the upstream request or the client response.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
pub struct HeaderOp {
    /// "req" (upstream request) or "resp" (client response)
    pub phase: String,
    /// "set" (replace), "append" (add another value) or "remove"
    pub op: String,
    pub name: String,
    #[serde(default)]
    pub value: String,
}

/// Advanced options as stored. Every field is optional; `None` means inherit.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
pub struct ProxyOptions {
    /// Send X-Forwarded-For/Real-IP/Proto/Scheme/Host/Port. Default true.
    pub forward_standard: Option<bool>,
    /// "auto" (default) | "append" | "overwrite"
    pub xff_mode: Option<String>,
    /// CIDR list of upstream proxies whose X-Forwarded-For chain is trusted.
    pub trusted_upstreams: Option<Vec<String>>,
    /// Host header sent upstream. Unset = pass the client's Host through.
    pub send_host: Option<String>,
    /// Extra header operations, applied after the legacy `custom_headers`.
    pub headers: Option<Vec<HeaderOp>>,
    /// Timeouts in seconds.
    pub connect_timeout: Option<u64>,
    pub read_timeout: Option<u64>,
    pub write_timeout: Option<u64>,
    /// Maximum request body size in bytes. Unset or 0 = unlimited.
    pub max_body_size: Option<u64>,
    /// Verify the upstream TLS certificate. Default false.
    pub verify_upstream_tls: Option<bool>,
    /// WebSocket policy: "allow" (default) | "deny" (403) | "only" (plain requests get a 302)
    pub websocket: Option<String>,
    /// Redirect target for plain requests when `websocket` is "only".
    pub websocket_redirect: Option<String>,
}

/// Fully resolved options used on the data plane.
#[derive(Clone, Debug)]
pub struct Effective {
    pub forward_standard: bool,
    /// "auto" | "append" | "overwrite"
    pub xff_mode: String,
    pub trusted: Vec<IpNet>,
    pub send_host: Option<String>,
    pub headers: Vec<HeaderOp>,
    pub connect_timeout: Option<Duration>,
    pub read_timeout: Option<Duration>,
    pub write_timeout: Option<Duration>,
    pub max_body_size: Option<u64>,
    pub verify_upstream_tls: bool,
    /// "allow" | "deny" | "only"
    pub websocket: String,
    pub websocket_redirect: Option<String>,
}

impl Default for Effective {
    fn default() -> Self {
        resolve(&[], &ProxyOptions::default(), None)
    }
}

fn pick<T: Clone>(loc: &Option<T>, host: &Option<T>) -> Option<T> {
    loc.clone().or_else(|| host.clone())
}

fn seconds(v: Option<u64>) -> Option<Duration> {
    v.filter(|s| *s > 0).map(Duration::from_secs)
}

/// Convert the legacy `custom_headers` rules into header operations.
pub fn legacy_ops(rules: &[HeaderRule]) -> Vec<HeaderOp> {
    rules
        .iter()
        .filter_map(|r| {
            let (phase, op) = match r.action.as_str() {
                "req_set" => ("req", "set"),
                "req_del" => ("req", "remove"),
                "resp_set" => ("resp", "set"),
                "resp_del" => ("resp", "remove"),
                _ => return None,
            };
            Some(HeaderOp {
                phase: phase.into(),
                op: op.into(),
                name: r.name.trim().to_string(),
                value: r.value.clone(),
            })
        })
        .collect()
}

/// Resolve the effective options for a host (`loc = None`) or one of its locations.
pub fn resolve(legacy: &[HeaderRule], host: &ProxyOptions, loc: Option<&ProxyOptions>) -> Effective {
    let empty = ProxyOptions::default();
    let l = loc.unwrap_or(&empty);

    // Header operations accumulate: legacy rules, then host, then location.
    let mut headers = legacy_ops(legacy);
    headers.extend(host.headers.clone().unwrap_or_default());
    headers.extend(l.headers.clone().unwrap_or_default());

    Effective {
        forward_standard: pick(&l.forward_standard, &host.forward_standard).unwrap_or(true),
        xff_mode: pick(&l.xff_mode, &host.xff_mode).unwrap_or_else(|| "auto".into()),
        trusted: pick(&l.trusted_upstreams, &host.trusted_upstreams)
            .unwrap_or_default()
            .iter()
            .filter_map(|s| parse_cidr(s.trim()).ok())
            .collect(),
        send_host: pick(&l.send_host, &host.send_host).filter(|s| !s.trim().is_empty()),
        headers: headers.into_iter().map(normalize_op).collect(),
        connect_timeout: seconds(pick(&l.connect_timeout, &host.connect_timeout)),
        read_timeout: seconds(pick(&l.read_timeout, &host.read_timeout)),
        write_timeout: seconds(pick(&l.write_timeout, &host.write_timeout)),
        max_body_size: pick(&l.max_body_size, &host.max_body_size).filter(|n| *n > 0),
        verify_upstream_tls: pick(&l.verify_upstream_tls, &host.verify_upstream_tls).unwrap_or(false),
        websocket: pick(&l.websocket, &host.websocket).unwrap_or_else(|| "allow".into()),
        websocket_redirect: pick(&l.websocket_redirect, &host.websocket_redirect).filter(|s| !s.trim().is_empty()),
    }
}

fn normalize_op(mut op: HeaderOp) -> HeaderOp {
    op.phase = op.phase.trim().to_ascii_lowercase();
    op.op = op.op.trim().to_ascii_lowercase();
    op.name = op.name.trim().to_string();
    if op.op == "remove" {
        op.value.clear();
    } else {
        op.value = op.value.trim().to_string();
    }
    op
}

/// Reject invalid options before they are stored. `parent` is the host's options when
/// validating a location, so inherited values (e.g. websocket "only") are checked too.
pub fn validate(o: &ProxyOptions, parent: Option<&ProxyOptions>) -> std::result::Result<(), String> {
    if let Some(m) = &o.websocket {
        if !matches!(m.as_str(), "allow" | "deny" | "only") {
            return Err("websocket must be allow, deny or only".into());
        }
    }
    let mode = o.websocket.as_deref().or(parent.and_then(|p| p.websocket.as_deref())).unwrap_or("allow");
    let redirect = o
        .websocket_redirect
        .as_deref()
        .or(parent.and_then(|p| p.websocket_redirect.as_deref()))
        .map(str::trim)
        .filter(|s| !s.is_empty());
    if let Some(r) = o.websocket_redirect.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        if !(r.starts_with("http://") || r.starts_with("https://")) || r.len() > 2048 || r.chars().any(|c| c.is_whitespace() || c.is_control()) {
            return Err(format!("invalid websocket_redirect: {r}"));
        }
    }
    if mode == "only" && redirect.is_none() {
        return Err("websocket \"only\" requires a redirect URL for plain requests".into());
    }
    if let Some(m) = &o.xff_mode {
        if !matches!(m.as_str(), "auto" | "append" | "overwrite") {
            return Err("xff_mode must be auto, append or overwrite".into());
        }
    }
    for c in o.trusted_upstreams.iter().flatten() {
        parse_cidr(c.trim()).map_err(|_| format!("invalid trusted upstream: {c}"))?;
    }
    if let Some(h) = o.send_host.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        if h.len() > 253 || !h.chars().all(|c| c.is_ascii_alphanumeric() || "-._:[]".contains(c)) {
            return Err(format!("invalid send_host: {h}"));
        }
    }
    for t in [o.connect_timeout, o.read_timeout, o.write_timeout].into_iter().flatten() {
        if t == 0 || t > 3600 {
            return Err("timeouts must be between 1 and 3600 seconds".into());
        }
    }
    for op in o.headers.iter().flatten() {
        let op = normalize_op(op.clone());
        if !matches!(op.phase.as_str(), "req" | "resp") {
            return Err("header phase must be req or resp".into());
        }
        if !matches!(op.op.as_str(), "set" | "append" | "remove") {
            return Err("header op must be set, append or remove".into());
        }
        if op.name.is_empty()
            || op.name.len() > 128
            || !op.name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(format!("invalid header name: {}", op.name));
        }
        if PROTECTED.contains(&op.name.to_ascii_lowercase().as_str()) {
            return Err(format!("header {} is managed by the gateway", op.name));
        }
        if op.op != "remove"
            && (op.value.len() > 8192 || op.value.contains(['\r', '\n', '\0']))
        {
            return Err(format!("invalid value for header {}", op.name));
        }
    }
    Ok(())
}

/// Information about the incoming request needed to build upstream headers.
pub struct ReqEnv<'a> {
    /// Direct peer address of the client connection.
    pub client_ip: Option<IpAddr>,
    pub is_tls: bool,
    pub original_host: &'a str,
    pub http_port: u16,
    pub https_port: u16,
}

/// Apply the standard forwarded headers, the Host override and request header operations.
pub fn apply_request(up: &mut RequestHeader, eff: &Effective, env: &ReqEnv) -> pingora::Result<()> {
    let proto = if env.is_tls { "https" } else { "http" };
    if eff.forward_standard {
        if let Some(ip) = env.client_ip {
            let ip_s = ip.to_string();
            let prev = up
                .headers
                .get("x-forwarded-for")
                .and_then(|v| v.to_str().ok())
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());
            // Keep the client-supplied chain only when the direct peer is trusted.
            let keep_prev = match eff.xff_mode.as_str() {
                "append" => true,
                "overwrite" => false,
                _ => eff.trusted.is_empty() || eff.trusted.iter().any(|n| n.contains(&ip)),
            };
            let xff = match prev {
                Some(p) if keep_prev => format!("{p}, {ip_s}"),
                _ => ip_s.clone(),
            };
            up.insert_header("X-Forwarded-For", xff)?;
            up.insert_header("X-Real-IP", ip_s)?;
        }
        up.insert_header("X-Forwarded-Proto", proto)?;
        up.insert_header("X-Forwarded-Scheme", proto)?;
        if !env.original_host.is_empty() {
            up.insert_header("X-Forwarded-Host", env.original_host)?;
        }
        let port = if env.is_tls { env.https_port } else { env.http_port };
        up.insert_header("X-Forwarded-Port", port.to_string())?;
    }
    if let Some(h) = &eff.send_host {
        up.insert_header("Host", h.as_str())?;
    }
    for op in eff.headers.iter().filter(|o| o.phase == "req") {
        match op.op.as_str() {
            "set" => {
                up.insert_header(op.name.clone(), op.value.as_str())?;
            }
            "append" => {
                up.append_header(op.name.clone(), op.value.as_str())?;
            }
            "remove" => {
                up.remove_header(op.name.as_str());
            }
            _ => {}
        }
    }
    Ok(())
}

/// Apply response header operations to the response sent to the client.
pub fn apply_response(resp: &mut ResponseHeader, eff: &Effective) {
    for op in eff.headers.iter().filter(|o| o.phase == "resp") {
        match op.op.as_str() {
            "set" => {
                let _ = resp.insert_header(op.name.clone(), op.value.as_str());
            }
            "append" => {
                let _ = resp.append_header(op.name.clone(), op.value.as_str());
            }
            "remove" => {
                resp.remove_header(op.name.as_str());
            }
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(o: ProxyOptions) -> Result<(), String> {
        validate(&o, None)
    }

    #[test]
    fn websocket_only_requires_redirect_and_inherits() {
        // Host "only" without redirect is rejected.
        assert!(v(ProxyOptions { websocket: Some("only".into()), ..Default::default() }).is_err());
        // A location inheriting "only" from the host needs the redirect on the host.
        let host = ProxyOptions {
            websocket: Some("only".into()),
            websocket_redirect: Some("https://example.com".into()),
            ..Default::default()
        };
        let loc = ProxyOptions::default();
        assert!(validate(&loc, Some(&host)).is_ok());
        let eff = resolve(&[], &host, Some(&loc));
        assert_eq!(eff.websocket, "only");
        assert_eq!(eff.websocket_redirect.as_deref(), Some("https://example.com"));
        // Non-http redirect targets are rejected.
        assert!(v(ProxyOptions {
            websocket: Some("only".into()),
            websocket_redirect: Some("javascript:alert(1)".into()),
            ..Default::default()
        })
        .is_err());
        assert!(v(ProxyOptions { websocket: Some("bogus".into()), ..Default::default() }).is_err());
    }

    fn op(phase: &str, o: &str, name: &str, value: &str) -> HeaderOp {
        HeaderOp { phase: phase.into(), op: o.into(), name: name.into(), value: value.into() }
    }

    #[test]
    fn location_overrides_host_and_headers_accumulate() {
        let host = ProxyOptions {
            forward_standard: Some(false),
            headers: Some(vec![op("req", "set", "X-Host", "1")]),
            ..Default::default()
        };
        let loc = ProxyOptions {
            forward_standard: Some(true),
            headers: Some(vec![op("req", "set", "X-Loc", "2")]),
            ..Default::default()
        };
        let eff = resolve(&[], &host, Some(&loc));
        assert!(eff.forward_standard);
        let names: Vec<_> = eff.headers.iter().map(|h| h.name.as_str()).collect();
        assert_eq!(names, ["X-Host", "X-Loc"]);
        // Without a location override the host value is inherited.
        assert!(!resolve(&[], &host, None).forward_standard);
    }

    #[test]
    fn legacy_rules_come_first() {
        let legacy = vec![HeaderRule { action: "resp_del".into(), name: "Server".into(), value: String::new() }];
        let eff = resolve(&legacy, &ProxyOptions::default(), None);
        assert_eq!(eff.headers[0].phase, "resp");
        assert_eq!(eff.headers[0].op, "remove");
        assert_eq!(eff.headers[0].name, "Server");
    }

    #[test]
    fn validate_rejects_bad_input() {
        assert!(v(ProxyOptions { xff_mode: Some("bogus".into()), ..Default::default() }).is_err());
        assert!(v(ProxyOptions { trusted_upstreams: Some(vec!["not-a-cidr".into()]), ..Default::default() }).is_err());
        assert!(v(ProxyOptions { connect_timeout: Some(0), ..Default::default() }).is_err());
        assert!(v(ProxyOptions {
            headers: Some(vec![op("req", "set", "Host", "x")]),
            ..Default::default()
        })
        .is_err());
        assert!(v(ProxyOptions {
            headers: Some(vec![op("req", "set", "X-A", "bad\r\nvalue")]),
            ..Default::default()
        })
        .is_err());
        assert!(v(ProxyOptions {
            trusted_upstreams: Some(vec!["10.0.0.0/8".into()]),
            xff_mode: Some("auto".into()),
            headers: Some(vec![op("resp", "append", "X-Ok", "1")]),
            ..Default::default()
        })
        .is_ok());
    }

    #[test]
    fn xff_auto_appends_only_from_trusted_peers() {
        let mut eff = Effective::default();
        eff.trusted = vec!["10.0.0.0/8".parse().unwrap()];
        let mut trusted = RequestHeader::build("GET", b"/", None).unwrap();
        trusted.insert_header("X-Forwarded-For", "1.2.3.4").unwrap();
        let env = ReqEnv {
            client_ip: Some("10.1.1.1".parse().unwrap()),
            is_tls: true,
            original_host: "a.example.com",
            http_port: 80,
            https_port: 443,
        };
        apply_request(&mut trusted, &eff, &env).unwrap();
        assert_eq!(trusted.headers.get("x-forwarded-for").unwrap(), "1.2.3.4, 10.1.1.1");

        let mut untrusted = RequestHeader::build("GET", b"/", None).unwrap();
        untrusted.insert_header("X-Forwarded-For", "9.9.9.9").unwrap();
        let env = ReqEnv { client_ip: Some("203.0.113.5".parse().unwrap()), ..env };
        apply_request(&mut untrusted, &eff, &env).unwrap();
        assert_eq!(untrusted.headers.get("x-forwarded-for").unwrap(), "203.0.113.5");
    }
}
