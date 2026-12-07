//! Built-in Universal Gateway Web Portal Login (`/__gw_auth/login` & `/__gw_auth/logout`).
//! Intercepts unauthenticated browser requests on proxy hosts protected by a Portal ACL,
//! authenticates against the multi-user table (including TOTP 2FA), and issues an HttpOnly
//! session cookie scoped to the proxied domain.

use crate::{
    access::LoadedAccessList,
    auth::{clear_fails_map, make_token, parse_token, record_fail_map, throttled_map, verify_password},
    routes::RouteTable,
    users::{find_by_username, verify_dummy_password, SecondFactorResult},
};
use pingora::{
    http::{RequestHeader, ResponseHeader},
    prelude::*,
};
use serde::Deserialize;
use serde_json::json;
use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
};

pub const PORTAL_COOKIE: &str = "__gw_portal_session";
const TEMP_2FA_TTL: u64 = 5 * 60;

/// Extract and verify the portal `(user_id, token_version)` from the request's `Cookie` header.
pub fn extract_portal_token(session: &Session, jwt_secret: &[u8]) -> Option<(i64, i64)> {
    for val in session.req_header().headers.get_all("cookie") {
        let Ok(s) = val.to_str() else { continue };
        for part in s.split(';') {
            let part = part.trim();
            if let Some(tok) = part.strip_prefix(PORTAL_COOKIE).and_then(|r| r.trim_start().strip_prefix('=')) {
                if let Some(pair) = parse_token(jwt_secret, tok.trim(), "portal") {
                    return Some(pair);
                }
            }
        }
    }
    None
}

/// Remove `__gw_portal_session` from the upstream `Cookie` header so backend servers
/// do not receive the gateway's internal session token.
pub fn strip_portal_cookie(up: &mut RequestHeader) {
    let Some(raw) = up.headers.get("cookie").and_then(|v| v.to_str().ok()).map(str::to_string) else {
        return;
    };
    let kept: Vec<&str> = raw
        .split(';')
        .map(str::trim)
        .filter(|p| {
            !p.is_empty()
                && !p
                    .strip_prefix(PORTAL_COOKIE)
                    .is_some_and(|r| r.trim_start().starts_with('='))
        })
        .collect();
    up.remove_header("cookie");
    if !kept.is_empty() {
        let _ = up.insert_header("Cookie", kept.join("; "));
    }
}

/// Redirect unauthenticated browser requests to `/__gw_auth/login?rd=...` (or 401 JSON for XHR/API).
pub async fn respond_need_login(session: &mut Session) -> Result<bool> {
    let req = session.req_header();
    let accept = req.headers.get("accept").and_then(|v| v.to_str().ok()).unwrap_or("");
    let xhr = req
        .headers
        .get("x-requested-with")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if (accept.contains("application/json") && !accept.contains("text/html"))
        || xhr.eq_ignore_ascii_case("XMLHttpRequest")
    {
        return write_json(
            session,
            401,
            &json!({ "error": "gateway authentication required", "login_url": "/__gw_auth/login" }),
            None,
        )
        .await;
    }

    let pq = req.uri.path_and_query().map(|p| p.as_str()).unwrap_or("/");
    let loc = if pq == "/" || pq.starts_with("/__gw_auth") {
        "/__gw_auth/login".to_string()
    } else {
        format!("/__gw_auth/login?rd={}", url_encode(pq))
    };
    let mut r = ResponseHeader::build(302, None)?;
    r.insert_header("Location", loc)?;
    r.insert_header("Cache-Control", "no-store")?;
    r.insert_header("Content-Length", "0")?;
    session.write_response_header(Box::new(r), true).await?;
    Ok(true)
}

#[derive(Deserialize)]
struct PortalLoginReq {
    #[serde(default)]
    username: String,
    #[serde(default)]
    password: String,
    #[serde(default)]
    temp_token: String,
    #[serde(default)]
    code: String,
    #[serde(default)]
    rd: String,
}

/// Handle `/__gw_auth/login` and `/__gw_auth/logout` on any proxied host.
pub async fn handle_endpoint(
    session: &mut Session,
    host_name: &str,
    acl: Option<&Arc<LoadedAccessList>>,
    table: &RouteTable,
    jwt_secret: &[u8],
    fails: &Mutex<HashMap<String, (u32, u64)>>,
    db: &sqlx::SqlitePool,
    client_ip: &str,
    is_tls: bool,
) -> Result<bool> {
    let path = session.req_header().uri.path();
    let method = session.req_header().method.as_str();

    if path == "/__gw_auth/bar.js" && (method == "GET" || method == "HEAD") {
        let mut r = ResponseHeader::build(200, None)?;
        r.insert_header("Content-Type", "application/javascript; charset=utf-8")?;
        r.insert_header("Cache-Control", "public, max-age=3600")?;
        r.insert_header("X-Content-Type-Options", "nosniff")?;
        r.insert_header("Content-Length", BAR_JS.len().to_string())?;
        let head = method == "HEAD";
        session.write_response_header(Box::new(r), head).await?;
        if !head {
            session.write_response_body(Some(bytes::Bytes::from_static(BAR_JS.as_bytes())), true).await?;
        }
        return Ok(true);
    }

    if path == "/__gw_auth/whoami" {
        let user = extract_portal_token(session, jwt_secret)
            .and_then(|(uid, ver)| table.users.get(&uid).filter(|u| u.enabled && u.token_version == ver));
        return match user {
            Some(u) => {
                let name = if u.display_name.trim().is_empty() { &u.username } else { &u.display_name };
                write_json(session, 200, &json!({ "user": u.username, "name": name }), None).await
            }
            None => write_json(session, 401, &json!({ "error": "not logged in" }), None).await,
        };
    }

    if path == "/__gw_auth/logout" {
        let clear_cookie = format!(
            "{PORTAL_COOKIE}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0{}",
            if is_tls { "; Secure" } else { "" }
        );
        let mut r = ResponseHeader::build(302, None)?;
        r.insert_header("Location", "/__gw_auth/login")?;
        r.insert_header("Set-Cookie", clear_cookie)?;
        r.insert_header("Cache-Control", "no-store")?;
        r.insert_header("Content-Length", "0")?;
        session.write_response_header(Box::new(r), true).await?;
        return Ok(true);
    }

    if path == "/__gw_auth/login" && method == "GET" {
        let query = session.req_header().uri.query().unwrap_or("");
        let rd = sanitize_rd(&extract_query_param(query, "rd"));
        let title = acl
            .map(|a| a.portal_title.trim())
            .filter(|t| !t.is_empty())
            .unwrap_or(host_name);
        let body = render_login_html(title, host_name, &rd);
        let mut r = ResponseHeader::build(200, None)?;
        r.insert_header("Content-Type", "text/html; charset=utf-8")?;
        r.insert_header("Cache-Control", "no-store")?;
        r.insert_header("X-Frame-Options", "DENY")?;
        r.insert_header("Content-Length", body.len().to_string())?;
        session.write_response_header(Box::new(r), false).await?;
        session.write_response_body(Some(body.into()), true).await?;
        return Ok(true);
    }

    if path == "/__gw_auth/login" && method == "POST" {
        let raw = read_body_limit(session, 16 * 1024).await?;
        let Ok(req) = serde_json::from_slice::<PortalLoginReq>(&raw) else {
            return write_json(session, 400, &json!({ "error": "invalid request format" }), None).await;
        };
        let rd = sanitize_rd(&req.rd);
        let session_hours = acl.map(|a| a.portal_session_hours).unwrap_or(12).clamp(1, 720);
        let ttl = session_hours * 3600;

        // Step 2: 2FA verification
        if !req.temp_token.is_empty() {
            let Some((uid, ver)) = parse_token(jwt_secret, &req.temp_token, "portal_2fa") else {
                return write_json(session, 401, &json!({ "error": "verification session expired, please sign in again" }), None).await;
            };
            let key = format!("portal_2fa:{uid}");
            if throttled_map(fails, &key) {
                return write_json(session, 429, &json!({ "error": "too many attempts, please try again later" }), None).await;
            }
            let Some(user) = table.users.get(&uid).filter(|u| u.token_version == ver) else {
                return write_json(session, 401, &json!({ "error": "account does not exist or is disabled" }), None).await;
            };
            if !user.enabled || acl.is_some_and(|a| !a.portal_users.is_empty() && !a.can_user_access(user)) {
                return write_json(session, 403, &json!({ "error": "this account does not have permission to access this site" }), None).await;
            }
            match user.check_second_factor(&req.code) {
                SecondFactorResult::Invalid => {
                    record_fail_map(fails, &key);
                    return write_json(session, 401, &json!({ "error": "invalid two-factor verification code" }), None).await;
                }
                SecondFactorResult::Totp => {}
                SecondFactorResult::Recovery(code_hash) => {
                    let _ = sqlx::query("UPDATE recovery_codes SET used = 1 WHERE user_id = ? AND code_hash = ? AND used = 0")
                        .bind(user.id)
                        .bind(code_hash)
                        .execute(db)
                        .await;
                }
            }
            clear_fails_map(fails, &key);
            let tok = make_token(jwt_secret, user.id, "portal", ttl, user.token_version);
            let cookie = build_cookie(&tok, ttl, is_tls);
            return write_json(session, 200, &json!({ "ok": true, "redirect": rd }), Some(cookie)).await;
        }

        // Step 1: Username & password verification
        let uname = req.username.trim();
        let key = format!("portal:{}:{}", client_ip, uname.to_ascii_lowercase());
        if throttled_map(fails, &key) {
            return write_json(session, 429, &json!({ "error": "too many failed login attempts, please try again in 5 minutes" }), None).await;
        }

        let found = find_by_username(&table.users, uname);
        let ok = match found {
            Some(u) => verify_password(&req.password, &u.password_hash) && u.enabled,
            None => {
                verify_dummy_password(&req.password);
                false
            }
        };
        if !ok {
            record_fail_map(fails, &key);
            return write_json(session, 401, &json!({ "error": "invalid username or password" }), None).await;
        }
        let user = found.unwrap();
        if acl.is_some_and(|a| !a.portal_users.is_empty() && !a.can_user_access(user)) {
            return write_json(session, 403, &json!({ "error": "this account does not have permission to access this site" }), None).await;
        }

        if user.totp_enabled {
            let temp = make_token(jwt_secret, user.id, "portal_2fa", TEMP_2FA_TTL, user.token_version);
            return write_json(
                session,
                200,
                &json!({ "requires_2fa": true, "temp_token": temp }),
                None,
            )
            .await;
        }

        clear_fails_map(fails, &key);
        let tok = make_token(jwt_secret, user.id, "portal", ttl, user.token_version);
        let cookie = build_cookie(&tok, ttl, is_tls);
        return write_json(session, 200, &json!({ "ok": true, "redirect": rd }), Some(cookie)).await;
    }

    session.respond_error(404).await?;
    Ok(true)
}

fn build_cookie(tok: &str, ttl: u64, is_tls: bool) -> String {
    format!(
        "{PORTAL_COOKIE}={tok}; Path=/; HttpOnly; SameSite=Lax; Max-Age={ttl}{}",
        if is_tls { "; Secure" } else { "" }
    )
}

async fn read_body_limit(session: &mut Session, limit: usize) -> Result<Vec<u8>> {
    let mut buf = Vec::new();
    while let Some(chunk) = session.read_request_body().await? {
        if buf.len() + chunk.len() > limit {
            break;
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(buf)
}

async fn write_json(
    session: &mut Session,
    status: u16,
    val: &serde_json::Value,
    set_cookie: Option<String>,
) -> Result<bool> {
    let body = val.to_string();
    let mut r = ResponseHeader::build(status, None)?;
    r.insert_header("Content-Type", "application/json; charset=utf-8")?;
    r.insert_header("Cache-Control", "no-store")?;
    if let Some(c) = set_cookie {
        r.insert_header("Set-Cookie", c)?;
    }
    r.insert_header("Content-Length", body.len().to_string())?;
    session.write_response_header(Box::new(r), false).await?;
    session.write_response_body(Some(body.into()), true).await?;
    Ok(true)
}

fn sanitize_rd(rd: &str) -> String {
    let s = rd.trim();
    if s.starts_with('/')
        && !s.starts_with("//")
        && !s.starts_with("/\\")
        && !s.starts_with("/__gw_auth")
        && !s.chars().any(|c| c.is_control())
    {
        s.to_string()
    } else {
        "/".to_string()
    }
}

fn extract_query_param(query: &str, key: &str) -> String {
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if k == key {
                return url_decode(v);
            }
        }
    }
    String::new()
}

fn url_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~' | b'/') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn url_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(hex_str) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                if let Ok(v) = u8::from_str_radix(hex_str, 16) {
                    out.push(v);
                    i += 3;
                    continue;
                }
            }
        } else if bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

fn render_login_html(title: &str, host: &str, rd: &str) -> String {
    let title_esc = html_escape(title);
    let host_esc = html_escape(host);
    let title_json = serde_json::to_string(title).unwrap_or_else(|_| "\"\"".into());
    let rd_json = serde_json::to_string(rd).unwrap_or_else(|_| "\"/\"".into());
    format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{title_esc} - Access Gateway</title>
<link rel="icon" type="image/svg+xml" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 64 64'%3E%3Crect width='64' height='64' rx='14' fill='%234f6ef0'/%3E%3Cg fill='none' stroke='%23fff' stroke-width='5' stroke-linecap='round' stroke-linejoin='round'%3E%3Cpath d='M13 18c11 0 11 14 21 14M13 46c11 0 11-14 21-14M13 32h21M34 32h17M44 24.5 51.5 32 44 39.5'/%3E%3C/g%3E%3Cg fill='%23fff'%3E%3Ccircle cx='12' cy='18' r='4'/%3E%3Ccircle cx='12' cy='32' r='4'/%3E%3Ccircle cx='12' cy='46' r='4'/%3E%3C/g%3E%3C/svg%3E">
<style>
  * {{ box-sizing: border-box; margin: 0; padding: 0; }}
  body {{
    min-height: 100vh;
    display: flex;
    align-items: center;
    justify-content: center;
    background: radial-gradient(circle at top, #1e293b 0%, #090d16 100%);
    color: #f1f5f9;
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    padding: 1.5rem;
  }}
  .card {{
    width: 100%;
    max-width: 400px;
    background: rgba(15, 23, 42, 0.85);
    border: 1px solid rgba(51, 65, 85, 0.8);
    border-radius: 16px;
    padding: 2rem;
    box-shadow: 0 20px 50px rgba(0, 0, 0, 0.5);
    backdrop-filter: blur(12px);
  }}
  .top-row {{
    display: flex;
    align-items: center;
    justify-content: space-between;
    margin-bottom: 1rem;
  }}
  .badge {{
    display: inline-flex;
    align-items: center;
    gap: 6px;
    padding: 4px 10px;
    border-radius: 999px;
    background: rgba(99, 102, 241, 0.15);
    border: 1px solid rgba(99, 102, 241, 0.35);
    color: #a5b4fc;
    font-size: 12px;
    font-weight: 500;
  }}
  .lang-btn {{
    padding: 3px 9px;
    border-radius: 999px;
    border: 1px solid #334155;
    background: transparent;
    color: #94a3b8;
    font-size: 12px;
    cursor: pointer;
    transition: border-color 0.15s, color 0.15s;
  }}
  .lang-btn:hover {{ border-color: #6366f1; color: #e2e8f0; }}
  h1 {{ font-size: 1.35rem; font-weight: 600; color: #f8fafc; margin-bottom: 0.35rem; word-break: break-all; }}
  .sub {{ font-size: 0.85rem; color: #94a3b8; margin-bottom: 1.5rem; }}
  .field {{ margin-bottom: 1.1rem; }}
  label {{ display: block; font-size: 0.8rem; color: #cbd5e1; margin-bottom: 0.4rem; }}
  input {{
    width: 100%;
    padding: 0.65rem 0.85rem;
    border-radius: 8px;
    border: 1px solid #334155;
    background: #0f172a;
    color: #f8fafc;
    font-size: 0.92rem;
    outline: none;
    transition: border-color 0.15s;
  }}
  input:focus {{ border-color: #6366f1; }}
  .btn {{
    width: 100%;
    padding: 0.7rem 1rem;
    border-radius: 8px;
    border: none;
    background: #4f46e5;
    color: #fff;
    font-size: 0.92rem;
    font-weight: 500;
    cursor: pointer;
    transition: background 0.15s;
    margin-top: 0.25rem;
  }}
  .btn:hover {{ background: #6366f1; }}
  .btn:disabled {{ opacity: 0.6; cursor: not-allowed; }}
  .btn-secondary {{
    background: transparent;
    border: 1px solid #334155;
    color: #94a3b8;
    margin-top: 0.6rem;
  }}
  .btn-secondary:hover {{ background: rgba(51, 65, 85, 0.3); color: #e2e8f0; }}
  .err {{
    background: rgba(239, 68, 68, 0.12);
    border: 1px solid rgba(239, 68, 68, 0.35);
    color: #fca5a5;
    padding: 0.6rem 0.8rem;
    border-radius: 8px;
    font-size: 0.82rem;
    margin-bottom: 1rem;
    display: none;
  }}
  .footer {{
    margin-top: 1.5rem;
    text-align: center;
    font-size: 0.75rem;
    color: #64748b;
  }}
  .hidden {{ display: none; }}
</style>
</head>
<body>
  <div class="card">
    <div class="top-row">
      <div class="badge">
        <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="3" y="11" width="18" height="11" rx="2" ry="2"></rect><path d="M7 11V7a5 5 0 0 1 10 0v4"></path></svg>
        <span id="t_badge">Gateway Authentication</span>
      </div>
      <button id="langBtn" class="lang-btn" type="button" onclick="toggleLang()">中文</button>
    </div>
    <h1>{title_esc}</h1>
    <p class="sub"><span id="t_sub_pre">Sign in with your gateway account to access </span><strong>{host_esc}</strong><span id="t_sub_post"></span></p>
    <div id="err" class="err"></div>

    <form id="step1" onsubmit="return doLogin(event)">
      <div class="field">
        <label id="t_user_lbl">Username</label>
        <input id="username" type="text" autocomplete="username" required autofocus placeholder="Enter username">
      </div>
      <div class="field">
        <label id="t_pass_lbl">Password</label>
        <input id="password" type="password" autocomplete="current-password" required placeholder="Enter password">
      </div>
      <button id="btn1" class="btn" type="submit">Sign in</button>
    </form>

    <form id="step2" class="hidden" onsubmit="return do2FA(event)">
      <div class="field">
        <label id="t_code_lbl">Two-factor code (6-digit TOTP or recovery code)</label>
        <input id="code" type="text" autocomplete="one-time-code" placeholder="000000">
      </div>
      <button id="btn2" class="btn" type="submit">Verify &amp; Continue</button>
      <button id="btn_back" class="btn btn-secondary" type="button" onclick="resetStep()">Back</button>
    </form>

    <div class="footer">Protected by rust-web-gw Access Gateway</div>
  </div>
<script>
const PAGE_TITLE = {title_json};
const RD = {rd_json};
const I18N = {{
  en: {{
    htmlLang: 'en',
    titleSuffix: 'Access Gateway',
    badge: 'Gateway Authentication',
    langBtn: '中文',
    subPre: 'Sign in with your gateway account to access ',
    subPost: '',
    userLbl: 'Username',
    userPh: 'Enter username',
    passLbl: 'Password',
    passPh: 'Enter password',
    signIn: 'Sign in',
    codeLbl: 'Two-factor code (6-digit TOTP or recovery code)',
    verify: 'Verify & Continue',
    back: 'Back',
    loginFailed: 'Sign in failed',
    verifyFailed: 'Verification failed',
    netErr: 'Network request failed, please try again'
  }},
  zh: {{
    htmlLang: 'zh-CN',
    titleSuffix: '安全访问网关',
    badge: '网关访问认证',
    langBtn: 'EN',
    subPre: '访问 ',
    subPost: ' 需要验证您的网关账号',
    userLbl: '用户名',
    userPh: '输入网关账号',
    passLbl: '密码',
    passPh: '输入登录密码',
    signIn: '登 录',
    codeLbl: '两步验证码 (TOTP 6位数字 或 恢复码)',
    verify: '验证并访问',
    back: '返回上一步',
    loginFailed: '登录失败',
    verifyFailed: '验证失败',
    netErr: '网络请求失败，请重试'
  }}
}};
let lang = (function() {{
  try {{ const s = localStorage.getItem('gw_portal_lang'); if (s === 'zh' || s === 'en') return s; }} catch (_) {{}}
  return /^zh/i.test(navigator.language || '') ? 'zh' : 'en';
}})();
function applyLang() {{
  const t = I18N[lang];
  document.documentElement.lang = t.htmlLang;
  document.title = PAGE_TITLE + ' - ' + t.titleSuffix;
  document.getElementById('t_badge').textContent = t.badge;
  document.getElementById('langBtn').textContent = t.langBtn;
  document.getElementById('t_sub_pre').textContent = t.subPre;
  document.getElementById('t_sub_post').textContent = t.subPost;
  document.getElementById('t_user_lbl').textContent = t.userLbl;
  document.getElementById('username').placeholder = t.userPh;
  document.getElementById('t_pass_lbl').textContent = t.passLbl;
  document.getElementById('password').placeholder = t.passPh;
  document.getElementById('btn1').textContent = t.signIn;
  document.getElementById('t_code_lbl').textContent = t.codeLbl;
  document.getElementById('btn2').textContent = t.verify;
  document.getElementById('btn_back').textContent = t.back;
}}
function toggleLang() {{
  lang = lang === 'en' ? 'zh' : 'en';
  try {{ localStorage.setItem('gw_portal_lang', lang); }} catch (_) {{}}
  applyLang();
}}
applyLang();
let tempToken = '';
function showErr(msg) {{
  const el = document.getElementById('err');
  if (!msg) {{ el.style.display = 'none'; el.textContent = ''; }}
  else {{ el.style.display = 'block'; el.textContent = msg; }}
}}
function resetStep() {{
  tempToken = '';
  showErr('');
  document.getElementById('step2').classList.add('hidden');
  document.getElementById('step1').classList.remove('hidden');
}}
async function doLogin(e) {{
  e.preventDefault();
  showErr('');
  const btn = document.getElementById('btn1');
  btn.disabled = true;
  try {{
    const res = await fetch('/__gw_auth/login', {{
      method: 'POST',
      headers: {{ 'Content-Type': 'application/json' }},
      body: JSON.stringify({{
        username: document.getElementById('username').value,
        password: document.getElementById('password').value,
        rd: RD
      }})
    }});
    const data = await res.json().catch(() => ({{}}));
    if (!res.ok) {{ showErr(data.error || I18N[lang].loginFailed); return false; }}
    if (data.requires_2fa) {{
      tempToken = data.temp_token;
      document.getElementById('step1').classList.add('hidden');
      document.getElementById('step2').classList.remove('hidden');
      document.getElementById('code').focus();
      return false;
    }}
    window.location.replace(data.redirect || RD || '/');
  }} catch (err) {{
    showErr(I18N[lang].netErr);
  }} finally {{
    btn.disabled = false;
  }}
  return false;
}}
async function do2FA(e) {{
  e.preventDefault();
  showErr('');
  const btn = document.getElementById('btn2');
  btn.disabled = true;
  try {{
    const res = await fetch('/__gw_auth/login', {{
      method: 'POST',
      headers: {{ 'Content-Type': 'application/json' }},
      body: JSON.stringify({{
        temp_token: tempToken,
        code: document.getElementById('code').value,
        rd: RD
      }})
    }});
    const data = await res.json().catch(() => ({{}}));
    if (!res.ok) {{ showErr(data.error || I18N[lang].verifyFailed); return false; }}
    window.location.replace(data.redirect || RD || '/');
  }} catch (err) {{
    showErr(I18N[lang].netErr);
  }} finally {{
    btn.disabled = false;
  }}
  return false;
}}
</script>
</body>
</html>"#
    )
}


/// Floating user / logout widget injected into proxied HTML pages (Shadow DOM, top-right corner).
const BAR_JS: &str = include_str!("portal_bar.js");

/// Tag that loads [`BAR_JS`]; inserted just before the last `</body>`.
const BAR_TAG: &str = "<script src=\"/__gw_auth/bar.js\" defer></script>";

/// Insert the widget script tag before the last `</body>` (case-insensitive).
/// Returns the input unchanged when no `</body>` is found.
pub fn inject_bar(raw: &[u8]) -> Vec<u8> {
    const NEEDLE: &[u8] = b"</body>";
    let pos = raw
        .windows(NEEDLE.len())
        .rposition(|w| w.eq_ignore_ascii_case(NEEDLE));
    let Some(pos) = pos else { return raw.to_vec() };
    let mut out = Vec::with_capacity(raw.len() + BAR_TAG.len());
    out.extend_from_slice(&raw[..pos]);
    out.extend_from_slice(BAR_TAG.as_bytes());
    out.extend_from_slice(&raw[pos..]);
    out
}
