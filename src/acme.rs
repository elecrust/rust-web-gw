//! Let's Encrypt / ZeroSSL issuance (HTTP-01 and DNS-01 via `dns` providers), per-certificate
//! outbound proxy, step-by-step issuance logs, and automatic renewal.

use crate::{
    auth::AuthUser,
    certificates::{parse_pem, unix_now},
    logs::now_ms,
    AppState,
};
use axum::{
    extract::{Path, State},
    http::StatusCode,
    Json,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use instant_acme::{
    Account, AccountCredentials, AuthorizationStatus, BodyWrapper, BytesResponse, ChallengeType,
    ExternalAccountKey, Identifier, LetsEncrypt, NewAccount, NewOrder, OrderStatus, RetryPolicy, ZeroSsl,
};
use serde::Serialize;
use serde_json::json;
use sqlx::{Row, SqlitePool};
use std::{future::Future, pin::Pin, time::Duration};

pub const RENEW_BEFORE_SECS: i64 = 30 * 86400;

fn directory_url(provider: &str) -> String {
    if let Ok(u) = std::env::var("GW_ACME_DIRECTORY") {
        if !u.is_empty() {
            return u;
        }
    }
    match provider {
        "zerossl" => ZeroSsl::Production.url().to_owned(),
        _ => LetsEncrypt::Production.url().to_owned(),
    }
}

fn zerossl_eab_url() -> String {
    std::env::var("GW_ZEROSSL_EAB_URL")
        .unwrap_or_else(|_| "https://api.zerossl.com/acme/eab-credentials-email".to_owned())
}

// ---------- outbound proxy ----------

/// Accepts socks5://, socks5h://, http:// and https:// URLs, optionally with user:pass@.
pub fn validate_proxy(p: &str) -> Result<(), String> {
    let bad = || "proxy must start with socks5://, socks5h://, http:// or https://".to_string();
    let (scheme, rest) = p.split_once("://").ok_or_else(bad)?;
    if !matches!(scheme, "socks5" | "socks5h" | "http" | "https") {
        return Err(bad());
    }
    // strip optional user:pass@, then require host[:port]
    let hostport = rest.rsplit_once('@').map(|(_, h)| h).unwrap_or(rest).trim_end_matches('/');
    let (host, port) = match hostport.rsplit_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (hostport, None),
    };
    if host.is_empty() {
        return Err("proxy host is missing".into());
    }
    if let Some(p) = port {
        if p.parse::<u16>().ok().filter(|&n| n > 0).is_none() {
            return Err("proxy port must be a number between 1 and 65535".into());
        }
    }
    reqwest::Proxy::all(p).map(|_| ()).map_err(|e| format!("invalid proxy URL: {}", err_chain(&e)))
}

/// Hide credentials for display and logs: socks5://user:pw@host:1080 -> socks5://***@host:1080
pub fn mask_proxy(p: &str) -> String {
    match (p.split_once("://"), p.rsplit_once('@')) {
        (Some((scheme, _)), Some((_, host))) => format!("{scheme}://***@{host}"),
        _ => p.to_string(),
    }
}

/// reqwest's top-level error hides the cause; include the source chain.
pub fn err_chain(e: &dyn std::error::Error) -> String {
    let mut s = e.to_string();
    let mut src = e.source();
    while let Some(c) = src {
        s.push_str(": ");
        s.push_str(&c.to_string());
        src = c.source();
    }
    s
}

/// Client for one certificate's issuance: through `proxy` if set, otherwise direct.
pub fn http_client(proxy: &str) -> Result<reqwest::Client, String> {
    let mut b = reqwest::Client::builder();
    if !proxy.is_empty() {
        validate_proxy(proxy)?;
        b = b.proxy(reqwest::Proxy::all(proxy).map_err(|e| err_chain(&e))?);
    }
    b.build().map_err(|e| err_chain(&e))
}

/// Adapts reqwest to instant-acme's HTTP abstraction so ACME traffic can go through the proxy.
struct ReqwestAcme(reqwest::Client);

impl instant_acme::HttpClient for ReqwestAcme {
    fn request(
        &self,
        req: http::Request<BodyWrapper<bytes::Bytes>>,
    ) -> Pin<Box<dyn Future<Output = Result<BytesResponse, instant_acme::Error>> + Send>> {
        let client = self.0.clone();
        Box::pin(async move {
            let (parts, body) = req.into_parts();
            // BodyWrapper's error type is Infallible, so collecting cannot fail.
            let payload = http_body_util::BodyExt::collect(body)
                .await
                .unwrap_or_else(|never| match never {})
                .to_bytes();
            let resp = client
                .request(parts.method, parts.uri.to_string())
                .headers(parts.headers)
                .body(payload)
                .send()
                .await
                .map_err(|e| instant_acme::Error::Other(Box::new(e)))?;
            let mut b = http::Response::builder().status(resp.status()).version(resp.version());
            for (k, v) in resp.headers() {
                b = b.header(k, v);
            }
            let body = resp.bytes().await.map_err(|e| instant_acme::Error::Other(Box::new(e)))?;
            let (parts, _) = b.body(()).map_err(|e| instant_acme::Error::Other(Box::new(e)))?.into_parts();
            Ok(BytesResponse { parts, body: Box::new(body) })
        })
    }
}

/// Fetch EAB (kid, hmac_key) from ZeroSSL using email when the user didn't supply manual EAB credentials.
async fn fetch_zerossl_eab(client: &reqwest::Client, email: &str) -> Result<(String, String), String> {
    if email.is_empty() {
        return Err("ZeroSSL requires an email (to auto-fetch EAB credentials) or manual EAB KID and HMAC Key".into());
    }
    let url = format!("{}?email={}", zerossl_eab_url(), email);
    let v: serde_json::Value = client
        .post(&url)
        .send()
        .await
        .map_err(|e| format!("failed to request ZeroSSL EAB endpoint: {}", err_chain(&e)))?
        .json()
        .await
        .map_err(|e| format!("failed to parse ZeroSSL EAB response: {}", err_chain(&e)))?;
    if v["success"].as_bool() == Some(false) {
        return Err(format!("ZeroSSL EAB endpoint returned an error: {v}"));
    }
    let kid = v["eab_kid"]
        .as_str()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| format!("ZeroSSL did not return eab_kid: {v}"))?;
    let hmac = v["eab_hmac_key"]
        .as_str()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| format!("ZeroSSL did not return eab_hmac_key: {v}"))?;
    Ok((kid.to_string(), hmac.to_string()))
}

pub fn decode_eab_hmac(b64: &str) -> Result<Vec<u8>, String> {
    let trimmed = b64.trim().trim_end_matches('=');
    URL_SAFE_NO_PAD
        .decode(trimmed)
        .or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(trimmed))
        .map_err(|e| format!("failed to Base64-decode EAB HMAC Key: {e}"))
}

async fn account(
    st: &AppState,
    id: i64,
    job: &Job,
    client: &reqwest::Client,
) -> Result<Account, String> {
    let dir = directory_url(&job.provider);
    let acct_id = if !job.eab_kid.is_empty() {
        format!("kid:{}", job.eab_kid)
    } else {
        job.email.clone()
    };
    let key = format!("acme_account:{dir}:{acct_id}");
    let builder = || Account::builder_with_http(Box::new(ReqwestAcme(client.clone())));
    if let Some(json) = sqlx::query_scalar::<_, String>("SELECT value FROM settings WHERE key = ?")
        .bind(&key)
        .fetch_optional(&st.db)
        .await
        .map_err(|e| err_chain(&e))?
    {
        let creds: AccountCredentials = serde_json::from_str(&json).map_err(|e| err_chain(&e))?;
        return builder().from_credentials(creds).await.map_err(|e| err_chain(&e));
    }

    let eab = if job.provider == "zerossl" {
        let (kid, hmac_b64) = if !job.eab_kid.is_empty() && !job.eab_hmac_key.is_empty() {
            log(&st.db, id, "info", &format!("using manual ZeroSSL EAB KID ({})", job.eab_kid)).await;
            (job.eab_kid.clone(), job.eab_hmac_key.clone())
        } else {
            log(&st.db, id, "info", &format!("fetching ZeroSSL EAB credentials via email {}", job.email)).await;
            let (k, h) = fetch_zerossl_eab(client, &job.email).await?;
            log(&st.db, id, "info", &format!("obtained ZeroSSL EAB KID: {k}")).await;
            (k, h)
        };
        let raw_key = decode_eab_hmac(&hmac_b64)?;
        Some(ExternalAccountKey::new(kid, &raw_key))
    } else {
        None
    };

    let contact = format!("mailto:{}", job.email);
    let contacts: Vec<&str> = if job.email.is_empty() { vec![] } else { vec![contact.as_str()] };
    let (acc, creds) = builder()
        .create(
            &NewAccount { contact: &contacts, terms_of_service_agreed: true, only_return_existing: false },
            dir,
            eab.as_ref(),
        )
        .await
        .map_err(|e| err_chain(&e))?;
    let json = serde_json::to_string(&creds).map_err(|e| err_chain(&e))?;
    sqlx::query("INSERT OR REPLACE INTO settings (key, value) VALUES (?, ?)")
        .bind(&key)
        .bind(json)
        .execute(&st.db)
        .await
        .map_err(|e| err_chain(&e))?;
    Ok(acc)
}

// ---------- issuance logs ----------

/// Append one line to the certificate's issuance log (shown in the UI).
async fn log(pool: &SqlitePool, id: i64, level: &str, msg: &str) {
    match level {
        "error" => tracing::error!("certificate {id}: {msg}"),
        _ => tracing::info!("certificate {id}: {msg}"),
    }
    let _ = sqlx::query("INSERT INTO cert_issue_logs (cert_id, ts, level, message) VALUES (?, ?, ?, ?)")
        .bind(id)
        .bind(now_ms())
        .bind(level)
        .bind(msg)
        .execute(pool)
        .await;
}

#[derive(Serialize, sqlx::FromRow)]
struct LogRow {
    id: i64,
    ts: i64,
    level: String,
    message: String,
}

pub async fn list_logs(State(st): State<AppState>, _u: AuthUser, Path(id): Path<i64>) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    let rows = sqlx::query_as::<_, LogRow>("SELECT id, ts, level, message FROM cert_issue_logs WHERE cert_id = ? ORDER BY id")
        .bind(id)
        .fetch_all(&st.db)
        .await
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": "database error" }))))?;
    Ok(Json(json!(rows)))
}

// ---------- issuance ----------

struct Job {
    provider: String,
    domains: Vec<String>,
    challenge: String,
    dns_provider: String,
    dns_credentials: String,
    email: String,
    proxy: String,
    eab_kid: String,
    eab_hmac_key: String,
}

/// Issue (or re-issue) the certificate row `id`. Updates status and the issuance log.
pub async fn issue(st: AppState, id: i64) {
    // The log shows the most recent attempt only.
    let _ = sqlx::query("DELETE FROM cert_issue_logs WHERE cert_id = ?").bind(id).execute(&st.db).await;
    let _ = sqlx::query("UPDATE certificates SET status = 'pending', last_error = '' WHERE id = ?")
        .bind(id)
        .execute(&st.db)
        .await;
    match run(&st, id).await {
        Ok(()) => {
            log(&st.db, id, "info", "certificate issued successfully").await;
            let _ = crate::routes::reload(&st).await;
        }
        Err(e) => {
            log(&st.db, id, "error", &format!("issuance failed: {e}")).await;
            let _ = sqlx::query("UPDATE certificates SET status = 'error', last_error = ? WHERE id = ?")
                .bind(&e)
                .bind(id)
                .execute(&st.db)
                .await;
            // A failed *renewal* keeps serving the old certificate.
            let _ = crate::routes::reload(&st).await;
        }
    }
}

/// Diagnose a non-ready order: log every authorization and challenge state, return a summary.
async fn diagnose(order: &mut instant_acme::Order, pool: &SqlitePool, id: i64) -> String {
    let mut problems = Vec::new();
    let mut authzs = order.authorizations();
    while let Some(a) = authzs.next().await {
        let Ok(a) = a else { continue };
        let ident = a.identifier().to_string();
        log(pool, id, "error", &format!("authorization {ident} status: {:?}", a.status)).await;
        for c in &a.challenges {
            if let Some(p) = &c.error {
                let msg = format!("{:?} challenge failed for {ident}: {p}", c.r#type);
                log(pool, id, "error", &msg).await;
                problems.push(msg);
            }
        }
    }
    problems.join("; ")
}

async fn run(st: &AppState, id: i64) -> Result<(), String> {
    let r = sqlx::query(
        "SELECT provider, domains, acme_challenge, dns_provider, dns_credentials, acme_email, acme_proxy, eab_kid, eab_hmac_key
         FROM certificates WHERE id = ? AND provider IN ('letsencrypt', 'zerossl')",
    )
    .bind(id)
    .fetch_optional(&st.db)
    .await
    .map_err(|e| err_chain(&e))?
    .ok_or("certificate not found")?;
    let job = Job {
        provider: r.get("provider"),
        domains: serde_json::from_str(r.get::<&str, _>("domains")).map_err(|e| err_chain(&e))?,
        challenge: r.get("acme_challenge"),
        dns_provider: r.get("dns_provider"),
        dns_credentials: r.get("dns_credentials"),
        email: r.get("acme_email"),
        proxy: r.get("acme_proxy"),
        eab_kid: r.get("eab_kid"),
        eab_hmac_key: r.get("eab_hmac_key"),
    };
    let dns = job.challenge == "dns";
    let ca_label = if job.provider == "zerossl" { "ZeroSSL" } else { "Let's Encrypt" };
    let method = if dns { format!("DNS-01 ({})", job.dns_provider) } else { "HTTP-01".to_string() };
    let proxy_desc = if job.proxy.is_empty() { "direct".to_string() } else { format!("proxy {}", mask_proxy(&job.proxy)) };
    log(&st.db, id, "info", &format!("starting issuance ({ca_label}): domains {}, challenge {method}, {proxy_desc}", job.domains.join(", "))).await;

    let client = http_client(&job.proxy).map_err(|e| format!("invalid proxy config: {e}"))?;
    let dns_client = if dns {
        let creds: serde_json::Value = serde_json::from_str(&job.dns_credentials).map_err(|_| "invalid DNS credentials format".to_string())?;
        Some(crate::dns::Dns::new(&job.dns_provider, &creds, client.clone())?)
    } else {
        None
    };

    let account = account(st, id, &job, &client).await.map_err(|e| format!("ACME account error: {e}"))?;
    log(&st.db, id, "info", "ACME account ready").await;
    let identifiers: Vec<Identifier> = job.domains.iter().map(|d| Identifier::Dns(d.clone())).collect();
    let mut order = account
        .new_order(&NewOrder::new(&identifiers))
        .await
        .map_err(|e| format!("failed to create order: {}", err_chain(&e)))?;
    log(&st.db, id, "info", "order created").await;

    // Cleanup bookkeeping.
    let mut http_tokens: Vec<String> = Vec::new();
    let mut dns_records: Vec<crate::dns::Published> = Vec::new();

    let result: Result<(String, String), String> = async {
        // Pass 1: publish challenge responses.
        {
            let mut authzs = order.authorizations();
            while let Some(a) = authzs.next().await {
                let mut a = a.map_err(|e| format!("failed to fetch authorization: {}", err_chain(&e)))?;
                match a.status {
                    AuthorizationStatus::Pending => {}
                    AuthorizationStatus::Valid => continue,
                    s => return Err(format!("unexpected authorization status: {s:?}")),
                }
                if dns {
                    let ch = a.challenge(ChallengeType::Dns01).ok_or("CA did not offer dns-01 challenge")?;
                    let domain = ch.identifier().to_string();
                    let value = ch.key_authorization().dns_value();
                    log(&st.db, id, "info", &format!("publishing TXT record _acme-challenge.{domain}")).await;
                    let Some(dc) = dns_client.as_ref() else { return Err("DNS client not initialized".into()) };
                    let rec = dc.publish(&domain, &value).await.map_err(|e| format!("failed to publish DNS record ({domain}): {e}"))?;
                    log(&st.db, id, "info", &format!("TXT record created (zone {})", rec.zone_name)).await;
                    dns_records.push(rec);
                } else {
                    let ch = a.challenge(ChallengeType::Http01).ok_or("CA did not offer http-01 challenge")?;
                    let ka = ch.key_authorization().as_str().to_string();
                    let token = ch.token.clone();
                    log(&st.db, id, "info", &format!("preparing HTTP-01 challenge /.well-known/acme-challenge/{token}")).await;
                    st.challenges.lock().unwrap().insert(token.clone(), ka);
                    http_tokens.push(token);
                }
            }
        }
        if dns {
            // Poll public resolvers until each record is visible (max wait per record, default 120s).
            let max = Duration::from_secs(std::env::var("GW_ACME_DNS_WAIT").ok().and_then(|v| v.parse().ok()).unwrap_or(120));
            for rec in &dns_records {
                log(&st.db, id, "info", &format!("waiting for TXT record propagation: {} (max {}s)", rec.fqdn, max.as_secs())).await;
                if crate::dns::wait_visible(&client, &rec.fqdn, &rec.value, max).await {
                    log(&st.db, id, "info", &format!("TXT record propagated: {}", rec.fqdn)).await;
                } else {
                    log(&st.db, id, "error", &format!("timed out waiting for TXT record on public DNS: {}, proceeding with CA validation anyway", rec.fqdn)).await;
                }
            }
        }
        // Pass 2: tell the CA to validate.
        {
            let kind = if dns { ChallengeType::Dns01 } else { ChallengeType::Http01 };
            let mut authzs = order.authorizations();
            while let Some(a) = authzs.next().await {
                let mut a = a.map_err(|e| format!("failed to fetch authorization: {}", err_chain(&e)))?;
                if a.status != AuthorizationStatus::Pending {
                    continue;
                }
                let mut ch = a.challenge(kind.clone()).ok_or("CA challenge no longer available")?;
                let domain = ch.identifier().to_string();
                log(&st.db, id, "info", &format!("notifying CA to validate {domain}")).await;
                ch.set_ready().await.map_err(|e| format!("failed to notify CA for validation ({domain}): {}", err_chain(&e)))?;
            }
        }
        log(&st.db, id, "info", "waiting for CA validation").await;
        let status = order.poll_ready(&RetryPolicy::default()).await.map_err(|e| format!("failed while polling order: {}", err_chain(&e)))?;
        if status != OrderStatus::Ready {
            let detail = diagnose(&mut order, &st.db, id).await;
            return Err(if detail.is_empty() {
                format!("order not ready (status {status:?})")
            } else {
                format!("order not ready (status {status:?}): {detail}")
            });
        }
        log(&st.db, id, "info", "CA validation passed, submitting CSR").await;
        let key_pem = order.finalize().await.map_err(|e| format!("failed to submit CSR: {}", err_chain(&e)))?;
        let cert_pem = order.poll_certificate(&RetryPolicy::default()).await.map_err(|e| format!("failed to download certificate: {}", err_chain(&e)))?;
        log(&st.db, id, "info", "certificate downloaded").await;
        Ok((cert_pem, key_pem))
    }
    .await;

    // Always clean up published challenges.
    for t in &http_tokens {
        st.challenges.lock().unwrap().remove(t);
    }
    if let Some(dc) = &dns_client {
        for rec in &dns_records {
            match dc.remove(rec).await {
                Ok(()) => log(&st.db, id, "info", &format!("cleaned up TXT record: {}", rec.fqdn)).await,
                Err(e) => log(&st.db, id, "error", &format!("failed to clean up TXT record (you may delete {} manually): {e}", rec.fqdn)).await,
            }
        }
    }

    let (cert_pem, key_pem) = result?;
    let (_, info) = parse_pem(&cert_pem, &key_pem)?;
    sqlx::query(
        "UPDATE certificates SET cert_pem = ?, key_pem = ?, issuer = ?, expires_at = ?, status = 'ready', last_error = '' WHERE id = ?",
    )
    .bind(&cert_pem)
    .bind(&key_pem)
    .bind(&info.issuer)
    .bind(info.expires_at)
    .bind(id)
    .execute(&st.db)
    .await
    .map_err(|e| err_chain(&e))?;
    Ok(())
}

/// Background task: renew Let's Encrypt certificates that expire within 30 days.
pub async fn renewal_loop(st: AppState) {
    // Certificates stuck in 'pending' from a previous run (process died mid-issuance) are marked failed.
    let _ = sqlx::query("UPDATE certificates SET status = 'error', last_error = 'interrupted by restart' WHERE status = 'pending'")
        .execute(&st.db)
        .await;
    loop {
        let due: Vec<i64> = sqlx::query_scalar(
            "SELECT id FROM certificates WHERE provider IN ('letsencrypt', 'zerossl') AND auto_renew = 1 AND status != 'pending'
             AND (cert_pem = '' OR expires_at < ?)",
        )
        .bind(unix_now() + RENEW_BEFORE_SECS)
        .fetch_all(&st.db)
        .await
        .unwrap_or_default();
        for id in due {
            tracing::info!("renewing certificate {id}");
            issue(st.clone(), id).await;
        }
        tokio::time::sleep(Duration::from_secs(6 * 3600)).await;
    }
}
