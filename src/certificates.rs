//! Certificate storage, parsing and the REST API.

use crate::{auth::AuthUser, AppState};
use axum::{
    extract::{Path, State},
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::{delete, get, post},
    Json, Router,
};
use openssl::asn1::Asn1Time;
use pingora::tls::{
    pkey::{PKey, Private},
    x509::X509,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sqlx::{Row, SqlitePool};
use std::{collections::HashMap, sync::Arc};

/// A parsed certificate ready to be handed to the TLS handshake.
pub struct LoadedCert {
    pub leaf: X509,
    pub chain: Vec<X509>,
    pub key: PKey<Private>,
}

pub struct CertInfo {
    pub domains: Vec<String>,
    pub issuer: String,
    pub expires_at: i64,
}

#[allow(deprecated)]
pub fn parse_pem(cert_pem: &str, key_pem: &str) -> Result<(LoadedCert, CertInfo), String> {
    let mut certs = X509::stack_from_pem(cert_pem.as_bytes()).map_err(|e| format!("invalid certificate PEM: {e}"))?;
    if certs.is_empty() {
        return Err("no certificate found in PEM".into());
    }
    let leaf = certs.remove(0);
    let key = PKey::private_key_from_pem(key_pem.as_bytes()).map_err(|e| format!("invalid private key PEM: {e}"))?;
    let pubkey = leaf.public_key().map_err(|e| e.to_string())?;
    if !pubkey.public_eq(&key) {
        return Err("private key does not match certificate".into());
    }

    let mut domains: Vec<String> = leaf
        .subject_alt_names()
        .map(|s| s.iter().filter_map(|n| n.dnsname().map(|d| d.to_ascii_lowercase())).collect())
        .unwrap_or_default();
    if domains.is_empty() {
        if let Some(cn) = leaf.subject_name().entries_by_nid(pingora::tls::nid::Nid::COMMONNAME).next() {
            if let Ok(s) = cn.data().as_utf8() {
                domains.push(s.to_string().to_ascii_lowercase());
            }
        }
    }
    let issuer = leaf
        .issuer_name()
        .entries_by_nid(pingora::tls::nid::Nid::ORGANIZATIONNAME)
        .chain(leaf.issuer_name().entries_by_nid(pingora::tls::nid::Nid::COMMONNAME))
        .next()
        .and_then(|e| e.data().as_utf8().ok().map(|s| s.to_string()))
        .unwrap_or_else(|| "unknown".into());

    let now = Asn1Time::days_from_now(0).map_err(|e| e.to_string())?;
    let diff = now.diff(leaf.not_after()).map_err(|e| e.to_string())?;
    let expires_at = unix_now() + diff.days as i64 * 86400 + diff.secs as i64;

    Ok((LoadedCert { leaf, chain: certs, key }, CertInfo { domains, issuer, expires_at }))
}

pub fn unix_now() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64
}

/// Load every ready certificate from the database, keyed by id.
pub async fn load_all(pool: &SqlitePool) -> Result<HashMap<i64, Arc<LoadedCert>>, sqlx::Error> {
    let rows = sqlx::query("SELECT id, cert_pem, key_pem FROM certificates WHERE cert_pem != ''").fetch_all(pool).await?;
    let mut m = HashMap::new();
    for r in rows {
        let id: i64 = r.get("id");
        match parse_pem(r.get("cert_pem"), r.get("key_pem")) {
            Ok((c, _)) => {
                m.insert(id, Arc::new(c));
            }
            Err(e) => tracing::warn!("certificate {id} could not be loaded: {e}"),
        }
    }
    Ok(m)
}

/// Self-signed certificate served when no host matches the SNI name.
pub fn fallback_cert() -> anyhow::Result<LoadedCert> {
    let ck = rcgen::generate_simple_self_signed(vec!["localhost".to_string()])?;
    let (c, _) = parse_pem(&ck.cert.pem(), &ck.signing_key.serialize_pem()).map_err(anyhow::Error::msg)?;
    Ok(c)
}

// ---------------- API ----------------

pub struct ApiError(pub StatusCode, pub String);
impl ApiError {
    pub fn bad(m: impl Into<String>) -> Self {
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
struct CertOut {
    id: i64,
    name: String,
    provider: String,
    domains: Vec<String>,
    issuer: String,
    expires_at: i64,
    status: String,
    last_error: String,
    auto_renew: bool,
    acme_challenge: String,
    /// masked (credentials hidden); empty = direct
    proxy: String,
    note: String,
    in_use: i64,
    /// Next automatic renewal time (unix seconds); None = no automatic renewal.
    renew_at: Option<i64>,
}

async fn list(State(st): State<AppState>, _u: AuthUser) -> Result<Json<Vec<CertOut>>, ApiError> {
    let rows = sqlx::query(
        "SELECT c.id, c.name, c.provider, c.domains, c.issuer, c.expires_at, c.status, c.last_error, c.auto_renew,
                c.acme_challenge, c.acme_proxy, c.note,
                (SELECT COUNT(*) FROM proxy_hosts h WHERE h.certificate_id = c.id) +
                (SELECT COUNT(*) FROM redirection_hosts r WHERE r.certificate_id = c.id) AS in_use
         FROM certificates c ORDER BY c.id",
    )
    .fetch_all(&st.db)
    .await?;
    Ok(Json(
        rows.iter()
            .map(|r| {
                let provider: String = r.get("provider");
                let auto_renew: bool = r.get("auto_renew");
                let expires_at: i64 = r.get("expires_at");
                let acme = provider == "letsencrypt" || provider == "zerossl";
                CertOut {
                id: r.get("id"),
                name: r.get("name"),
                provider,
                domains: serde_json::from_str(r.get::<&str, _>("domains")).unwrap_or_default(),
                issuer: r.get("issuer"),
                expires_at,
                renew_at: (acme && auto_renew && expires_at > 0).then(|| expires_at - crate::acme::RENEW_BEFORE_SECS),
                status: r.get("status"),
                last_error: r.get("last_error"),
                auto_renew: r.get("auto_renew"),
                acme_challenge: r.get("acme_challenge"),
                proxy: crate::acme::mask_proxy(r.get::<&str, _>("acme_proxy")),
                note: r.try_get("note").unwrap_or_default(),
                in_use: r.get("in_use"),
                }
            })
            .collect(),
    ))
}

#[derive(Deserialize)]
struct CustomReq {
    name: String,
    certificate: String,
    private_key: String,
}

async fn upload(State(st): State<AppState>, u: AuthUser, Json(r): Json<CustomReq>) -> Result<Json<serde_json::Value>, ApiError> {
    let name = r.name.trim();
    if name.is_empty() {
        return Err(ApiError::bad("name is required"));
    }
    let (_, info) = parse_pem(&r.certificate, &r.private_key).map_err(ApiError::bad)?;
    let id = sqlx::query(
        "INSERT INTO certificates (name, provider, domains, issuer, expires_at, cert_pem, key_pem, status)
         VALUES (?, 'custom', ?, ?, ?, ?, ?, 'ready')",
    )
    .bind(name)
    .bind(serde_json::to_string(&info.domains).unwrap())
    .bind(&info.issuer)
    .bind(info.expires_at)
    .bind(&r.certificate)
    .bind(&r.private_key)
    .execute(&st.db)
    .await?
    .last_insert_rowid();
    crate::db::audit(&st.db, &u.username, "cert_upload", name).await;
    Ok(Json(json!({ "id": id })))
}

#[derive(Deserialize)]
struct AcmeReq {
    #[serde(default)]
    name: String,
    /// "letsencrypt" (default) or "zerossl"
    #[serde(default = "default_ca")]
    ca_provider: String,
    domains: Vec<String>,
    /// "http" or "dns"
    challenge: String,
    #[serde(default)]
    dns_provider: String,
    /// Provider credentials, e.g. {"api_token": "..."} (see `dns::fields`).
    #[serde(default)]
    dns_credentials: serde_json::Value,
    #[serde(default)]
    email: String,
    #[serde(default = "yes")]
    auto_renew: bool,
    /// Optional outbound proxy for this certificate's ACME/DNS requests, e.g. socks5://host:1080
    #[serde(default)]
    proxy: String,
    /// Optional manual ZeroSSL EAB credentials (if omitted, fetched automatically via email)
    #[serde(default)]
    eab_kid: String,
    #[serde(default)]
    eab_hmac_key: String,
}
fn default_ca() -> String {
    "letsencrypt".into()
}
fn yes() -> bool {
    true
}

async fn request_acme(State(st): State<AppState>, u: AuthUser, Json(r): Json<AcmeReq>) -> Result<Json<serde_json::Value>, ApiError> {
    let ca = r.ca_provider.trim().to_ascii_lowercase();
    let ca = if ca.is_empty() { "letsencrypt".to_string() } else { ca };
    if ca != "letsencrypt" && ca != "zerossl" {
        return Err(ApiError::bad("ca_provider must be letsencrypt or zerossl"));
    }
    let domains: Vec<String> = r.domains.iter().map(|d| d.trim().to_ascii_lowercase()).filter(|d| !d.is_empty()).collect();
    if domains.is_empty() {
        return Err(ApiError::bad("at least one domain is required"));
    }
    for d in &domains {
        if !crate::hosts::valid_domain(d) {
            return Err(ApiError::bad(format!("invalid domain: {d}")));
        }
    }
    match r.challenge.as_str() {
        "http" => {
            if domains.iter().any(|d| d.starts_with("*.")) {
                return Err(ApiError::bad("wildcard domains require the DNS challenge"));
            }
        }
        "dns" => {
            crate::dns::validate(&r.dns_provider, &r.dns_credentials).map_err(ApiError::bad)?;
        }
        _ => return Err(ApiError::bad("challenge must be http or dns")),
    }
    let email = r.email.trim();
    if !email.is_empty() && (!email.contains('@') || email.contains(char::is_whitespace)) {
        return Err(ApiError::bad("invalid email"));
    }
    let eab_kid = r.eab_kid.trim().to_string();
    let eab_hmac_key = r.eab_hmac_key.trim().to_string();
    if ca == "zerossl" {
        if (!eab_kid.is_empty() && eab_hmac_key.is_empty()) || (eab_kid.is_empty() && !eab_hmac_key.is_empty()) {
            return Err(ApiError::bad("eab_kid and eab_hmac_key must both be provided, or both left empty"));
        }
        if !eab_hmac_key.is_empty() {
            crate::acme::decode_eab_hmac(&eab_hmac_key).map_err(ApiError::bad)?;
        }
        if eab_kid.is_empty() && email.is_empty() {
            return Err(ApiError::bad("ZeroSSL requires either an email address or EAB credentials"));
        }
    }
    let proxy = r.proxy.trim().to_string();
    if !proxy.is_empty() {
        crate::acme::validate_proxy(&proxy).map_err(ApiError::bad)?;
    }
    let name = if r.name.trim().is_empty() { domains[0].clone() } else { r.name.trim().to_string() };
    let id = sqlx::query(
        "INSERT INTO certificates (name, provider, domains, status, auto_renew, acme_challenge, dns_provider, dns_credentials, acme_email, acme_proxy, eab_kid, eab_hmac_key)
         VALUES (?, ?, ?, 'pending', ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(&name)
    .bind(&ca)
    .bind(serde_json::to_string(&domains).unwrap())
    .bind(r.auto_renew)
    .bind(&r.challenge)
    .bind(&r.dns_provider)
    .bind(if r.challenge == "dns" { r.dns_credentials.to_string() } else { String::new() })
    .bind(email)
    .bind(&proxy)
    .bind(&eab_kid)
    .bind(&eab_hmac_key)
    .execute(&st.db)
    .await?
    .last_insert_rowid();
    crate::db::audit(&st.db, &u.username, "cert_request", &format!("{ca}:{}", domains.join(","))).await;
    tokio::spawn(crate::acme::issue(st, id));
    Ok(Json(json!({ "id": id })))
}

async fn renew(State(st): State<AppState>, u: AuthUser, Path(id): Path<i64>) -> Result<Json<serde_json::Value>, ApiError> {
    let status: Option<String> =
        sqlx::query_scalar("SELECT status FROM certificates WHERE id = ? AND provider IN ('letsencrypt', 'zerossl')").bind(id).fetch_optional(&st.db).await?;
    match status.as_deref() {
        None => return Err(ApiError(StatusCode::NOT_FOUND, "not found".into())),
        Some("pending") => return Err(ApiError(StatusCode::CONFLICT, "issuance already in progress".into())),
        _ => {}
    }
    crate::db::audit(&st.db, &u.username, "cert_renew", &id.to_string()).await;
    tokio::spawn(crate::acme::issue(st, id));
    Ok(Json(json!({ "ok": true })))
}

async fn remove(State(st): State<AppState>, u: AuthUser, Path(id): Path<i64>) -> Result<Json<serde_json::Value>, ApiError> {
    let used: i64 = sqlx::query_scalar(
        "SELECT (SELECT COUNT(*) FROM proxy_hosts WHERE certificate_id = ?) +
                (SELECT COUNT(*) FROM redirection_hosts WHERE certificate_id = ?)",
    )
    .bind(id)
    .bind(id)
    .fetch_one(&st.db)
    .await?;
    if used > 0 {
        return Err(ApiError(StatusCode::CONFLICT, "certificate is in use by a proxy or redirection host".into()));
    }
    let n = sqlx::query("DELETE FROM certificates WHERE id = ?").bind(id).execute(&st.db).await?.rows_affected();
    if n == 0 {
        return Err(ApiError(StatusCode::NOT_FOUND, "not found".into()));
    }
    crate::db::audit(&st.db, &u.username, "cert_delete", &id.to_string()).await;
    Ok(Json(json!({ "ok": true })))
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/", get(list))
        .route("/custom", post(upload))
        .route("/acme", post(request_acme))
        .route("/{id}/renew", post(renew))
        .route("/{id}/logs", get(crate::acme::list_logs))
        .route("/{id}", delete(remove))
}
