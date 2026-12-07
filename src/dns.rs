//! DNS-01 providers: publish and remove `_acme-challenge` TXT records, and wait until
//! a record is visible through public DoH resolvers.
//!
//! Supported: Cloudflare, DigitalOcean, Gandi, Porkbun, GoDaddy (token/key auth),
//! Aliyun DNS (RPC + HMAC-SHA1) and Tencent DNSPod (TC3-HMAC-SHA256).

use crate::acme::err_chain;
use base64::{engine::general_purpose::STANDARD, Engine};
use hmac::{Hmac, KeyInit, Mac};
use reqwest::StatusCode;
use serde_json::{json, Value};
use sha1::Sha1;
use sha2::{Digest, Sha256};
use std::{
    collections::{hash_map::RandomState, BTreeMap},
    hash::{BuildHasher, Hasher},
    time::{Duration, Instant},
};

pub const PROVIDERS: &[&str] = &["cloudflare", "digitalocean", "gandi", "porkbun", "godaddy", "aliyun", "tencent"];

const CF: &str = "https://api.cloudflare.com/client/v4";
const DO: &str = "https://api.digitalocean.com/v2";
const GANDI: &str = "https://api.gandi.net/v5/livedns";
const GODADDY: &str = "https://api.godaddy.com/v1";
const PORKBUN: &str = "https://api.porkbun.com/api/json/v3";
const ALIYUN: &str = "https://alidns.aliyuncs.com/";
const TENCENT_HOST: &str = "dnspod.tencentcloudapi.com";

/// Credential JSON keys required by each provider.
pub fn fields(provider: &str) -> &'static [&'static str] {
    match provider {
        "cloudflare" | "digitalocean" | "gandi" => &["api_token"],
        "porkbun" => &["api_key", "secret_api_key"],
        "godaddy" => &["api_key", "api_secret"],
        "aliyun" => &["access_key_id", "access_key_secret"],
        "tencent" => &["secret_id", "secret_key"],
        _ => &[],
    }
}

/// Check the provider name and that every required credential field is present.
pub fn validate(provider: &str, creds: &Value) -> Result<(), String> {
    if !PROVIDERS.contains(&provider) {
        return Err(format!("unsupported dns_provider: {provider}"));
    }
    for f in fields(provider) {
        if creds[*f].as_str().is_none_or(|s| s.trim().is_empty()) {
            return Err(format!("dns_credentials.{f} is required"));
        }
    }
    Ok(())
}

/// A TXT record that was published and must be removed after issuance.
#[derive(Clone, Debug)]
pub struct Published {
    /// Full record name, e.g. `_acme-challenge.example.com`.
    pub fqdn: String,
    /// Zone key used by the provider API (Cloudflare: zone id; others: zone name).
    pub zone: String,
    /// Zone name, e.g. `example.com`.
    pub zone_name: String,
    /// Record name relative to the zone, e.g. `_acme-challenge`.
    pub rr: String,
    pub value: String,
    /// Provider record id, when the provider has one.
    pub id: String,
}

pub struct Dns {
    http: reqwest::Client,
    provider: String,
    creds: BTreeMap<String, String>,
}

impl Dns {
    pub fn new(provider: &str, creds: &Value, http: reqwest::Client) -> Result<Self, String> {
        validate(provider, creds)?;
        let creds = fields(provider)
            .iter()
            .map(|f| (f.to_string(), creds[*f].as_str().unwrap_or_default().trim().to_string()))
            .collect();
        Ok(Self { http, provider: provider.to_string(), creds })
    }

    fn c(&self, key: &str) -> &str {
        self.creds.get(key).map(String::as_str).unwrap_or("")
    }

    /// Send a request and return (status, JSON body). Non-JSON bodies become a string value.
    async fn send(&self, req: reqwest::RequestBuilder) -> Result<(StatusCode, Value), String> {
        let resp = req.send().await.map_err(|e| format!("{} request failed: {}", self.provider, err_chain(&e)))?;
        let status = resp.status();
        let text = resp.text().await.map_err(|e| format!("{} bad response: {}", self.provider, err_chain(&e)))?;
        Ok((status, serde_json::from_str(&text).unwrap_or(Value::String(text))))
    }

    /// Send a request and require a 2xx status.
    async fn ok(&self, req: reqwest::RequestBuilder) -> Result<Value, String> {
        let (s, v) = self.send(req).await?;
        if s.is_success() {
            Ok(v)
        } else {
            Err(format!("{} error ({s}): {v}", self.provider))
        }
    }

    // ----- Cloudflare -----

    async fn cf(&self, req: reqwest::RequestBuilder) -> Result<Value, String> {
        let (s, v) = self.send(req.bearer_auth(self.c("api_token"))).await?;
        if v["success"].as_bool() == Some(true) {
            Ok(v)
        } else {
            Err(format!("cloudflare error ({s}): {}", v["errors"]))
        }
    }

    // ----- Porkbun -----

    async fn pb(&self, path: &str, body: Value) -> Result<Value, String> {
        let mut b = json!({ "apikey": self.c("api_key"), "secretapikey": self.c("secret_api_key") });
        if let (Some(dst), Some(src)) = (b.as_object_mut(), body.as_object()) {
            dst.extend(src.clone());
        }
        let (s, v) = self.send(self.http.post(format!("{PORKBUN}{path}")).json(&b)).await?;
        if s.is_success() && v["status"].as_str() == Some("SUCCESS") {
            Ok(v)
        } else {
            Err(format!("porkbun error ({s}): {v}"))
        }
    }

    // ----- Aliyun (RPC API, HMAC-SHA1 signature) -----

    async fn aliyun(&self, action: &str, params: &[(&str, &str)]) -> Result<Value, String> {
        let (iso, _) = utc(crate::certificates::unix_now());
        let nonce = nonce();
        let mut all: BTreeMap<String, String> = BTreeMap::new();
        for (k, v) in [
            ("Action", action),
            ("Format", "JSON"),
            ("Version", "2015-01-09"),
            ("AccessKeyId", self.c("access_key_id")),
            ("SignatureMethod", "HMAC-SHA1"),
            ("SignatureVersion", "1.0"),
            ("SignatureNonce", nonce.as_str()),
            ("Timestamp", iso.as_str()),
        ] {
            all.insert(k.to_string(), v.to_string());
        }
        for (k, v) in params {
            all.insert(k.to_string(), v.to_string());
        }
        let canon = all.iter().map(|(k, v)| format!("{}={}", pct(k), pct(v))).collect::<Vec<_>>().join("&");
        let to_sign = format!("GET&{}&{}", pct("/"), pct(&canon));
        let mut mac = <Hmac<Sha1>>::new_from_slice(format!("{}&", self.c("access_key_secret")).as_bytes())
            .expect("HMAC accepts keys of any length");
        mac.update(to_sign.as_bytes());
        let sig = STANDARD.encode(mac.finalize().into_bytes());
        let url = format!("{ALIYUN}?{canon}&Signature={}", pct(&sig));
        let (s, v) = self.send(self.http.get(url)).await?;
        if s.is_success() {
            Ok(v)
        } else {
            Err(format!("aliyun error ({s}): {v}"))
        }
    }

    // ----- Tencent DNSPod (TC3-HMAC-SHA256) -----

    async fn tc(&self, action: &str, payload: Value) -> Result<Value, String> {
        let ts = crate::certificates::unix_now();
        let (_, date) = utc(ts);
        let body = payload.to_string();
        let ct = "application/json; charset=utf-8";
        let canon_headers = format!("content-type:{ct}\nhost:{TENCENT_HOST}\nx-tc-action:{}\n", action.to_lowercase());
        let signed = "content-type;host;x-tc-action";
        let canon_req = format!("POST\n/\n\n{canon_headers}\n{signed}\n{}", hex_sha256(body.as_bytes()));
        let scope = format!("{date}/dnspod/tc3_request");
        let to_sign = format!("TC3-HMAC-SHA256\n{ts}\n{scope}\n{}", hex_sha256(canon_req.as_bytes()));
        let k_date = hmac_sha256(format!("TC3{}", self.c("secret_key")).as_bytes(), date.as_bytes());
        let k_service = hmac_sha256(&k_date, b"dnspod");
        let k_signing = hmac_sha256(&k_service, b"tc3_request");
        let sig = hex::encode(hmac_sha256(&k_signing, to_sign.as_bytes()));
        let auth = format!(
            "TC3-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={signed}, Signature={sig}",
            self.c("secret_id")
        );
        let req = self
            .http
            .post(format!("https://{TENCENT_HOST}/"))
            .header("Authorization", auth)
            .header("Content-Type", ct)
            .header("X-TC-Action", action)
            .header("X-TC-Version", "2021-03-23")
            .header("X-TC-Timestamp", ts.to_string())
            .body(body);
        let (s, v) = self.send(req).await?;
        let resp = &v["Response"];
        if let Some(err) = resp.get("Error") {
            return Err(format!("tencent error {}: {}", err["Code"], err["Message"]));
        }
        if !s.is_success() {
            return Err(format!("tencent error ({s}): {v}"));
        }
        Ok(resp.clone())
    }

    // ----- Gandi / GoDaddy: RRset-based (read-modify-write) -----

    async fn rrset_get(&self, zone: &str, rr: &str) -> Result<Vec<String>, String> {
        if self.provider == "gandi" {
            let (s, v) = self.send(self.http.get(format!("{GANDI}/domains/{zone}/records/{rr}/TXT")).bearer_auth(self.c("api_token"))).await?;
            if s == StatusCode::NOT_FOUND {
                return Ok(vec![]);
            }
            if !s.is_success() {
                return Err(format!("gandi error ({s}): {v}"));
            }
            Ok(strings(&v["rrset_values"]))
        } else {
            let (s, v) = self.send(self.godaddy(self.http.get(format!("{GODADDY}/domains/{zone}/records/TXT/{rr}")))).await?;
            if s == StatusCode::NOT_FOUND {
                return Ok(vec![]);
            }
            if !s.is_success() {
                return Err(format!("godaddy error ({s}): {v}"));
            }
            Ok(v.as_array().into_iter().flatten().filter_map(|r| r["data"].as_str().map(str::to_string)).collect())
        }
    }

    /// Replace the whole TXT RRset with `vals` (empty = delete for Gandi).
    async fn rrset_put(&self, zone: &str, rr: &str, vals: &[String]) -> Result<(), String> {
        if self.provider == "gandi" {
            let url = format!("{GANDI}/domains/{zone}/records/{rr}/TXT");
            if vals.is_empty() {
                self.ok(self.http.delete(url).bearer_auth(self.c("api_token"))).await?;
            } else {
                self.ok(self.http.put(url).bearer_auth(self.c("api_token")).json(&json!({ "rrset_ttl": 300, "rrset_values": vals }))).await?;
            }
        } else {
            let body: Vec<Value> = vals.iter().map(|v| json!({ "data": v, "ttl": 600 })).collect();
            self.ok(self.godaddy(self.http.put(format!("{GODADDY}/domains/{zone}/records/TXT/{rr}")).json(&body))).await?;
        }
        Ok(())
    }

    async fn rrset_add(&self, zone: &str, rr: &str, value: &str) -> Result<(), String> {
        let mut vals = self.rrset_get(zone, rr).await?;
        if !vals.iter().any(|v| v == value) {
            vals.push(value.to_string());
        }
        self.rrset_put(zone, rr, &vals).await
    }

    async fn rrset_remove(&self, zone: &str, rr: &str, value: &str) -> Result<(), String> {
        let mut vals = self.rrset_get(zone, rr).await?;
        vals.retain(|v| v != value);
        self.rrset_put(zone, rr, &vals).await
    }

    fn godaddy(&self, req: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
        req.header("Authorization", format!("sso-key {}:{}", self.c("api_key"), self.c("api_secret")))
    }

    // ----- zone discovery -----

    /// Does `name` exist as a zone for this account? Returns the zone key (Cloudflare: id).
    async fn zone_key(&self, name: &str) -> Result<Option<String>, String> {
        let token = self.c("api_token");
        match self.provider.as_str() {
            "cloudflare" => {
                let v = self.cf(self.http.get(format!("{CF}/zones?name={name}"))).await?;
                Ok(v["result"][0]["id"].as_str().map(str::to_string))
            }
            "digitalocean" => {
                let (s, v) = self.send(self.http.get(format!("{DO}/domains/{name}")).bearer_auth(token)).await?;
                present(&self.provider, s, &v).map(|ok| ok.then(|| name.to_string()))
            }
            "gandi" => {
                let (s, v) = self.send(self.http.get(format!("{GANDI}/domains/{name}")).bearer_auth(token)).await?;
                present(&self.provider, s, &v).map(|ok| ok.then(|| name.to_string()))
            }
            "godaddy" => {
                let (s, v) = self.send(self.godaddy(self.http.get(format!("{GODADDY}/domains/{name}")))).await?;
                present(&self.provider, s, &v).map(|ok| ok.then(|| name.to_string()))
            }
            "porkbun" => {
                self.pb(&format!("/dns/retrieve/{name}"), json!({})).await?;
                Ok(Some(name.to_string()))
            }
            "aliyun" => {
                self.aliyun("DescribeDomainInfo", &[("DomainName", name)]).await?;
                Ok(Some(name.to_string()))
            }
            "tencent" => {
                self.tc("DescribeDomain", json!({ "Domain": name })).await?;
                Ok(Some(name.to_string()))
            }
            other => Err(format!("unsupported dns_provider: {other}")),
        }
    }

    /// Walk up the labels of `domain` (without the TLD) and return (zone key, zone name).
    async fn find_zone(&self, domain: &str) -> Result<(String, String), String> {
        let labels: Vec<&str> = domain.split('.').collect();
        let mut errs = Vec::new();
        for i in 0..labels.len().saturating_sub(1) {
            let cand = labels[i..].join(".");
            match self.zone_key(&cand).await {
                Ok(Some(key)) => return Ok((key, cand)),
                Ok(None) => {}
                Err(e) => errs.push(format!("{cand}: {e}")),
            }
        }
        let detail = if errs.is_empty() { String::new() } else { format!(" ({})", errs.join("; ")) };
        Err(format!("no {} zone found for {domain}{detail}", self.provider))
    }

    // ----- public operations -----

    /// Publish `_acme-challenge.<domain>` TXT = `value`.
    pub async fn publish(&self, domain: &str, value: &str) -> Result<Published, String> {
        let base = domain.strip_prefix("*.").unwrap_or(domain);
        let fqdn = format!("_acme-challenge.{base}");
        let (zone, zone_name) = self.find_zone(base).await?;
        let rr = fqdn.strip_suffix(&format!(".{zone_name}")).unwrap_or(&fqdn).to_string();
        let id = match self.provider.as_str() {
            "cloudflare" => {
                let v = self
                    .cf(self.http.post(format!("{CF}/zones/{zone}/dns_records")).json(&json!({ "type": "TXT", "name": fqdn, "content": value, "ttl": 60 })))
                    .await?;
                v["result"]["id"].as_str().map(str::to_string).ok_or("cloudflare: missing record id")?
            }
            "digitalocean" => {
                let v = self
                    .ok(self
                        .http
                        .post(format!("{DO}/domains/{zone_name}/records"))
                        .bearer_auth(self.c("api_token"))
                        .json(&json!({ "type": "TXT", "name": rr, "data": value, "ttl": 60 })))
                    .await?;
                num_or_str(&v["domain_record"]["id"]).ok_or("digitalocean: missing record id")?
            }
            "gandi" | "godaddy" => {
                self.rrset_add(&zone_name, &rr, value).await?;
                String::new()
            }
            "porkbun" => {
                let v = self.pb(&format!("/dns/create/{zone_name}"), json!({ "name": rr, "type": "TXT", "content": value, "ttl": "600" })).await?;
                num_or_str(&v["id"]).ok_or("porkbun: missing record id")?
            }
            "aliyun" => {
                let v = self
                    .aliyun("AddDomainRecord", &[("DomainName", &zone_name), ("RR", &rr), ("Type", "TXT"), ("Value", value), ("TTL", "600")])
                    .await?;
                num_or_str(&v["RecordId"]).ok_or("aliyun: missing RecordId")?
            }
            "tencent" => {
                let v = self
                    .tc(
                        "CreateRecord",
                        json!({ "Domain": zone_name, "SubDomain": rr, "RecordType": "TXT", "RecordLine": "默认", "Value": value, "TTL": 600 }),
                    )
                    .await?;
                num_or_str(&v["RecordId"]).ok_or("tencent: missing RecordId")?
            }
            other => return Err(format!("unsupported dns_provider: {other}")),
        };
        Ok(Published { fqdn, zone, zone_name, rr, value: value.to_string(), id })
    }

    /// Remove a record previously returned by `publish`.
    pub async fn remove(&self, p: &Published) -> Result<(), String> {
        match self.provider.as_str() {
            "cloudflare" => self.cf(self.http.delete(format!("{CF}/zones/{}/dns_records/{}", p.zone, p.id))).await.map(|_| ()),
            "digitalocean" => self
                .ok(self.http.delete(format!("{DO}/domains/{}/records/{}", p.zone_name, p.id)).bearer_auth(self.c("api_token")))
                .await
                .map(|_| ()),
            "gandi" | "godaddy" => self.rrset_remove(&p.zone_name, &p.rr, &p.value).await,
            "porkbun" => self.pb(&format!("/dns/delete/{}/{}", p.zone_name, p.id), json!({})).await.map(|_| ()),
            "aliyun" => self.aliyun("DeleteDomainRecord", &[("RecordId", &p.id)]).await.map(|_| ()),
            "tencent" => {
                let id: u64 = p.id.parse().map_err(|_| "invalid tencent RecordId")?;
                self.tc("DeleteRecord", json!({ "Domain": p.zone_name, "RecordId": id })).await.map(|_| ())
            }
            other => Err(format!("unsupported dns_provider: {other}")),
        }
    }
}

/// Poll public DoH resolvers until `value` is visible at `fqdn` or `max` elapses.
/// Any resolver showing the record is enough. Returns whether it became visible.
pub async fn wait_visible(http: &reqwest::Client, fqdn: &str, value: &str, max: Duration) -> bool {
    let deadline = Instant::now() + max;
    loop {
        for url in [
            format!("https://dns.google/resolve?name={fqdn}&type=TXT"),
            format!("https://cloudflare-dns.com/dns-query?name={fqdn}&type=TXT"),
        ] {
            let req = http.get(&url).header("Accept", "application/dns-json").timeout(Duration::from_secs(10));
            let Ok(resp) = req.send().await else { continue };
            let Ok(v) = resp.json::<Value>().await else { continue };
            let seen = v["Answer"]
                .as_array()
                .is_some_and(|a| a.iter().any(|r| r["data"].as_str().is_some_and(|d| d.replace('"', "") == value)));
            if seen {
                return true;
            }
        }
        if Instant::now() >= deadline {
            return false;
        }
        tokio::time::sleep(Duration::from_secs(5)).await;
    }
}

// ----- helpers -----

/// `Ok(true)` = exists, `Ok(false)` = 404, other statuses are errors.
fn present(provider: &str, s: StatusCode, v: &Value) -> Result<bool, String> {
    if s.is_success() {
        Ok(true)
    } else if s == StatusCode::NOT_FOUND {
        Ok(false)
    } else {
        Err(format!("{provider} error ({s}): {v}"))
    }
}

fn strings(v: &Value) -> Vec<String> {
    v.as_array().into_iter().flatten().filter_map(|x| x.as_str().map(str::to_string)).collect()
}

fn num_or_str(v: &Value) -> Option<String> {
    match v {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

/// RFC 3986 percent-encoding as required by Aliyun signatures.
fn pct(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => out.push(b as char),
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

/// (ISO-8601 UTC timestamp, UTC date) for a unix timestamp.
fn utc(ts: i64) -> (String, String) {
    let t = time::OffsetDateTime::from_unix_timestamp(ts).unwrap_or(time::OffsetDateTime::UNIX_EPOCH);
    let date = format!("{:04}-{:02}-{:02}", t.year(), u8::from(t.month()), t.day());
    (format!("{date}T{:02}:{:02}:{:02}Z", t.hour(), t.minute(), t.second()), date)
}

fn nonce() -> String {
    let mut h = RandomState::new().build_hasher();
    h.write_u64(crate::certificates::unix_now() as u64);
    format!("{:016x}", h.finish())
}

fn hex_sha256(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

fn hmac_sha256(key: &[u8], msg: &[u8]) -> Vec<u8> {
    let mut m = <Hmac<Sha256>>::new_from_slice(key).expect("HMAC accepts keys of any length");
    m.update(msg);
    m.finalize().into_bytes().to_vec()
}
