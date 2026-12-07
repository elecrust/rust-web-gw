//! GeoIP lookup, manual upload, and DB-IP Lite / MaxMind GeoLite2 auto-updater.
//!
//! Both DB-IP Lite and MaxMind GeoLite2 share the `.mmdb` format, so a single
//! `maxminddb::Reader` handles both. A `City` database powers both country-level
//! access rules and city-level visitor map coordinates.

use crate::{auth::AuthUser, AppState};
use arc_swap::ArcSwap;
use axum::{
    body::Bytes,
    extract::{DefaultBodyLimit, State},
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::{get, post, put},
    Json, Router,
};
use flate2::read::GzDecoder;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sqlx::SqlitePool;
use std::{
    io::Read,
    net::IpAddr,
    path::Path,
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

const DB_PATH: &str = "data/geoip/geoip.mmdb";
const SETTINGS_KEY: &str = "geoip_config";
const MAX_UPLOAD_BYTES: usize = 200 * 1024 * 1024;
const AUTO_UPDATE_INTERVAL_SECS: i64 = 30 * 24 * 3600;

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
        tracing::error!("geoip db error: {e}");
        Self(StatusCode::INTERNAL_SERVER_ERROR, "database error".into())
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct GeoConfig {
    /// "dbip" | "maxmind"
    #[serde(default = "def_provider")]
    pub provider: String,
    /// "city" | "country"
    #[serde(default = "def_edition")]
    pub edition: String,
    #[serde(default)]
    pub license_key: String,
    #[serde(default)]
    pub auto_update: bool,
    #[serde(default)]
    pub updated_at: i64,
    #[serde(default)]
    pub last_error: String,
}

fn def_provider() -> String {
    "dbip".into()
}
fn def_edition() -> String {
    "city".into()
}

impl Default for GeoConfig {
    fn default() -> Self {
        Self {
            provider: def_provider(),
            edition: def_edition(),
            license_key: String::new(),
            auto_update: false,
            updated_at: 0,
            last_error: String::new(),
        }
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct GeoPoint {
    pub country: String,
    pub city: String,
    pub lat: f64,
    pub lon: f64,
}

pub struct LoadedGeoDb {
    reader: maxminddb::Reader<Vec<u8>>,
    pub db_type: String,
    pub build_epoch: u64,
    pub size_bytes: usize,
    pub has_city: bool,
}

pub struct GeoManager {
    db: SqlitePool,
    inner: ArcSwap<Option<LoadedGeoDb>>,
}

impl GeoManager {
    pub fn new(db: SqlitePool) -> Self {
        Self {
            db,
            inner: ArcSwap::from_pointee(None),
        }
    }

    pub fn load_from_disk(&self) -> Result<(), String> {
        let p = Path::new(DB_PATH);
        if !p.exists() {
            self.inner.store(Arc::new(None));
            return Ok(());
        }
        let bytes = std::fs::read(p).map_err(|e| format!("failed to read {DB_PATH}: {e}"))?;
        let loaded = parse_mmdb(bytes)?;
        self.inner.store(Arc::new(Some(loaded)));
        Ok(())
    }

    pub fn is_loaded(&self) -> bool {
        self.inner.load().is_some()
    }

    pub fn lookup_country(&self, ip: IpAddr) -> Option<String> {
        let g = self.inner.load();
        let db = g.as_ref().as_ref()?;
        let city: maxminddb::geoip2::City = db.reader.lookup(ip).ok()?;
        let iso = city
            .country
            .and_then(|c| c.iso_code)
            .or_else(|| city.registered_country.and_then(|c| c.iso_code))?;
        Some(iso.to_ascii_uppercase())
    }

    pub fn lookup_city(&self, ip: IpAddr) -> Option<GeoPoint> {
        let g = self.inner.load();
        let db = g.as_ref().as_ref()?;
        let rec: maxminddb::geoip2::City = db.reader.lookup(ip).ok()?;
        let country = rec
            .country
            .and_then(|c| c.iso_code)
            .or_else(|| rec.registered_country.and_then(|c| c.iso_code))
            .unwrap_or("")
            .to_ascii_uppercase();
        let city = rec
            .city
            .and_then(|c| c.names)
            .and_then(|n| {
                n.get("zh-CN")
                    .or_else(|| n.get("en"))
                    .or_else(|| n.values().next())
                    .map(|s| (*s).to_string())
            })
            .unwrap_or_default();
        let (lat, lon) = rec
            .location
            .and_then(|l| Some((l.latitude?, l.longitude?)))
            .unwrap_or((0.0, 0.0));
        if country.is_empty() && lat == 0.0 && lon == 0.0 {
            return None;
        }
        Some(GeoPoint { country, city, lat, lon })
    }

    pub async fn get_config(&self) -> GeoConfig {
        let v: Option<String> = sqlx::query_scalar("SELECT value FROM settings WHERE key = ?")
            .bind(SETTINGS_KEY)
            .fetch_optional(&self.db)
            .await
            .ok()
            .flatten();
        v.and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default()
    }

    async fn save_config(&self, cfg: &GeoConfig) -> Result<(), sqlx::Error> {
        sqlx::query(
            "INSERT INTO settings (key, value) VALUES (?, ?)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        )
        .bind(SETTINGS_KEY)
        .bind(serde_json::to_string(cfg).unwrap())
        .execute(&self.db)
        .await?;
        Ok(())
    }

    pub fn install_bytes(&self, raw: Vec<u8>) -> Result<(), String> {
        let mmdb = extract_mmdb(raw)?;
        let loaded = parse_mmdb(mmdb.clone())?;
        std::fs::create_dir_all("data/geoip").map_err(|e| format!("mkdir failed: {e}"))?;
        let tmp = format!("{DB_PATH}.tmp");
        std::fs::write(&tmp, &mmdb).map_err(|e| format!("write failed: {e}"))?;
        std::fs::rename(&tmp, DB_PATH).map_err(|e| format!("rename failed: {e}"))?;
        self.inner.store(Arc::new(Some(loaded)));
        Ok(())
    }

    pub fn status_json(&self, cfg: &GeoConfig) -> serde_json::Value {
        let g = self.inner.load();
        let meta = g.as_ref().as_ref().map(|d| {
            json!({
                "loaded": true,
                "db_type": d.db_type,
                "build_epoch": d.build_epoch,
                "size_bytes": d.size_bytes,
                "has_city": d.has_city,
            })
        });
        json!({
            "db": meta.unwrap_or_else(|| json!({ "loaded": false })),
            "config": cfg,
        })
    }
}

fn parse_mmdb(bytes: Vec<u8>) -> Result<LoadedGeoDb, String> {
    let size_bytes = bytes.len();
    let reader = maxminddb::Reader::from_source(bytes).map_err(|e| format!("invalid MMDB file: {e}"))?;
    let db_type = reader.metadata.database_type.clone();
    let build_epoch = reader.metadata.build_epoch;
    let has_city = db_type.to_ascii_lowercase().contains("city");
    Ok(LoadedGeoDb {
        reader,
        db_type,
        build_epoch,
        size_bytes,
        has_city,
    })
}

const MAX_DECOMPRESSED_BYTES: u64 = 512 * 1024 * 1024;

/// Accepts raw `.mmdb`, `.mmdb.gz`, or `.tar.gz` containing a `.mmdb` entry.
fn extract_mmdb(raw: Vec<u8>) -> Result<Vec<u8>, String> {
    if raw.len() < 4 {
        return Err("file is too small".into());
    }
    // Gzip magic bytes: 1f 8b
    if raw[0] == 0x1f && raw[1] == 0x8b {
        let gz = GzDecoder::new(&raw[..]);
        let mut decompressed = Vec::new();
        gz.take(MAX_DECOMPRESSED_BYTES + 1)
            .read_to_end(&mut decompressed)
            .map_err(|e| format!("gzip decompression failed: {e}"))?;
        if decompressed.len() as u64 > MAX_DECOMPRESSED_BYTES {
            return Err("decompressed GeoIP archive exceeds 512 MB limit".into());
        }
        // Check if decompressed payload is a tar archive (ustar at offset 257) or raw mmdb
        if decompressed.len() > 265 && &decompressed[257..262] == b"ustar" {
            let mut ar = tar::Archive::new(&decompressed[..]);
            for entry in ar.entries().map_err(|e| format!("invalid tar archive: {e}"))? {
                let entry = entry.map_err(|e| format!("tar entry error: {e}"))?;
                let path = entry.path().map_err(|e| e.to_string())?;
                if path.extension().is_some_and(|e| e.eq_ignore_ascii_case("mmdb")) {
                    let mut out = Vec::new();
                    entry
                        .take(MAX_DECOMPRESSED_BYTES + 1)
                        .read_to_end(&mut out)
                        .map_err(|e| format!("tar read failed: {e}"))?;
                    if out.len() as u64 > MAX_DECOMPRESSED_BYTES {
                        return Err("GeoIP .mmdb entry exceeds 512 MB limit".into());
                    }
                    return Ok(out);
                }
            }
            return Err("no .mmdb file found inside tar.gz archive".into());
        }
        return Ok(decompressed);
    }
    Ok(raw)
}

async fn download_and_install(geo: &GeoManager, cfg: &GeoConfig) -> Result<(), String> {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(120))
        .user_agent("rust-web-gw/0.1")
        .build()
        .map_err(|e| e.to_string())?;

    let bytes = match cfg.provider.as_str() {
        "dbip" => {
            let edition = if cfg.edition == "country" { "country" } else { "city" };
            let now = time::OffsetDateTime::now_utc();
            let (y, m) = (now.year(), u8::from(now.month()));
            let (py, pm) = if m == 1 { (y - 1, 12) } else { (y, m - 1) };
            let urls = [
                format!("https://download.db-ip.com/free/dbip-{edition}-lite-{y:04}-{m:02}.mmdb.gz"),
                format!("https://download.db-ip.com/free/dbip-{edition}-lite-{py:04}-{pm:02}.mmdb.gz"),
            ];
            let mut last_err = String::new();
            let mut got = None;
            for url in &urls {
                match client.get(url).send().await {
                    Ok(resp) if resp.status().is_success() => {
                        got = Some(resp.bytes().await.map_err(|e| e.to_string())?.to_vec());
                        break;
                    }
                    Ok(resp) => last_err = format!("HTTP {} for {url}", resp.status()),
                    Err(e) => last_err = e.to_string(),
                }
            }
            got.ok_or_else(|| format!("DB-IP download failed: {last_err}"))?
        }
        "maxmind" => {
            let key = cfg.license_key.trim();
            if key.is_empty() {
                return Err("MaxMind GeoLite2 requires a License Key".into());
            }
            let edition = if cfg.edition == "country" {
                "GeoLite2-Country"
            } else {
                "GeoLite2-City"
            };
            let url = format!(
                "https://download.maxmind.com/app/geoip_download?edition_id={edition}&license_key={key}&suffix=tar.gz"
            );
            let resp = client.get(&url).send().await.map_err(|e| e.to_string())?;
            if !resp.status().is_success() {
                return Err(format!("MaxMind download failed: HTTP {}", resp.status()));
            }
            resp.bytes().await.map_err(|e| e.to_string())?.to_vec()
        }
        other => return Err(format!("unknown provider: {other}")),
    };

    geo.install_bytes(bytes)?;
    Ok(())
}

/// Monthly background auto-update loop when `auto_update` is enabled.
pub async fn renewal_loop(geo: Arc<GeoManager>) {
    let mut tick = tokio::time::interval(Duration::from_secs(6 * 3600));
    loop {
        tick.tick().await;
        let mut cfg = geo.get_config().await;
        if !cfg.auto_update {
            continue;
        }
        if cfg.updated_at > 0 && now_secs() - cfg.updated_at < AUTO_UPDATE_INTERVAL_SECS {
            continue;
        }
        match download_and_install(&geo, &cfg).await {
            Ok(()) => {
                cfg.updated_at = now_secs();
                cfg.last_error.clear();
                let _ = geo.save_config(&cfg).await;
                tracing::info!("GeoIP database auto-updated ({}/{})", cfg.provider, cfg.edition);
            }
            Err(e) => {
                cfg.last_error = e.clone();
                let _ = geo.save_config(&cfg).await;
                tracing::warn!("GeoIP auto-update failed: {e}");
            }
        }
    }
}

// ---------------- Admin API ----------------

async fn get_status(State(st): State<AppState>, _u: AuthUser) -> Json<serde_json::Value> {
    let cfg = st.geo.get_config().await;
    Json(st.geo.status_json(&cfg))
}

#[derive(Deserialize)]
struct ConfigReq {
    provider: String,
    edition: String,
    #[serde(default)]
    license_key: String,
    #[serde(default)]
    auto_update: bool,
}

async fn update_config(
    State(st): State<AppState>,
    u: AuthUser,
    Json(r): Json<ConfigReq>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let provider = r.provider.trim().to_ascii_lowercase();
    if !matches!(provider.as_str(), "dbip" | "maxmind") {
        return Err(ApiError::bad("provider must be dbip or maxmind"));
    }
    let edition = r.edition.trim().to_ascii_lowercase();
    if !matches!(edition.as_str(), "city" | "country") {
        return Err(ApiError::bad("edition must be city or country"));
    }
    let mut cfg = st.geo.get_config().await;
    cfg.provider = provider;
    cfg.edition = edition;
    cfg.license_key = r.license_key.trim().to_string();
    cfg.auto_update = r.auto_update;
    st.geo.save_config(&cfg).await?;
    crate::db::audit(&st.db, &u.username, "geoip_config", &format!("{}/{}", cfg.provider, cfg.edition)).await;
    Ok(Json(st.geo.status_json(&cfg)))
}

async fn trigger_update(State(st): State<AppState>, u: AuthUser) -> Result<Json<serde_json::Value>, ApiError> {
    let mut cfg = st.geo.get_config().await;
    match download_and_install(&st.geo, &cfg).await {
        Ok(()) => {
            cfg.updated_at = now_secs();
            cfg.last_error.clear();
            st.geo.save_config(&cfg).await?;
            crate::db::audit(&st.db, &u.username, "geoip_update", &format!("{}/{}", cfg.provider, cfg.edition)).await;
            Ok(Json(st.geo.status_json(&cfg)))
        }
        Err(e) => {
            cfg.last_error = e.clone();
            let _ = st.geo.save_config(&cfg).await;
            Err(ApiError::bad(e))
        }
    }
}

async fn upload_db(State(st): State<AppState>, u: AuthUser, body: Bytes) -> Result<Json<serde_json::Value>, ApiError> {
    st.geo.install_bytes(body.to_vec()).map_err(ApiError::bad)?;
    let mut cfg = st.geo.get_config().await;
    cfg.updated_at = now_secs();
    cfg.last_error.clear();
    st.geo.save_config(&cfg).await?;
    crate::db::audit(&st.db, &u.username, "geoip_upload", &format!("{} bytes", body.len())).await;
    Ok(Json(st.geo.status_json(&cfg)))
}

async fn remove_db(State(st): State<AppState>, u: AuthUser) -> Result<Json<serde_json::Value>, ApiError> {
    let _ = std::fs::remove_file(DB_PATH);
    st.geo.inner.store(Arc::new(None));
    let mut cfg = st.geo.get_config().await;
    cfg.updated_at = 0;
    cfg.last_error.clear();
    st.geo.save_config(&cfg).await?;
    crate::db::audit(&st.db, &u.username, "geoip_delete", "").await;
    Ok(Json(st.geo.status_json(&cfg)))
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/", get(get_status).delete(remove_db))
        .route("/config", put(update_config))
        .route("/update", post(trigger_update))
        .route("/upload", post(upload_db).layer(DefaultBodyLimit::max(MAX_UPLOAD_BYTES)))
}

