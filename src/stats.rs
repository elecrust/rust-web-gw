//! Dashboard statistics, computed on demand from `access_logs` plus resource counts.

use crate::{auth::AuthUser, logs::{now_ms, ApiError}, AppState};
use axum::{
    extract::{Query, State},
    routing::get,
    Json, Router,
};
use serde::{Deserialize, Serialize};
use serde_json::json;

#[derive(Deserialize)]
pub struct SummaryQuery {
    /// time window in hours (1..=720), default 24
    pub hours: Option<i64>,
    /// trend bucket: "hour" | "day" | "auto" (default: hourly up to 48h, daily beyond)
    pub bucket: Option<String>,
}

#[derive(sqlx::FromRow)]
struct Totals {
    total: i64,
    c4xx: i64,
    c5xx: i64,
    avg_ms: f64,
    bytes: i64,
    clients: i64,
}

#[derive(sqlx::FromRow)]
struct BucketRow {
    bucket: i64,
    total: i64,
    c4xx: i64,
    c5xx: i64,
}

#[derive(Serialize, sqlx::FromRow)]
struct HostStat {
    host: String,
    total: i64,
    c5xx: i64,
}

#[derive(Serialize, sqlx::FromRow)]
struct StatusStat {
    status: i64,
    total: i64,
}

#[derive(sqlx::FromRow)]
struct Resources {
    hosts: i64,
    hosts_enabled: i64,
    redirects: i64,
    redirects_enabled: i64,
    streams: i64,
    streams_enabled: i64,
    certs: i64,
    certs_expiring: i64,
    access_lists: i64,
    users: i64,
}

async fn summary(State(st): State<AppState>, _u: AuthUser, Query(q): Query<SummaryQuery>) -> Result<Json<serde_json::Value>, ApiError> {
    let hours = q.hours.unwrap_or(24).clamp(1, 720);
    let now = now_ms();
    let since = now - hours * 3_600_000;
    // explicit "hour"/"day" from the client wins; "auto" (or missing) picks hourly for windows up to 2 days
    let bucket_ms: i64 = match q.bucket.as_deref() {
        Some("hour") => 3_600_000,
        Some("day") => 86_400_000,
        _ if hours <= 48 => 3_600_000,
        _ => 86_400_000,
    };

    let totals: Totals = sqlx::query_as(
        "SELECT COUNT(*) AS total,
                COALESCE(SUM(CASE WHEN status BETWEEN 400 AND 499 THEN 1 ELSE 0 END), 0) AS c4xx,
                COALESCE(SUM(CASE WHEN status >= 500 THEN 1 ELSE 0 END), 0) AS c5xx,
                COALESCE(AVG(duration_ms), 0.0) AS avg_ms,
                COALESCE(SUM(bytes_sent), 0) AS bytes,
                COUNT(DISTINCT client_ip) AS clients
         FROM access_logs WHERE ts >= ?",
    )
    .bind(since)
    .fetch_one(&st.db)
    .await?;

    let buckets: Vec<BucketRow> = sqlx::query_as(
        "SELECT (ts / ?) * ? AS bucket, COUNT(*) AS total,
                COALESCE(SUM(CASE WHEN status BETWEEN 400 AND 499 THEN 1 ELSE 0 END), 0) AS c4xx,
                COALESCE(SUM(CASE WHEN status >= 500 THEN 1 ELSE 0 END), 0) AS c5xx
         FROM access_logs WHERE ts >= ? GROUP BY bucket ORDER BY bucket",
    )
    .bind(bucket_ms)
    .bind(bucket_ms)
    .bind(since)
    .fetch_all(&st.db)
    .await?;

    // Fill empty buckets so the chart has a continuous x-axis.
    let mut timeline = Vec::new();
    let first = (since / bucket_ms) * bucket_ms;
    let last = (now / bucket_ms) * bucket_ms;
    let mut t = first;
    while t <= last {
        let (total, c4xx, c5xx) = buckets
            .iter()
            .find(|b| b.bucket == t)
            .map(|b| (b.total, b.c4xx, b.c5xx))
            .unwrap_or((0, 0, 0));
        timeline.push(json!({ "ts_ms": t, "total": total, "c4xx": c4xx, "c5xx": c5xx }));
        t += bucket_ms;
    }

    let top_hosts: Vec<HostStat> = sqlx::query_as(
        "SELECT host, COUNT(*) AS total, COALESCE(SUM(CASE WHEN status >= 500 THEN 1 ELSE 0 END), 0) AS c5xx
         FROM access_logs WHERE ts >= ? GROUP BY host ORDER BY total DESC LIMIT 10",
    )
    .bind(since)
    .fetch_all(&st.db)
    .await?;

    let status_codes: Vec<StatusStat> = sqlx::query_as(
        "SELECT status, COUNT(*) AS total FROM access_logs WHERE ts >= ? GROUP BY status ORDER BY total DESC LIMIT 10",
    )
    .bind(since)
    .fetch_all(&st.db)
    .await?;

    let res: Resources = sqlx::query_as(
        "SELECT (SELECT COUNT(*) FROM proxy_hosts) AS hosts,
                (SELECT COUNT(*) FROM proxy_hosts WHERE enabled = 1) AS hosts_enabled,
                (SELECT COUNT(*) FROM redirection_hosts) AS redirects,
                (SELECT COUNT(*) FROM redirection_hosts WHERE enabled = 1) AS redirects_enabled,
                (SELECT COUNT(*) FROM streams) AS streams,
                (SELECT COUNT(*) FROM streams WHERE enabled = 1) AS streams_enabled,
                (SELECT COUNT(*) FROM certificates) AS certs,
                (SELECT COUNT(*) FROM certificates WHERE expires_at > 0 AND expires_at < ?) AS certs_expiring,
                (SELECT COUNT(*) FROM access_lists) AS access_lists,
                (SELECT COUNT(*) FROM users) AS users",
    )
    .bind(now / 1000 + 30 * 86_400)
    .fetch_one(&st.db)
    .await?;

    Ok(Json(json!({
        "hours": hours,
        "bucket_ms": bucket_ms,
        "totals": {
            "requests": totals.total,
            "c4xx": totals.c4xx,
            "c5xx": totals.c5xx,
            "avg_ms": totals.avg_ms,
            "bytes": totals.bytes,
            "clients": totals.clients,
        },
        "resources": {
            "hosts": res.hosts,
            "hosts_enabled": res.hosts_enabled,
            "redirects": res.redirects,
            "redirects_enabled": res.redirects_enabled,
            "streams": res.streams,
            "streams_enabled": res.streams_enabled,
            "certs": res.certs,
            "certs_expiring": res.certs_expiring,
            "access_lists": res.access_lists,
            "users": res.users,
        },
        "timeline": timeline,
        "top_hosts": top_hosts,
        "status_codes": status_codes,
    })))
}

#[derive(sqlx::FromRow)]
struct IpStat {
    client_ip: String,
    total: i64,
    blocked: i64,
}

async fn geo_stats(State(st): State<AppState>, _u: AuthUser, Query(q): Query<SummaryQuery>) -> Result<Json<serde_json::Value>, ApiError> {
    let hours = q.hours.unwrap_or(24).clamp(1, 24 * 90);
    let now = crate::logs::now_ms();
    let since = now - hours * 3_600_000;

    let loaded = st.geo.is_loaded();
    let rows: Vec<IpStat> = sqlx::query_as(
        "SELECT client_ip, COUNT(*) AS total,
                COALESCE(SUM(CASE WHEN status = 403 THEN 1 ELSE 0 END), 0) AS blocked
         FROM access_logs WHERE ts >= ? AND client_ip != ''
         GROUP BY client_ip ORDER BY total DESC LIMIT 2000",
    )
    .bind(since)
    .fetch_all(&st.db)
    .await?;

    let mut countries: std::collections::HashMap<String, (i64, i64, i64)> = std::collections::HashMap::new();
    let mut cities: std::collections::HashMap<(String, String, i64, i64), (f64, f64, i64, i64, i64)> =
        std::collections::HashMap::new();
    let mut private_requests: i64 = 0;

    for r in rows {
        let Ok(ip) = r.client_ip.parse::<std::net::IpAddr>() else { continue };
        if crate::ip_ban::is_private_or_loopback(ip) {
            private_requests += r.total;
            continue;
        }
        let Some(pt) = st.geo.lookup_city(ip) else { continue };
        if !pt.country.is_empty() {
            let e = countries.entry(pt.country.clone()).or_insert((0, 0, 0));
            e.0 += r.total;
            e.1 += r.blocked;
            e.2 += 1;
        }
        if pt.lat != 0.0 || pt.lon != 0.0 {
            // Group nearby coordinates (~10km) when city name is empty or identical
            let klat = (pt.lat * 10.0).round() as i64;
            let klon = (pt.lon * 10.0).round() as i64;
            let key = (pt.country.clone(), pt.city.clone(), klat, klon);
            let e = cities.entry(key).or_insert((pt.lat, pt.lon, 0, 0, 0));
            e.2 += r.total;
            e.3 += r.blocked;
            e.4 += 1;
        }
    }

    let mut country_list: Vec<_> = countries
        .into_iter()
        .map(|(code, (requests, blocked, ips))| json!({ "code": code, "requests": requests, "blocked": blocked, "ips": ips }))
        .collect();
    country_list.sort_by(|a, b| b["requests"].as_i64().cmp(&a["requests"].as_i64()));

    let mut city_list: Vec<_> = cities
        .into_iter()
        .map(|((country, city, _, _), (lat, lon, requests, blocked, ips))| {
            json!({ "country": country, "city": city, "lat": lat, "lon": lon, "requests": requests, "blocked": blocked, "ips": ips })
        })
        .collect();
    city_list.sort_by(|a, b| b["requests"].as_i64().cmp(&a["requests"].as_i64()));
    city_list.truncate(200);

    Ok(Json(json!({
        "loaded": loaded,
        "hours": hours,
        "private_requests": private_requests,
        "countries": country_list,
        "cities": city_list,
    })))
}

pub fn router() -> Router<AppState> {
    Router::new().route("/summary", get(summary)).route("/geo", get(geo_stats))
}
