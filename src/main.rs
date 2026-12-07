mod tunnel_client;

#[cfg(unix)]
mod access;
#[cfg(unix)]
mod acme;
#[cfg(unix)]
mod auth;
#[cfg(unix)]
mod certificates;
#[cfg(unix)]
mod db;
#[cfg(unix)]
mod dns;
#[cfg(unix)]
mod geoip;
#[cfg(unix)]
mod headers;
#[cfg(unix)]
mod hosts;
#[cfg(unix)]
mod ip_ban;
#[cfg(unix)]
mod logs;
#[cfg(unix)]
mod portal;
#[cfg(unix)]
mod proxy;
#[cfg(unix)]
mod redirects;
#[cfg(unix)]
mod routes;
#[cfg(unix)]
mod static_pages;
#[cfg(unix)]
mod stats;
#[cfg(unix)]
mod subpath;
#[cfg(unix)]
mod streams;
#[cfg(unix)]
mod tunnel;
#[cfg(unix)]
mod users;

#[cfg(unix)]
use arc_swap::ArcSwap;
#[cfg(unix)]
use axum::{
    Router,
    http::{StatusCode, Uri, header},
    response::{IntoResponse, Response},
};
#[cfg(unix)]
use pingora::{listeners::tls::TlsSettings, prelude::*, services::listening::Service};
#[cfg(unix)]
use rust_embed::RustEmbed;
#[cfg(unix)]
use sqlx::SqlitePool;
#[cfg(unix)]
use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
};

#[cfg(unix)]
#[derive(RustEmbed)]
#[folder = "ui/"]
struct Assets;

#[cfg(unix)]
#[derive(Clone)]
pub struct AppState {
    pub db: SqlitePool,
    pub jwt_secret: Arc<Vec<u8>>,
    /// throttle key -> (failure count, lock-until unix ts)
    pub fails: Arc<Mutex<HashMap<String, (u32, u64)>>>,
    /// Live routing table read by the Pingora data plane.
    pub routes: Arc<ArcSwap<routes::RouteTable>>,
    /// Pending ACME HTTP-01 challenges served by the data plane.
    pub challenges: proxy::Challenges,
    /// Dynamic L4 TCP/UDP port forwarding manager.
    pub streams: Arc<streams::StreamManager>,
    /// Built-in reverse tunnel (FRP-like NAT traversal) manager.
    pub tunnels: Arc<tunnel::TunnelManager>,
    /// Automatic 404-frequency IP ban manager.
    pub bans: Arc<ip_ban::BanManager>,
    /// GeoIP database manager (DB-IP Lite / MaxMind GeoLite2).
    pub geo: Arc<geoip::GeoManager>,
    /// Public HTTP listen port (`GW_HTTP_ADDR`). Standard 80 is omitted from admin links.
    pub http_port: u16,
    /// Public HTTPS listen port (`GW_HTTPS_ADDR`). Standard 443 is omitted from admin links.
    pub https_port: u16,
}

#[cfg(unix)]
async fn static_handler(uri: Uri) -> Response {
    let path = uri.path().trim_start_matches('/');
    let path = if path.is_empty() { "index.html" } else { path };
    match Assets::get(path) {
        Some(f) => {
            let mime = mime_guess::from_path(path).first_or_octet_stream();
            (
                [(header::CONTENT_TYPE, mime.to_string())],
                f.data.into_owned(),
            )
                .into_response()
        }
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

#[cfg(unix)]
#[derive(serde::Deserialize)]
struct NoteBody {
    #[serde(default)]
    note: String,
}

#[cfg(unix)]
async fn update_note_handler(
    axum::extract::State(st): axum::extract::State<AppState>,
    u: auth::AuthUser,
    axum::extract::Path((kind, id)): axum::extract::Path<(String, i64)>,
    axum::Json(body): axum::Json<NoteBody>,
) -> Response {
    let sql = match kind.as_str() {
        "hosts" => "UPDATE proxy_hosts SET note = ? WHERE id = ?",
        "streams" => "UPDATE streams SET note = ? WHERE id = ?",
        "tunnel_nodes" => "UPDATE tunnel_nodes SET note = ? WHERE id = ?",
        "tunnel_forwards" => "UPDATE tunnel_forwards SET note = ? WHERE id = ?",
        "redirects" => "UPDATE redirection_hosts SET note = ? WHERE id = ?",
        "access" => "UPDATE access_lists SET note = ? WHERE id = ?",
        "users" => "UPDATE users SET note = ? WHERE id = ?",
        "certs" => "UPDATE certificates SET note = ? WHERE id = ?",
        "static" => "UPDATE static_pages SET note = ? WHERE id = ?",
        _ => {
            return (
                StatusCode::BAD_REQUEST,
                axum::Json(serde_json::json!({ "error": "invalid resource kind" })),
            )
                .into_response();
        }
    };
    let note: String = body.note.trim().chars().take(4096).collect();
    match sqlx::query(sqlx::AssertSqlSafe(sql))
        .bind(&note)
        .bind(id)
        .execute(&st.db)
        .await
    {
        Ok(res) if res.rows_affected() > 0 => {
            db::audit(&st.db, &u.username, "note_update", &format!("{kind}#{id}")).await;
            axum::Json(serde_json::json!({ "ok": true, "note": note })).into_response()
        }
        Ok(_) => (
            StatusCode::NOT_FOUND,
            axum::Json(serde_json::json!({ "error": "not found" })),
        )
            .into_response(),
        Err(e) => {
            tracing::error!("note update db error: {e}");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                axum::Json(serde_json::json!({ "error": "database error" })),
            )
                .into_response()
        }
    }
}

fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();

    // Single-binary client mode: `./rust-web-gw client --server <host:port> --token <token>`
    let cli_args: Vec<String> = std::env::args().skip(1).collect();
    if cli_args
        .first()
        .is_some_and(|a| a == "client" || a == "--client" || a == "-c")
    {
        return tunnel_client::run_client_cli(cli_args.into_iter().skip(1).collect());
    }

    #[cfg(unix)]
    {
        run_server()
    }

    #[cfg(not(unix))]
    {
        if !cli_args.is_empty() {
            return tunnel_client::run_client_cli(cli_args);
        }
        eprintln!("Windows builds of rust-web-gw only support reverse tunnel client mode.");
        tunnel_client::print_client_usage();
        std::process::exit(1);
    }
}

#[cfg(unix)]
fn run_server() -> anyhow::Result<()> {

    let db_url = std::env::var("GW_DATABASE").unwrap_or_else(|_| "sqlite://data/gw.db".into());
    let admin_addr = std::env::var("GW_ADMIN_ADDR").unwrap_or_else(|_| "0.0.0.0:28082".into());
    let http_addr = std::env::var("GW_HTTP_ADDR").unwrap_or_else(|_| "0.0.0.0:28080".into());
    let https_addr = std::env::var("GW_HTTPS_ADDR").unwrap_or_else(|_| "0.0.0.0:28443".into());
    let tunnel_addr = std::env::var("GW_TUNNEL_ADDR").unwrap_or_else(|_| "0.0.0.0:28083".into());
    let admin_port: u16 = admin_addr.rsplit(':').next().and_then(|p| p.parse().ok()).unwrap_or(28082);
    let http_port: u16 = http_addr.rsplit(':').next().and_then(|p| p.parse().ok()).unwrap_or(28080);
    let https_port: u16 = https_addr
        .rsplit(':')
        .next()
        .and_then(|p| p.parse().ok())
        .unwrap_or(443);
    let tunnel_port: u16 = tunnel_addr.rsplit(':').next().and_then(|p| p.parse().ok()).unwrap_or(28083);
    std::fs::create_dir_all("data")?;

    // Access logs: data plane & streams -> channel -> batched SQLite writer.
    let (log_tx, log_rx) = logs::channel();

    // Control plane runtime (admin API + L4 streams + Tunnels); must not be active when Pingora builds its own runtimes.
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    let log_tx_streams = log_tx.clone();
    let log_tx_tunnels = log_tx.clone();
    let state = rt.block_on(async {
        let pool = db::init(&db_url).await?;
        let secret = auth::load_or_create_secret(&pool).await?;
        let reserved = vec![admin_port, http_port, https_port, tunnel_port];
        let state = AppState {
            db: pool.clone(),
            jwt_secret: Arc::new(secret),
            fails: Default::default(),
            routes: Arc::new(ArcSwap::from_pointee(routes::RouteTable::default())),
            challenges: Default::default(),
            streams: Arc::new(streams::StreamManager::new(reserved.clone(), log_tx_streams)),
            tunnels: Arc::new(tunnel::TunnelManager::new(
                tunnel_port,
                reserved,
                log_tx_tunnels,
            )),
            bans: Arc::new(ip_ban::BanManager::new(pool.clone())),
            geo: Arc::new(geoip::GeoManager::new(pool)),
            http_port,
            https_port,
        };
        auth::ensure_admin(&state).await?;
        routes::reload(&state).await?;
        streams::reload(&state).await?;
        tunnel::reload(&state).await?;
        if let Err(e) = tunnel::reload_tls(&state).await {
            tracing::warn!("failed to load tunnel TLS config: {e}");
        }
        state.bans.load().await?;
        if let Err(e) = state.geo.load_from_disk() {
            tracing::warn!("failed to load GeoIP database: {e}");
        }
        anyhow::Ok(state)
    })?;

    let routes = state.routes.clone();
    let jwt_secret = state.jwt_secret.clone();
    let fails = state.fails.clone();
    let bans = state.bans.clone();
    let geo = state.geo.clone();
    let proxy_db = state.db.clone();
    rt.spawn(acme::renewal_loop(state.clone()));
    rt.spawn(logs::writer(state.db.clone(), log_rx, state.geo.clone()));
    rt.spawn(logs::retention_loop(state.db.clone()));
    rt.spawn(ip_ban::cleanup_loop(state.bans.clone()));
    rt.spawn(geoip::renewal_loop(state.geo.clone()));
    rt.spawn(tunnel::serve_tunnel_listener(state.tunnels.clone(), tunnel_addr));
    let challenges = state.challenges.clone();
    std::thread::spawn(move || {
        rt.block_on(async move {
            let app = Router::new()
                .nest("/api/auth", auth::router())
                .nest("/api/users", users::router())
                .nest("/api/hosts", hosts::router())
                .nest("/api/redirects", redirects::router())
                .nest("/api/streams", streams::router())
                .nest("/api/tunnels", tunnel::router())
                .nest("/api/access", access::router())
                .nest("/api/certificates", certificates::router())
                .nest("/api/logs", logs::router())
                .nest("/api/stats", stats::router())
                .nest("/api/static", static_pages::router())
                .nest("/api/bans", ip_ban::router())
                .nest("/api/geoip", geoip::router())
                .route("/api/notes/{kind}/{id}", axum::routing::put(update_note_handler))
                .fallback(static_handler)
                .with_state(state);
            let listener = match tokio::net::TcpListener::bind(&admin_addr).await {
                Ok(l) => l,
                Err(e) => {
                    tracing::error!("cannot bind admin address {admin_addr}: {e}");
                    std::process::exit(1);
                }
            };
            tracing::info!("admin UI listening on http://{admin_addr}");
            let _ = axum::serve(
                listener,
                app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
            )
            .await;
        })
    });

    // Data plane: Pingora on the main thread.
    let mut server = Server::new(None)?;
    server.bootstrap();
    let mut svc: Service<_> = http_proxy_service(
        &server.configuration,
        proxy::GwProxy {
            routes: routes.clone(),
            challenges,
            http_port,
            https_port,
            log_tx,
            jwt_secret,
            fails,
            asset_cache: Default::default(),
            bans,
            geo,
            db: proxy_db,
        },
    );
    svc.add_tcp(&http_addr);
    tracing::info!("proxy listening on http://{http_addr}");
    let resolver = proxy::SniResolver {
        routes,
        fallback: Arc::new(certificates::fallback_cert()?),
    };
    let mut tls = TlsSettings::with_callbacks(Box::new(resolver))?;
    tls.enable_h2();
    svc.add_tls_with_settings(&https_addr, None, tls);
    tracing::info!("proxy listening on https://{https_addr}");
    server.add_service(svc);
    server.run_forever()
}
