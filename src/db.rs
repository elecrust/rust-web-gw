use sqlx::{sqlite::SqliteConnectOptions, SqlitePool};
use std::str::FromStr;

pub async fn init(url: &str) -> anyhow::Result<SqlitePool> {
    let opts = SqliteConnectOptions::from_str(url)?
        .create_if_missing(true)
        .journal_mode(sqlx::sqlite::SqliteJournalMode::Wal)
        .foreign_keys(true);
    let pool = SqlitePool::connect_with(opts).await?;
    for stmt in SCHEMA {
        sqlx::query(sqlx::AssertSqlSafe(*stmt)).execute(&pool).await?;
    }
    // Additive migrations; "duplicate column" errors on already-migrated databases are expected.
    for stmt in MIGRATIONS {
        let _ = sqlx::query(sqlx::AssertSqlSafe(*stmt)).execute(&pool).await;
    }
    Ok(pool)
}

const MIGRATIONS: &[&str] = &[
    "ALTER TABLE proxy_hosts ADD COLUMN certificate_id INTEGER REFERENCES certificates(id)",
    "ALTER TABLE proxy_hosts ADD COLUMN force_ssl INTEGER NOT NULL DEFAULT 0",
    "ALTER TABLE proxy_hosts ADD COLUMN access_list_id INTEGER REFERENCES access_lists(id)",
    "ALTER TABLE certificates ADD COLUMN acme_proxy TEXT NOT NULL DEFAULT ''",
    "ALTER TABLE certificates ADD COLUMN eab_kid TEXT NOT NULL DEFAULT ''",
    "ALTER TABLE certificates ADD COLUMN eab_hmac_key TEXT NOT NULL DEFAULT ''",
    "ALTER TABLE users ADD COLUMN role TEXT NOT NULL DEFAULT 'admin'",
    "ALTER TABLE users ADD COLUMN display_name TEXT NOT NULL DEFAULT ''",
    "ALTER TABLE users ADD COLUMN enabled INTEGER NOT NULL DEFAULT 1",
    "ALTER TABLE access_lists ADD COLUMN portal_users TEXT NOT NULL DEFAULT '[]'",
    "ALTER TABLE access_lists ADD COLUMN portal_session_hours INTEGER NOT NULL DEFAULT 12",
    "ALTER TABLE access_lists ADD COLUMN portal_title TEXT NOT NULL DEFAULT ''",
    "ALTER TABLE access_lists ADD COLUMN portal_bar INTEGER NOT NULL DEFAULT 0",
    "ALTER TABLE proxy_hosts ADD COLUMN allow_websocket INTEGER NOT NULL DEFAULT 1",
    "ALTER TABLE proxy_hosts ADD COLUMN block_exploits INTEGER NOT NULL DEFAULT 0",
    "ALTER TABLE proxy_hosts ADD COLUMN cache_assets INTEGER NOT NULL DEFAULT 0",
    "ALTER TABLE proxy_hosts ADD COLUMN custom_headers TEXT NOT NULL DEFAULT '[]'",
    "ALTER TABLE proxy_hosts ADD COLUMN advanced TEXT NOT NULL DEFAULT '{}'",
    "ALTER TABLE users ADD COLUMN note TEXT NOT NULL DEFAULT ''",
    "ALTER TABLE proxy_hosts ADD COLUMN note TEXT NOT NULL DEFAULT ''",
    "ALTER TABLE proxy_hosts ADD COLUMN name TEXT NOT NULL DEFAULT ''",
    "ALTER TABLE redirection_hosts ADD COLUMN note TEXT NOT NULL DEFAULT ''",
    "ALTER TABLE certificates ADD COLUMN note TEXT NOT NULL DEFAULT ''",
    "ALTER TABLE access_lists ADD COLUMN note TEXT NOT NULL DEFAULT ''",
    "ALTER TABLE streams ADD COLUMN note TEXT NOT NULL DEFAULT ''",
    "ALTER TABLE tunnel_nodes ADD COLUMN note TEXT NOT NULL DEFAULT ''",
    "ALTER TABLE tunnel_forwards ADD COLUMN note TEXT NOT NULL DEFAULT ''",
    "ALTER TABLE access_logs ADD COLUMN scheme TEXT NOT NULL DEFAULT 'http'",
    "ALTER TABLE access_logs ADD COLUMN upstream TEXT NOT NULL DEFAULT ''",
    "ALTER TABLE access_logs ADD COLUMN user_agent TEXT NOT NULL DEFAULT ''",
    "ALTER TABLE access_logs ADD COLUMN error TEXT NOT NULL DEFAULT ''",
    "ALTER TABLE users ADD COLUMN lang TEXT NOT NULL DEFAULT 'en'",
    "ALTER TABLE access_lists ADD COLUMN geo_mode TEXT NOT NULL DEFAULT 'none'",
    "ALTER TABLE access_lists ADD COLUMN geo_countries TEXT NOT NULL DEFAULT '[]'",
    "ALTER TABLE access_logs ADD COLUMN country TEXT NOT NULL DEFAULT ''",
    "ALTER TABLE access_logs ADD COLUMN city TEXT NOT NULL DEFAULT ''",
    "ALTER TABLE users ADD COLUMN token_version INTEGER NOT NULL DEFAULT 0",
    // Proxy used to be global; it is now per certificate, so drop the old setting.
    "DELETE FROM settings WHERE key = 'acme_proxy'",
];

const SCHEMA: &[&str] = &[
    "CREATE TABLE IF NOT EXISTS settings (
        key TEXT PRIMARY KEY,
        value TEXT NOT NULL
    )",
    "CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT NOT NULL UNIQUE,
        password_hash TEXT NOT NULL,
        role TEXT NOT NULL DEFAULT 'admin',     -- 'admin' | 'member'
        display_name TEXT NOT NULL DEFAULT '',
        note TEXT NOT NULL DEFAULT '',
        lang TEXT NOT NULL DEFAULT 'en',
        enabled INTEGER NOT NULL DEFAULT 1,
        must_change_password INTEGER NOT NULL DEFAULT 0,
        totp_secret TEXT,
        totp_enabled INTEGER NOT NULL DEFAULT 0,
        token_version INTEGER NOT NULL DEFAULT 0,
        created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    )",
    "CREATE TABLE IF NOT EXISTS recovery_codes (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        code_hash TEXT NOT NULL,
        used INTEGER NOT NULL DEFAULT 0
    )",
    "CREATE TABLE IF NOT EXISTS proxy_hosts (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        domains TEXT NOT NULL,
        forward_scheme TEXT NOT NULL DEFAULT 'http',
        forward_host TEXT NOT NULL,
        forward_port INTEGER NOT NULL,
        locations TEXT NOT NULL DEFAULT '[]',
        allow_websocket INTEGER NOT NULL DEFAULT 1,
        block_exploits INTEGER NOT NULL DEFAULT 0,
        cache_assets INTEGER NOT NULL DEFAULT 0,
        custom_headers TEXT NOT NULL DEFAULT '[]',
        note TEXT NOT NULL DEFAULT '',
        enabled INTEGER NOT NULL DEFAULT 1,
        created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
        updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    )",
    "CREATE TABLE IF NOT EXISTS redirection_hosts (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        domains TEXT NOT NULL,
        forward_scheme TEXT NOT NULL DEFAULT 'auto', -- 'auto' | 'http' | 'https'
        forward_domain TEXT NOT NULL,
        preserve_path INTEGER NOT NULL DEFAULT 1,
        status_code INTEGER NOT NULL DEFAULT 301,    -- 301 | 302 | 307 | 308
        certificate_id INTEGER REFERENCES certificates(id),
        force_ssl INTEGER NOT NULL DEFAULT 0,
        note TEXT NOT NULL DEFAULT '',
        enabled INTEGER NOT NULL DEFAULT 1,
        created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
        updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    )",
    "CREATE TABLE IF NOT EXISTS certificates (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT NOT NULL,
        provider TEXT NOT NULL,                 -- 'custom' | 'letsencrypt'
        domains TEXT NOT NULL DEFAULT '[]',
        issuer TEXT NOT NULL DEFAULT '',
        expires_at INTEGER NOT NULL DEFAULT 0,  -- unix seconds
        cert_pem TEXT NOT NULL DEFAULT '',
        key_pem TEXT NOT NULL DEFAULT '',
        status TEXT NOT NULL DEFAULT 'ready',   -- 'ready' | 'pending' | 'error'
        last_error TEXT NOT NULL DEFAULT '',
        auto_renew INTEGER NOT NULL DEFAULT 0,
        acme_challenge TEXT NOT NULL DEFAULT '', -- 'http' | 'dns'
        dns_provider TEXT NOT NULL DEFAULT '',
        dns_credentials TEXT NOT NULL DEFAULT '',
        acme_email TEXT NOT NULL DEFAULT '',
        note TEXT NOT NULL DEFAULT '',
        created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    )",
    "CREATE TABLE IF NOT EXISTS access_lists (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT NOT NULL,
        satisfy_any INTEGER NOT NULL DEFAULT 0,
        pass_auth INTEGER NOT NULL DEFAULT 0,
        ip_rules TEXT NOT NULL DEFAULT '[]',
        basic_users TEXT NOT NULL DEFAULT '[]',
        portal_users TEXT NOT NULL DEFAULT '[]',
        portal_session_hours INTEGER NOT NULL DEFAULT 12,
        portal_title TEXT NOT NULL DEFAULT '',
        portal_bar INTEGER NOT NULL DEFAULT 0,
        geo_mode TEXT NOT NULL DEFAULT 'none',
        geo_countries TEXT NOT NULL DEFAULT '[]',
        note TEXT NOT NULL DEFAULT '',
        created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
        updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    )",
    "CREATE TABLE IF NOT EXISTS static_pages (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT NOT NULL,
        content TEXT NOT NULL DEFAULT '',
        content_type TEXT NOT NULL DEFAULT 'text/html',
        note TEXT NOT NULL DEFAULT '',
        created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
        updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    )",
    "CREATE TABLE IF NOT EXISTS ip_bans (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        ip TEXT NOT NULL UNIQUE,
        reason TEXT NOT NULL DEFAULT '',
        hit_count INTEGER NOT NULL DEFAULT 0,
        last_path TEXT NOT NULL DEFAULT '',
        banned_at INTEGER NOT NULL,
        expires_at INTEGER NOT NULL
    )",
    "CREATE TABLE IF NOT EXISTS streams (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT NOT NULL DEFAULT '',
        protocol TEXT NOT NULL DEFAULT 'tcp',   -- 'tcp' | 'udp' | 'tcp+udp'
        listen_addr TEXT NOT NULL DEFAULT '0.0.0.0',
        listen_port INTEGER NOT NULL,
        forward_host TEXT NOT NULL,
        forward_port INTEGER NOT NULL,
        access_list_id INTEGER REFERENCES access_lists(id),
        note TEXT NOT NULL DEFAULT '',
        enabled INTEGER NOT NULL DEFAULT 1,
        created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
        updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    )",
    "CREATE TABLE IF NOT EXISTS tunnel_nodes (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT NOT NULL,
        token TEXT NOT NULL UNIQUE,
        note TEXT NOT NULL DEFAULT '',
        enabled INTEGER NOT NULL DEFAULT 1,
        created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    )",
    "CREATE TABLE IF NOT EXISTS tunnel_forwards (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        node_id INTEGER NOT NULL REFERENCES tunnel_nodes(id) ON DELETE CASCADE,
        name TEXT NOT NULL DEFAULT '',
        listen_addr TEXT NOT NULL DEFAULT '0.0.0.0',
        listen_port INTEGER NOT NULL,
        remote_host TEXT NOT NULL DEFAULT '127.0.0.1',
        remote_port INTEGER NOT NULL,
        access_list_id INTEGER REFERENCES access_lists(id),
        note TEXT NOT NULL DEFAULT '',
        enabled INTEGER NOT NULL DEFAULT 1,
        created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
        updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    )",
    "CREATE TABLE IF NOT EXISTS cert_issue_logs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        cert_id INTEGER NOT NULL REFERENCES certificates(id) ON DELETE CASCADE,
        ts INTEGER NOT NULL,              -- unix milliseconds
        level TEXT NOT NULL,              -- 'info' | 'error'
        message TEXT NOT NULL
    )",
    "CREATE INDEX IF NOT EXISTS idx_cert_issue_logs_cert ON cert_issue_logs(cert_id)",
    "CREATE TABLE IF NOT EXISTS audit_logs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        ts TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
        username TEXT,
        action TEXT NOT NULL,
        detail TEXT
    )",
    "CREATE TABLE IF NOT EXISTS access_logs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        ts INTEGER NOT NULL,              -- unix milliseconds
        host TEXT NOT NULL,               -- Host header as requested
        client_ip TEXT NOT NULL,
        method TEXT NOT NULL,
        path TEXT NOT NULL,               -- path only, query string excluded
        scheme TEXT NOT NULL,             -- 'http' | 'https'
        status INTEGER NOT NULL,          -- 0 = no response written (client gone)
        duration_ms INTEGER NOT NULL,
        bytes_sent INTEGER NOT NULL,
        upstream TEXT NOT NULL DEFAULT '', -- empty when no route matched
        user_agent TEXT NOT NULL DEFAULT '',
        error TEXT NOT NULL DEFAULT '',
        country TEXT NOT NULL DEFAULT '',
        city TEXT NOT NULL DEFAULT ''
    )",
    "CREATE INDEX IF NOT EXISTS idx_access_logs_ts ON access_logs(ts)",
    "CREATE INDEX IF NOT EXISTS idx_access_logs_host ON access_logs(host, ts)",
];

pub async fn audit(pool: &SqlitePool, user: &str, action: &str, detail: &str) {
    let _ = sqlx::query("INSERT INTO audit_logs (username, action, detail) VALUES (?, ?, ?)")
        .bind(user)
        .bind(action)
        .bind(detail)
        .execute(pool)
        .await;
}

