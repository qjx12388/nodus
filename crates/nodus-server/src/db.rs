use std::str::FromStr;
use std::time::Duration;

use sqlx::postgres::PgPoolOptions;
use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions, SqliteSynchronous};
use sqlx::{PgPool, SqlitePool};

use crate::error::{Result, ServerError};

#[derive(Clone)]
pub enum DbPool {
    Sqlite(SqlitePool),
    Postgres(PgPool),
}

impl DbPool {
    pub fn backend_name(&self) -> &'static str {
        match self {
            DbPool::Sqlite(_) => "sqlite",
            DbPool::Postgres(_) => "postgres",
        }
    }

    pub async fn connect(database_url: &str) -> Result<Self> {
        if database_url.starts_with("postgres://") || database_url.starts_with("postgresql://") {
            let pool = PgPoolOptions::new()
                .max_connections(16)
                .acquire_timeout(Duration::from_secs(10))
                .connect(database_url)
                .await?;
            let db = DbPool::Postgres(pool);
            db.migrate().await?;
            Ok(db)
        } else {
            let url = if database_url.starts_with("sqlite:") {
                database_url.to_string()
            } else {
                format!("sqlite://{database_url}")
            };
            let opts = SqliteConnectOptions::from_str(&url)
                .map_err(|e| ServerError::Internal(format!("invalid sqlite url: {e}")))?
                .create_if_missing(true)
                .journal_mode(SqliteJournalMode::Wal)
                .synchronous(SqliteSynchronous::Normal)
                .foreign_keys(true)
                .busy_timeout(Duration::from_secs(5));
            let pool = SqlitePoolOptions::new()
                .max_connections(4)
                .connect_with(opts)
                .await?;
            let db = DbPool::Sqlite(pool);
            db.migrate().await?;
            Ok(db)
        }
    }

    pub async fn migrate(&self) -> Result<()> {
        let stmts: &[&'static str] = match self {
            DbPool::Sqlite(_) => SQLITE_SCHEMA,
            DbPool::Postgres(_) => POSTGRES_SCHEMA,
        };
        for stmt in stmts {
            match self {
                DbPool::Sqlite(p) => {
                    sqlx::query(*stmt).execute(p).await?;
                }
                DbPool::Postgres(p) => {
                    sqlx::query(*stmt).execute(p).await?;
                }
            }
        }
        Ok(())
    }
}

/// Convert `$1, $2, ...` Postgres positional parameters to `?1, ?2, ...` for SQLite.
/// Safe for static schema/query strings in this crate (never contains literal `$digit`).
pub(crate) fn to_sqlite_sql(pg_sql: &str) -> String {
    let mut out = String::with_capacity(pg_sql.len());
    let bytes = pg_sql.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'$' && i + 1 < bytes.len() && bytes[i + 1].is_ascii_digit() {
            out.push('?');
        } else {
            out.push(bytes[i] as char);
        }
        i += 1;
    }
    out
}

const SQLITE_SCHEMA: &[&str] = &[
    r#"CREATE TABLE IF NOT EXISTS users (
        id TEXT PRIMARY KEY,
        email TEXT NOT NULL UNIQUE,
        display_name TEXT NOT NULL,
        password_hash TEXT NOT NULL,
        x25519_pub BLOB NOT NULL,
        ed25519_pub BLOB NOT NULL,
        encrypted_identity_bundle TEXT,
        totp_secret TEXT,
        totp_pending_secret TEXT,
        totp_enabled INTEGER NOT NULL DEFAULT 0,
        failed_attempts INTEGER NOT NULL DEFAULT 0,
        locked_until INTEGER NOT NULL DEFAULT 0,
        sso_subject TEXT,
        created_at INTEGER NOT NULL,
        updated_at INTEGER NOT NULL
    )"#,
    r#"CREATE TABLE IF NOT EXISTS refresh_tokens (
        token_hash TEXT PRIMARY KEY,
        user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        used INTEGER NOT NULL DEFAULT 0,
        revoked INTEGER NOT NULL DEFAULT 0,
        expires_at INTEGER NOT NULL,
        created_at INTEGER NOT NULL
    )"#,
    r#"CREATE TABLE IF NOT EXISTS teams (
        id TEXT PRIMARY KEY,
        name TEXT NOT NULL,
        created_by TEXT NOT NULL REFERENCES users(id),
        ai_monthly_token_limit INTEGER NOT NULL DEFAULT 250000,
        created_at INTEGER NOT NULL
    )"#,
    r#"CREATE TABLE IF NOT EXISTS team_members (
        team_id TEXT NOT NULL REFERENCES teams(id) ON DELETE CASCADE,
        user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        role TEXT NOT NULL,
        added_at INTEGER NOT NULL,
        PRIMARY KEY (team_id, user_id)
    )"#,
    r#"CREATE TABLE IF NOT EXISTS vaults (
        id TEXT PRIMARY KEY,
        name TEXT NOT NULL,
        kind TEXT NOT NULL,
        team_id TEXT REFERENCES teams(id) ON DELETE CASCADE,
        owner_user_id TEXT REFERENCES users(id) ON DELETE CASCADE,
        key_epoch INTEGER NOT NULL DEFAULT 1,
        created_at INTEGER NOT NULL,
        updated_at INTEGER NOT NULL
    )"#,
    r#"CREATE TABLE IF NOT EXISTS vault_grants (
        vault_id TEXT NOT NULL REFERENCES vaults(id) ON DELETE CASCADE,
        recipient_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        key_epoch INTEGER NOT NULL,
        grantor_user_id TEXT NOT NULL REFERENCES users(id),
        grantor_ed25519_pub BLOB NOT NULL,
        role TEXT NOT NULL,
        grant_json TEXT NOT NULL,
        created_at INTEGER NOT NULL,
        PRIMARY KEY (vault_id, recipient_user_id, key_epoch)
    )"#,
    r#"CREATE TABLE IF NOT EXISTS vault_items (
        server_seq INTEGER PRIMARY KEY AUTOINCREMENT,
        vault_id TEXT NOT NULL REFERENCES vaults(id) ON DELETE CASCADE,
        entity_id TEXT NOT NULL,
        entity_type TEXT NOT NULL,
        key_epoch INTEGER NOT NULL,
        hlc_wall INTEGER NOT NULL,
        hlc_logical INTEGER NOT NULL,
        hlc_node TEXT NOT NULL,
        deleted INTEGER NOT NULL DEFAULT 0,
        envelope_json TEXT NOT NULL,
        updated_by TEXT NOT NULL REFERENCES users(id),
        updated_at INTEGER NOT NULL,
        UNIQUE (vault_id, entity_id)
    )"#,
    r#"CREATE INDEX IF NOT EXISTS idx_vault_items_seq ON vault_items(vault_id, server_seq)"#,
    r#"CREATE TABLE IF NOT EXISTS audit_events (
        seq INTEGER PRIMARY KEY AUTOINCREMENT,
        event_id TEXT NOT NULL UNIQUE,
        team_id TEXT,
        actor_user_id TEXT,
        actor_email TEXT,
        action TEXT NOT NULL,
        target_type TEXT NOT NULL,
        target_id TEXT NOT NULL,
        metadata_json TEXT NOT NULL,
        created_at INTEGER NOT NULL,
        prev_hash BLOB NOT NULL,
        entry_hash BLOB NOT NULL
    )"#,
    r#"CREATE TABLE IF NOT EXISTS sso_configs (
        id TEXT PRIMARY KEY,
        org_id TEXT NOT NULL,
        provider_kind TEXT NOT NULL,
        name TEXT NOT NULL,
        oidc_issuer TEXT,
        oidc_client_id TEXT,
        oidc_client_secret TEXT,
        oidc_auth_endpoint TEXT,
        oidc_token_endpoint TEXT,
        oidc_userinfo_endpoint TEXT,
        saml_idp_entity_id TEXT,
        saml_sso_url TEXT,
        saml_idp_cert_sha256 TEXT,
        allowed_domains TEXT,
        default_team_id TEXT,
        default_role TEXT NOT NULL DEFAULT 'operator',
        created_at INTEGER NOT NULL
    )"#,
    r#"CREATE TABLE IF NOT EXISTS sso_states (
        state TEXT PRIMARY KEY,
        org_id TEXT NOT NULL,
        config_id TEXT NOT NULL,
        code_verifier TEXT NOT NULL,
        redirect_uri TEXT NOT NULL,
        expires_at INTEGER NOT NULL
    )"#,
    r#"CREATE TABLE IF NOT EXISTS saml_replay_cache (
        assertion_id TEXT PRIMARY KEY,
        expires_at INTEGER NOT NULL
    )"#,
    r#"CREATE TABLE IF NOT EXISTS live_sessions (
        id TEXT PRIMARY KEY,
        host_user_id TEXT NOT NULL REFERENCES users(id),
        label TEXT NOT NULL,
        mode TEXT NOT NULL,
        join_code TEXT NOT NULL,
        closed INTEGER NOT NULL DEFAULT 0,
        created_at INTEGER NOT NULL
    )"#,
    r#"CREATE TABLE IF NOT EXISTS ai_usage (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id TEXT NOT NULL REFERENCES users(id),
        team_id TEXT,
        month_key TEXT NOT NULL,
        prompt_tokens INTEGER NOT NULL,
        completion_tokens INTEGER NOT NULL,
        model TEXT NOT NULL,
        created_at INTEGER NOT NULL
    )"#,
];

const POSTGRES_SCHEMA: &[&str] = &[
    r#"CREATE TABLE IF NOT EXISTS users (
        id TEXT PRIMARY KEY,
        email TEXT NOT NULL UNIQUE,
        display_name TEXT NOT NULL,
        password_hash TEXT NOT NULL,
        x25519_pub BYTEA NOT NULL,
        ed25519_pub BYTEA NOT NULL,
        encrypted_identity_bundle TEXT,
        totp_secret TEXT,
        totp_pending_secret TEXT,
        totp_enabled BIGINT NOT NULL DEFAULT 0,
        failed_attempts BIGINT NOT NULL DEFAULT 0,
        locked_until BIGINT NOT NULL DEFAULT 0,
        sso_subject TEXT,
        created_at BIGINT NOT NULL,
        updated_at BIGINT NOT NULL
    )"#,
    r#"CREATE TABLE IF NOT EXISTS refresh_tokens (
        token_hash TEXT PRIMARY KEY,
        user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        used BIGINT NOT NULL DEFAULT 0,
        revoked BIGINT NOT NULL DEFAULT 0,
        expires_at BIGINT NOT NULL,
        created_at BIGINT NOT NULL
    )"#,
    r#"CREATE TABLE IF NOT EXISTS teams (
        id TEXT PRIMARY KEY,
        name TEXT NOT NULL,
        created_by TEXT NOT NULL REFERENCES users(id),
        ai_monthly_token_limit BIGINT NOT NULL DEFAULT 250000,
        created_at BIGINT NOT NULL
    )"#,
    r#"CREATE TABLE IF NOT EXISTS team_members (
        team_id TEXT NOT NULL REFERENCES teams(id) ON DELETE CASCADE,
        user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        role TEXT NOT NULL,
        added_at BIGINT NOT NULL,
        PRIMARY KEY (team_id, user_id)
    )"#,
    r#"CREATE TABLE IF NOT EXISTS vaults (
        id TEXT PRIMARY KEY,
        name TEXT NOT NULL,
        kind TEXT NOT NULL,
        team_id TEXT REFERENCES teams(id) ON DELETE CASCADE,
        owner_user_id TEXT REFERENCES users(id) ON DELETE CASCADE,
        key_epoch BIGINT NOT NULL DEFAULT 1,
        created_at BIGINT NOT NULL,
        updated_at BIGINT NOT NULL
    )"#,
    r#"CREATE TABLE IF NOT EXISTS vault_grants (
        vault_id TEXT NOT NULL REFERENCES vaults(id) ON DELETE CASCADE,
        recipient_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        key_epoch BIGINT NOT NULL,
        grantor_user_id TEXT NOT NULL REFERENCES users(id),
        grantor_ed25519_pub BYTEA NOT NULL,
        role TEXT NOT NULL,
        grant_json TEXT NOT NULL,
        created_at BIGINT NOT NULL,
        PRIMARY KEY (vault_id, recipient_user_id, key_epoch)
    )"#,
    r#"CREATE SEQUENCE IF NOT EXISTS vault_items_seq_gen"#,
    r#"CREATE TABLE IF NOT EXISTS vault_items (
        server_seq BIGINT PRIMARY KEY DEFAULT nextval('vault_items_seq_gen'),
        vault_id TEXT NOT NULL REFERENCES vaults(id) ON DELETE CASCADE,
        entity_id TEXT NOT NULL,
        entity_type TEXT NOT NULL,
        key_epoch BIGINT NOT NULL,
        hlc_wall BIGINT NOT NULL,
        hlc_logical BIGINT NOT NULL,
        hlc_node TEXT NOT NULL,
        deleted BIGINT NOT NULL DEFAULT 0,
        envelope_json TEXT NOT NULL,
        updated_by TEXT NOT NULL REFERENCES users(id),
        updated_at BIGINT NOT NULL,
        UNIQUE (vault_id, entity_id)
    )"#,
    r#"CREATE INDEX IF NOT EXISTS idx_vault_items_seq ON vault_items(vault_id, server_seq)"#,
    r#"CREATE SEQUENCE IF NOT EXISTS audit_events_seq_gen"#,
    r#"CREATE TABLE IF NOT EXISTS audit_events (
        seq BIGINT PRIMARY KEY DEFAULT nextval('audit_events_seq_gen'),
        event_id TEXT NOT NULL UNIQUE,
        team_id TEXT,
        actor_user_id TEXT,
        actor_email TEXT,
        action TEXT NOT NULL,
        target_type TEXT NOT NULL,
        target_id TEXT NOT NULL,
        metadata_json TEXT NOT NULL,
        created_at BIGINT NOT NULL,
        prev_hash BYTEA NOT NULL,
        entry_hash BYTEA NOT NULL
    )"#,
    r#"CREATE TABLE IF NOT EXISTS sso_configs (
        id TEXT PRIMARY KEY,
        org_id TEXT NOT NULL,
        provider_kind TEXT NOT NULL,
        name TEXT NOT NULL,
        oidc_issuer TEXT,
        oidc_client_id TEXT,
        oidc_client_secret TEXT,
        oidc_auth_endpoint TEXT,
        oidc_token_endpoint TEXT,
        oidc_userinfo_endpoint TEXT,
        saml_idp_entity_id TEXT,
        saml_sso_url TEXT,
        saml_idp_cert_sha256 TEXT,
        allowed_domains TEXT,
        default_team_id TEXT,
        default_role TEXT NOT NULL DEFAULT 'operator',
        created_at BIGINT NOT NULL
    )"#,
    r#"CREATE TABLE IF NOT EXISTS sso_states (
        state TEXT PRIMARY KEY,
        org_id TEXT NOT NULL,
        config_id TEXT NOT NULL,
        code_verifier TEXT NOT NULL,
        redirect_uri TEXT NOT NULL,
        expires_at BIGINT NOT NULL
    )"#,
    r#"CREATE TABLE IF NOT EXISTS saml_replay_cache (
        assertion_id TEXT PRIMARY KEY,
        expires_at BIGINT NOT NULL
    )"#,
    r#"CREATE TABLE IF NOT EXISTS live_sessions (
        id TEXT PRIMARY KEY,
        host_user_id TEXT NOT NULL REFERENCES users(id),
        label TEXT NOT NULL,
        mode TEXT NOT NULL,
        join_code TEXT NOT NULL,
        closed BIGINT NOT NULL DEFAULT 0,
        created_at BIGINT NOT NULL
    )"#,
    r#"CREATE TABLE IF NOT EXISTS ai_usage (
        id BIGSERIAL PRIMARY KEY,
        user_id TEXT NOT NULL REFERENCES users(id),
        team_id TEXT,
        month_key TEXT NOT NULL,
        prompt_tokens BIGINT NOT NULL,
        completion_tokens BIGINT NOT NULL,
        model TEXT NOT NULL,
        created_at BIGINT NOT NULL
    )"#,
];

#[macro_export]
macro_rules! db_exec {
    ($db:expr, $sql:expr $(, [$($arg:expr),* $(,)?])?) => {{
        let static_sql: &'static str = $sql;
        match $db {
            $crate::db::DbPool::Sqlite(pool) => {
                let sql = sqlx::AssertSqlSafe($crate::db::to_sqlite_sql(static_sql));
                sqlx::query(sql)
                    $($(.bind($arg))*)?
                    .execute(pool)
                    .await?
                    .rows_affected()
            }
            $crate::db::DbPool::Postgres(pool) => {
                sqlx::query(static_sql)
                    $($(.bind($arg))*)?
                    .execute(pool)
                    .await?
                    .rows_affected()
            }
        }
    }};
}

#[macro_export]
macro_rules! db_fetch_optional {
    ($db:expr, $sql:expr, [$($arg:expr),* $(,)?], |$row:ident| $body:expr) => {{
        let static_sql: &'static str = $sql;
        match $db {
            $crate::db::DbPool::Sqlite(pool) => {
                let sql = sqlx::AssertSqlSafe($crate::db::to_sqlite_sql(static_sql));
                let row_opt = sqlx::query(sql)
                    $(.bind($arg))*
                    .fetch_optional(pool)
                    .await?;
                match row_opt {
                    Some($row) => Some($body),
                    None => None,
                }
            }
            $crate::db::DbPool::Postgres(pool) => {
                let row_opt = sqlx::query(static_sql)
                    $(.bind($arg))*
                    .fetch_optional(pool)
                    .await?;
                match row_opt {
                    Some($row) => Some($body),
                    None => None,
                }
            }
        }
    }};
}

#[macro_export]
macro_rules! db_fetch_all {
    ($db:expr, $sql:expr, [$($arg:expr),* $(,)?], |$row:ident| $body:expr) => {{
        let static_sql: &'static str = $sql;
        match $db {
            $crate::db::DbPool::Sqlite(pool) => {
                let sql = sqlx::AssertSqlSafe($crate::db::to_sqlite_sql(static_sql));
                let rows = sqlx::query(sql)
                    $(.bind($arg))*
                    .fetch_all(pool)
                    .await?;
                rows.into_iter().map(|$row| $body).collect::<Vec<_>>()
            }
            $crate::db::DbPool::Postgres(pool) => {
                let rows = sqlx::query(static_sql)
                    $(.bind($arg))*
                    .fetch_all(pool)
                    .await?;
                rows.into_iter().map(|$row| $body).collect::<Vec<_>>()
            }
        }
    }};
}
