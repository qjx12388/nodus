use rusqlite::{params, Connection, OptionalExtension};
use std::path::Path;
use uuid::Uuid;

use crate::error::Result;

pub fn open_sqlite(path: &Path) -> Result<Connection> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }
    let conn = Connection::open(path)?;
    conn.pragma_update(None, "journal_mode", "WAL")?;
    conn.pragma_update(None, "synchronous", "NORMAL")?;
    conn.pragma_update(None, "temp_store", "MEMORY")?;
    conn.pragma_update(None, "cache_size", -16000_i64)?;
    conn.pragma_update(None, "busy_timeout", 5000_i64)?;
    conn.pragma_update(None, "foreign_keys", "ON")?;
    migrate(&conn)?;
    Ok(conn)
}

pub fn migrate(conn: &Connection) -> Result<()> {
    conn.execute_batch(
        r#"
        CREATE TABLE IF NOT EXISTS meta (
            key TEXT PRIMARY KEY,
            value BLOB NOT NULL
        );

        CREATE TABLE IF NOT EXISTS vaults (
            id TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            kind TEXT NOT NULL,
            org_id TEXT,
            key_epoch INTEGER NOT NULL,
            role TEXT NOT NULL,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS vault_grants (
            vault_id TEXT NOT NULL,
            key_epoch INTEGER NOT NULL,
            trusted_grantor_pub BLOB NOT NULL,
            grant_json TEXT NOT NULL,
            PRIMARY KEY (vault_id, key_epoch)
        );

        CREATE TABLE IF NOT EXISTS envelopes (
            vault_id TEXT NOT NULL,
            entity_id TEXT NOT NULL,
            entity_type TEXT NOT NULL,
            key_epoch INTEGER NOT NULL,
            hlc_wall INTEGER NOT NULL,
            hlc_logical INTEGER NOT NULL,
            hlc_node TEXT NOT NULL,
            deleted INTEGER NOT NULL,
            nonce BLOB NOT NULL,
            ciphertext BLOB NOT NULL,
            PRIMARY KEY (vault_id, entity_id)
        );

        CREATE INDEX IF NOT EXISTS idx_envelopes_vault_type
            ON envelopes (vault_id, entity_type, deleted);

        CREATE TABLE IF NOT EXISTS sync_outbox (
            seq INTEGER PRIMARY KEY AUTOINCREMENT,
            vault_id TEXT NOT NULL,
            entity_id TEXT NOT NULL,
            entity_type TEXT NOT NULL,
            envelope_json TEXT NOT NULL,
            created_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS sync_cursors (
            vault_id TEXT PRIMARY KEY,
            last_seq INTEGER NOT NULL DEFAULT 0
        );

        CREATE TABLE IF NOT EXISTS host_history (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            vault_id TEXT NOT NULL,
            host_id TEXT NOT NULL,
            nonce BLOB NOT NULL,
            ciphertext BLOB NOT NULL,
            updated_at INTEGER NOT NULL
        );

        CREATE INDEX IF NOT EXISTS idx_host_history_lookup
            ON host_history (vault_id, host_id, updated_at DESC);

        CREATE TABLE IF NOT EXISTS session_logs (
            id TEXT PRIMARY KEY,
            host_id TEXT,
            host_label TEXT NOT NULL,
            started_at TEXT NOT NULL,
            ended_at TEXT,
            text_log_path TEXT NOT NULL,
            cast_log_path TEXT,
            byte_count INTEGER NOT NULL DEFAULT 0
        );
        "#,
    )?;
    Ok(())
}

pub fn get_meta(conn: &Connection, key: &str) -> Result<Option<Vec<u8>>> {
    Ok(conn
        .query_row("SELECT value FROM meta WHERE key = ?1", params![key], |row| {
            row.get::<_, Vec<u8>>(0)
        })
        .optional()?)
}

pub fn set_meta(conn: &Connection, key: &str, value: &[u8]) -> Result<()> {
    conn.execute(
        "INSERT INTO meta (key, value) VALUES (?1, ?2)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        params![key, value],
    )?;
    Ok(())
}

pub fn get_sync_cursor(conn: &Connection, vault_id: Uuid) -> Result<i64> {
    let val = conn
        .query_row(
            "SELECT last_seq FROM sync_cursors WHERE vault_id = ?1",
            params![vault_id.to_string()],
            |row| row.get::<_, i64>(0),
        )
        .optional()?;
    Ok(val.unwrap_or(0))
}

pub fn set_sync_cursor(conn: &Connection, vault_id: Uuid, last_seq: i64) -> Result<()> {
    conn.execute(
        "INSERT INTO sync_cursors (vault_id, last_seq) VALUES (?1, ?2)
         ON CONFLICT(vault_id) DO UPDATE SET last_seq = excluded.last_seq",
        params![vault_id.to_string(), last_seq],
    )?;
    Ok(())
}
