use axum::{
    extract::{Query, State},
    http::{header, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use chrono::Utc;
use nodus_core::VaultPermission;
use nodus_crypto::audit::{
    compute_audit_entry_hash, verify_audit_chain, GENESIS_AUDIT_HASH,
};
use serde::{Deserialize, Serialize};
use sqlx::Row;
use uuid::Uuid;

use crate::auth::AuthUser;
use crate::error::{Result, ServerError};
use crate::state::AppState;
use crate::teams::require_team_permission;
use crate::{db_exec, db_fetch_all, db_fetch_optional};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEventDto {
    pub seq: i64,
    pub event_id: String,
    pub team_id: Option<String>,
    pub actor_user_id: Option<String>,
    pub actor_email: Option<String>,
    pub action: String,
    pub target_type: String,
    pub target_id: String,
    pub metadata: serde_json::Value,
    pub created_at: i64,
    pub prev_hash_hex: String,
    pub entry_hash_hex: String,
}

#[derive(Debug, Deserialize)]
pub struct AuditListQuery {
    pub team_id: Option<Uuid>,
    pub action: Option<String>,
    pub limit: Option<i64>,
    pub format: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct AuditVerifyQuery {
    pub team_id: Option<Uuid>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct AuditVerifyResponse {
    pub valid: bool,
    pub count: usize,
    pub head_hash_hex: String,
}

#[allow(clippy::too_many_arguments)]
pub fn canonical_audit_payload(
    event_id: &str,
    team_id: Option<&str>,
    actor_user_id: Option<&str>,
    actor_email: Option<&str>,
    action: &str,
    target_type: &str,
    target_id: &str,
    metadata_json: &str,
    created_at: i64,
) -> Vec<u8> {
    serde_json::json!({
        "event_id": event_id,
        "team_id": team_id,
        "actor_user_id": actor_user_id,
        "actor_email": actor_email,
        "action": action,
        "target_type": target_type,
        "target_id": target_id,
        "metadata_json": metadata_json,
        "created_at": created_at,
    })
    .to_string()
    .into_bytes()
}

/// Append a hash-chained, tamper-evident audit event (never stores vault plaintext secrets).
#[allow(clippy::too_many_arguments)]
pub async fn record_audit_event(
    state: &AppState,
    team_id: Option<Uuid>,
    actor_user_id: Option<Uuid>,
    actor_email: Option<&str>,
    action: &str,
    target_type: &str,
    target_id: &str,
    metadata: serde_json::Value,
) -> Result<()> {
    let _guard = state.audit_lock.lock().await;

    let prev_opt: Option<Vec<u8>> = db_fetch_optional!(
        &state.db,
        "SELECT entry_hash FROM audit_events ORDER BY seq DESC LIMIT 1",
        [],
        |row| row.get::<Vec<u8>, _>("entry_hash")
    );
    let mut prev_hash = GENESIS_AUDIT_HASH;
    if let Some(bytes) = prev_opt
        && bytes.len() == 32
    {
        prev_hash.copy_from_slice(&bytes);
    }

    let event_id = Uuid::now_v7().to_string();
    let team_str = team_id.map(|u| u.to_string());
    let actor_str = actor_user_id.map(|u| u.to_string());
    let meta_json = serde_json::to_string(&metadata).unwrap_or_else(|_| "{}".into());
    let now = Utc::now().timestamp();

    let payload = canonical_audit_payload(
        &event_id,
        team_str.as_deref(),
        actor_str.as_deref(),
        actor_email,
        action,
        target_type,
        target_id,
        &meta_json,
        now,
    );
    let entry_hash = compute_audit_entry_hash(&prev_hash, &payload);

    db_exec!(
        &state.db,
        "INSERT INTO audit_events (event_id, team_id, actor_user_id, actor_email, action, target_type, target_id, metadata_json, created_at, prev_hash, entry_hash)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)",
        [
            event_id,
            team_str,
            actor_str,
            actor_email.map(|s| s.to_string()),
            action.to_string(),
            target_type.to_string(),
            target_id.to_string(),
            meta_json,
            now,
            prev_hash.to_vec(),
            entry_hash.to_vec(),
        ]
    );
    Ok(())
}

pub async fn list_audit_events(
    State(state): State<AppState>,
    auth: AuthUser,
    Query(q): Query<AuditListQuery>,
) -> Result<Response> {
    if let Some(tid) = q.team_id {
        require_team_permission(&state, tid, auth.user_id, VaultPermission::VIEW_AUDIT).await?;
    }

    let limit = q.limit.unwrap_or(200).clamp(1, 2000);
    let rows = match (q.team_id, q.action.as_deref()) {
        (Some(tid), Some(act)) => db_fetch_all!(
            &state.db,
            "SELECT seq, event_id, team_id, actor_user_id, actor_email, action, target_type, target_id, metadata_json, created_at, prev_hash, entry_hash
             FROM audit_events WHERE team_id = $1 AND action = $2 ORDER BY seq DESC LIMIT $3",
            [tid.to_string(), act.to_string(), limit],
            |row| row_to_dto(&row)
        ),
        (Some(tid), None) => db_fetch_all!(
            &state.db,
            "SELECT seq, event_id, team_id, actor_user_id, actor_email, action, target_type, target_id, metadata_json, created_at, prev_hash, entry_hash
             FROM audit_events WHERE team_id = $1 ORDER BY seq DESC LIMIT $2",
            [tid.to_string(), limit],
            |row| row_to_dto(&row)
        ),
        (None, Some(act)) => db_fetch_all!(
            &state.db,
            "SELECT seq, event_id, team_id, actor_user_id, actor_email, action, target_type, target_id, metadata_json, created_at, prev_hash, entry_hash
             FROM audit_events WHERE actor_user_id = $1 AND action = $2 ORDER BY seq DESC LIMIT $3",
            [auth.user_id.to_string(), act.to_string(), limit],
            |row| row_to_dto(&row)
        ),
        (None, None) => db_fetch_all!(
            &state.db,
            "SELECT seq, event_id, team_id, actor_user_id, actor_email, action, target_type, target_id, metadata_json, created_at, prev_hash, entry_hash
             FROM audit_events WHERE actor_user_id = $1 ORDER BY seq DESC LIMIT $2",
            [auth.user_id.to_string(), limit],
            |row| row_to_dto(&row)
        ),
    };

    if matches!(q.format.as_deref(), Some("csv")) {
        let mut csv = String::from(
            "seq,event_id,team_id,actor_user_id,actor_email,action,target_type,target_id,created_at,prev_hash_hex,entry_hash_hex,metadata_json\n",
        );
        for ev in &rows {
            let meta_s = serde_json::to_string(&ev.metadata).unwrap_or_default();
            csv.push_str(&format!(
                "{},{},{},{},{},{},{},{},{},{},{},{}\n",
                ev.seq,
                csv_escape(&ev.event_id),
                csv_escape(ev.team_id.as_deref().unwrap_or("")),
                csv_escape(ev.actor_user_id.as_deref().unwrap_or("")),
                csv_escape(ev.actor_email.as_deref().unwrap_or("")),
                csv_escape(&ev.action),
                csv_escape(&ev.target_type),
                csv_escape(&ev.target_id),
                ev.created_at,
                ev.prev_hash_hex,
                ev.entry_hash_hex,
                csv_escape(&meta_s),
            ));
        }
        return Ok((
            StatusCode::OK,
            [(
                header::CONTENT_TYPE,
                HeaderValue::from_static("text/csv; charset=utf-8"),
            )],
            csv,
        )
            .into_response());
    }

    Ok(Json(rows).into_response())
}

pub async fn verify_audit_log(
    State(state): State<AppState>,
    auth: AuthUser,
    Query(q): Query<AuditVerifyQuery>,
) -> Result<Json<AuditVerifyResponse>> {
    if let Some(tid) = q.team_id {
        require_team_permission(&state, tid, auth.user_id, VaultPermission::VIEW_AUDIT).await?;
    }

    let rows = db_fetch_all!(
        &state.db,
        "SELECT event_id, team_id, actor_user_id, actor_email, action, target_type, target_id, metadata_json, created_at, prev_hash, entry_hash
         FROM audit_events ORDER BY seq ASC",
        [],
        |row| (
            row.get::<String, _>("event_id"),
            row.get::<Option<String>, _>("team_id"),
            row.get::<Option<String>, _>("actor_user_id"),
            row.get::<Option<String>, _>("actor_email"),
            row.get::<String, _>("action"),
            row.get::<String, _>("target_type"),
            row.get::<String, _>("target_id"),
            row.get::<String, _>("metadata_json"),
            row.get::<i64, _>("created_at"),
            row.get::<Vec<u8>, _>("prev_hash"),
            row.get::<Vec<u8>, _>("entry_hash"),
        )
    );

    let mut owned = Vec::with_capacity(rows.len());
    for (event_id, team_id, actor_id, actor_email, action, ttype, tid, meta, ts, prev, entry) in rows
    {
        if prev.len() != 32 || entry.len() != 32 {
            return Err(ServerError::Conflict {
                code: "AUDIT_CORRUPT",
                message: "invalid hash length in audit_events".into(),
            });
        }
        let mut p32 = [0u8; 32];
        let mut e32 = [0u8; 32];
        p32.copy_from_slice(&prev);
        e32.copy_from_slice(&entry);
        let payload = canonical_audit_payload(
            &event_id,
            team_id.as_deref(),
            actor_id.as_deref(),
            actor_email.as_deref(),
            &action,
            &ttype,
            &tid,
            &meta,
            ts,
        );
        owned.push((p32, payload, e32));
    }

    let refs = owned
        .iter()
        .map(|(p, pay, e)| (p, pay.as_slice(), e));
    let valid = verify_audit_chain(refs).is_ok();
    let head_hash_hex = owned
        .last()
        .map(|(_, _, e)| hex::encode(e))
        .unwrap_or_else(|| hex::encode(GENESIS_AUDIT_HASH));

    Ok(Json(AuditVerifyResponse {
        valid,
        count: owned.len(),
        head_hash_hex,
    }))
}

fn row_to_dto<R: Row>(row: &R) -> AuditEventDto
where
    for<'a> &'a str: sqlx::ColumnIndex<R>,
    for<'a> String: sqlx::Decode<'a, R::Database> + sqlx::Type<R::Database>,
    for<'a> Option<String>: sqlx::Decode<'a, R::Database> + sqlx::Type<R::Database>,
    for<'a> i64: sqlx::Decode<'a, R::Database> + sqlx::Type<R::Database>,
    for<'a> Vec<u8>: sqlx::Decode<'a, R::Database> + sqlx::Type<R::Database>,
{
    let meta_s: String = row.get("metadata_json");
    let prev: Vec<u8> = row.get("prev_hash");
    let entry: Vec<u8> = row.get("entry_hash");
    AuditEventDto {
        seq: row.get("seq"),
        event_id: row.get("event_id"),
        team_id: row.get("team_id"),
        actor_user_id: row.get("actor_user_id"),
        actor_email: row.get("actor_email"),
        action: row.get("action"),
        target_type: row.get("target_type"),
        target_id: row.get("target_id"),
        metadata: serde_json::from_str(&meta_s).unwrap_or(serde_json::Value::Null),
        created_at: row.get("created_at"),
        prev_hash_hex: hex::encode(prev),
        entry_hash_hex: hex::encode(entry),
    }
}

fn csv_escape(s: &str) -> String {
    if s.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s.to_string()
    }
}
