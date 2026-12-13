use axum::{
    extract::{
        ws::{Message, WebSocket, WebSocketUpgrade},
        Query, State,
    },
    http::HeaderMap,
    response::Response,
    Json,
};
use chrono::Utc;
use futures::{SinkExt, StreamExt};
use nodus_core::{VaultPermission, VaultRole};
use nodus_crypto::EncryptedEnvelope;
use serde::{Deserialize, Serialize};
use sqlx::Row;
use uuid::Uuid;

use crate::audit::record_audit_event;
use crate::auth::{verify_jwt, AuthUser};
use crate::error::{Result, ServerError};
use crate::state::{AppState, SyncNotification};
use crate::{db_fetch_all, db_fetch_optional};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PushItemDto {
    pub entity_id: Uuid,
    pub entity_type: String,
    pub key_epoch: u32,
    pub hlc_wall: i64,
    pub hlc_logical: i64,
    pub hlc_node: String,
    pub deleted: bool,
    pub envelope: EncryptedEnvelope,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncPushRequest {
    pub vault_id: Uuid,
    pub items: Vec<PushItemDto>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncPushResponse {
    pub vault_id: Uuid,
    pub accepted: usize,
    pub latest_seq: i64,
}

#[derive(Debug, Deserialize)]
pub struct SyncPullQuery {
    pub vault_id: Uuid,
    pub after_seq: Option<i64>,
    pub limit: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PullItemDto {
    pub server_seq: i64,
    pub entity_id: Uuid,
    pub entity_type: String,
    pub key_epoch: u32,
    pub hlc_wall: i64,
    pub hlc_logical: i64,
    pub hlc_node: String,
    pub deleted: bool,
    pub envelope: EncryptedEnvelope,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncPullResponse {
    pub vault_id: Uuid,
    pub key_epoch: u32,
    pub latest_seq: i64,
    pub items: Vec<PullItemDto>,
}

#[derive(Debug, Deserialize)]
pub struct WsSyncQuery {
    pub token: Option<String>,
}

struct VaultAccess {
    team_id: Option<Uuid>,
    role: VaultRole,
    key_epoch: u32,
}

async fn resolve_vault_access(
    state: &AppState,
    vault_id: Uuid,
    user_id: Uuid,
) -> Result<VaultAccess> {
    let vrow = db_fetch_optional!(
        &state.db,
        "SELECT kind, team_id, owner_user_id, key_epoch FROM vaults WHERE id = $1",
        [vault_id.to_string()],
        |r| (
            r.get::<String, _>("kind"),
            r.get::<Option<String>, _>("team_id"),
            r.get::<Option<String>, _>("owner_user_id"),
            r.get::<i64, _>("key_epoch"),
        )
    )
    .ok_or_else(|| ServerError::NotFound("vault not found".into()))?;

    let key_epoch = vrow.3 as u32;
    if vrow.0 == "personal" {
        if vrow.2.as_deref() != Some(&user_id.to_string()) {
            return Err(ServerError::Forbidden(
                "personal vault belongs to another user".into(),
            ));
        }
        return Ok(VaultAccess {
            team_id: None,
            role: VaultRole::Owner,
            key_epoch,
        });
    }

    let team_id = vrow
        .1
        .as_deref()
        .and_then(|s| Uuid::parse_str(s).ok())
        .ok_or_else(|| ServerError::Internal("team vault missing team_id".into()))?;

    let member_role = db_fetch_optional!(
        &state.db,
        "SELECT role FROM team_members WHERE team_id = $1 AND user_id = $2",
        [team_id.to_string(), user_id.to_string()],
        |r| r.get::<String, _>("role")
    )
    .ok_or_else(|| ServerError::Forbidden("access revoked or not a team member".into()))?;

    let role = VaultRole::parse(&member_role).unwrap_or(VaultRole::Viewer);
    Ok(VaultAccess {
        team_id: Some(team_id),
        role,
        key_epoch,
    })
}

pub async fn push_sync(
    State(state): State<AppState>,
    auth: AuthUser,
    Json(req): Json<SyncPushRequest>,
) -> Result<Json<SyncPushResponse>> {
    let access = resolve_vault_access(&state, req.vault_id, auth.user_id).await?;
    if !access.role.has(VaultPermission::WRITE_ITEMS) {
        return Err(ServerError::Forbidden(format!(
            "role '{}' cannot push encrypted mutations",
            access.role.as_str()
        )));
    }

    let mut accepted = 0usize;
    let mut latest_seq = 0i64;
    let now = Utc::now().timestamp();

    for item in &req.items {
        if item.envelope.vault_id != req.vault_id {
            return Err(ServerError::BadRequest(
                "envelope vault_id does not match request vault_id".into(),
            ));
        }
        if item.key_epoch < access.key_epoch || item.envelope.key_epoch < access.key_epoch {
            return Err(ServerError::Conflict {
                code: "STALE_KEY_EPOCH",
                message: format!(
                    "envelope key_epoch {} is older than vault epoch {}",
                    item.key_epoch, access.key_epoch
                ),
            });
        }

        // Last-writer-wins check against stored HLC tuple.
        let existing_hlc = db_fetch_optional!(
            &state.db,
            "SELECT server_seq, hlc_wall, hlc_logical, hlc_node FROM vault_items WHERE vault_id = $1 AND entity_id = $2",
            [req.vault_id.to_string(), item.entity_id.to_string()],
            |r| (
                r.get::<i64, _>("server_seq"),
                r.get::<i64, _>("hlc_wall"),
                r.get::<i64, _>("hlc_logical"),
                r.get::<String, _>("hlc_node"),
            )
        );
        if let Some((cur_seq, cw, cl, cn)) = existing_hlc
            && (cw, cl, cn.as_str()) > (item.hlc_wall, item.hlc_logical, item.hlc_node.as_str())
        {
            latest_seq = latest_seq.max(cur_seq);
            continue;
        }

        let env_json = serde_json::to_string(&item.envelope)
            .map_err(|e| ServerError::Internal(e.to_string()))?;
        let seq = upsert_vault_item(
            &state,
            req.vault_id,
            item,
            &env_json,
            auth.user_id,
            now,
        )
        .await?;
        latest_seq = latest_seq.max(seq);
        accepted += 1;

        let _ = state.sync_tx.send(SyncNotification {
            vault_id: req.vault_id,
            server_seq: seq,
            entity_id: item.entity_id,
            entity_type: item.entity_type.clone(),
        });
    }

    if accepted > 0 {
        let _ = record_audit_event(
            &state,
            access.team_id,
            Some(auth.user_id),
            Some(&auth.email),
            "vault.sync_push",
            "vault",
            &req.vault_id.to_string(),
            serde_json::json!({ "accepted": accepted, "latest_seq": latest_seq }),
        )
        .await;
    }

    Ok(Json(SyncPushResponse {
        vault_id: req.vault_id,
        accepted,
        latest_seq,
    }))
}

async fn upsert_vault_item(
    state: &AppState,
    vault_id: Uuid,
    item: &PushItemDto,
    env_json: &str,
    user_id: Uuid,
    now: i64,
) -> Result<i64> {
    let deleted_i = i64::from(item.deleted);
    match &state.db {
        crate::db::DbPool::Sqlite(pool) => {
            let sql = "INSERT INTO vault_items (vault_id, entity_id, entity_type, key_epoch, hlc_wall, hlc_logical, hlc_node, deleted, envelope_json, updated_by, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
                 ON CONFLICT (vault_id, entity_id) DO UPDATE SET
                    server_seq = COALESCE((SELECT MAX(server_seq) + 1 FROM vault_items), 1),
                    entity_type = excluded.entity_type,
                    key_epoch = excluded.key_epoch,
                    hlc_wall = excluded.hlc_wall,
                    hlc_logical = excluded.hlc_logical,
                    hlc_node = excluded.hlc_node,
                    deleted = excluded.deleted,
                    envelope_json = excluded.envelope_json,
                    updated_by = excluded.updated_by,
                    updated_at = excluded.updated_at
                 RETURNING server_seq";
            let row = sqlx::query(sql)
                .bind(vault_id.to_string())
                .bind(item.entity_id.to_string())
                .bind(&item.entity_type)
                .bind(item.key_epoch as i64)
                .bind(item.hlc_wall)
                .bind(item.hlc_logical)
                .bind(&item.hlc_node)
                .bind(deleted_i)
                .bind(env_json)
                .bind(user_id.to_string())
                .bind(now)
                .fetch_one(pool)
                .await?;
            Ok(row.get::<i64, _>("server_seq"))
        }
        crate::db::DbPool::Postgres(pool) => {
            let sql = "INSERT INTO vault_items (vault_id, entity_id, entity_type, key_epoch, hlc_wall, hlc_logical, hlc_node, deleted, envelope_json, updated_by, updated_at)
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
                 ON CONFLICT (vault_id, entity_id) DO UPDATE SET
                    server_seq = nextval('vault_items_seq_gen'),
                    entity_type = excluded.entity_type,
                    key_epoch = excluded.key_epoch,
                    hlc_wall = excluded.hlc_wall,
                    hlc_logical = excluded.hlc_logical,
                    hlc_node = excluded.hlc_node,
                    deleted = excluded.deleted,
                    envelope_json = excluded.envelope_json,
                    updated_by = excluded.updated_by,
                    updated_at = excluded.updated_at
                 RETURNING server_seq";
            let row = sqlx::query(sql)
                .bind(vault_id.to_string())
                .bind(item.entity_id.to_string())
                .bind(&item.entity_type)
                .bind(item.key_epoch as i64)
                .bind(item.hlc_wall)
                .bind(item.hlc_logical)
                .bind(&item.hlc_node)
                .bind(deleted_i)
                .bind(env_json)
                .bind(user_id.to_string())
                .bind(now)
                .fetch_one(pool)
                .await?;
            Ok(row.get::<i64, _>("server_seq"))
        }
    }
}

pub async fn pull_sync(
    State(state): State<AppState>,
    auth: AuthUser,
    Query(q): Query<SyncPullQuery>,
) -> Result<Json<SyncPullResponse>> {
    let access = resolve_vault_access(&state, q.vault_id, auth.user_id).await?;
    if !access.role.has(VaultPermission::READ_METADATA) {
        return Err(ServerError::Forbidden("cannot read vault".into()));
    }

    let after = q.after_seq.unwrap_or(0);
    let limit = q.limit.unwrap_or(500).clamp(1, 2000);

    let rows = db_fetch_all!(
        &state.db,
        "SELECT server_seq, entity_id, entity_type, key_epoch, hlc_wall, hlc_logical, hlc_node, deleted, envelope_json
         FROM vault_items
         WHERE vault_id = $1 AND server_seq > $2
         ORDER BY server_seq ASC
         LIMIT $3",
        [q.vault_id.to_string(), after, limit],
        |r| (
            r.get::<i64, _>("server_seq"),
            r.get::<String, _>("entity_id"),
            r.get::<String, _>("entity_type"),
            r.get::<i64, _>("key_epoch"),
            r.get::<i64, _>("hlc_wall"),
            r.get::<i64, _>("hlc_logical"),
            r.get::<String, _>("hlc_node"),
            r.get::<i64, _>("deleted"),
            r.get::<String, _>("envelope_json"),
        )
    );

    let mut latest_seq = after;
    let mut items = Vec::with_capacity(rows.len());
    for (seq, eid_s, etype, ep, hw, hl, hn, del, env_json) in rows {
        latest_seq = latest_seq.max(seq);
        let entity_id = Uuid::parse_str(&eid_s).map_err(|e| ServerError::Internal(e.to_string()))?;
        let envelope: EncryptedEnvelope =
            serde_json::from_str(&env_json).map_err(|e| ServerError::Internal(e.to_string()))?;
        items.push(PullItemDto {
            server_seq: seq,
            entity_id,
            entity_type: etype,
            key_epoch: ep as u32,
            hlc_wall: hw,
            hlc_logical: hl,
            hlc_node: hn,
            deleted: del != 0,
            envelope,
        });
    }

    Ok(Json(SyncPullResponse {
        vault_id: q.vault_id,
        key_epoch: access.key_epoch,
        latest_seq,
        items,
    }))
}

pub async fn ws_sync(
    ws: WebSocketUpgrade,
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<WsSyncQuery>,
) -> Result<Response> {
    let token = q
        .token
        .or_else(|| {
            headers
                .get(axum::http::header::AUTHORIZATION)
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.strip_prefix("Bearer ").map(str::to_string))
        })
        .ok_or_else(|| ServerError::Unauthorized("missing ws bearer token".into()))?;
    let auth = verify_jwt(&token, &state.cfg.jwt_secret)?;
    Ok(ws.on_upgrade(move |socket| handle_ws_sync(socket, state, auth)))
}

async fn handle_ws_sync(socket: WebSocket, state: AppState, auth: AuthUser) {
    let (mut sender, mut receiver) = socket.split();
    let mut rx = state.sync_tx.subscribe();

    loop {
        tokio::select! {
            msg_res = rx.recv() => {
                match msg_res {
                    Ok(notif) => {
                        if resolve_vault_access(&state, notif.vault_id, auth.user_id)
                            .await
                            .is_ok()
                            && let Ok(json) = serde_json::to_string(&notif)
                            && sender.send(Message::Text(json.into())).await.is_err()
                        {
                            break;
                        }
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
                    Err(_) => break,
                }
            }
            incoming = receiver.next() => {
                match incoming {
                    Some(Ok(Message::Ping(p))) => {
                        let _ = sender.send(Message::Pong(p)).await;
                    }
                    Some(Ok(Message::Close(_))) | None => break,
                    _ => {}
                }
            }
        }
    }
}
