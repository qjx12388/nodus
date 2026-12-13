use std::collections::HashMap;
use std::sync::Arc;

use axum::{
    extract::{
        ws::{Message, WebSocket, WebSocketUpgrade},
        Path, Query, State,
    },
    http::HeaderMap,
    response::Response,
    Json,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use chrono::Utc;
use futures::{SinkExt, StreamExt};
use serde::{Deserialize, Serialize};
use sqlx::Row;
use tokio::sync::{mpsc, Mutex};
use uuid::Uuid;

use crate::audit::record_audit_event;
use crate::auth::{verify_jwt, AuthUser};
use crate::error::{Result, ServerError};
use crate::state::{AppState, LiveGuestConn, LiveRoom, ShareParticipantRole};
use crate::{db_exec, db_fetch_optional};

#[derive(Debug, Deserialize)]
pub struct CreateShareSessionRequest {
    pub label: String,
    pub mode: Option<String>, // "read_only" | "read_write"
}

#[derive(Debug, Serialize, Deserialize)]
pub struct CreateShareSessionResponse {
    pub session_id: Uuid,
    pub join_code: String,
    pub mode: String,
    pub ws_url: String,
}

#[derive(Debug, Deserialize)]
pub struct SetParticipantRoleRequest {
    pub role: ShareParticipantRole,
}

#[derive(Debug, Deserialize)]
pub struct WsShareQuery {
    pub role: String, // "host" | "guest"
    pub token: Option<String>,
    pub join_code: Option<String>,
    pub name: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ShareWireFrame {
    Handshake {
        sender_id: Uuid,
        #[serde(default)]
        target_guest_id: Option<Uuid>,
        display_name: String,
        ephemeral_pub_b64: String,
        role: Option<ShareParticipantRole>,
    },
    TerminalOutput {
        #[serde(default)]
        target_guest_id: Option<Uuid>,
        ciphertext_b64: String,
    },
    TerminalInput {
        sender_id: Uuid,
        ciphertext_b64: String,
    },
    RoleUpdate {
        guest_id: Uuid,
        role: ShareParticipantRole,
    },
    Rejected {
        reason: String,
    },
    SessionClosed,
}

pub async fn create_share_session(
    State(state): State<AppState>,
    auth: AuthUser,
    Json(req): Json<CreateShareSessionRequest>,
) -> Result<Json<CreateShareSessionResponse>> {
    let mode = match req.mode.as_deref().unwrap_or("read_only") {
        "read_only" => "read_only",
        "read_write" => "read_write",
        other => {
            return Err(ServerError::BadRequest(format!(
                "invalid live-share mode '{other}'"
            )))
        }
    };

    let session_id = Uuid::now_v7();
    let rnd: [u8; 9] =
        nodus_crypto::random_bytes().map_err(|e| ServerError::Internal(e.to_string()))?;
    let join_code = URL_SAFE_NO_PAD.encode(rnd);
    let now = Utc::now().timestamp();

    db_exec!(
        &state.db,
        "INSERT INTO live_sessions (id, host_user_id, label, mode, join_code, closed, created_at)
         VALUES ($1, $2, $3, $4, $5, 0, $6)",
        [
            session_id.to_string(),
            auth.user_id.to_string(),
            req.label.clone(),
            mode.to_string(),
            join_code.clone(),
            now,
        ]
    );

    let room = Arc::new(Mutex::new(LiveRoom {
        session_id,
        host_user_id: auth.user_id,
        mode: mode.to_string(),
        host_tx: None,
        guests: HashMap::new(),
        cached_host_handshake: None,
    }));
    state.live_hub.rooms.write().await.insert(session_id, room);

    let _ = record_audit_event(
        &state,
        None,
        Some(auth.user_id),
        Some(&auth.email),
        "share.created",
        "live_session",
        &session_id.to_string(),
        serde_json::json!({ "label": req.label, "mode": mode }),
    )
    .await;

    let base_ws = state
        .cfg
        .public_base_url
        .trim_end_matches('/')
        .replacen("https://", "wss://", 1)
        .replacen("http://", "ws://", 1);

    Ok(Json(CreateShareSessionResponse {
        session_id,
        join_code,
        mode: mode.to_string(),
        ws_url: format!("{base_ws}/v1/ws/share/{session_id}"),
    }))
}

pub async fn set_participant_role(
    State(state): State<AppState>,
    auth: AuthUser,
    Path((session_id, guest_id)): Path<(Uuid, Uuid)>,
    Json(req): Json<SetParticipantRoleRequest>,
) -> Result<Json<serde_json::Value>> {
    let rooms = state.live_hub.rooms.read().await;
    let room_arc = rooms
        .get(&session_id)
        .cloned()
        .ok_or_else(|| ServerError::NotFound("live session not active".into()))?;
    drop(rooms);

    let mut room = room_arc.lock().await;
    if room.host_user_id != auth.user_id {
        return Err(ServerError::Forbidden(
            "only the live-share host can change participant roles".into(),
        ));
    }
    let Some(guest) = room.guests.get_mut(&guest_id) else {
        return Err(ServerError::NotFound("guest not connected".into()));
    };
    guest.role = req.role;
    if let Ok(msg) = serde_json::to_string(&ShareWireFrame::RoleUpdate {
        guest_id,
        role: req.role,
    }) {
        let _ = guest.tx.send(msg.clone());
        if let Some(htx) = &room.host_tx {
            let _ = htx.send(msg);
        }
    }

    let _ = record_audit_event(
        &state,
        None,
        Some(auth.user_id),
        Some(&auth.email),
        "share.role_changed",
        "live_session",
        &session_id.to_string(),
        serde_json::json!({ "guest_id": guest_id, "role": req.role }),
    )
    .await;

    Ok(Json(serde_json::json!({ "ok": true, "role": req.role })))
}

pub async fn close_share_session(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(session_id): Path<Uuid>,
) -> Result<Json<serde_json::Value>> {
    let row = db_fetch_optional!(
        &state.db,
        "SELECT host_user_id FROM live_sessions WHERE id = $1",
        [session_id.to_string()],
        |r| r.get::<String, _>("host_user_id")
    )
    .ok_or_else(|| ServerError::NotFound("session not found".into()))?;
    if row != auth.user_id.to_string() {
        return Err(ServerError::Forbidden("not session host".into()));
    }

    db_exec!(
        &state.db,
        "UPDATE live_sessions SET closed = 1 WHERE id = $1",
        [session_id.to_string()]
    );

    if let Some(room_arc) = state.live_hub.rooms.write().await.remove(&session_id) {
        let room = room_arc.lock().await;
        if let Ok(msg) = serde_json::to_string(&ShareWireFrame::SessionClosed) {
            for g in room.guests.values() {
                let _ = g.tx.send(msg.clone());
            }
            if let Some(htx) = &room.host_tx {
                let _ = htx.send(msg);
            }
        }
    }

    let _ = record_audit_event(
        &state,
        None,
        Some(auth.user_id),
        Some(&auth.email),
        "share.closed",
        "live_session",
        &session_id.to_string(),
        serde_json::json!({}),
    )
    .await;

    Ok(Json(serde_json::json!({ "ok": true })))
}

pub async fn ws_share(
    ws: WebSocketUpgrade,
    State(state): State<AppState>,
    Path(session_id): Path<Uuid>,
    headers: HeaderMap,
    Query(q): Query<WsShareQuery>,
) -> Result<Response> {
    let row = db_fetch_optional!(
        &state.db,
        "SELECT host_user_id, mode, join_code, closed FROM live_sessions WHERE id = $1",
        [session_id.to_string()],
        |r| (
            r.get::<String, _>("host_user_id"),
            r.get::<String, _>("mode"),
            r.get::<String, _>("join_code"),
            r.get::<i64, _>("closed"),
        )
    )
    .ok_or_else(|| ServerError::NotFound("live share session not found".into()))?;
    if row.3 != 0 {
        return Err(ServerError::Conflict {
            code: "SESSION_CLOSED",
            message: "live share session is closed".into(),
        });
    }

    let is_host = q.role == "host";
    if is_host {
        let token = q
            .token
            .or_else(|| {
                headers
                    .get(axum::http::header::AUTHORIZATION)
                    .and_then(|v| v.to_str().ok())
                    .and_then(|s| s.strip_prefix("Bearer ").map(str::to_string))
            })
            .ok_or_else(|| ServerError::Unauthorized("missing host bearer token".into()))?;
        let auth = verify_jwt(&token, &state.cfg.jwt_secret)?;
        if auth.user_id.to_string() != row.0 {
            return Err(ServerError::Forbidden("token user is not session host".into()));
        }
    } else if q.join_code.as_deref() != Some(row.2.as_str()) {
        return Err(ServerError::Unauthorized("invalid live-share join code".into()));
    }

    // Ensure in-memory room exists even across server restarts if DB row is open.
    let room_arc = {
        let existing = state.live_hub.rooms.read().await.get(&session_id).cloned();
        if let Some(r) = existing {
            r
        } else {
            let host_uid =
                Uuid::parse_str(&row.0).map_err(|e| ServerError::Internal(e.to_string()))?;
            let r = Arc::new(Mutex::new(LiveRoom {
                session_id,
                host_user_id: host_uid,
                mode: row.1.clone(),
                host_tx: None,
                guests: HashMap::new(),
                cached_host_handshake: None,
            }));
            state.live_hub.rooms.write().await.insert(session_id, r.clone());
            r
        }
    };

    let guest_name = q.name.unwrap_or_else(|| "Guest".into());
    Ok(ws.on_upgrade(move |socket| handle_share_socket(socket, room_arc, is_host, guest_name)))
}

async fn handle_share_socket(
    socket: WebSocket,
    room_arc: Arc<Mutex<LiveRoom>>,
    is_host: bool,
    guest_name: String,
) {
    let (mut sender, mut receiver) = socket.split();
    let (tx, mut rx) = mpsc::unbounded_channel::<String>();
    let guest_id = Uuid::now_v7();

    {
        let mut room = room_arc.lock().await;
        if is_host {
            room.host_tx = Some(tx);
        } else {
            let default_role = ShareParticipantRole::Spectator;
            if let Some(hs) = &room.cached_host_handshake {
                let _ = tx.send(hs.clone());
            }
            if let Ok(role_msg) = serde_json::to_string(&ShareWireFrame::RoleUpdate {
                guest_id,
                role: default_role,
            }) {
                let _ = tx.send(role_msg);
            }
            room.guests.insert(
                guest_id,
                LiveGuestConn {
                    guest_id,
                    display_name: guest_name,
                    role: default_role,
                    tx,
                },
            );
        }
    }

    let send_task = tokio::spawn(async move {
        while let Some(txt) = rx.recv().await {
            if sender.send(Message::Text(txt.into())).await.is_err() {
                break;
            }
        }
    });

    while let Some(Ok(msg)) = receiver.next().await {
        let text = match msg {
            Message::Text(t) => t.to_string(),
            Message::Close(_) => break,
            _ => continue,
        };
        let Ok(frame) = serde_json::from_str::<ShareWireFrame>(&text) else {
            continue;
        };

        let mut room = room_arc.lock().await;
        if is_host {
            match &frame {
                ShareWireFrame::Handshake {
                    target_guest_id, ..
                } => {
                    if let Some(gid) = target_guest_id {
                        if let Some(g) = room.guests.get(gid) {
                            let _ = g.tx.send(text.clone());
                        }
                    } else {
                        room.cached_host_handshake = Some(text.clone());
                        for g in room.guests.values() {
                            let _ = g.tx.send(text.clone());
                        }
                    }
                }
                ShareWireFrame::TerminalOutput {
                    target_guest_id, ..
                } => {
                    if let Some(gid) = target_guest_id {
                        if let Some(g) = room.guests.get(gid) {
                            let _ = g.tx.send(text.clone());
                        }
                    } else {
                        for g in room.guests.values() {
                            let _ = g.tx.send(text.clone());
                        }
                    }
                }
                ShareWireFrame::RoleUpdate { guest_id: gid, role } => {
                    if let Some(g) = room.guests.get_mut(gid) {
                        g.role = *role;
                        let _ = g.tx.send(text.clone());
                    }
                }
                _ => {}
            }
        } else {
            let role = room
                .guests
                .get(&guest_id)
                .map(|g| g.role)
                .unwrap_or(ShareParticipantRole::Spectator);
            match frame {
                ShareWireFrame::Handshake {
                    ephemeral_pub_b64,
                    display_name,
                    ..
                } => {
                    let forward = ShareWireFrame::Handshake {
                        sender_id: guest_id,
                        target_guest_id: None,
                        display_name,
                        ephemeral_pub_b64,
                        role: Some(role),
                    };
                    if let (Some(htx), Ok(s)) = (&room.host_tx, serde_json::to_string(&forward)) {
                        let _ = htx.send(s);
                    }
                }
                ShareWireFrame::TerminalInput { ciphertext_b64, .. } => {
                    // Server-enforced Spectator barrier: relay NEVER forwards input frames from a Spectator.
                    if role != ShareParticipantRole::Collaborator {
                        if let Some(g) = room.guests.get(&guest_id)
                            && let Ok(rej) = serde_json::to_string(&ShareWireFrame::Rejected {
                                reason: "spectator_cannot_send_input".into(),
                            })
                        {
                            let _ = g.tx.send(rej);
                        }
                        continue;
                    }
                    let forward = ShareWireFrame::TerminalInput {
                        sender_id: guest_id,
                        ciphertext_b64,
                    };
                    if let (Some(htx), Ok(s)) = (&room.host_tx, serde_json::to_string(&forward)) {
                        let _ = htx.send(s);
                    }
                }
                _ => {}
            }
        }
    }

    let mut room = room_arc.lock().await;
    if is_host {
        room.host_tx = None;
    } else {
        room.guests.remove(&guest_id);
    }
    drop(room);
    send_task.abort();
}
