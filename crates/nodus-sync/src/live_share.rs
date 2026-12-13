use std::collections::HashMap;
use std::sync::{Arc, RwLock};

use base64::{engine::general_purpose::STANDARD, Engine as _};
use futures::{SinkExt, StreamExt};
use nodus_crypto::LiveShareCipher;
use serde::{Deserialize, Serialize};
use tokio::sync::{mpsc, Mutex};
use tokio_tungstenite::{connect_async, tungstenite::Message};
use uuid::Uuid;

use crate::client::{CreatedShareSession, ShareParticipantRole, SyncClient};
use crate::error::{Result, SyncError};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum WireShareFrame {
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

#[derive(Debug, Clone)]
pub enum HostShareEvent {
    GuestJoined {
        guest_id: Uuid,
        display_name: String,
        role: ShareParticipantRole,
    },
    GuestRoleChanged {
        guest_id: Uuid,
        role: ShareParticipantRole,
    },
    GuestInput {
        guest_id: Uuid,
        bytes: Vec<u8>,
    },
    Closed,
}

#[derive(Debug, Clone)]
pub enum GuestShareEvent {
    HandshakeReady,
    Output(Vec<u8>),
    RoleChanged {
        guest_id: Uuid,
        role: ShareParticipantRole,
    },
    Rejected {
        reason: String,
    },
    Closed,
}

pub struct LiveShareHost {
    pub session: CreatedShareSession,
    peers: Arc<Mutex<HashMap<Uuid, (ShareParticipantRole, LiveShareCipher)>>>,
    allow_collaborator_input: Arc<RwLock<bool>>,
    ws_tx: mpsc::UnboundedSender<String>,
}

impl LiveShareHost {
    pub async fn start(
        client: &SyncClient,
        label: &str,
        mode: &str,
    ) -> Result<(Self, mpsc::UnboundedReceiver<HostShareEvent>)> {
        let session = client.create_share_session(label, mode).await?;
        let token = client.access_token()?;
        let url = format!("{}?role=host&token={token}", session.ws_url);
        let (ws_stream, _) = connect_async(&url).await?;
        let (mut write, mut read) = ws_stream.split();

        let host_user_id = client
            .current_session()
            .map(|s| s.user_id)
            .ok_or(SyncError::NotAuthenticated)?;
        let host_name = client
            .current_session()
            .map(|s| s.display_name)
            .unwrap_or_else(|| "Host".into());

        let (ws_tx, mut ws_rx) = mpsc::unbounded_channel::<String>();
        let (ev_tx, ev_rx) = mpsc::unbounded_channel::<HostShareEvent>();
        let peers: Arc<Mutex<HashMap<Uuid, (ShareParticipantRole, LiveShareCipher)>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let allow_input = Arc::new(RwLock::new(mode == "read_write"));

        let session_id_bytes = *session.session_id.as_bytes();
        let peers_loop = peers.clone();
        let allow_loop = allow_input.clone();
        let ws_tx_loop = ws_tx.clone();

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    outgoing = ws_rx.recv() => {
                        match outgoing {
                            Some(txt) => {
                                if write.send(Message::Text(txt.into())).await.is_err() {
                                    break;
                                }
                            }
                            None => break,
                        }
                    }
                    incoming = read.next() => {
                        match incoming {
                            Some(Ok(Message::Text(txt))) => {
                                let Ok(frame) = serde_json::from_str::<WireShareFrame>(&txt) else {
                                    continue;
                                };
                                match frame {
                                    WireShareFrame::Handshake {
                                        sender_id,
                                        display_name,
                                        ephemeral_pub_b64,
                                        role,
                                        ..
                                    } => {
                                        let Ok(peer_bytes) = STANDARD.decode(&ephemeral_pub_b64) else {
                                            continue;
                                        };
                                        let Ok(peer_pub): std::result::Result<[u8; 32], _> = peer_bytes.try_into() else {
                                            continue;
                                        };
                                        let Ok((eph_sec, eph_pub)) = LiveShareCipher::generate_ephemeral() else {
                                            continue;
                                        };
                                        let Ok(cipher) = LiveShareCipher::from_handshake(
                                            eph_sec,
                                            &peer_pub,
                                            &session_id_bytes,
                                            true,
                                        ) else {
                                            continue;
                                        };
                                        let eff_role = role.unwrap_or(ShareParticipantRole::Spectator);
                                        peers_loop.lock().await.insert(sender_id, (eff_role, cipher));
                                        let reply = WireShareFrame::Handshake {
                                            sender_id: host_user_id,
                                            target_guest_id: Some(sender_id),
                                            display_name: host_name.clone(),
                                            ephemeral_pub_b64: STANDARD.encode(eph_pub),
                                            role: None,
                                        };
                                        if let Ok(s) = serde_json::to_string(&reply) {
                                            let _ = ws_tx_loop.send(s);
                                        }
                                        let _ = ev_tx.send(HostShareEvent::GuestJoined {
                                            guest_id: sender_id,
                                            display_name,
                                            role: eff_role,
                                        });
                                    }
                                    WireShareFrame::RoleUpdate { guest_id, role } => {
                                        if let Some(entry) = peers_loop.lock().await.get_mut(&guest_id) {
                                            entry.0 = role;
                                        }
                                        let _ = ev_tx.send(HostShareEvent::GuestRoleChanged { guest_id, role });
                                    }
                                    WireShareFrame::TerminalInput { sender_id, ciphertext_b64 } => {
                                        let allowed_locally = allow_loop.read().map(|g| *g).unwrap_or(false);
                                        if !allowed_locally {
                                            continue;
                                        }
                                        let Ok(ct) = STANDARD.decode(&ciphertext_b64) else {
                                            continue;
                                        };
                                        let mut guard = peers_loop.lock().await;
                                        if let Some((role, cipher)) = guard.get_mut(&sender_id)
                                            && *role == ShareParticipantRole::Collaborator
                                            && let Ok(bytes) = cipher.open_frame(&ct)
                                        {
                                            let _ = ev_tx.send(HostShareEvent::GuestInput {
                                                guest_id: sender_id,
                                                bytes,
                                            });
                                        }
                                    }
                                    WireShareFrame::SessionClosed => {
                                        let _ = ev_tx.send(HostShareEvent::Closed);
                                        break;
                                    }
                                    _ => {}
                                }
                            }
                            Some(Ok(Message::Close(_))) | None => {
                                let _ = ev_tx.send(HostShareEvent::Closed);
                                break;
                            }
                            _ => {}
                        }
                    }
                }
            }
        });

        Ok((
            Self {
                session,
                peers,
                allow_collaborator_input: allow_input,
                ws_tx,
            },
            ev_rx,
        ))
    }

    pub fn set_local_allow_input(&self, allow: bool) {
        if let Ok(mut guard) = self.allow_collaborator_input.write() {
            *guard = allow;
        }
    }

    pub async fn send_terminal_output(&self, bytes: &[u8]) -> Result<()> {
        let mut guard = self.peers.lock().await;
        for (guest_id, (_, cipher)) in guard.iter_mut() {
            let ct = cipher.seal_frame(bytes)?;
            let frame = WireShareFrame::TerminalOutput {
                target_guest_id: Some(*guest_id),
                ciphertext_b64: STANDARD.encode(ct),
            };
            let json = serde_json::to_string(&frame)?;
            let _ = self.ws_tx.send(json);
        }
        Ok(())
    }

    pub async fn set_guest_role(
        &self,
        client: &SyncClient,
        guest_id: Uuid,
        role: ShareParticipantRole,
    ) -> Result<()> {
        client
            .set_participant_role(self.session.session_id, guest_id, role)
            .await?;
        if role == ShareParticipantRole::Collaborator {
            self.set_local_allow_input(true);
        }
        Ok(())
    }

    pub async fn close(&self, client: &SyncClient) -> Result<()> {
        client.close_share_session(self.session.session_id).await
    }
}

pub struct LiveShareGuest {
    guest_id: Arc<RwLock<Option<Uuid>>>,
    cipher: Arc<Mutex<Option<LiveShareCipher>>>,
    ws_tx: mpsc::UnboundedSender<String>,
}

impl LiveShareGuest {
    pub async fn connect(
        ws_url: &str,
        session_id: Uuid,
        join_code: &str,
        display_name: &str,
    ) -> Result<(Self, mpsc::UnboundedReceiver<GuestShareEvent>)> {
        let full_url = format!(
            "{ws_url}?role=guest&join_code={join_code}&name={}",
            url_encode(display_name)
        );
        let (ws_stream, _) = connect_async(&full_url).await?;
        let (mut write, mut read) = ws_stream.split();

        let (eph_sec, eph_pub) = LiveShareCipher::generate_ephemeral()?;
        let (ws_tx, mut ws_rx) = mpsc::unbounded_channel::<String>();
        let (ev_tx, ev_rx) = mpsc::unbounded_channel::<GuestShareEvent>();

        let init_handshake = WireShareFrame::Handshake {
            sender_id: Uuid::nil(),
            target_guest_id: None,
            display_name: display_name.to_string(),
            ephemeral_pub_b64: STANDARD.encode(eph_pub),
            role: None,
        };
        ws_tx
            .send(serde_json::to_string(&init_handshake)?)
            .map_err(|_| SyncError::Protocol("ws tx closed".into()))?;

        let guest_id_cell = Arc::new(RwLock::new(None));
        let cipher_cell: Arc<Mutex<Option<LiveShareCipher>>> = Arc::new(Mutex::new(None));
        let guest_id_loop = guest_id_cell.clone();
        let cipher_loop = cipher_cell.clone();
        let session_id_bytes = *session_id.as_bytes();

        tokio::spawn(async move {
            let mut pending_secret = Some(eph_sec);
            loop {
                tokio::select! {
                    outgoing = ws_rx.recv() => {
                        match outgoing {
                            Some(txt) => {
                                if write.send(Message::Text(txt.into())).await.is_err() {
                                    break;
                                }
                            }
                            None => break,
                        }
                    }
                    incoming = read.next() => {
                        match incoming {
                            Some(Ok(Message::Text(txt))) => {
                                let Ok(frame) = serde_json::from_str::<WireShareFrame>(&txt) else {
                                    continue;
                                };
                                match frame {
                                    WireShareFrame::RoleUpdate { guest_id, role } => {
                                        if let Ok(mut g) = guest_id_loop.write() {
                                            *g = Some(guest_id);
                                        }
                                        let _ = ev_tx.send(GuestShareEvent::RoleChanged { guest_id, role });
                                    }
                                    WireShareFrame::Handshake { ephemeral_pub_b64, .. } => {
                                        if let Some(secret) = pending_secret.take()
                                            && let Ok(peer_bytes) = STANDARD.decode(&ephemeral_pub_b64)
                                            && let Ok(peer_pub) = <[u8; 32]>::try_from(peer_bytes)
                                            && let Ok(cipher) = LiveShareCipher::from_handshake(
                                                secret,
                                                &peer_pub,
                                                &session_id_bytes,
                                                false,
                                            )
                                        {
                                            *cipher_loop.lock().await = Some(cipher);
                                            let _ = ev_tx.send(GuestShareEvent::HandshakeReady);
                                        }
                                    }
                                    WireShareFrame::TerminalOutput { ciphertext_b64, .. } => {
                                        if let Ok(ct) = STANDARD.decode(&ciphertext_b64) {
                                            let mut guard = cipher_loop.lock().await;
                                            if let Some(cipher) = guard.as_mut()
                                                && let Ok(pt) = cipher.open_frame(&ct)
                                            {
                                                let _ = ev_tx.send(GuestShareEvent::Output(pt));
                                            }
                                        }
                                    }
                                    WireShareFrame::Rejected { reason } => {
                                        let _ = ev_tx.send(GuestShareEvent::Rejected { reason });
                                    }
                                    WireShareFrame::SessionClosed => {
                                        let _ = ev_tx.send(GuestShareEvent::Closed);
                                        break;
                                    }
                                    _ => {}
                                }
                            }
                            Some(Ok(Message::Close(_))) | None => {
                                let _ = ev_tx.send(GuestShareEvent::Closed);
                                break;
                            }
                            _ => {}
                        }
                    }
                }
            }
        });

        Ok((
            Self {
                guest_id: guest_id_cell,
                cipher: cipher_cell,
                ws_tx,
            },
            ev_rx,
        ))
    }

    pub async fn send_input(&self, bytes: &[u8]) -> Result<()> {
        let mut guard = self.cipher.lock().await;
        let cipher = guard
            .as_mut()
            .ok_or_else(|| SyncError::Protocol("E2EE handshake not ready yet".into()))?;
        let ct = cipher.seal_frame(bytes)?;
        let sender_id = self
            .guest_id
            .read()
            .ok()
            .and_then(|g| *g)
            .unwrap_or_else(Uuid::nil);
        let frame = WireShareFrame::TerminalInput {
            sender_id,
            ciphertext_b64: STANDARD.encode(ct),
        };
        let json = serde_json::to_string(&frame)?;
        self.ws_tx
            .send(json)
            .map_err(|_| SyncError::Protocol("ws tx closed".into()))?;
        Ok(())
    }
}

fn url_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}
