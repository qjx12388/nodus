use std::sync::{Arc, RwLock};

use nodus_core::{VaultKind, VaultRole};
use nodus_crypto::{EncryptedEnvelope, VaultKeyGrant};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use uuid::Uuid;

use crate::error::{Result, SyncError};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthSession {
    pub user_id: Uuid,
    pub email: String,
    pub display_name: String,
    pub access_token: String,
    pub refresh_token: String,
    pub totp_enabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegisterPayload {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user_id: Option<Uuid>,
    pub email: String,
    pub password: String,
    pub display_name: Option<String>,
    pub x25519_pub: [u8; 32],
    pub ed25519_pub: [u8; 32],
    pub encrypted_identity_bundle: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LoginPayload {
    pub email: String,
    pub password: String,
    pub totp_code: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TotpEnrollInfo {
    pub secret_base32: String,
    pub otpauth_uri: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserProfile {
    pub user_id: Uuid,
    pub email: String,
    pub display_name: String,
    pub x25519_pub: [u8; 32],
    pub ed25519_pub: [u8; 32],
    pub totp_enabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TeamSummary {
    pub team_id: Uuid,
    pub name: String,
    pub role: VaultRole,
    pub created_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TeamMember {
    pub user_id: Uuid,
    pub email: String,
    pub display_name: String,
    pub role: VaultRole,
    pub x25519_pub: [u8; 32],
    pub ed25519_pub: [u8; 32],
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RemoteVaultSummary {
    pub vault_id: Uuid,
    pub name: String,
    pub kind: VaultKind,
    pub team_id: Option<Uuid>,
    pub key_epoch: u32,
    pub role: VaultRole,
    pub latest_grant: Option<VaultKeyGrant>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PushItemPayload {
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
pub struct SyncPushResult {
    pub vault_id: Uuid,
    pub accepted: usize,
    pub latest_seq: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PullItemPayload {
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
pub struct SyncPullResult {
    pub vault_id: Uuid,
    pub key_epoch: u32,
    pub latest_seq: i64,
    pub items: Vec<PullItemPayload>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEventRecord {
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

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditVerifyResult {
    pub valid: bool,
    pub count: usize,
    pub head_hash_hex: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ShareParticipantRole {
    Spectator,
    Collaborator,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreatedShareSession {
    pub session_id: Uuid,
    pub join_code: String,
    pub mode: String,
    pub ws_url: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AiProxyResponse {
    pub content: String,
    pub model: String,
    pub prompt_tokens: i64,
    pub completion_tokens: i64,
    pub monthly_used_tokens: i64,
    pub monthly_limit_tokens: i64,
}

#[derive(Debug, Deserialize)]
struct ErrorResponse {
    error: String,
    message: String,
}

#[derive(Clone)]
pub struct SyncClient {
    base_url: String,
    http: reqwest::Client,
    session: Arc<RwLock<Option<AuthSession>>>,
}

impl SyncClient {
    pub fn new(base_url: impl Into<String>) -> Result<Self> {
        let base_url = base_url.into().trim_end_matches('/').to_string();
        let mut builder = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(30));
        if nodus_core::is_loopback_url(&base_url) {
            builder = builder.no_proxy();
        }
        let http = builder.build()?;
        Ok(Self {
            base_url,
            http,
            session: Arc::new(RwLock::new(None)),
        })
    }

    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    pub fn set_session(&self, session: Option<AuthSession>) {
        if let Ok(mut guard) = self.session.write() {
            *guard = session;
        }
    }

    pub fn current_session(&self) -> Option<AuthSession> {
        self.session.read().ok().and_then(|g| g.clone())
    }

    pub fn access_token(&self) -> Result<String> {
        self.current_session()
            .map(|s| s.access_token)
            .ok_or(SyncError::NotAuthenticated)
    }

    pub fn ws_sync_url(&self) -> Result<String> {
        let tok = self.access_token()?;
        let ws_base = self
            .base_url
            .replacen("https://", "wss://", 1)
            .replacen("http://", "ws://", 1);
        Ok(format!("{ws_base}/v1/ws/sync?token={tok}"))
    }

    async fn parse_json<T: DeserializeOwned>(res: reqwest::Response) -> Result<T> {
        let status = res.status();
        let bytes = res.bytes().await?;
        if !status.is_success() {
            if let Ok(err) = serde_json::from_slice::<ErrorResponse>(&bytes) {
                return Err(SyncError::Server {
                    status: status.as_u16(),
                    code: err.error,
                    message: err.message,
                });
            }
            return Err(SyncError::Server {
                status: status.as_u16(),
                code: status.canonical_reason().unwrap_or("ERROR").into(),
                message: String::from_utf8_lossy(&bytes).into_owned(),
            });
        }
        Ok(serde_json::from_slice(&bytes)?)
    }

    pub async fn register(&self, payload: RegisterPayload) -> Result<AuthSession> {
        let res = self
            .http
            .post(format!("{}/v1/auth/register", self.base_url))
            .json(&payload)
            .send()
            .await?;
        let sess: AuthSession = Self::parse_json(res).await?;
        self.set_session(Some(sess.clone()));
        Ok(sess)
    }

    pub async fn login(&self, payload: LoginPayload) -> Result<AuthSession> {
        let res = self
            .http
            .post(format!("{}/v1/auth/login", self.base_url))
            .json(&payload)
            .send()
            .await?;
        let sess: AuthSession = Self::parse_json(res).await?;
        self.set_session(Some(sess.clone()));
        Ok(sess)
    }

    pub async fn refresh_tokens(&self) -> Result<AuthSession> {
        let rt = self
            .current_session()
            .ok_or(SyncError::NotAuthenticated)?
            .refresh_token;
        let res = self
            .http
            .post(format!("{}/v1/auth/refresh", self.base_url))
            .json(&serde_json::json!({ "refresh_token": rt }))
            .send()
            .await?;
        let sess: AuthSession = Self::parse_json(res).await?;
        self.set_session(Some(sess.clone()));
        Ok(sess)
    }

    pub async fn logout(&self) -> Result<()> {
        let tok = self.access_token()?;
        let rt = self.current_session().map(|s| s.refresh_token);
        let res = self
            .http
            .post(format!("{}/v1/auth/logout", self.base_url))
            .bearer_auth(tok)
            .json(&serde_json::json!({ "refresh_token": rt }))
            .send()
            .await?;
        let _: serde_json::Value = Self::parse_json(res).await?;
        self.set_session(None);
        Ok(())
    }

    pub async fn enroll_totp(&self) -> Result<TotpEnrollInfo> {
        let tok = self.access_token()?;
        let res = self
            .http
            .post(format!("{}/v1/auth/2fa/enroll", self.base_url))
            .bearer_auth(tok)
            .send()
            .await?;
        Self::parse_json(res).await
    }

    pub async fn verify_totp_enroll(&self, code: &str) -> Result<bool> {
        let tok = self.access_token()?;
        let res = self
            .http
            .post(format!("{}/v1/auth/2fa/verify", self.base_url))
            .bearer_auth(tok)
            .json(&serde_json::json!({ "code": code }))
            .send()
            .await?;
        let v: serde_json::Value = Self::parse_json(res).await?;
        Ok(v["enabled"].as_bool().unwrap_or(false))
    }

    pub async fn me(&self) -> Result<UserProfile> {
        let tok = self.access_token()?;
        let res = self
            .http
            .get(format!("{}/v1/users/me", self.base_url))
            .bearer_auth(tok)
            .send()
            .await?;
        Self::parse_json(res).await
    }

    pub async fn update_my_keys(
        &self,
        x25519_pub: [u8; 32],
        ed25519_pub: [u8; 32],
        encrypted_identity_bundle: Option<String>,
    ) -> Result<()> {
        let tok = self.access_token()?;
        let res = self
            .http
            .put(format!("{}/v1/users/me/keys", self.base_url))
            .bearer_auth(tok)
            .json(&serde_json::json!({
                "x25519_pub": x25519_pub,
                "ed25519_pub": ed25519_pub,
                "encrypted_identity_bundle": encrypted_identity_bundle,
            }))
            .send()
            .await?;
        let _: serde_json::Value = Self::parse_json(res).await?;
        Ok(())
    }

    pub async fn create_team(&self, name: &str) -> Result<TeamSummary> {
        let tok = self.access_token()?;
        let res = self
            .http
            .post(format!("{}/v1/teams", self.base_url))
            .bearer_auth(tok)
            .json(&serde_json::json!({ "name": name }))
            .send()
            .await?;
        Self::parse_json(res).await
    }

    pub async fn list_teams(&self) -> Result<Vec<TeamSummary>> {
        let tok = self.access_token()?;
        let res = self
            .http
            .get(format!("{}/v1/teams", self.base_url))
            .bearer_auth(tok)
            .send()
            .await?;
        Self::parse_json(res).await
    }

    pub async fn list_team_members(&self, team_id: Uuid) -> Result<Vec<TeamMember>> {
        let tok = self.access_token()?;
        let res = self
            .http
            .get(format!("{}/v1/teams/{team_id}/members", self.base_url))
            .bearer_auth(tok)
            .send()
            .await?;
        Self::parse_json(res).await
    }

    pub async fn add_team_member(
        &self,
        team_id: Uuid,
        email: &str,
        role: VaultRole,
        vault_grants: Vec<VaultKeyGrant>,
    ) -> Result<TeamMember> {
        let tok = self.access_token()?;
        let res = self
            .http
            .post(format!("{}/v1/teams/{team_id}/members", self.base_url))
            .bearer_auth(tok)
            .json(&serde_json::json!({
                "email": email,
                "role": role,
                "vault_grants": vault_grants,
            }))
            .send()
            .await?;
        Self::parse_json(res).await
    }

    pub async fn update_team_member_role(
        &self,
        team_id: Uuid,
        user_id: Uuid,
        role: VaultRole,
        vault_grants: Vec<VaultKeyGrant>,
    ) -> Result<()> {
        let tok = self.access_token()?;
        let res = self
            .http
            .patch(format!(
                "{}/v1/teams/{team_id}/members/{user_id}",
                self.base_url
            ))
            .bearer_auth(tok)
            .json(&serde_json::json!({
                "role": role,
                "vault_grants": vault_grants,
            }))
            .send()
            .await?;
        let _: serde_json::Value = Self::parse_json(res).await?;
        Ok(())
    }

    pub async fn remove_team_member(&self, team_id: Uuid, user_id: Uuid) -> Result<()> {
        let tok = self.access_token()?;
        let res = self
            .http
            .delete(format!(
                "{}/v1/teams/{team_id}/members/{user_id}",
                self.base_url
            ))
            .bearer_auth(tok)
            .send()
            .await?;
        let _: serde_json::Value = Self::parse_json(res).await?;
        Ok(())
    }

    pub async fn create_team_vault(
        &self,
        team_id: Uuid,
        vault_id: Uuid,
        name: &str,
        grant: &VaultKeyGrant,
    ) -> Result<RemoteVaultSummary> {
        let tok = self.access_token()?;
        let res = self
            .http
            .post(format!("{}/v1/teams/{team_id}/vaults", self.base_url))
            .bearer_auth(tok)
            .json(&serde_json::json!({
                "vault_id": vault_id,
                "name": name,
                "grant": grant,
            }))
            .send()
            .await?;
        Self::parse_json(res).await
    }

    pub async fn register_personal_vault(
        &self,
        vault_id: Uuid,
        name: &str,
    ) -> Result<RemoteVaultSummary> {
        let tok = self.access_token()?;
        let res = self
            .http
            .post(format!("{}/v1/vaults", self.base_url))
            .bearer_auth(tok)
            .json(&serde_json::json!({
                "vault_id": vault_id,
                "name": name,
            }))
            .send()
            .await?;
        Self::parse_json(res).await
    }

    pub async fn list_vaults(&self) -> Result<Vec<RemoteVaultSummary>> {
        let tok = self.access_token()?;
        let res = self
            .http
            .get(format!("{}/v1/vaults", self.base_url))
            .bearer_auth(tok)
            .send()
            .await?;
        Self::parse_json(res).await
    }

    pub async fn rotate_vault_keys(
        &self,
        vault_id: Uuid,
        new_epoch: u32,
        grants: Vec<VaultKeyGrant>,
    ) -> Result<u32> {
        let tok = self.access_token()?;
        let res = self
            .http
            .post(format!("{}/v1/vaults/{vault_id}/rotate", self.base_url))
            .bearer_auth(tok)
            .json(&serde_json::json!({
                "vault_id": vault_id,
                "new_epoch": new_epoch,
                "grants": grants,
            }))
            .send()
            .await?;
        let v: serde_json::Value = Self::parse_json(res).await?;
        Ok(v["key_epoch"].as_u64().unwrap_or(new_epoch as u64) as u32)
    }

    pub async fn push_sync(
        &self,
        vault_id: Uuid,
        items: &[PushItemPayload],
    ) -> Result<SyncPushResult> {
        let tok = self.access_token()?;
        let res = self
            .http
            .post(format!("{}/v1/sync/push", self.base_url))
            .bearer_auth(tok)
            .json(&serde_json::json!({
                "vault_id": vault_id,
                "items": items,
            }))
            .send()
            .await?;
        Self::parse_json(res).await
    }

    pub async fn pull_sync(&self, vault_id: Uuid, after_seq: i64) -> Result<SyncPullResult> {
        let tok = self.access_token()?;
        let res = self
            .http
            .get(format!("{}/v1/sync/pull", self.base_url))
            .bearer_auth(tok)
            .query(&[
                ("vault_id", vault_id.to_string()),
                ("after_seq", after_seq.to_string()),
            ])
            .send()
            .await?;
        Self::parse_json(res).await
    }

    pub async fn list_audit_events(
        &self,
        team_id: Option<Uuid>,
        limit: Option<i64>,
    ) -> Result<Vec<AuditEventRecord>> {
        let tok = self.access_token()?;
        let mut req = self
            .http
            .get(format!("{}/v1/audit/events", self.base_url))
            .bearer_auth(tok);
        if let Some(tid) = team_id {
            req = req.query(&[("team_id", tid.to_string())]);
        }
        if let Some(lim) = limit {
            req = req.query(&[("limit", lim.to_string())]);
        }
        Self::parse_json(req.send().await?).await
    }

    pub async fn export_audit_csv(&self, team_id: Option<Uuid>) -> Result<String> {
        let tok = self.access_token()?;
        let mut req = self
            .http
            .get(format!("{}/v1/audit/events", self.base_url))
            .bearer_auth(tok)
            .query(&[("format", "csv")]);
        if let Some(tid) = team_id {
            req = req.query(&[("team_id", tid.to_string())]);
        }
        let res = req.send().await?;
        let status = res.status();
        let text = res.text().await?;
        if !status.is_success() {
            return Err(SyncError::Server {
                status: status.as_u16(),
                code: "EXPORT_FAILED".into(),
                message: text,
            });
        }
        Ok(text)
    }

    pub async fn verify_audit(&self, team_id: Option<Uuid>) -> Result<AuditVerifyResult> {
        let tok = self.access_token()?;
        let mut req = self
            .http
            .get(format!("{}/v1/audit/verify", self.base_url))
            .bearer_auth(tok);
        if let Some(tid) = team_id {
            req = req.query(&[("team_id", tid.to_string())]);
        }
        Self::parse_json(req.send().await?).await
    }

    pub async fn create_share_session(
        &self,
        label: &str,
        mode: &str,
    ) -> Result<CreatedShareSession> {
        let tok = self.access_token()?;
        let res = self
            .http
            .post(format!("{}/v1/share/sessions", self.base_url))
            .bearer_auth(tok)
            .json(&serde_json::json!({ "label": label, "mode": mode }))
            .send()
            .await?;
        Self::parse_json(res).await
    }

    pub async fn set_participant_role(
        &self,
        session_id: Uuid,
        guest_id: Uuid,
        role: ShareParticipantRole,
    ) -> Result<()> {
        let tok = self.access_token()?;
        let res = self
            .http
            .post(format!(
                "{}/v1/share/sessions/{session_id}/participants/{guest_id}/role",
                self.base_url
            ))
            .bearer_auth(tok)
            .json(&serde_json::json!({ "role": role }))
            .send()
            .await?;
        let _: serde_json::Value = Self::parse_json(res).await?;
        Ok(())
    }

    pub async fn close_share_session(&self, session_id: Uuid) -> Result<()> {
        let tok = self.access_token()?;
        let res = self
            .http
            .delete(format!("{}/v1/share/sessions/{session_id}", self.base_url))
            .bearer_auth(tok)
            .send()
            .await?;
        let _: serde_json::Value = Self::parse_json(res).await?;
        Ok(())
    }

    pub async fn complete_ai(
        &self,
        team_id: Option<Uuid>,
        model: Option<&str>,
        system_prompt: Option<&str>,
        prompt: &str,
        max_tokens: Option<u32>,
    ) -> Result<AiProxyResponse> {
        let tok = self.access_token()?;
        let res = self
            .http
            .post(format!("{}/v1/ai/complete", self.base_url))
            .bearer_auth(tok)
            .json(&serde_json::json!({
                "team_id": team_id,
                "model": model,
                "system_prompt": system_prompt,
                "prompt": prompt,
                "max_tokens": max_tokens,
            }))
            .send()
            .await?;
        Self::parse_json(res).await
    }
}
