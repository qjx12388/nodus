use axum::{
    body::Bytes,
    extract::{Path, State},
    Json,
};
use chrono::Utc;
use nodus_core::{VaultKind, VaultPermission, VaultRole};
use nodus_crypto::VaultKeyGrant;
use serde::{Deserialize, Serialize};
use sqlx::Row;
use uuid::Uuid;

use crate::audit::record_audit_event;
use crate::auth::{to_32, AuthUser};
use crate::error::{Result, ServerError};
use crate::state::AppState;
use crate::{db_exec, db_fetch_all, db_fetch_optional};

#[derive(Debug, Deserialize)]
pub struct CreateTeamRequest {
    pub name: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct TeamSummaryDto {
    pub team_id: Uuid,
    pub name: String,
    pub role: VaultRole,
    pub created_at: i64,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct TeamMemberDto {
    pub user_id: Uuid,
    pub email: String,
    pub display_name: String,
    pub role: VaultRole,
    pub x25519_pub: [u8; 32],
    pub ed25519_pub: [u8; 32],
}

#[derive(Debug, Deserialize)]
pub struct CreateTeamVaultRequest {
    pub vault_id: Option<Uuid>,
    pub name: String,
    pub grant: VaultKeyGrant,
}

#[derive(Debug, Deserialize)]
pub struct RegisterPersonalVaultRequest {
    pub vault_id: Uuid,
    pub name: String,
}

#[derive(Debug, Deserialize)]
pub struct AddTeamMemberRequest {
    pub email: String,
    pub role: VaultRole,
    #[serde(default)]
    pub vault_grants: Vec<VaultKeyGrant>,
}

#[derive(Debug, Deserialize)]
pub struct UpdateMemberRoleRequest {
    pub role: VaultRole,
    #[serde(default)]
    pub vault_grants: Vec<VaultKeyGrant>,
}

#[derive(Debug, Deserialize, Default)]
pub struct RemoveMemberRequest {
    #[serde(default)]
    pub rotated_grants: Vec<RotateVaultPayload>,
}

#[derive(Debug, Deserialize, Serialize, Clone)]
pub struct RotateVaultPayload {
    pub vault_id: Uuid,
    pub new_epoch: u32,
    pub grants: Vec<VaultKeyGrant>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct VaultDirectoryEntry {
    pub vault_id: Uuid,
    pub name: String,
    pub kind: VaultKind,
    pub team_id: Option<Uuid>,
    pub key_epoch: u32,
    pub role: VaultRole,
    pub latest_grant: Option<VaultKeyGrant>,
}

pub async fn require_team_permission(
    state: &AppState,
    team_id: Uuid,
    user_id: Uuid,
    required: VaultPermission,
) -> Result<VaultRole> {
    let role_str = db_fetch_optional!(
        &state.db,
        "SELECT role FROM team_members WHERE team_id = $1 AND user_id = $2",
        [team_id.to_string(), user_id.to_string()],
        |r| r.get::<String, _>("role")
    )
    .ok_or_else(|| ServerError::Forbidden("not a member of this team".into()))?;

    let role = VaultRole::parse(&role_str)
        .ok_or_else(|| ServerError::Internal("invalid stored role".into()))?;
    if !role.has(required) {
        return Err(ServerError::Forbidden(format!(
            "role '{}' lacks required permission",
            role.as_str()
        )));
    }
    Ok(role)
}

pub async fn create_team(
    State(state): State<AppState>,
    auth: AuthUser,
    Json(req): Json<CreateTeamRequest>,
) -> Result<Json<TeamSummaryDto>> {
    let name = req.name.trim();
    if name.is_empty() {
        return Err(ServerError::BadRequest("team name required".into()));
    }
    let team_id = Uuid::now_v7();
    let now = Utc::now().timestamp();

    db_exec!(
        &state.db,
        "INSERT INTO teams (id, name, created_by, created_at) VALUES ($1, $2, $3, $4)",
        [team_id.to_string(), name.to_string(), auth.user_id.to_string(), now]
    );
    db_exec!(
        &state.db,
        "INSERT INTO team_members (team_id, user_id, role, added_at) VALUES ($1, $2, $3, $4)",
        [
            team_id.to_string(),
            auth.user_id.to_string(),
            VaultRole::Owner.as_str().to_string(),
            now,
        ]
    );

    record_audit_event(
        &state,
        Some(team_id),
        Some(auth.user_id),
        Some(&auth.email),
        "team.created",
        "team",
        &team_id.to_string(),
        serde_json::json!({ "name": name }),
    )
    .await?;

    Ok(Json(TeamSummaryDto {
        team_id,
        name: name.to_string(),
        role: VaultRole::Owner,
        created_at: now,
    }))
}

pub async fn list_teams(
    State(state): State<AppState>,
    auth: AuthUser,
) -> Result<Json<Vec<TeamSummaryDto>>> {
    let rows = db_fetch_all!(
        &state.db,
        "SELECT t.id, t.name, tm.role, t.created_at
         FROM teams t
         JOIN team_members tm ON tm.team_id = t.id
         WHERE tm.user_id = $1
         ORDER BY t.created_at ASC",
        [auth.user_id.to_string()],
        |r| (
            r.get::<String, _>("id"),
            r.get::<String, _>("name"),
            r.get::<String, _>("role"),
            r.get::<i64, _>("created_at"),
        )
    );

    let mut out = Vec::with_capacity(rows.len());
    for (id_s, name, role_s, created_at) in rows {
        let team_id = Uuid::parse_str(&id_s).map_err(|e| ServerError::Internal(e.to_string()))?;
        let role = VaultRole::parse(&role_s).unwrap_or(VaultRole::Viewer);
        out.push(TeamSummaryDto {
            team_id,
            name,
            role,
            created_at,
        });
    }
    Ok(Json(out))
}

pub async fn list_team_members(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(team_id): Path<Uuid>,
) -> Result<Json<Vec<TeamMemberDto>>> {
    require_team_permission(&state, team_id, auth.user_id, VaultPermission::READ_METADATA).await?;

    let rows = db_fetch_all!(
        &state.db,
        "SELECT u.id, u.email, u.display_name, tm.role, u.x25519_pub, u.ed25519_pub
         FROM team_members tm
         JOIN users u ON u.id = tm.user_id
         WHERE tm.team_id = $1
         ORDER BY tm.added_at ASC",
        [team_id.to_string()],
        |r| (
            r.get::<String, _>("id"),
            r.get::<String, _>("email"),
            r.get::<String, _>("display_name"),
            r.get::<String, _>("role"),
            r.get::<Vec<u8>, _>("x25519_pub"),
            r.get::<Vec<u8>, _>("ed25519_pub"),
        )
    );

    let mut out = Vec::with_capacity(rows.len());
    for (id_s, email, display_name, role_s, xpub, epub) in rows {
        out.push(TeamMemberDto {
            user_id: Uuid::parse_str(&id_s).map_err(|e| ServerError::Internal(e.to_string()))?,
            email,
            display_name,
            role: VaultRole::parse(&role_s).unwrap_or(VaultRole::Viewer),
            x25519_pub: to_32(&xpub)?,
            ed25519_pub: to_32(&epub)?,
        });
    }
    Ok(Json(out))
}

pub async fn create_team_vault(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(team_id): Path<Uuid>,
    Json(req): Json<CreateTeamVaultRequest>,
) -> Result<Json<VaultDirectoryEntry>> {
    let caller_role =
        require_team_permission(&state, team_id, auth.user_id, VaultPermission::MANAGE_MEMBERS)
            .await?;

    let vault_id = req.vault_id.unwrap_or(req.grant.vault_id);
    if req.grant.vault_id != vault_id || req.grant.recipient_user_id != auth.user_id {
        return Err(ServerError::BadRequest(
            "grant vault_id or recipient does not match".into(),
        ));
    }

    let name = req.name.trim();
    if name.is_empty() {
        return Err(ServerError::BadRequest("vault name required".into()));
    }
    let now = Utc::now().timestamp();
    let epoch = req.grant.key_epoch as i64;

    db_exec!(
        &state.db,
        "INSERT INTO vaults (id, name, kind, team_id, owner_user_id, key_epoch, created_at, updated_at)
         VALUES ($1, $2, 'team', $3, NULL, $4, $5, $6)",
        [
            vault_id.to_string(),
            name.to_string(),
            team_id.to_string(),
            epoch,
            now,
            now,
        ]
    );

    store_grant(&state, &req.grant, now).await?;

    record_audit_event(
        &state,
        Some(team_id),
        Some(auth.user_id),
        Some(&auth.email),
        "vault.team_created",
        "vault",
        &vault_id.to_string(),
        serde_json::json!({ "name": name, "key_epoch": req.grant.key_epoch }),
    )
    .await?;

    Ok(Json(VaultDirectoryEntry {
        vault_id,
        name: name.to_string(),
        kind: VaultKind::Team,
        team_id: Some(team_id),
        key_epoch: req.grant.key_epoch,
        role: caller_role,
        latest_grant: Some(req.grant),
    }))
}

pub async fn register_personal_vault(
    State(state): State<AppState>,
    auth: AuthUser,
    Json(req): Json<RegisterPersonalVaultRequest>,
) -> Result<Json<VaultDirectoryEntry>> {
    let existing = db_fetch_optional!(
        &state.db,
        "SELECT owner_user_id, key_epoch FROM vaults WHERE id = $1",
        [req.vault_id.to_string()],
        |r| (
            r.get::<Option<String>, _>("owner_user_id"),
            r.get::<i64, _>("key_epoch"),
        )
    );
    let now = Utc::now().timestamp();
    let epoch = if let Some((owner, ep)) = existing {
        if owner.as_deref() != Some(&auth.user_id.to_string()) {
            return Err(ServerError::Forbidden(
                "vault belongs to another user".into(),
            ));
        }
        db_exec!(
            &state.db,
            "UPDATE vaults SET name = $1, updated_at = $2 WHERE id = $3",
            [req.name.clone(), now, req.vault_id.to_string()]
        );
        ep as u32
    } else {
        db_exec!(
            &state.db,
            "INSERT INTO vaults (id, name, kind, team_id, owner_user_id, key_epoch, created_at, updated_at)
             VALUES ($1, $2, 'personal', NULL, $3, 1, $4, $5)",
            [
                req.vault_id.to_string(),
                req.name.clone(),
                auth.user_id.to_string(),
                now,
                now,
            ]
        );
        1
    };

    Ok(Json(VaultDirectoryEntry {
        vault_id: req.vault_id,
        name: req.name,
        kind: VaultKind::Personal,
        team_id: None,
        key_epoch: epoch,
        role: VaultRole::Owner,
        latest_grant: None,
    }))
}

pub async fn list_my_vaults(
    State(state): State<AppState>,
    auth: AuthUser,
) -> Result<Json<Vec<VaultDirectoryEntry>>> {
    let personal = db_fetch_all!(
        &state.db,
        "SELECT id, name, key_epoch FROM vaults WHERE kind = 'personal' AND owner_user_id = $1",
        [auth.user_id.to_string()],
        |r| (
            r.get::<String, _>("id"),
            r.get::<String, _>("name"),
            r.get::<i64, _>("key_epoch"),
        )
    );
    let mut out = Vec::new();
    for (id_s, name, ep) in personal {
        out.push(VaultDirectoryEntry {
            vault_id: Uuid::parse_str(&id_s).map_err(|e| ServerError::Internal(e.to_string()))?,
            name,
            kind: VaultKind::Personal,
            team_id: None,
            key_epoch: ep as u32,
            role: VaultRole::Owner,
            latest_grant: None,
        });
    }

    let team_rows = db_fetch_all!(
        &state.db,
        "SELECT v.id, v.name, v.team_id, v.key_epoch, tm.role
         FROM vaults v
         JOIN team_members tm ON tm.team_id = v.team_id
         WHERE v.kind = 'team' AND tm.user_id = $1
         ORDER BY v.created_at ASC",
        [auth.user_id.to_string()],
        |r| (
            r.get::<String, _>("id"),
            r.get::<String, _>("name"),
            r.get::<Option<String>, _>("team_id"),
            r.get::<i64, _>("key_epoch"),
            r.get::<String, _>("role"),
        )
    );

    for (id_s, name, tid_s, ep, role_s) in team_rows {
        let vid = Uuid::parse_str(&id_s).map_err(|e| ServerError::Internal(e.to_string()))?;
        let tid = tid_s
            .as_deref()
            .and_then(|s| Uuid::parse_str(s).ok());
        let grant_json = db_fetch_optional!(
            &state.db,
            "SELECT grant_json FROM vault_grants
             WHERE vault_id = $1 AND recipient_user_id = $2
             ORDER BY key_epoch DESC LIMIT 1",
            [id_s, auth.user_id.to_string()],
            |r| r.get::<String, _>("grant_json")
        );
        let latest_grant = grant_json.and_then(|j| serde_json::from_str(&j).ok());
        out.push(VaultDirectoryEntry {
            vault_id: vid,
            name,
            kind: VaultKind::Team,
            team_id: tid,
            key_epoch: ep as u32,
            role: VaultRole::parse(&role_s).unwrap_or(VaultRole::Viewer),
            latest_grant,
        });
    }

    Ok(Json(out))
}

pub async fn add_team_member(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(team_id): Path<Uuid>,
    Json(req): Json<AddTeamMemberRequest>,
) -> Result<Json<TeamMemberDto>> {
    let caller_role =
        require_team_permission(&state, team_id, auth.user_id, VaultPermission::MANAGE_MEMBERS)
            .await?;
    if req.role == VaultRole::Owner && caller_role != VaultRole::Owner {
        return Err(ServerError::Forbidden(
            "only team Owner can grant Owner role".into(),
        ));
    }

    let email = req.email.trim().to_ascii_lowercase();
    let user_row = db_fetch_optional!(
        &state.db,
        "SELECT id, display_name, x25519_pub, ed25519_pub FROM users WHERE email = $1",
        [email.clone()],
        |r| (
            r.get::<String, _>("id"),
            r.get::<String, _>("display_name"),
            r.get::<Vec<u8>, _>("x25519_pub"),
            r.get::<Vec<u8>, _>("ed25519_pub"),
        )
    )
    .ok_or_else(|| ServerError::NotFound(format!("user '{email}' not registered")))?;

    let target_uid =
        Uuid::parse_str(&user_row.0).map_err(|e| ServerError::Internal(e.to_string()))?;
    let now = Utc::now().timestamp();

    db_exec!(
        &state.db,
        "INSERT INTO team_members (team_id, user_id, role, added_at)
         VALUES ($1, $2, $3, $4)
         ON CONFLICT (team_id, user_id) DO UPDATE SET role = excluded.role",
        [
            team_id.to_string(),
            user_row.0,
            req.role.as_str().to_string(),
            now,
        ]
    );

    for grant in &req.vault_grants {
        if grant.recipient_user_id != target_uid {
            return Err(ServerError::BadRequest(
                "vault grant recipient mismatch".into(),
            ));
        }
        verify_vault_in_team(&state, grant.vault_id, team_id).await?;
        store_grant(&state, grant, now).await?;
    }

    record_audit_event(
        &state,
        Some(team_id),
        Some(auth.user_id),
        Some(&auth.email),
        "team.member_added",
        "user",
        &target_uid.to_string(),
        serde_json::json!({ "email": email, "role": req.role.as_str(), "grants": req.vault_grants.len() }),
    )
    .await?;

    Ok(Json(TeamMemberDto {
        user_id: target_uid,
        email,
        display_name: user_row.1,
        role: req.role,
        x25519_pub: to_32(&user_row.2)?,
        ed25519_pub: to_32(&user_row.3)?,
    }))
}

pub async fn update_team_member_role(
    State(state): State<AppState>,
    auth: AuthUser,
    Path((team_id, target_user_id)): Path<(Uuid, Uuid)>,
    Json(req): Json<UpdateMemberRoleRequest>,
) -> Result<Json<serde_json::Value>> {
    let caller_role =
        require_team_permission(&state, team_id, auth.user_id, VaultPermission::MANAGE_MEMBERS)
            .await?;
    if req.role == VaultRole::Owner && caller_role != VaultRole::Owner {
        return Err(ServerError::Forbidden(
            "only team Owner can grant Owner role".into(),
        ));
    }

    let affected = db_exec!(
        &state.db,
        "UPDATE team_members SET role = $1 WHERE team_id = $2 AND user_id = $3",
        [
            req.role.as_str().to_string(),
            team_id.to_string(),
            target_user_id.to_string(),
        ]
    );
    if affected == 0 {
        return Err(ServerError::NotFound("team member not found".into()));
    }

    let now = Utc::now().timestamp();
    for grant in &req.vault_grants {
        if grant.recipient_user_id != target_user_id {
            return Err(ServerError::BadRequest(
                "vault grant recipient mismatch".into(),
            ));
        }
        verify_vault_in_team(&state, grant.vault_id, team_id).await?;
        store_grant(&state, grant, now).await?;
    }

    record_audit_event(
        &state,
        Some(team_id),
        Some(auth.user_id),
        Some(&auth.email),
        "team.member_role_changed",
        "user",
        &target_user_id.to_string(),
        serde_json::json!({ "role": req.role.as_str() }),
    )
    .await?;

    Ok(Json(serde_json::json!({ "ok": true, "role": req.role.as_str() })))
}

pub async fn remove_team_member(
    State(state): State<AppState>,
    auth: AuthUser,
    Path((team_id, target_user_id)): Path<(Uuid, Uuid)>,
    body: Bytes,
) -> Result<Json<serde_json::Value>> {
    require_team_permission(&state, team_id, auth.user_id, VaultPermission::MANAGE_MEMBERS).await?;

    let req: RemoveMemberRequest = if body.is_empty() {
        RemoveMemberRequest::default()
    } else {
        serde_json::from_slice(&body)
            .map_err(|e| ServerError::BadRequest(format!("invalid json body: {e}")))?
    };

    let affected = db_exec!(
        &state.db,
        "DELETE FROM team_members WHERE team_id = $1 AND user_id = $2",
        [team_id.to_string(), target_user_id.to_string()]
    );
    if affected == 0 {
        return Err(ServerError::NotFound("team member not found".into()));
    }

    // Revoke all VaultKeyGrants for this member across all vaults in this team.
    db_exec!(
        &state.db,
        "DELETE FROM vault_grants
         WHERE recipient_user_id = $1
           AND vault_id IN (SELECT id FROM vaults WHERE team_id = $2)",
        [target_user_id.to_string(), team_id.to_string()]
    );

    for rot in req.rotated_grants {
        apply_vault_rotation(&state, auth.user_id, &auth.email, rot).await?;
    }

    record_audit_event(
        &state,
        Some(team_id),
        Some(auth.user_id),
        Some(&auth.email),
        "team.member_revoked",
        "user",
        &target_user_id.to_string(),
        serde_json::json!({ "revoked_user_id": target_user_id }),
    )
    .await?;

    Ok(Json(serde_json::json!({ "ok": true })))
}

pub async fn rotate_vault_keys(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(vault_id): Path<Uuid>,
    Json(mut req): Json<RotateVaultPayload>,
) -> Result<Json<serde_json::Value>> {
    req.vault_id = vault_id;
    let new_epoch = apply_vault_rotation(&state, auth.user_id, &auth.email, req).await?;
    Ok(Json(serde_json::json!({ "ok": true, "key_epoch": new_epoch })))
}

async fn apply_vault_rotation(
    state: &AppState,
    actor_user_id: Uuid,
    actor_email: &str,
    rot: RotateVaultPayload,
) -> Result<u32> {
    let vrow = db_fetch_optional!(
        &state.db,
        "SELECT team_id, key_epoch FROM vaults WHERE id = $1 AND kind = 'team'",
        [rot.vault_id.to_string()],
        |r| (
            r.get::<Option<String>, _>("team_id"),
            r.get::<i64, _>("key_epoch"),
        )
    )
    .ok_or_else(|| ServerError::NotFound("team vault not found".into()))?;

    let tid = vrow
        .0
        .as_deref()
        .and_then(|s| Uuid::parse_str(s).ok())
        .ok_or_else(|| ServerError::Internal("team vault missing team_id".into()))?;

    require_team_permission(state, tid, actor_user_id, VaultPermission::ROTATE_KEYS).await?;

    if (rot.new_epoch as i64) <= vrow.1 {
        return Err(ServerError::Conflict {
            code: "INVALID_EPOCH",
            message: format!("new_epoch {} must exceed {}", rot.new_epoch, vrow.1),
        });
    }

    let active_members = db_fetch_all!(
        &state.db,
        "SELECT user_id FROM team_members WHERE team_id = $1",
        [tid.to_string()],
        |r| r.get::<String, _>("user_id")
    );

    let now = Utc::now().timestamp();
    for grant in &rot.grants {
        if grant.vault_id != rot.vault_id || grant.key_epoch != rot.new_epoch {
            return Err(ServerError::BadRequest(
                "grant vault_id or key_epoch mismatch".into(),
            ));
        }
        if !active_members
            .iter()
            .any(|m| m == &grant.recipient_user_id.to_string())
        {
            return Err(ServerError::BadRequest(
                "cannot issue new epoch grant to non-member".into(),
            ));
        }
        store_grant(state, grant, now).await?;
    }

    db_exec!(
        &state.db,
        "UPDATE vaults SET key_epoch = $1, updated_at = $2 WHERE id = $3",
        [rot.new_epoch as i64, now, rot.vault_id.to_string()]
    );

    record_audit_event(
        state,
        Some(tid),
        Some(actor_user_id),
        Some(actor_email),
        "vault.key_rotated",
        "vault",
        &rot.vault_id.to_string(),
        serde_json::json!({ "old_epoch": vrow.1, "new_epoch": rot.new_epoch, "grants_issued": rot.grants.len() }),
    )
    .await?;

    Ok(rot.new_epoch)
}

async fn verify_vault_in_team(state: &AppState, vault_id: Uuid, team_id: Uuid) -> Result<()> {
    let row = db_fetch_optional!(
        &state.db,
        "SELECT team_id FROM vaults WHERE id = $1",
        [vault_id.to_string()],
        |r| r.get::<Option<String>, _>("team_id")
    )
    .ok_or_else(|| ServerError::NotFound("vault not found".into()))?;
    if row.as_deref() != Some(&team_id.to_string()) {
        return Err(ServerError::BadRequest("vault does not belong to team".into()));
    }
    Ok(())
}

async fn store_grant(state: &AppState, grant: &VaultKeyGrant, now: i64) -> Result<()> {
    let grant_json =
        serde_json::to_string(grant).map_err(|e| ServerError::Internal(e.to_string()))?;
    db_exec!(
        &state.db,
        "INSERT INTO vault_grants (vault_id, recipient_user_id, key_epoch, grantor_user_id, grantor_ed25519_pub, role, grant_json, created_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
         ON CONFLICT (vault_id, recipient_user_id, key_epoch) DO UPDATE SET
            role = excluded.role,
            grant_json = excluded.grant_json",
        [
            grant.vault_id.to_string(),
            grant.recipient_user_id.to_string(),
            grant.key_epoch as i64,
            grant.grantor_user_id.to_string(),
            grant.grantor_ed25519_pub.to_vec(),
            grant.role.as_str().to_string(),
            grant_json,
            now,
        ]
    );
    Ok(())
}
