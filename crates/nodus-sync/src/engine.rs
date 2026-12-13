use std::collections::HashMap;

use chrono::Utc;
use nodus_core::{HlcTimestamp, Vault, VaultEntity, VaultKind, VaultPermission};
use nodus_vault::VaultStore;
use uuid::Uuid;

use crate::client::{PushItemPayload, SyncClient};
use crate::error::Result;

#[derive(Debug, Clone)]
pub struct ConflictRecord {
    pub vault_id: Uuid,
    pub original_entity_id: Uuid,
    pub conflict_copy_id: Uuid,
    pub entity_type: String,
}

#[derive(Debug, Default, Clone)]
pub struct SyncReport {
    pub vaults_synced: usize,
    pub pushed: usize,
    pub pulled: usize,
    pub conflicts: Vec<ConflictRecord>,
}

pub struct SyncEngine;

impl SyncEngine {
    /// Synchronize the personal vault and all team vaults accessible to the authenticated user:
    /// 1. Register personal vault & reconcile team vault grants (verifying grantor signatures).
    /// 2. Pull remote envelopes, preserving non-destructive `(conflict copy)` entities for
    ///    concurrent edits originating on distinct devices before LWW application.
    /// 3. Push encrypted local outbox mutations (only when role has `WRITE_ITEMS`) and ack them.
    pub async fn sync_now(client: &SyncClient, store: &mut VaultStore) -> Result<SyncReport> {
        let mut report = SyncReport::default();

        let personal_vid = store.personal_vault_id()?;
        let personal_vault = store.get_vault(personal_vid)?;
        client
            .register_personal_vault(personal_vid, &personal_vault.name)
            .await?;

        // Reconcile remote vaults + new Team VaultKeyGrants.
        let remote_vaults = client.list_vaults().await?;
        for rv in &remote_vaults {
            if rv.kind == VaultKind::Team
                && let Some(grant) = &rv.latest_grant
            {
                    let local_needs_grant = match store.get_vault(rv.vault_id) {
                        Ok(local) => {
                            grant.key_epoch > local.key_epoch || local.role != rv.role
                        }
                        Err(_) => true,
                    };
                    if local_needs_grant {
                        let trusted_grantor_pub = if let Some(tid) = rv.team_id {
                            client
                                .list_team_members(tid)
                                .await
                                .ok()
                                .and_then(|members| {
                                    members
                                        .into_iter()
                                        .find(|m| m.user_id == grant.grantor_user_id)
                                        .map(|m| m.ed25519_pub)
                                })
                                .unwrap_or(grant.grantor_ed25519_pub)
                        } else {
                            grant.grantor_ed25519_pub
                        };
                        let now = Utc::now();
                        let v = Vault {
                            id: rv.vault_id,
                            name: rv.name.clone(),
                            kind: VaultKind::Team,
                            org_id: rv.team_id,
                            key_epoch: grant.key_epoch,
                            role: rv.role,
                            created_at: now,
                            updated_at: now,
                        };
                    store.upsert_team_vault_from_grant(v, grant, &trusted_grantor_pub)?;
                }
            }
        }

        // Sync every known local vault (personal + joined team vaults).
        let local_vaults = store.list_vaults()?;
        for vault in local_vaults {
            let vid = vault.id;
            let cursor = store.sync_cursor(vid)?;
            let pull = client.pull_sync(vid, cursor).await?;

            // Map pending local outbox entities so we can spot concurrent cross-device edits.
            let outbox = store.pending_outbox(Some(vid))?;
            let local_entities: HashMap<Uuid, VaultEntity> = store
                .list_all_entities(vid)?
                .into_iter()
                .map(|e| (e.id(), e))
                .collect();
            let pending_ids: HashMap<Uuid, &nodus_vault::OutboxItem> =
                outbox.iter().map(|o| (o.entity_id, o)).collect();

            let mut envs = Vec::with_capacity(pull.items.len());
            for item in &pull.items {
                if vault.role.has(VaultPermission::WRITE_ITEMS)
                    && pending_ids.contains_key(&item.entity_id)
                    && let (Ok(remote_ent), Some(local_ent)) = (
                        store.open_remote_envelope(&item.envelope),
                        local_entities.get(&item.entity_id),
                    )
                    && remote_ent.updated_hlc().node_id != local_ent.updated_hlc().node_id
                    && entities_differ(local_ent, &remote_ent)
                {
                    // Preserve whichever side loses HLC LWW as a separate conflict copy.
                    let loser = if remote_ent.updated_hlc() >= local_ent.updated_hlc() {
                        local_ent.clone()
                    } else {
                        remote_ent
                    };
                    let copy_hlc = store.next_hlc()?;
                    if let Some(copy_ent) = make_conflict_copy(&loser, copy_hlc) {
                        let copy_id = copy_ent.id();
                        let etype = copy_ent.entity_type().as_str().to_string();
                        store.put_entity(copy_ent)?;
                        report.conflicts.push(ConflictRecord {
                            vault_id: vid,
                            original_entity_id: item.entity_id,
                            conflict_copy_id: copy_id,
                            entity_type: etype,
                        });
                    }
                }
                envs.push(item.envelope.clone());
            }

            let applied = store.apply_remote_envelopes(vid, &envs, pull.latest_seq)?;
            report.pulled += applied;

            if vault.role.has(VaultPermission::WRITE_ITEMS) {
                let refreshed_outbox = store.pending_outbox(Some(vid))?;
                if !refreshed_outbox.is_empty() {
                    let latest_entities: HashMap<Uuid, VaultEntity> = store
                        .list_all_entities(vid)?
                        .into_iter()
                        .map(|e| (e.id(), e))
                        .collect();
                    let mut push_items = Vec::with_capacity(refreshed_outbox.len());
                    let mut ack_seqs = Vec::with_capacity(refreshed_outbox.len());

                    for item in &refreshed_outbox {
                        let (hw, hl, hn, deleted) = match latest_entities.get(&item.entity_id) {
                            Some(ent) => {
                                let h = ent.updated_hlc();
                                (
                                    h.wall_ms as i64,
                                    h.logical as i64,
                                    h.node_id.clone(),
                                    ent.is_deleted(),
                                )
                            }
                            None => (0, 0, String::new(), false),
                        };
                        push_items.push(PushItemPayload {
                            entity_id: item.entity_id,
                            entity_type: item.entity_type.clone(),
                            key_epoch: item.envelope.key_epoch,
                            hlc_wall: hw,
                            hlc_logical: hl,
                            hlc_node: hn,
                            deleted,
                            envelope: item.envelope.clone(),
                        });
                        ack_seqs.push(item.seq);
                    }

                    let push_res = client.push_sync(vid, &push_items).await?;
                    report.pushed += push_res.accepted;
                    store.ack_outbox(&ack_seqs)?;
                }
            }

            report.vaults_synced += 1;
        }

        Ok(report)
    }
}

fn entities_differ(a: &VaultEntity, b: &VaultEntity) -> bool {
    let mut ja = serde_json::to_value(a).unwrap_or_default();
    let mut jb = serde_json::to_value(b).unwrap_or_default();
    if let Some(obj) = ja.as_object_mut() {
        obj.remove("updated_hlc");
    }
    if let Some(obj) = jb.as_object_mut() {
        obj.remove("updated_hlc");
    }
    ja != jb
}

fn make_conflict_copy(ent: &VaultEntity, hlc: HlcTimestamp) -> Option<VaultEntity> {
    let new_id = Uuid::now_v7();
    let tag_suffix = " (conflict copy)";
    Some(match ent {
        VaultEntity::Host(h) => {
            let mut c = h.clone();
            c.id = new_id;
            if !c.label.ends_with(tag_suffix) {
                c.label.push_str(tag_suffix);
            }
            c.deleted = false;
            c.updated_hlc = hlc;
            VaultEntity::Host(c)
        }
        VaultEntity::HostGroup(g) => {
            let mut c = g.clone();
            c.id = new_id;
            if !c.name.ends_with(tag_suffix) {
                c.name.push_str(tag_suffix);
            }
            c.deleted = false;
            c.updated_hlc = hlc;
            VaultEntity::HostGroup(c)
        }
        VaultEntity::SshKey(k) => {
            let mut c = k.clone();
            c.id = new_id;
            if !c.label.ends_with(tag_suffix) {
                c.label.push_str(tag_suffix);
            }
            c.deleted = false;
            c.updated_hlc = hlc;
            VaultEntity::SshKey(c)
        }
        VaultEntity::Identity(i) => {
            let mut c = i.clone();
            c.id = new_id;
            if !c.label.ends_with(tag_suffix) {
                c.label.push_str(tag_suffix);
            }
            c.deleted = false;
            c.updated_hlc = hlc;
            VaultEntity::Identity(c)
        }
        VaultEntity::Snippet(s) => {
            let mut c = s.clone();
            c.id = new_id;
            if !c.name.ends_with(tag_suffix) {
                c.name.push_str(tag_suffix);
            }
            c.deleted = false;
            c.updated_hlc = hlc;
            VaultEntity::Snippet(c)
        }
        VaultEntity::SnippetPackage(p) => {
            let mut c = p.clone();
            c.id = new_id;
            if !c.name.ends_with(tag_suffix) {
                c.name.push_str(tag_suffix);
            }
            c.deleted = false;
            c.updated_hlc = hlc;
            VaultEntity::SnippetPackage(c)
        }
        VaultEntity::PortForward(r) => {
            let mut c = r.clone();
            c.id = new_id;
            if !c.label.ends_with(tag_suffix) {
                c.label.push_str(tag_suffix);
            }
            c.deleted = false;
            c.updated_hlc = hlc;
            VaultEntity::PortForward(c)
        }
        VaultEntity::Workspace(w) => {
            let mut c = w.clone();
            c.id = new_id;
            if !c.name.ends_with(tag_suffix) {
                c.name.push_str(tag_suffix);
            }
            c.deleted = false;
            c.updated_hlc = hlc;
            VaultEntity::Workspace(c)
        }
        VaultEntity::CloudIntegration(ci) => {
            let mut c = ci.clone();
            c.id = new_id;
            if !c.name.ends_with(tag_suffix) {
                c.name.push_str(tag_suffix);
            }
            c.deleted = false;
            c.updated_hlc = hlc;
            VaultEntity::CloudIntegration(c)
        }
        VaultEntity::KnownHost(_) | VaultEntity::LogBookmark(_) => return None,
    })
}
