use nodus_core::VaultRole;
use uuid::Uuid;

use crate::envelope::VaultKey;
use crate::error::Result;
use crate::identity::{create_vault_key_grant, UserIdentityKeys, VaultKeyGrant};

#[derive(Debug, Clone)]
pub struct VaultMemberTarget {
    pub user_id: Uuid,
    pub x25519_pub: [u8; 32],
    pub role: VaultRole,
}

/// Generate a fresh key for `old_epoch + 1` and wrap it exclusively for `remaining_members`.
pub fn rotate_vault_key(
    vault_id: Uuid,
    old_epoch: u32,
    remaining_members: &[VaultMemberTarget],
    grantor_user_id: Uuid,
    grantor_keys: &UserIdentityKeys,
) -> Result<(u32, VaultKey, Vec<VaultKeyGrant>)> {
    let new_epoch = old_epoch.saturating_add(1).max(1);
    let new_key = VaultKey::random()?;
    let mut grants = Vec::with_capacity(remaining_members.len());
    for m in remaining_members {
        grants.push(create_vault_key_grant(
            vault_id,
            new_epoch,
            &new_key,
            m.user_id,
            &m.x25519_pub,
            m.role,
            grantor_user_id,
            grantor_keys,
        )?);
    }
    Ok((new_epoch, new_key, grants))
}
