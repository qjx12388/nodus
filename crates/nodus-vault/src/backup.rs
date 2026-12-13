use nodus_core::VaultEntity;
use nodus_crypto::{
    derive_master_kek, random_bytes, unwrap_with_kek, wrap_with_kek, KdfParams, WrappedSecretBlob,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::Result;
use crate::store::VaultStore;

const BACKUP_AAD: &[u8] = b"nodus:vault-backup:v1";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EncryptedVaultBackup {
    pub version: u8,
    pub salt: [u8; 32],
    pub kdf_params: KdfParams,
    pub payload: WrappedSecretBlob,
}

#[derive(Serialize, Deserialize)]
struct BackupPayload {
    entities: Vec<VaultEntity>,
}

pub fn export_vault_backup(
    store: &VaultStore,
    vault_id: Uuid,
    backup_password: &str,
    kdf_params: KdfParams,
) -> Result<Vec<u8>> {
    let entities = store.list_all_entities(vault_id)?;
    let salt = random_bytes::<32>()?;
    let kek = derive_master_kek(backup_password, &salt, &kdf_params)?;
    let json = serde_json::to_vec(&BackupPayload { entities })?;
    let payload = wrap_with_kek(&kek, BACKUP_AAD, &json)?;
    let archive = EncryptedVaultBackup {
        version: 1,
        salt,
        kdf_params,
        payload,
    };
    Ok(serde_json::to_vec_pretty(&archive)?)
}

pub fn import_vault_backup(
    store: &mut VaultStore,
    target_vault_id: Uuid,
    backup_password: &str,
    archive_bytes: &[u8],
) -> Result<usize> {
    let archive: EncryptedVaultBackup = serde_json::from_slice(archive_bytes)?;
    let kek = derive_master_kek(backup_password, &archive.salt, &archive.kdf_params)?;
    let raw = unwrap_with_kek(&kek, BACKUP_AAD, &archive.payload)?;
    let payload: BackupPayload = serde_json::from_slice(&raw)?;

    let mut count = 0usize;
    for mut entity in payload.entities {
        let hlc = store.next_hlc()?;
        match &mut entity {
            VaultEntity::Host(x) => {
                x.vault_id = target_vault_id;
                x.updated_hlc = hlc;
            }
            VaultEntity::HostGroup(x) => {
                x.vault_id = target_vault_id;
                x.updated_hlc = hlc;
            }
            VaultEntity::SshKey(x) => {
                x.vault_id = target_vault_id;
                x.updated_hlc = hlc;
            }
            VaultEntity::Identity(x) => {
                x.vault_id = target_vault_id;
                x.updated_hlc = hlc;
            }
            VaultEntity::KnownHost(x) => {
                x.vault_id = target_vault_id;
                x.updated_hlc = hlc;
            }
            VaultEntity::Snippet(x) => {
                x.vault_id = target_vault_id;
                x.updated_hlc = hlc;
            }
            VaultEntity::SnippetPackage(x) => {
                x.vault_id = target_vault_id;
                x.updated_hlc = hlc;
            }
            VaultEntity::PortForward(x) => {
                x.vault_id = target_vault_id;
                x.updated_hlc = hlc;
            }
            VaultEntity::Workspace(x) => {
                x.vault_id = target_vault_id;
                x.updated_hlc = hlc;
            }
            VaultEntity::LogBookmark(x) => {
                x.vault_id = target_vault_id;
                x.updated_hlc = hlc;
            }
            VaultEntity::CloudIntegration(x) => {
                x.vault_id = target_vault_id;
                x.updated_hlc = hlc;
            }
        }
        store.put_entity(entity)?;
        count += 1;
    }
    Ok(count)
}
