use chrono::Utc;
use nodus_core::{
    current_unix_ms, CloudIntegration, CoreError, EffectiveHostConfig, EntityType, HlcTimestamp,
    Host, HostGroup, Identity, KnownHost, LogBookmark, PortForwardRule, SessionLogMeta, Snippet,
    SnippetPackage, SshKeyRecord, Vault, VaultEntity, VaultKind, VaultPermission, VaultRole,
    Workspace,
};
use nodus_crypto::{
    derive_master_kek, open_envelope, random_bytes, seal_envelope, unwrap_with_kek,
    verify_and_unwrap_grant, wrap_with_kek, EncryptedEnvelope, EncryptedIdentityBundle, KdfParams,
    MasterKek, RecoveryKey, UserIdentityKeys, VaultKey, VaultKeyGrant, WrappedSecretBlob,
};
use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::db::{get_meta, get_sync_cursor, open_sqlite, set_meta, set_sync_cursor};
use crate::error::{Result, VaultError};

const META_USER_ID: &str = "user_id";
const META_NODE_ID: &str = "node_id";
const META_SALT: &str = "kdf_salt";
const META_KDF_PARAMS: &str = "kdf_params";
const META_PERSONAL_VAULT_ID: &str = "personal_vault_id";
const META_WRAPPED_PERSONAL_KEY: &str = "wrapped_personal_key";
const META_RECOVERY_WRAPPED_PERSONAL_KEY: &str = "recovery_wrapped_personal_key";
const META_IDENTITY_BUNDLE: &str = "encrypted_identity_bundle";
const META_RECOVERY_WRAPPED_IDENTITY: &str = "recovery_wrapped_identity";
const META_SERVER_URL: &str = "sync_server_url";

fn personal_key_aad(vault_id: Uuid) -> Vec<u8> {
    let mut aad = Vec::with_capacity(32);
    aad.extend_from_slice(b"nodus:personal-vault:v1:");
    aad.extend_from_slice(vault_id.as_bytes());
    aad
}

/// Opaque credential handle handed strictly to protocol engines (`nodus-ssh`, `nodus-sftp`).
/// `Operator` users can obtain this handle to connect without ever inspecting raw secret fields.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct OpaqueAuthHandle {
    #[zeroize(skip)]
    pub host: EffectiveHostConfig,
    #[zeroize(skip)]
    pub username: String,
    password: Option<String>,
    private_key_openssh: Option<String>,
    passphrase: Option<String>,
    #[zeroize(skip)]
    pub certificate_openssh: Option<String>,
    #[zeroize(skip)]
    pub fido2_application: Option<String>,
}

impl std::fmt::Debug for OpaqueAuthHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OpaqueAuthHandle")
            .field("host_id", &self.host.host_id)
            .field("address", &self.host.address)
            .field("username", &self.username)
            .field("has_password", &self.password.is_some())
            .field("has_private_key", &self.private_key_openssh.is_some())
            .finish()
    }
}

impl OpaqueAuthHandle {
    pub fn unauthenticated(host: EffectiveHostConfig, username: impl Into<String>) -> Self {
        Self {
            host,
            username: username.into(),
            password: None,
            private_key_openssh: None,
            passphrase: None,
            certificate_openssh: None,
            fido2_application: None,
        }
    }

    pub fn password(&self) -> Option<&str> {
        self.password.as_deref()
    }

    pub fn private_key_openssh(&self) -> Option<&str> {
        self.private_key_openssh.as_deref()
    }

    pub fn passphrase(&self) -> Option<&str> {
        self.passphrase.as_deref()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OutboxItem {
    pub seq: i64,
    pub vault_id: Uuid,
    pub entity_id: Uuid,
    pub entity_type: String,
    pub envelope: EncryptedEnvelope,
}

#[derive(Default)]
struct UnlockedState {
    user_id: Uuid,
    node_id: String,
    personal_vault_id: Uuid,
    kek: Option<MasterKek>,
    identity_keys: Option<UserIdentityKeys>,
    vaults: HashMap<Uuid, Vault>,
    vault_keys: HashMap<(Uuid, u32), VaultKey>,
    entities: HashMap<(Uuid, Uuid), VaultEntity>,
    hlc: Option<HlcTimestamp>,
}

impl UnlockedState {
    fn clear_secrets(&mut self) {
        self.kek = None;
        self.identity_keys = None;
        self.vault_keys.clear();
        self.entities.clear();
        self.vaults.clear();
    }
}

pub struct VaultStore {
    db_path: PathBuf,
    conn: Connection,
    unlocked: Option<UnlockedState>,
}

impl Drop for VaultStore {
    fn drop(&mut self) {
        self.lock();
    }
}

impl VaultStore {
    pub fn is_initialized(path: &Path) -> bool {
        if !path.exists() {
            return false;
        }
        let Ok(conn) = Connection::open(path) else {
            return false;
        };
        get_meta(&conn, META_PERSONAL_VAULT_ID)
            .ok()
            .flatten()
            .is_some()
    }

    pub fn init_personal(
        path: &Path,
        password: &str,
        kdf_params: KdfParams,
    ) -> Result<(Self, RecoveryKey)> {
        if Self::is_initialized(path) {
            return Err(VaultError::AlreadyInitialized);
        }
        let conn = open_sqlite(path)?;
        let user_id = Uuid::now_v7();
        let node_id = Uuid::now_v7().to_string();
        let personal_vault_id = Uuid::now_v7();
        let salt = random_bytes::<32>()?;
        let kek = derive_master_kek(password, &salt, &kdf_params)?;
        let recovery_key = RecoveryKey::generate()?;
        let recovery_kek = recovery_key.as_kek();

        let identity_keys = UserIdentityKeys::generate()?;
        let id_bundle = identity_keys.encrypt_bundle(user_id, &kek)?;
        let id_recovery_bundle = identity_keys.encrypt_bundle(user_id, &recovery_kek)?;

        let personal_key = VaultKey::random()?;
        let aad = personal_key_aad(personal_vault_id);
        let wrapped_personal = wrap_with_kek(&kek, &aad, personal_key.as_bytes())?;
        let recovery_wrapped_personal =
            wrap_with_kek(&recovery_kek, &aad, personal_key.as_bytes())?;

        let now = Utc::now();
        let vault = Vault {
            id: personal_vault_id,
            name: "Personal Vault".into(),
            kind: VaultKind::Personal,
            org_id: None,
            key_epoch: 1,
            role: VaultRole::Owner,
            created_at: now,
            updated_at: now,
        };

        set_meta(&conn, META_USER_ID, user_id.as_bytes())?;
        set_meta(&conn, META_NODE_ID, node_id.as_bytes())?;
        set_meta(&conn, META_SALT, &salt)?;
        set_meta(&conn, META_KDF_PARAMS, &serde_json::to_vec(&kdf_params)?)?;
        set_meta(&conn, META_PERSONAL_VAULT_ID, personal_vault_id.as_bytes())?;
        set_meta(
            &conn,
            META_WRAPPED_PERSONAL_KEY,
            &serde_json::to_vec(&wrapped_personal)?,
        )?;
        set_meta(
            &conn,
            META_RECOVERY_WRAPPED_PERSONAL_KEY,
            &serde_json::to_vec(&recovery_wrapped_personal)?,
        )?;
        set_meta(&conn, META_IDENTITY_BUNDLE, &serde_json::to_vec(&id_bundle)?)?;
        set_meta(
            &conn,
            META_RECOVERY_WRAPPED_IDENTITY,
            &serde_json::to_vec(&id_recovery_bundle)?,
        )?;

        Self::upsert_vault_row(&conn, &vault)?;

        let mut vaults = HashMap::new();
        vaults.insert(vault.id, vault);
        let mut vault_keys = HashMap::new();
        vault_keys.insert((personal_vault_id, 1), personal_key);

        let store = Self {
            db_path: path.to_path_buf(),
            conn,
            unlocked: Some(UnlockedState {
                user_id,
                node_id: node_id.clone(),
                personal_vault_id,
                kek: Some(kek),
                identity_keys: Some(identity_keys),
                vaults,
                vault_keys,
                entities: HashMap::new(),
                hlc: Some(HlcTimestamp::now(node_id)),
            }),
        };
        Ok((store, recovery_key))
    }

    pub fn open_locked(path: &Path) -> Result<Self> {
        let conn = open_sqlite(path)?;
        if get_meta(&conn, META_PERSONAL_VAULT_ID)?.is_none() {
            return Err(VaultError::NotInitialized);
        }
        Ok(Self {
            db_path: path.to_path_buf(),
            conn,
            unlocked: None,
        })
    }

    pub fn db_path(&self) -> &Path {
        &self.db_path
    }

    pub fn is_unlocked(&self) -> bool {
        self.unlocked.is_some()
    }

    pub fn lock(&mut self) {
        if let Some(mut st) = self.unlocked.take() {
            st.clear_secrets();
        }
    }

    pub fn unlock(&mut self, password: &str) -> Result<MasterKek> {
        let salt_bytes = get_meta(&self.conn, META_SALT)?.ok_or(VaultError::NotInitialized)?;
        let salt: [u8; 32] = salt_bytes
            .try_into()
            .map_err(|_| VaultError::NotInitialized)?;
        let params_raw =
            get_meta(&self.conn, META_KDF_PARAMS)?.ok_or(VaultError::NotInitialized)?;
        let params: KdfParams = serde_json::from_slice(&params_raw)?;
        let kek = derive_master_kek(password, &salt, &params)?;
        self.unlock_with_kek(&kek)?;
        Ok(kek)
    }

    pub fn unlock_with_kek(&mut self, kek: &MasterKek) -> Result<()> {
        let user_id = Uuid::from_slice(
            &get_meta(&self.conn, META_USER_ID)?.ok_or(VaultError::NotInitialized)?,
        )
        .map_err(|_| VaultError::NotInitialized)?;
        let node_id = String::from_utf8(
            get_meta(&self.conn, META_NODE_ID)?.ok_or(VaultError::NotInitialized)?,
        )
        .map_err(|_| VaultError::NotInitialized)?;
        let personal_vault_id = Uuid::from_slice(
            &get_meta(&self.conn, META_PERSONAL_VAULT_ID)?.ok_or(VaultError::NotInitialized)?,
        )
        .map_err(|_| VaultError::NotInitialized)?;

        let id_bundle: EncryptedIdentityBundle = serde_json::from_slice(
            &get_meta(&self.conn, META_IDENTITY_BUNDLE)?.ok_or(VaultError::NotInitialized)?,
        )?;
        let identity_keys = UserIdentityKeys::decrypt_bundle(&id_bundle, kek)?;

        let wrapped_personal: WrappedSecretBlob = serde_json::from_slice(
            &get_meta(&self.conn, META_WRAPPED_PERSONAL_KEY)?.ok_or(VaultError::NotInitialized)?,
        )?;
        let mut raw_personal_key =
            unwrap_with_kek(kek, &personal_key_aad(personal_vault_id), &wrapped_personal)?;
        let mut pk_arr = [0u8; 32];
        if raw_personal_key.len() != 32 {
            raw_personal_key.zeroize();
            return Err(nodus_crypto::CryptoError::DecryptFailed.into());
        }
        pk_arr.copy_from_slice(&raw_personal_key);
        raw_personal_key.zeroize();
        let personal_key = VaultKey::from_bytes(pk_arr);
        pk_arr.zeroize();

        let vaults = self.load_vault_rows()?;
        let mut vault_keys = HashMap::new();
        vault_keys.insert((personal_vault_id, 1), personal_key);

        // Unwrap stored team vault grants using pinned trusted grantor public key
        let mut stmt = self.conn.prepare(
            "SELECT vault_id, key_epoch, trusted_grantor_pub, grant_json FROM vault_grants",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, u32>(1)?,
                r.get::<_, Vec<u8>>(2)?,
                r.get::<_, String>(3)?,
            ))
        })?;
        for row in rows {
            let (vid_s, epoch, grantor_pub_vec, grant_json) = row?;
            let vid = Uuid::parse_str(&vid_s).map_err(|_| VaultError::NotInitialized)?;
            let grantor_pub: [u8; 32] = grantor_pub_vec
                .try_into()
                .map_err(|_| VaultError::NotInitialized)?;
            let grant: VaultKeyGrant = serde_json::from_str(&grant_json)?;
            if let Ok(vk) = verify_and_unwrap_grant(&grant, &grantor_pub, user_id, &identity_keys) {
                vault_keys.insert((vid, epoch), vk);
            }
        }

        let entities = self.load_and_decrypt_envelopes(&vault_keys)?;

        self.unlocked = Some(UnlockedState {
            user_id,
            node_id: node_id.clone(),
            personal_vault_id,
            kek: Some(kek.clone()),
            identity_keys: Some(identity_keys),
            vaults,
            vault_keys,
            entities,
            hlc: Some(HlcTimestamp::now(node_id)),
        });
        Ok(())
    }

    pub fn recover_with_recovery_key(
        &mut self,
        recovery_key: &RecoveryKey,
        new_password: &str,
        kdf_params: KdfParams,
    ) -> Result<MasterKek> {
        let user_id = Uuid::from_slice(
            &get_meta(&self.conn, META_USER_ID)?.ok_or(VaultError::NotInitialized)?,
        )
        .map_err(|_| VaultError::NotInitialized)?;
        let personal_vault_id = Uuid::from_slice(
            &get_meta(&self.conn, META_PERSONAL_VAULT_ID)?.ok_or(VaultError::NotInitialized)?,
        )
        .map_err(|_| VaultError::NotInitialized)?;

        let r_kek = recovery_key.as_kek();
        let rec_bundle: EncryptedIdentityBundle = serde_json::from_slice(
            &get_meta(&self.conn, META_RECOVERY_WRAPPED_IDENTITY)?
                .ok_or(VaultError::NotInitialized)?,
        )?;
        let identity_keys = UserIdentityKeys::decrypt_bundle(&rec_bundle, &r_kek)?;

        let rec_wrapped_personal: WrappedSecretBlob = serde_json::from_slice(
            &get_meta(&self.conn, META_RECOVERY_WRAPPED_PERSONAL_KEY)?
                .ok_or(VaultError::NotInitialized)?,
        )?;
        let mut raw_pk = unwrap_with_kek(
            &r_kek,
            &personal_key_aad(personal_vault_id),
            &rec_wrapped_personal,
        )?;
        if raw_pk.len() != 32 {
            raw_pk.zeroize();
            return Err(nodus_crypto::CryptoError::DecryptFailed.into());
        }
        let mut pk_arr = [0u8; 32];
        pk_arr.copy_from_slice(&raw_pk);
        raw_pk.zeroize();
        let personal_key = VaultKey::from_bytes(pk_arr);
        pk_arr.zeroize();

        let new_salt = random_bytes::<32>()?;
        let new_kek = derive_master_kek(new_password, &new_salt, &kdf_params)?;
        let new_bundle = identity_keys.encrypt_bundle(user_id, &new_kek)?;
        let new_wrapped_personal = wrap_with_kek(
            &new_kek,
            &personal_key_aad(personal_vault_id),
            personal_key.as_bytes(),
        )?;

        set_meta(&self.conn, META_SALT, &new_salt)?;
        set_meta(&self.conn, META_KDF_PARAMS, &serde_json::to_vec(&kdf_params)?)?;
        set_meta(&self.conn, META_IDENTITY_BUNDLE, &serde_json::to_vec(&new_bundle)?)?;
        set_meta(
            &self.conn,
            META_WRAPPED_PERSONAL_KEY,
            &serde_json::to_vec(&new_wrapped_personal)?,
        )?;

        self.unlock_with_kek(&new_kek)?;
        Ok(new_kek)
    }

    pub fn peek_personal_vault_id(&self) -> Result<Uuid> {
        let raw = get_meta(&self.conn, META_PERSONAL_VAULT_ID)?.ok_or(VaultError::NotInitialized)?;
        Uuid::from_slice(&raw).map_err(|_| VaultError::NotInitialized)
    }

    pub fn personal_vault_id(&self) -> Result<Uuid> {
        Ok(self.state()?.personal_vault_id)
    }

    pub fn user_id(&self) -> Result<Uuid> {
        Ok(self.state()?.user_id)
    }

    pub fn identity_keys(&self) -> Result<&UserIdentityKeys> {
        self.state()?
            .identity_keys
            .as_ref()
            .ok_or(VaultError::Locked)
    }

    pub fn vault_key(&self, vault_id: Uuid, key_epoch: u32) -> Result<VaultKey> {
        let st = self.state()?;
        let role = st
            .vaults
            .get(&vault_id)
            .ok_or(VaultError::VaultNotFound(vault_id))?
            .role;
        if !role.has(VaultPermission::MANAGE_MEMBERS) && !role.has(VaultPermission::ROTATE_KEYS) {
            return Err(CoreError::PermissionDenied {
                role,
                required: VaultPermission::ROTATE_KEYS,
            }
            .into());
        }
        st.vault_keys
            .get(&(vault_id, key_epoch))
            .cloned()
            .ok_or(VaultError::VaultNotFound(vault_id))
    }

    pub fn open_remote_envelope(&self, env: &EncryptedEnvelope) -> Result<VaultEntity> {
        let st = self.state()?;
        let vk = st
            .vault_keys
            .get(&(env.vault_id, env.key_epoch))
            .ok_or(VaultError::VaultNotFound(env.vault_id))?;
        let pt = open_envelope(vk, env)?;
        Ok(serde_json::from_slice(&pt)?)
    }

    pub fn set_user_id(&mut self, new_user_id: Uuid) -> Result<()> {
        let (kek, id_keys) = {
            let st = self.state()?;
            let kek = st.kek.clone().ok_or(VaultError::Locked)?;
            let id_keys = st.identity_keys.clone().ok_or(VaultError::Locked)?;
            (kek, id_keys)
        };
        let bundle = id_keys.encrypt_bundle(new_user_id, &kek)?;
        set_meta(&self.conn, META_USER_ID, new_user_id.as_bytes())?;
        set_meta(&self.conn, META_IDENTITY_BUNDLE, &serde_json::to_vec(&bundle)?)?;
        if let Some(st) = self.unlocked.as_mut() {
            st.user_id = new_user_id;
        }
        Ok(())
    }

    pub fn set_device_node_id(&mut self, node_id: String) -> Result<()> {
        set_meta(&self.conn, META_NODE_ID, node_id.as_bytes())?;
        let st = self.unlocked.as_mut().ok_or(VaultError::Locked)?;
        st.node_id = node_id.clone();
        st.hlc = Some(HlcTimestamp::now(node_id));
        Ok(())
    }

    pub fn next_hlc(&mut self) -> Result<HlcTimestamp> {
        let st = self.unlocked.as_mut().ok_or(VaultError::Locked)?;
        let hlc = st
            .hlc
            .get_or_insert_with(|| HlcTimestamp::now(st.node_id.clone()));
        Ok(hlc.tick(current_unix_ms()))
    }

    pub fn list_vaults(&self) -> Result<Vec<Vault>> {
        let st = self.state()?;
        let mut list: Vec<Vault> = st.vaults.values().cloned().collect();
        list.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(list)
    }

    pub fn get_vault(&self, vault_id: Uuid) -> Result<Vault> {
        self.state()?
            .vaults
            .get(&vault_id)
            .cloned()
            .ok_or(VaultError::VaultNotFound(vault_id))
    }

    pub fn set_sync_server_url(&self, url: &str) -> Result<()> {
        set_meta(&self.conn, META_SERVER_URL, url.as_bytes())
    }

    pub fn sync_server_url(&self) -> Result<Option<String>> {
        Ok(get_meta(&self.conn, META_SERVER_URL)?
            .and_then(|b| String::from_utf8(b).ok()))
    }

    pub fn put_entity(&mut self, entity: VaultEntity) -> Result<()> {
        self.put_entity_with_outbox(entity, true)
    }

    fn put_entity_with_outbox(&mut self, entity: VaultEntity, enqueue_outbox: bool) -> Result<()> {
        let vault_id = entity.vault_id();
        let (key_epoch, role) = {
            let st = self.state()?;
            let v = st
                .vaults
                .get(&vault_id)
                .ok_or(VaultError::VaultNotFound(vault_id))?;
            (v.key_epoch, v.role)
        };
        if !role.has(VaultPermission::WRITE_ITEMS) {
            return Err(CoreError::PermissionDenied {
                role,
                required: VaultPermission::WRITE_ITEMS,
            }
            .into());
        }

        let envelope = {
            let st = self.state()?;
            let vk = st
                .vault_keys
                .get(&(vault_id, key_epoch))
                .ok_or(VaultError::VaultNotFound(vault_id))?;
            let plaintext = serde_json::to_vec(&entity)?;
            seal_envelope(
                vk,
                vault_id,
                key_epoch,
                entity.id(),
                entity.entity_type().as_str(),
                &plaintext,
            )?
        };

        let hlc = entity.updated_hlc().clone();
        self.conn.execute(
            "INSERT INTO envelopes (vault_id, entity_id, entity_type, key_epoch, hlc_wall, hlc_logical, hlc_node, deleted, nonce, ciphertext)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
             ON CONFLICT(vault_id, entity_id) DO UPDATE SET
                entity_type = excluded.entity_type,
                key_epoch = excluded.key_epoch,
                hlc_wall = excluded.hlc_wall,
                hlc_logical = excluded.hlc_logical,
                hlc_node = excluded.hlc_node,
                deleted = excluded.deleted,
                nonce = excluded.nonce,
                ciphertext = excluded.ciphertext",
            params![
                vault_id.to_string(),
                entity.id().to_string(),
                entity.entity_type().as_str(),
                key_epoch,
                hlc.wall_ms as i64,
                hlc.logical as i64,
                hlc.node_id,
                i32::from(entity.is_deleted()),
                envelope.nonce.as_slice(),
                envelope.ciphertext.as_slice(),
            ],
        )?;

        if enqueue_outbox {
            self.conn.execute(
                "INSERT INTO sync_outbox (vault_id, entity_id, entity_type, envelope_json, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![
                    vault_id.to_string(),
                    entity.id().to_string(),
                    entity.entity_type().as_str(),
                    serde_json::to_string(&envelope)?,
                    Utc::now().to_rfc3339(),
                ],
            )?;
        }

        let st = self.unlocked.as_mut().ok_or(VaultError::Locked)?;
        st.entities.insert((vault_id, entity.id()), entity);
        Ok(())
    }

    pub fn delete_entity(&mut self, vault_id: Uuid, entity_id: Uuid) -> Result<()> {
        let mut existing = self
            .state()?
            .entities
            .get(&(vault_id, entity_id))
            .cloned()
            .ok_or(VaultError::EntityNotFound(entity_id, vault_id))?;
        let hlc = self.next_hlc()?;
        existing.mark_deleted(hlc);
        self.put_entity(existing)
    }

    pub fn list_hosts(&self, vault_id: Uuid) -> Result<Vec<Host>> {
        self.filter_entities(vault_id, |e| match e {
            VaultEntity::Host(h) if !h.deleted => Some(h.clone()),
            _ => None,
        })
    }

    pub fn get_host(&self, vault_id: Uuid, host_id: Uuid) -> Result<Host> {
        match self.state()?.entities.get(&(vault_id, host_id)) {
            Some(VaultEntity::Host(h)) if !h.deleted => Ok(h.clone()),
            _ => Err(VaultError::EntityNotFound(host_id, vault_id)),
        }
    }

    pub fn list_groups(&self, vault_id: Uuid) -> Result<Vec<HostGroup>> {
        self.filter_entities(vault_id, |e| match e {
            VaultEntity::HostGroup(g) if !g.deleted => Some(g.clone()),
            _ => None,
        })
    }

    pub fn get_effective_host(&self, vault_id: Uuid, host_id: Uuid) -> Result<EffectiveHostConfig> {
        let host = self.get_host(vault_id, host_id)?;
        let groups: HashMap<Uuid, HostGroup> = self
            .list_groups(vault_id)?
            .into_iter()
            .map(|g| (g.id, g))
            .collect();
        Ok(EffectiveHostConfig::resolve(&host, &groups)?)
    }

    /// List SSH key metadata; strips private key/passphrase bytes if user lacks `REVEAL_SECRET`.
    pub fn list_keys(&self, vault_id: Uuid) -> Result<Vec<SshKeyRecord>> {
        let role = self.get_vault(vault_id)?.role;
        let can_reveal = role.has(VaultPermission::REVEAL_SECRET);
        self.filter_entities(vault_id, |e| match e {
            VaultEntity::SshKey(k) if !k.deleted => {
                let mut cloned = k.clone();
                if !can_reveal {
                    cloned.private_key_openssh = None;
                    cloned.passphrase = None;
                }
                Some(cloned)
            }
            _ => None,
        })
    }

    pub fn reveal_ssh_key(&self, vault_id: Uuid, key_id: Uuid) -> Result<SshKeyRecord> {
        let role = self.get_vault(vault_id)?.role;
        if !role.has(VaultPermission::REVEAL_SECRET) {
            return Err(CoreError::PermissionDenied {
                role,
                required: VaultPermission::REVEAL_SECRET,
            }
            .into());
        }
        match self.state()?.entities.get(&(vault_id, key_id)) {
            Some(VaultEntity::SshKey(k)) if !k.deleted => Ok(k.clone()),
            _ => Err(VaultError::EntityNotFound(key_id, vault_id)),
        }
    }

    /// List Identities; redacts stored passwords unless user holds `REVEAL_SECRET`.
    pub fn list_identities(&self, vault_id: Uuid) -> Result<Vec<Identity>> {
        let role = self.get_vault(vault_id)?.role;
        let can_reveal = role.has(VaultPermission::REVEAL_SECRET);
        self.filter_entities(vault_id, |e| match e {
            VaultEntity::Identity(i) if !i.deleted => {
                let mut cloned = i.clone();
                if !can_reveal {
                    cloned.password = None;
                }
                Some(cloned)
            }
            _ => None,
        })
    }

    pub fn reveal_identity(&self, vault_id: Uuid, identity_id: Uuid) -> Result<Identity> {
        let role = self.get_vault(vault_id)?.role;
        if !role.has(VaultPermission::REVEAL_SECRET) {
            return Err(CoreError::PermissionDenied {
                role,
                required: VaultPermission::REVEAL_SECRET,
            }
            .into());
        }
        match self.state()?.entities.get(&(vault_id, identity_id)) {
            Some(VaultEntity::Identity(i)) if !i.deleted => Ok(i.clone()),
            _ => Err(VaultError::EntityNotFound(identity_id, vault_id)),
        }
    }

    /// Resolve connection credentials for protocol layers (`CONNECT` permission required).
    /// Grants `Operator` role full connection capability without exposing raw secret reveal APIs.
    pub fn resolve_auth_handle(&self, vault_id: Uuid, host_id: Uuid) -> Result<OpaqueAuthHandle> {
        let role = self.get_vault(vault_id)?.role;
        if !role.has(VaultPermission::CONNECT) {
            return Err(CoreError::PermissionDenied {
                role,
                required: VaultPermission::CONNECT,
            }
            .into());
        }
        let eff = self.get_effective_host(vault_id, host_id)?;
        let st = self.state()?;

        let mut username = eff
            .username_override
            .clone()
            .unwrap_or_else(|| "root".to_string());
        let mut password = None;
        let mut private_key_openssh = None;
        let mut passphrase = None;
        let mut certificate_openssh = None;
        let mut fido2_application = None;

        if let Some(ident_id) = eff.identity_id
            && let Some(VaultEntity::Identity(ident)) = st.entities.get(&(vault_id, ident_id))
            && !ident.deleted
        {
            if eff.username_override.is_none() && !ident.username.is_empty() {
                username = ident.username.clone();
            }
            password = ident.password.clone();
            if let Some(key_id) = ident.key_id
                && let Some(VaultEntity::SshKey(k)) = st.entities.get(&(vault_id, key_id))
                && !k.deleted
            {
                private_key_openssh = k.private_key_openssh.clone();
                passphrase = k.passphrase.clone();
                certificate_openssh = k.certificate_openssh.clone();
                fido2_application = k.fido2_application.clone();
            }
        }

        Ok(OpaqueAuthHandle {
            host: eff,
            username,
            password,
            private_key_openssh,
            passphrase,
            certificate_openssh,
            fido2_application,
        })
    }

    pub fn list_known_hosts(&self, vault_id: Uuid) -> Result<Vec<KnownHost>> {
        self.filter_entities(vault_id, |e| match e {
            VaultEntity::KnownHost(kh) if !kh.deleted => Some(kh.clone()),
            _ => None,
        })
    }

    pub fn list_snippets(&self, vault_id: Uuid) -> Result<Vec<Snippet>> {
        self.filter_entities(vault_id, |e| match e {
            VaultEntity::Snippet(s) if !s.deleted => Some(s.clone()),
            _ => None,
        })
    }

    pub fn list_snippet_packages(&self, vault_id: Uuid) -> Result<Vec<SnippetPackage>> {
        self.filter_entities(vault_id, |e| match e {
            VaultEntity::SnippetPackage(p) if !p.deleted => Some(p.clone()),
            _ => None,
        })
    }

    pub fn list_tunnels(&self, vault_id: Uuid) -> Result<Vec<PortForwardRule>> {
        self.filter_entities(vault_id, |e| match e {
            VaultEntity::PortForward(t) if !t.deleted => Some(t.clone()),
            _ => None,
        })
    }

    pub fn list_workspaces(&self, vault_id: Uuid) -> Result<Vec<Workspace>> {
        self.filter_entities(vault_id, |e| match e {
            VaultEntity::Workspace(w) if !w.deleted => Some(w.clone()),
            _ => None,
        })
    }

    pub fn list_log_bookmarks(&self, vault_id: Uuid) -> Result<Vec<LogBookmark>> {
        self.filter_entities(vault_id, |e| match e {
            VaultEntity::LogBookmark(b) if !b.deleted => Some(b.clone()),
            _ => None,
        })
    }

    pub fn list_cloud_integrations(&self, vault_id: Uuid) -> Result<Vec<CloudIntegration>> {
        self.filter_entities(vault_id, |e| match e {
            VaultEntity::CloudIntegration(c) if !c.deleted => Some(c.clone()),
            _ => None,
        })
    }

    pub fn list_all_entities(&self, vault_id: Uuid) -> Result<Vec<VaultEntity>> {
        self.filter_entities(vault_id, |e| Some(e.clone()))
    }

    /// Install or update a Team Vault locally from a verified signed `VaultKeyGrant`.
    pub fn upsert_team_vault_from_grant(
        &mut self,
        vault: Vault,
        grant: &VaultKeyGrant,
        trusted_grantor_ed25519_pub: &[u8; 32],
    ) -> Result<()> {
        let (user_id, vk) = {
            let st = self.state()?;
            let id_keys = st.identity_keys.as_ref().ok_or(VaultError::Locked)?;
            let vk = verify_and_unwrap_grant(
                grant,
                trusted_grantor_ed25519_pub,
                st.user_id,
                id_keys,
            )?;
            (st.user_id, vk)
        };
        let _ = user_id;

        Self::upsert_vault_row(&self.conn, &vault)?;
        self.conn.execute(
            "INSERT INTO vault_grants (vault_id, key_epoch, trusted_grantor_pub, grant_json) VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(vault_id, key_epoch) DO UPDATE SET trusted_grantor_pub = excluded.trusted_grantor_pub, grant_json = excluded.grant_json",
            params![
                vault.id.to_string(),
                grant.key_epoch,
                trusted_grantor_ed25519_pub.as_slice(),
                serde_json::to_string(grant)?
            ],
        )?;

        let st = self.unlocked.as_mut().ok_or(VaultError::Locked)?;
        st.vault_keys.insert((vault.id, grant.key_epoch), vk);
        st.vaults.insert(vault.id, vault);
        Ok(())
    }

    pub fn apply_remote_envelopes(
        &mut self,
        vault_id: Uuid,
        envelopes: &[EncryptedEnvelope],
        new_cursor_seq: i64,
    ) -> Result<usize> {
        let mut applied = 0usize;
        for env in envelopes {
            let entity: VaultEntity = {
                let st = self.state()?;
                let vk = st
                    .vault_keys
                    .get(&(env.vault_id, env.key_epoch))
                    .ok_or(VaultError::VaultNotFound(env.vault_id))?;
                let pt = open_envelope(vk, env)?;
                serde_json::from_slice(&pt)?
            };

            let should_apply = match self.state()?.entities.get(&(vault_id, entity.id())) {
                Some(local) => entity.updated_hlc() >= local.updated_hlc(),
                None => true,
            };

            if should_apply {
                let hlc = entity.updated_hlc().clone();
                self.conn.execute(
                    "INSERT INTO envelopes (vault_id, entity_id, entity_type, key_epoch, hlc_wall, hlc_logical, hlc_node, deleted, nonce, ciphertext)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
                     ON CONFLICT(vault_id, entity_id) DO UPDATE SET
                        entity_type = excluded.entity_type,
                        key_epoch = excluded.key_epoch,
                        hlc_wall = excluded.hlc_wall,
                        hlc_logical = excluded.hlc_logical,
                        hlc_node = excluded.hlc_node,
                        deleted = excluded.deleted,
                        nonce = excluded.nonce,
                        ciphertext = excluded.ciphertext",
                    params![
                        env.vault_id.to_string(),
                        env.entity_id.to_string(),
                        env.entity_type,
                        env.key_epoch,
                        hlc.wall_ms as i64,
                        hlc.logical as i64,
                        hlc.node_id,
                        i32::from(entity.is_deleted()),
                        env.nonce.as_slice(),
                        env.ciphertext.as_slice(),
                    ],
                )?;
                let st = self.unlocked.as_mut().ok_or(VaultError::Locked)?;
                if let Some(local_hlc) = st.hlc.as_mut() {
                    local_hlc.merge(&hlc, current_unix_ms());
                }
                st.entities.insert((vault_id, entity.id()), entity);
                applied += 1;
            }
        }
        set_sync_cursor(&self.conn, vault_id, new_cursor_seq)?;
        Ok(applied)
    }

    pub fn sync_cursor(&self, vault_id: Uuid) -> Result<i64> {
        get_sync_cursor(&self.conn, vault_id)
    }

    pub fn pending_outbox(&self, vault_id: Option<Uuid>) -> Result<Vec<OutboxItem>> {
        let mut out = Vec::new();
        match vault_id {
            Some(vid) => {
                let mut stmt = self.conn.prepare(
                    "SELECT seq, vault_id, entity_id, entity_type, envelope_json FROM sync_outbox WHERE vault_id = ?1 ORDER BY seq ASC",
                )?;
                let rows = stmt.query_map(params![vid.to_string()], |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, String>(3)?,
                        r.get::<_, String>(4)?,
                    ))
                })?;
                for row in rows {
                    let (seq, v, e, t, j) = row?;
                    out.push(OutboxItem {
                        seq,
                        vault_id: Uuid::parse_str(&v).map_err(|_| VaultError::NotInitialized)?,
                        entity_id: Uuid::parse_str(&e).map_err(|_| VaultError::NotInitialized)?,
                        entity_type: t,
                        envelope: serde_json::from_str(&j)?,
                    });
                }
            }
            None => {
                let mut stmt = self.conn.prepare(
                    "SELECT seq, vault_id, entity_id, entity_type, envelope_json FROM sync_outbox ORDER BY seq ASC",
                )?;
                let rows = stmt.query_map([], |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, String>(3)?,
                        r.get::<_, String>(4)?,
                    ))
                })?;
                for row in rows {
                    let (seq, v, e, t, j) = row?;
                    out.push(OutboxItem {
                        seq,
                        vault_id: Uuid::parse_str(&v).map_err(|_| VaultError::NotInitialized)?,
                        entity_id: Uuid::parse_str(&e).map_err(|_| VaultError::NotInitialized)?,
                        entity_type: t,
                        envelope: serde_json::from_str(&j)?,
                    });
                }
            }
        }
        Ok(out)
    }

    pub fn ack_outbox(&self, seqs: &[i64]) -> Result<()> {
        for seq in seqs {
            self.conn
                .execute("DELETE FROM sync_outbox WHERE seq = ?1", params![seq])?;
        }
        Ok(())
    }

    pub fn record_host_command(&self, vault_id: Uuid, host_id: Uuid, command: &str) -> Result<()> {
        let st = self.state()?;
        let vault = st
            .vaults
            .get(&vault_id)
            .ok_or(VaultError::VaultNotFound(vault_id))?;
        let vk = st
            .vault_keys
            .get(&(vault_id, vault.key_epoch))
            .ok_or(VaultError::VaultNotFound(vault_id))?;

        let env = seal_envelope(
            vk,
            vault_id,
            vault.key_epoch,
            host_id,
            "host_history",
            command.as_bytes(),
        )?;
        self.conn.execute(
            "INSERT INTO host_history (vault_id, host_id, nonce, ciphertext, updated_at) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                vault_id.to_string(),
                host_id.to_string(),
                env.nonce.as_slice(),
                env.ciphertext.as_slice(),
                current_unix_ms() as i64,
            ],
        )?;
        Ok(())
    }

    pub fn list_host_commands(&self, vault_id: Uuid, host_id: Uuid, limit: usize) -> Result<Vec<String>> {
        let st = self.state()?;
        let vault = st
            .vaults
            .get(&vault_id)
            .ok_or(VaultError::VaultNotFound(vault_id))?;
        let vk = st
            .vault_keys
            .get(&(vault_id, vault.key_epoch))
            .ok_or(VaultError::VaultNotFound(vault_id))?;

        let mut stmt = self.conn.prepare(
            "SELECT nonce, ciphertext FROM host_history WHERE vault_id = ?1 AND host_id = ?2 ORDER BY id DESC LIMIT ?3",
        )?;
        let rows = stmt.query_map(
            params![vault_id.to_string(), host_id.to_string(), limit as i64],
            |r| Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, Vec<u8>>(1)?)),
        )?;
        let mut out = Vec::new();
        for row in rows {
            let (nonce_vec, ct) = row?;
            let nonce: [u8; 24] = nonce_vec
                .try_into()
                .map_err(|_| nodus_crypto::CryptoError::DecryptFailed)?;
            let env = EncryptedEnvelope {
                version: nodus_crypto::ENVELOPE_VERSION,
                vault_id,
                key_epoch: vault.key_epoch,
                entity_id: host_id,
                entity_type: "host_history".into(),
                nonce,
                ciphertext: ct,
            };
            if let Ok(pt) = open_envelope(vk, &env)
                && let Ok(cmd) = String::from_utf8(pt)
            {
                out.push(cmd);
            }
        }
        Ok(out)
    }

    pub fn save_session_log_meta(&self, meta: &SessionLogMeta) -> Result<()> {
        self.conn.execute(
            "INSERT INTO session_logs (id, host_id, host_label, started_at, ended_at, text_log_path, cast_log_path, byte_count)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
             ON CONFLICT(id) DO UPDATE SET
                ended_at = excluded.ended_at,
                byte_count = excluded.byte_count",
            params![
                meta.id.to_string(),
                meta.host_id.map(|u| u.to_string()),
                meta.host_label,
                meta.started_at.to_rfc3339(),
                meta.ended_at.map(|d| d.to_rfc3339()),
                meta.text_log_path,
                meta.cast_log_path,
                meta.byte_count as i64,
            ],
        )?;
        Ok(())
    }

    pub fn list_session_logs(&self) -> Result<Vec<SessionLogMeta>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, host_id, host_label, started_at, ended_at, text_log_path, cast_log_path, byte_count
             FROM session_logs ORDER BY started_at DESC",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, Option<String>>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, Option<String>>(4)?,
                r.get::<_, String>(5)?,
                r.get::<_, Option<String>>(6)?,
                r.get::<_, i64>(7)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (id_s, hid_s, label, started_s, ended_s, text_p, cast_p, bytes) = row?;
            out.push(SessionLogMeta {
                id: Uuid::parse_str(&id_s).map_err(|_| VaultError::NotInitialized)?,
                host_id: hid_s.and_then(|s| Uuid::parse_str(&s).ok()),
                host_label: label,
                started_at: chrono::DateTime::parse_from_rfc3339(&started_s)
                    .map(|d| d.with_timezone(&Utc))
                    .unwrap_or_else(|_| Utc::now()),
                ended_at: ended_s.and_then(|s| {
                    chrono::DateTime::parse_from_rfc3339(&s)
                        .map(|d| d.with_timezone(&Utc))
                        .ok()
                }),
                text_log_path: text_p,
                cast_log_path: cast_p,
                byte_count: bytes.max(0) as u64,
            });
        }
        Ok(out)
    }

    fn state(&self) -> Result<&UnlockedState> {
        self.unlocked.as_ref().ok_or(VaultError::Locked)
    }

    fn filter_entities<T>(
        &self,
        vault_id: Uuid,
        mut map_fn: impl FnMut(&VaultEntity) -> Option<T>,
    ) -> Result<Vec<T>> {
        let st = self.state()?;
        if !st.vaults.contains_key(&vault_id) {
            return Err(VaultError::VaultNotFound(vault_id));
        }
        Ok(st
            .entities
            .iter()
            .filter(|((vid, _), _)| *vid == vault_id)
            .filter_map(|(_, entity)| map_fn(entity))
            .collect())
    }

    fn upsert_vault_row(conn: &Connection, vault: &Vault) -> Result<()> {
        let kind = match vault.kind {
            VaultKind::Personal => "personal",
            VaultKind::Team => "team",
        };
        conn.execute(
            "INSERT INTO vaults (id, name, kind, org_id, key_epoch, role, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
             ON CONFLICT(id) DO UPDATE SET
                name = excluded.name,
                key_epoch = excluded.key_epoch,
                role = excluded.role,
                updated_at = excluded.updated_at",
            params![
                vault.id.to_string(),
                vault.name,
                kind,
                vault.org_id.map(|u| u.to_string()),
                vault.key_epoch,
                vault.role.as_str(),
                vault.created_at.to_rfc3339(),
                vault.updated_at.to_rfc3339(),
            ],
        )?;
        Ok(())
    }

    fn load_vault_rows(&self) -> Result<HashMap<Uuid, Vault>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, name, kind, org_id, key_epoch, role, created_at, updated_at FROM vaults",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, Option<String>>(3)?,
                r.get::<_, u32>(4)?,
                r.get::<_, String>(5)?,
                r.get::<_, String>(6)?,
                r.get::<_, String>(7)?,
            ))
        })?;
        let mut map = HashMap::new();
        for row in rows {
            let (id_s, name, kind_s, org_s, epoch, role_s, created_s, updated_s) = row?;
            let id = Uuid::parse_str(&id_s).map_err(|_| VaultError::NotInitialized)?;
            let kind = if kind_s == "team" {
                VaultKind::Team
            } else {
                VaultKind::Personal
            };
            let role = VaultRole::parse(&role_s).unwrap_or(VaultRole::Viewer);
            map.insert(
                id,
                Vault {
                    id,
                    name,
                    kind,
                    org_id: org_s.and_then(|s| Uuid::parse_str(&s).ok()),
                    key_epoch: epoch,
                    role,
                    created_at: chrono::DateTime::parse_from_rfc3339(&created_s)
                        .map(|d| d.with_timezone(&Utc))
                        .unwrap_or_else(|_| Utc::now()),
                    updated_at: chrono::DateTime::parse_from_rfc3339(&updated_s)
                        .map(|d| d.with_timezone(&Utc))
                        .unwrap_or_else(|_| Utc::now()),
                },
            );
        }
        Ok(map)
    }

    fn load_and_decrypt_envelopes(
        &self,
        vault_keys: &HashMap<(Uuid, u32), VaultKey>,
    ) -> Result<HashMap<(Uuid, Uuid), VaultEntity>> {
        let mut stmt = self.conn.prepare(
            "SELECT vault_id, entity_id, entity_type, key_epoch, nonce, ciphertext FROM envelopes",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, u32>(3)?,
                r.get::<_, Vec<u8>>(4)?,
                r.get::<_, Vec<u8>>(5)?,
            ))
        })?;
        let mut map = HashMap::new();
        for row in rows {
            let (vid_s, eid_s, etype, epoch, nonce_vec, ct) = row?;
            let vid = Uuid::parse_str(&vid_s).map_err(|_| VaultError::NotInitialized)?;
            let eid = Uuid::parse_str(&eid_s).map_err(|_| VaultError::NotInitialized)?;
            let Some(vk) = vault_keys.get(&(vid, epoch)) else {
                continue;
            };
            let nonce: [u8; 24] = nonce_vec
                .try_into()
                .map_err(|_| nodus_crypto::CryptoError::DecryptFailed)?;
            let env = EncryptedEnvelope {
                version: nodus_crypto::ENVELOPE_VERSION,
                vault_id: vid,
                key_epoch: epoch,
                entity_id: eid,
                entity_type: etype,
                nonce,
                ciphertext: ct,
            };
            let pt = open_envelope(vk, &env)?;
            let entity: VaultEntity = serde_json::from_slice(&pt)?;
            if EntityType::parse(&env.entity_type).is_some() {
                map.insert((vid, eid), entity);
            }
        }
        Ok(map)
    }
}
