use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};

use nodus_ai::{AiClient, AiProviderConfig, AutocompleteEngine, SecretRedactor};
use nodus_cloud::{sync_integration_live, CloudEndpointOverrides};
use nodus_core::{
    builtin_themes, find_theme, render_snippet, CloudCredentials, CloudIntegration, Host,
    HostGroup, Identity, IpPreference, KeyAlgorithm, KnownHost, PortForwardKind, PortForwardRule,
    ProtocolKind, Snippet, VaultEntity,
};
use nodus_crypto::{KdfParams, MasterKek, RecoveryKey};
use nodus_mosh::{bootstrap_mosh, MoshCmd, MoshSession};
use nodus_sftp::SftpClient;
use nodus_ssh::{
    generate_keypair, AuthPrompter, HostKeyDecision, HostKeyPrompt, KnownHostVerifier,
    ShellCommand, SshConnection, TunnelManager,
};
use nodus_sync::{
    GuestShareEvent, HostShareEvent, LiveShareGuest, LiveShareHost, LoginPayload,
    RegisterPayload, SyncClient, SyncEngine,
};
use nodus_telnet::{TelnetCmd, TelnetSession};
use nodus_terminal::{TerminalEngine, TerminalKey, KeyModifiers as TermMods};
use nodus_vault::{OpaqueAuthHandle, VaultStore};
use tokio::sync::mpsc;
use uuid::Uuid;

uniffi::setup_scaffolding!();

#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum MobileError {
    #[error("{msg}")]
    Message { msg: String },
}

fn m_err<E: std::fmt::Display>(e: E) -> MobileError {
    MobileError::Message { msg: e.to_string() }
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct MobileVaultInfo {
    pub id: String,
    pub name: String,
    pub kind: String,
    pub role: String,
    pub key_epoch: u32,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct MobileHost {
    pub id: String,
    pub vault_id: String,
    pub group_id: Option<String>,
    pub label: String,
    pub address: String,
    pub port: u16,
    pub protocol: String,
    pub username: Option<String>,
    pub identity_id: Option<String>,
    pub tags: Vec<String>,
    pub notes: String,
    pub stale: bool,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct MobileGroup {
    pub id: String,
    pub name: String,
    pub parent_id: Option<String>,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct MobileKeyInfo {
    pub id: String,
    pub label: String,
    pub algorithm: String,
    pub fingerprint_sha256: String,
    pub public_key_openssh: String,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct MobileIdentityInfo {
    pub id: String,
    pub label: String,
    pub username: String,
    pub has_password: bool,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct MobileSnippet {
    pub id: String,
    pub name: String,
    pub description: String,
    pub script: String,
    pub tags: Vec<String>,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct MobileTunnel {
    pub id: String,
    pub label: String,
    pub kind: String,
    pub host_id: String,
    pub bind_address: String,
    pub bind_port: u16,
    pub target_host: String,
    pub target_port: u16,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct MobileTheme {
    pub id: String,
    pub name: String,
    pub is_dark: bool,
    pub background: u32,
    pub foreground: u32,
    pub cursor: u32,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct MobileSftpEntry {
    pub name: String,
    pub full_path: String,
    pub is_dir: bool,
    pub size: u64,
    pub permissions: u32,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct MobileSyncReport {
    pub vaults_synced: u32,
    pub pushed: u32,
    pub pulled: u32,
    pub conflicts: u32,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct MobileCloudReport {
    pub created: u32,
    pub updated: u32,
    pub marked_stale: u32,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct MobileTerminalSnapshot {
    pub seq: u64,
    pub cols: u32,
    pub rows: u32,
    pub cursor_row: u32,
    pub cursor_col: u32,
    pub lines: Vec<String>,
    pub status: String,
    pub cwd: Option<String>,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct MobileShareInfo {
    pub session_id: String,
    pub join_code: String,
    pub ws_url: String,
}

struct MobileTofuVerifier;

#[async_trait::async_trait]
impl KnownHostVerifier for MobileTofuVerifier {
    async fn on_unknown_host(&self, _prompt: HostKeyPrompt) -> HostKeyDecision {
        HostKeyDecision::TrustAndRemember
    }
}

struct MobileNoopPrompter;

#[async_trait::async_trait]
impl AuthPrompter for MobileNoopPrompter {
    async fn prompt_password(&self, _u: &str, _h: &str) -> Option<String> {
        None
    }
}

#[derive(uniffi::Object)]
pub struct NodusMobileCore {
    runtime: Arc<tokio::runtime::Runtime>,
    db_path: PathBuf,
    store: Arc<Mutex<Option<VaultStore>>>,
    sync_client: Arc<Mutex<Option<SyncClient>>>,
}

#[uniffi::export]
impl NodusMobileCore {
    #[uniffi::constructor]
    pub fn new(db_path: String) -> Result<Self, MobileError> {
        let p = PathBuf::from(&db_path);
        if let Some(parent) = p.parent() {
            std::fs::create_dir_all(parent).map_err(m_err)?;
        }
        let runtime = Arc::new(
            tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .worker_threads(2)
                .build()
                .map_err(m_err)?,
        );
        let store = if VaultStore::is_initialized(&p) {
            Some(VaultStore::open_locked(&p).map_err(m_err)?)
        } else {
            None
        };
        Ok(Self {
            runtime,
            db_path: p,
            store: Arc::new(Mutex::new(store)),
            sync_client: Arc::new(Mutex::new(None)),
        })
    }

    pub fn is_initialized(&self) -> bool {
        VaultStore::is_initialized(&self.db_path)
    }

    pub fn is_unlocked(&self) -> bool {
        self.store
            .lock()
            .unwrap()
            .as_ref()
            .is_some_and(VaultStore::is_unlocked)
    }

    pub fn init_personal(&self, password: String) -> Result<String, MobileError> {
        let (store, rec) =
            VaultStore::init_personal(&self.db_path, &password, KdfParams::interactive())
                .map_err(m_err)?;
        *self.store.lock().unwrap() = Some(store);
        Ok(rec.to_formatted_string())
    }

    pub fn init_personal_fast(&self, password: String) -> Result<String, MobileError> {
        let (store, rec) =
            VaultStore::init_personal(&self.db_path, &password, KdfParams::fast_for_tests())
                .map_err(m_err)?;
        *self.store.lock().unwrap() = Some(store);
        Ok(rec.to_formatted_string())
    }

    pub fn unlock(&self, password: String) -> Result<Vec<u8>, MobileError> {
        let mut guard = self.store.lock().unwrap();
        let store = guard
            .get_or_insert_with(|| VaultStore::open_locked(&self.db_path).expect("vault file"));
        let kek = store.unlock(&password).map_err(m_err)?;
        Ok(kek.as_bytes().to_vec())
    }

    pub fn unlock_with_kek(&self, kek_bytes: Vec<u8>) -> Result<(), MobileError> {
        let arr: [u8; 32] = kek_bytes
            .try_into()
            .map_err(|_| MobileError::Message { msg: "KEK must be 32 bytes".into() })?;
        let kek = MasterKek(arr);
        let mut guard = self.store.lock().unwrap();
        let store = guard
            .get_or_insert_with(|| VaultStore::open_locked(&self.db_path).expect("vault file"));
        store.unlock_with_kek(&kek).map_err(m_err)
    }

    pub fn recover_with_key(
        &self,
        recovery_key: String,
        new_password: String,
    ) -> Result<(), MobileError> {
        let rk = RecoveryKey::from_formatted_string(&recovery_key).map_err(m_err)?;
        let mut guard = self.store.lock().unwrap();
        let store = guard
            .as_mut()
            .ok_or_else(|| MobileError::Message { msg: "vault not initialized".into() })?;
        store
            .recover_with_recovery_key(&rk, &new_password, KdfParams::interactive())
            .map_err(m_err)?;
        Ok(())
    }

    pub fn lock(&self) {
        if let Some(s) = self.store.lock().unwrap().as_mut() {
            s.lock();
        }
    }

    pub fn personal_vault_id(&self) -> Result<String, MobileError> {
        let guard = self.store.lock().unwrap();
        let s = guard
            .as_ref()
            .ok_or_else(|| MobileError::Message { msg: "vault locked".into() })?;
        Ok(s.personal_vault_id().map_err(m_err)?.to_string())
    }

    pub fn list_vaults(&self) -> Result<Vec<MobileVaultInfo>, MobileError> {
        let guard = self.store.lock().unwrap();
        let s = guard
            .as_ref()
            .ok_or_else(|| MobileError::Message { msg: "vault locked".into() })?;
        Ok(s.list_vaults()
            .map_err(m_err)?
            .into_iter()
            .map(|v| MobileVaultInfo {
                id: v.id.to_string(),
                name: v.name,
                kind: format!("{:?}", v.kind),
                role: v.role.as_str().to_string(),
                key_epoch: v.key_epoch,
            })
            .collect())
    }

    pub fn list_hosts(&self, vault_id: String) -> Result<Vec<MobileHost>, MobileError> {
        let vid = Uuid::parse_str(&vault_id).map_err(m_err)?;
        let guard = self.store.lock().unwrap();
        let s = guard
            .as_ref()
            .ok_or_else(|| MobileError::Message { msg: "vault locked".into() })?;
        Ok(s.list_hosts(vid)
            .map_err(m_err)?
            .into_iter()
            .map(|h| MobileHost {
                id: h.id.to_string(),
                vault_id: h.vault_id.to_string(),
                group_id: h.group_id.map(|g| g.to_string()),
                label: h.label,
                address: h.address,
                port: h.ssh.port.unwrap_or(match h.protocol {
                    ProtocolKind::Telnet => 23,
                    _ => 22,
                }),
                protocol: format!("{:?}", h.protocol),
                username: h.username_override,
                identity_id: h.identity_id.map(|i| i.to_string()),
                tags: h.tags,
                notes: h.notes,
                stale: h.stale,
            })
            .collect())
    }

    #[allow(clippy::too_many_arguments)]
    pub fn upsert_host(
        &self,
        vault_id: String,
        host_id: Option<String>,
        label: String,
        address: String,
        port: u16,
        protocol: String,
        username: Option<String>,
        tags: Vec<String>,
    ) -> Result<String, MobileError> {
        let vid = Uuid::parse_str(&vault_id).map_err(m_err)?;
        let mut guard = self.store.lock().unwrap();
        let s = guard
            .as_mut()
            .ok_or_else(|| MobileError::Message { msg: "vault locked".into() })?;
        let hlc = s.next_hlc().map_err(m_err)?;
        let mut host = match host_id {
            Some(ref id_s) if !id_s.trim().is_empty() => {
                let hid = Uuid::parse_str(id_s).map_err(m_err)?;
                s.get_host(vid, hid).unwrap_or_else(|_| Host::new_ssh(vid, &label, &address, hlc.clone()))
            }
            _ => Host::new_ssh(vid, &label, &address, hlc.clone()),
        };
        host.label = label;
        host.address = address;
        host.ssh.port = Some(port);
        host.protocol = match protocol.trim().to_ascii_lowercase().as_str() {
            "mosh" => ProtocolKind::Mosh,
            "telnet" => ProtocolKind::Telnet,
            "serial" => ProtocolKind::Serial,
            _ => ProtocolKind::Ssh,
        };
        host.username_override = username.filter(|u| !u.trim().is_empty());
        host.tags = tags;
        host.updated_hlc = hlc;
        let id = host.id.to_string();
        s.put_entity(VaultEntity::Host(host)).map_err(m_err)?;
        Ok(id)
    }

    pub fn delete_host(&self, vault_id: String, host_id: String) -> Result<(), MobileError> {
        let vid = Uuid::parse_str(&vault_id).map_err(m_err)?;
        let hid = Uuid::parse_str(&host_id).map_err(m_err)?;
        let mut guard = self.store.lock().unwrap();
        let s = guard
            .as_mut()
            .ok_or_else(|| MobileError::Message { msg: "vault locked".into() })?;
        s.delete_entity(vid, hid).map_err(m_err)
    }

    pub fn list_groups(&self, vault_id: String) -> Result<Vec<MobileGroup>, MobileError> {
        let vid = Uuid::parse_str(&vault_id).map_err(m_err)?;
        let guard = self.store.lock().unwrap();
        let s = guard
            .as_ref()
            .ok_or_else(|| MobileError::Message { msg: "vault locked".into() })?;
        Ok(s.list_groups(vid)
            .map_err(m_err)?
            .into_iter()
            .map(|g| MobileGroup {
                id: g.id.to_string(),
                name: g.name,
                parent_id: g.parent_id.map(|p| p.to_string()),
            })
            .collect())
    }

    pub fn create_group(&self, vault_id: String, name: String) -> Result<String, MobileError> {
        let vid = Uuid::parse_str(&vault_id).map_err(m_err)?;
        let mut guard = self.store.lock().unwrap();
        let s = guard
            .as_mut()
            .ok_or_else(|| MobileError::Message { msg: "vault locked".into() })?;
        let hlc = s.next_hlc().map_err(m_err)?;
        let g = HostGroup {
            id: Uuid::now_v7(),
            vault_id: vid,
            parent_id: None,
            name,
            description: String::new(),
            tags: Vec::new(),
            default_identity_id: None,
            default_jump_chain: None,
            default_proxy: None,
            default_ssh: Default::default(),
            default_terminal_theme_id: None,
            default_startup_snippet_id: None,
            default_env: BTreeMap::new(),
            updated_hlc: hlc,
            deleted: false,
        };
        let id = g.id.to_string();
        s.put_entity(VaultEntity::HostGroup(g)).map_err(m_err)?;
        Ok(id)
    }

    pub fn list_keys(&self, vault_id: String) -> Result<Vec<MobileKeyInfo>, MobileError> {
        let vid = Uuid::parse_str(&vault_id).map_err(m_err)?;
        let guard = self.store.lock().unwrap();
        let s = guard
            .as_ref()
            .ok_or_else(|| MobileError::Message { msg: "vault locked".into() })?;
        Ok(s.list_keys(vid)
            .map_err(m_err)?
            .iter()
            .map(|k| MobileKeyInfo {
                id: k.id.to_string(),
                label: k.label.clone(),
                algorithm: format!("{:?}", k.algorithm),
                fingerprint_sha256: k.fingerprint_sha256.clone(),
                public_key_openssh: k.public_key_openssh.clone(),
            })
            .collect())
    }

    pub fn generate_ssh_key(
        &self,
        vault_id: String,
        label: String,
        algorithm: String,
    ) -> Result<MobileKeyInfo, MobileError> {
        let vid = Uuid::parse_str(&vault_id).map_err(m_err)?;
        let alg = match algorithm.trim().to_ascii_lowercase().as_str() {
            "ecdsa" | "ecdsap256" => KeyAlgorithm::EcdsaP256,
            "ecdsap384" => KeyAlgorithm::EcdsaP384,
            "rsa" => KeyAlgorithm::Rsa,
            _ => KeyAlgorithm::Ed25519,
        };
        let mut guard = self.store.lock().unwrap();
        let s = guard
            .as_mut()
            .ok_or_else(|| MobileError::Message { msg: "vault locked".into() })?;
        let hlc = s.next_hlc().map_err(m_err)?;
        let rec = generate_keypair(vid, label, alg, None, hlc).map_err(m_err)?;
        let out = MobileKeyInfo {
            id: rec.id.to_string(),
            label: rec.label.clone(),
            algorithm: format!("{:?}", rec.algorithm),
            fingerprint_sha256: rec.fingerprint_sha256.clone(),
            public_key_openssh: rec.public_key_openssh.clone(),
        };
        s.put_entity(VaultEntity::SshKey(rec)).map_err(m_err)?;
        Ok(out)
    }

    pub fn list_identities(&self, vault_id: String) -> Result<Vec<MobileIdentityInfo>, MobileError> {
        let vid = Uuid::parse_str(&vault_id).map_err(m_err)?;
        let guard = self.store.lock().unwrap();
        let s = guard
            .as_ref()
            .ok_or_else(|| MobileError::Message { msg: "vault locked".into() })?;
        Ok(s.list_identities(vid)
            .map_err(m_err)?
            .iter()
            .map(|i| MobileIdentityInfo {
                id: i.id.to_string(),
                label: i.label.clone(),
                username: i.username.clone(),
                has_password: i.password.is_some(),
            })
            .collect())
    }

    pub fn add_identity(
        &self,
        vault_id: String,
        label: String,
        username: String,
        password: Option<String>,
    ) -> Result<String, MobileError> {
        let vid = Uuid::parse_str(&vault_id).map_err(m_err)?;
        let mut guard = self.store.lock().unwrap();
        let s = guard
            .as_mut()
            .ok_or_else(|| MobileError::Message { msg: "vault locked".into() })?;
        let hlc = s.next_hlc().map_err(m_err)?;
        let ident = Identity {
            id: Uuid::now_v7(),
            vault_id: vid,
            label,
            username,
            password: password.filter(|p| !p.is_empty()),
            key_id: None,
            tags: vec![],
            updated_hlc: hlc,
            deleted: false,
        };
        let id = ident.id.to_string();
        s.put_entity(VaultEntity::Identity(ident)).map_err(m_err)?;
        Ok(id)
    }

    pub fn list_snippets(&self, vault_id: String) -> Result<Vec<MobileSnippet>, MobileError> {
        let vid = Uuid::parse_str(&vault_id).map_err(m_err)?;
        let guard = self.store.lock().unwrap();
        let s = guard
            .as_ref()
            .ok_or_else(|| MobileError::Message { msg: "vault locked".into() })?;
        Ok(s.list_snippets(vid)
            .map_err(m_err)?
            .into_iter()
            .map(|sn| MobileSnippet {
                id: sn.id.to_string(),
                name: sn.name,
                description: sn.description,
                script: sn.script,
                tags: sn.tags,
            })
            .collect())
    }

    pub fn add_snippet(
        &self,
        vault_id: String,
        name: String,
        description: String,
        script: String,
    ) -> Result<String, MobileError> {
        let vid = Uuid::parse_str(&vault_id).map_err(m_err)?;
        let mut guard = self.store.lock().unwrap();
        let s = guard
            .as_mut()
            .ok_or_else(|| MobileError::Message { msg: "vault locked".into() })?;
        let hlc = s.next_hlc().map_err(m_err)?;
        let snip = Snippet {
            id: Uuid::now_v7(),
            vault_id: vid,
            package_id: None,
            name,
            description,
            script,
            tags: vec![],
            updated_hlc: hlc,
            deleted: false,
        };
        let id = snip.id.to_string();
        s.put_entity(VaultEntity::Snippet(snip)).map_err(m_err)?;
        Ok(id)
    }

    pub fn render_snippet_text(
        &self,
        script: String,
        vars_json: String,
    ) -> Result<String, MobileError> {
        let map: BTreeMap<String, String> = if vars_json.trim().is_empty() {
            BTreeMap::new()
        } else {
            serde_json::from_str(&vars_json).map_err(m_err)?
        };
        render_snippet(&script, &map).map_err(m_err)
    }

    pub fn list_tunnels(&self, vault_id: String) -> Result<Vec<MobileTunnel>, MobileError> {
        let vid = Uuid::parse_str(&vault_id).map_err(m_err)?;
        let guard = self.store.lock().unwrap();
        let s = guard
            .as_ref()
            .ok_or_else(|| MobileError::Message { msg: "vault locked".into() })?;
        Ok(s.list_tunnels(vid)
            .map_err(m_err)?
            .into_iter()
            .map(|t| MobileTunnel {
                id: t.id.to_string(),
                label: t.label,
                kind: format!("{:?}", t.kind),
                host_id: t.host_id.to_string(),
                bind_address: t.bind_address,
                bind_port: t.bind_port,
                target_host: t.target_host,
                target_port: t.target_port,
            })
            .collect())
    }

    #[allow(clippy::too_many_arguments)]
    pub fn add_tunnel(
        &self,
        vault_id: String,
        label: String,
        kind: String,
        host_id: String,
        bind_port: u16,
        target_host: String,
        target_port: u16,
    ) -> Result<String, MobileError> {
        let vid = Uuid::parse_str(&vault_id).map_err(m_err)?;
        let hid = Uuid::parse_str(&host_id).map_err(m_err)?;
        let mut guard = self.store.lock().unwrap();
        let s = guard
            .as_mut()
            .ok_or_else(|| MobileError::Message { msg: "vault locked".into() })?;
        let hlc = s.next_hlc().map_err(m_err)?;
        let rule = PortForwardRule {
            id: Uuid::now_v7(),
            vault_id: vid,
            label,
            kind: match kind.trim().to_ascii_lowercase().as_str() {
                "remote" => PortForwardKind::Remote,
                "dynamic" | "socks" => PortForwardKind::DynamicSocks,
                _ => PortForwardKind::Local,
            },
            host_id: hid,
            bind_address: "127.0.0.1".into(),
            bind_port,
            target_host,
            target_port,
            auto_start: false,
            tags: vec![],
            updated_hlc: hlc,
            deleted: false,
        };
        let id = rule.id.to_string();
        s.put_entity(VaultEntity::PortForward(rule)).map_err(m_err)?;
        Ok(id)
    }

    pub fn list_themes(&self) -> Vec<MobileTheme> {
        builtin_themes()
            .into_iter()
            .map(|t| MobileTheme {
                id: t.id,
                name: t.name,
                is_dark: t.is_dark,
                background: t.background,
                foreground: t.foreground,
                cursor: t.cursor,
            })
            .collect()
    }

    pub fn sync_login(
        &self,
        server_url: String,
        email: String,
        password: String,
        totp: Option<String>,
        register: bool,
    ) -> Result<String, MobileError> {
        let client = SyncClient::new(&server_url).map_err(m_err)?;
        let (uid, xpub, epub) = {
            let guard = self.store.lock().unwrap();
            let s = guard
                .as_ref()
                .ok_or_else(|| MobileError::Message { msg: "vault locked".into() })?;
            let keys = s.identity_keys().map_err(m_err)?;
            (
                s.user_id().map_err(m_err)?,
                keys.x25519_public.to_bytes(),
                keys.ed25519_verifying.to_bytes(),
            )
        };
        let sess = self
            .runtime
            .block_on(async {
                if register {
                    client
                        .register(RegisterPayload {
                            user_id: Some(uid),
                            email,
                            password,
                            display_name: None,
                            x25519_pub: xpub,
                            ed25519_pub: epub,
                            encrypted_identity_bundle: None,
                        })
                        .await
                } else {
                    let s = client
                        .login(LoginPayload {
                            email,
                            password,
                            totp_code: totp,
                        })
                        .await?;
                    client.update_my_keys(xpub, epub, None).await?;
                    Ok(s)
                }
            })
            .map_err(m_err)?;
        *self.sync_client.lock().unwrap() = Some(client);
        Ok(sess.access_token)
    }

    pub fn sync_now(&self) -> Result<MobileSyncReport, MobileError> {
        let client = self
            .sync_client
            .lock()
            .unwrap()
            .clone()
            .ok_or_else(|| MobileError::Message { msg: "not logged in".into() })?;
        let mut guard = self.store.lock().unwrap();
        let s = guard
            .as_mut()
            .ok_or_else(|| MobileError::Message { msg: "vault locked".into() })?;
        let rep = self
            .runtime
            .block_on(async { SyncEngine::sync_now(&client, s).await })
            .map_err(m_err)?;
        Ok(MobileSyncReport {
            vaults_synced: rep.vaults_synced as u32,
            pushed: rep.pushed as u32,
            pulled: rep.pulled as u32,
            conflicts: rep.conflicts.len() as u32,
        })
    }

    pub fn add_aws_cloud(
        &self,
        vault_id: String,
        name: String,
        access_key_id: String,
        secret_access_key: String,
        regions: Vec<String>,
        include_lightsail: bool,
    ) -> Result<String, MobileError> {
        let vid = Uuid::parse_str(&vault_id).map_err(m_err)?;
        let mut guard = self.store.lock().unwrap();
        let s = guard
            .as_mut()
            .ok_or_else(|| MobileError::Message { msg: "vault locked".into() })?;
        let hlc = s.next_hlc().map_err(m_err)?;
        let ci = CloudIntegration {
            id: Uuid::now_v7(),
            vault_id: vid,
            name,
            target_group_id: None,
            tag_filter: vec![],
            credentials: CloudCredentials::Aws {
                access_key_id,
                secret_access_key,
                session_token: None,
                role_arn: None,
                regions: if regions.is_empty() {
                    vec!["us-east-1".into()]
                } else {
                    regions
                },
                ip_preference: IpPreference::PublicThenPrivate,
                include_lightsail,
            },
            default_identity_id: None,
            last_sync_at: None,
            updated_hlc: hlc,
            deleted: false,
        };
        let id = ci.id.to_string();
        s.put_entity(VaultEntity::CloudIntegration(ci))
            .map_err(m_err)?;
        Ok(id)
    }

    pub fn add_do_cloud(
        &self,
        vault_id: String,
        name: String,
        api_token: String,
    ) -> Result<String, MobileError> {
        let vid = Uuid::parse_str(&vault_id).map_err(m_err)?;
        let mut guard = self.store.lock().unwrap();
        let s = guard
            .as_mut()
            .ok_or_else(|| MobileError::Message { msg: "vault locked".into() })?;
        let hlc = s.next_hlc().map_err(m_err)?;
        let ci = CloudIntegration {
            id: Uuid::now_v7(),
            vault_id: vid,
            name,
            target_group_id: None,
            tag_filter: vec![],
            credentials: CloudCredentials::DigitalOcean { api_token },
            default_identity_id: None,
            last_sync_at: None,
            updated_hlc: hlc,
            deleted: false,
        };
        let id = ci.id.to_string();
        s.put_entity(VaultEntity::CloudIntegration(ci))
            .map_err(m_err)?;
        Ok(id)
    }

    pub fn sync_cloud(
        &self,
        vault_id: String,
        integration_id: String,
    ) -> Result<MobileCloudReport, MobileError> {
        let vid = Uuid::parse_str(&vault_id).map_err(m_err)?;
        let iid = Uuid::parse_str(&integration_id).map_err(m_err)?;
        let mut guard = self.store.lock().unwrap();
        let s = guard
            .as_mut()
            .ok_or_else(|| MobileError::Message { msg: "vault locked".into() })?;
        let mut ci = s
            .list_cloud_integrations(vid)
            .map_err(m_err)?
            .into_iter()
            .find(|c| c.id == iid)
            .ok_or_else(|| MobileError::Message { msg: "integration not found".into() })?;
        let rep = self
            .runtime
            .block_on(async {
                sync_integration_live(s, vid, &mut ci, &CloudEndpointOverrides::default()).await
            })
            .map_err(m_err)?;
        Ok(MobileCloudReport {
            created: rep.created as u32,
            updated: rep.updated as u32,
            marked_stale: rep.marked_stale as u32,
        })
    }

    pub fn suggest_commands(
        &self,
        vault_id: Option<String>,
        host_id: Option<String>,
        prefix: String,
    ) -> Vec<String> {
        let (hist, snips) = {
            let guard = self.store.lock().unwrap();
            if let (Some(s), Some(vs)) = (guard.as_ref(), vault_id.as_deref())
                && s.is_unlocked()
                && let Ok(vid) = Uuid::parse_str(vs)
            {
                let h = host_id
                    .as_deref()
                    .and_then(|hs| Uuid::parse_str(hs).ok())
                    .and_then(|hid| s.list_host_commands(vid, hid, 40).ok())
                    .unwrap_or_default();
                let sn = s.list_snippets(vid).unwrap_or_default();
                (h, sn)
            } else {
                (Vec::new(), Vec::new())
            }
        };
        AutocompleteEngine::suggest(&prefix, &hist, &snips, 8)
            .into_iter()
            .map(|s| s.command)
            .collect()
    }

    pub fn redact_secrets(&self, text: String) -> String {
        SecretRedactor::redact(&text).text
    }

    pub fn ai_ask_command(
        &self,
        endpoint: String,
        api_key: String,
        model: String,
        os_hint: String,
        prompt: String,
    ) -> Result<String, MobileError> {
        let cfg = build_ai_provider(&endpoint, &api_key, &model);
        let comp = self
            .runtime
            .block_on(async { AiClient::command_from_prompt(&cfg, &os_hint, &prompt).await })
            .map_err(m_err)?;
        Ok(comp.content)
    }

    pub fn ai_explain_error(
        &self,
        endpoint: String,
        api_key: String,
        model: String,
        excerpt: String,
    ) -> Result<String, MobileError> {
        let cfg = build_ai_provider(&endpoint, &api_key, &model);
        let comp = self
            .runtime
            .block_on(async { AiClient::explain_error(&cfg, &excerpt).await })
            .map_err(m_err)?;
        Ok(comp.content)
    }
}

type ResolvedChain = (Vec<OpaqueAuthHandle>, Arc<RwLock<Vec<KnownHost>>>);

fn resolve_mobile_chain(
    core: &NodusMobileCore,
    vault_id: &str,
    host_id: &str,
) -> Result<ResolvedChain, MobileError> {
    let vid = Uuid::parse_str(vault_id).map_err(m_err)?;
    let hid = Uuid::parse_str(host_id).map_err(m_err)?;
    let guard = core.store.lock().unwrap();
    let s = guard
        .as_ref()
        .ok_or_else(|| MobileError::Message { msg: "vault locked".into() })?;
    let target = s.resolve_auth_handle(vid, hid).map_err(m_err)?;
    let mut chain = Vec::with_capacity(target.host.jump_chain.len() + 1);
    for hop in &target.host.jump_chain {
        chain.push(s.resolve_auth_handle(vid, hop.host_id).map_err(m_err)?);
    }
    chain.push(target);
    let khs = Arc::new(RwLock::new(s.list_known_hosts(vid).map_err(m_err)?));
    Ok((chain, khs))
}

fn build_ai_provider(endpoint: &str, api_key: &str, model: &str) -> AiProviderConfig {
    if endpoint.contains("11434") {
        AiProviderConfig::Ollama {
            endpoint: endpoint.to_string(),
            model: model.to_string(),
        }
    } else if endpoint.contains("anthropic.com") {
        AiProviderConfig::Anthropic {
            endpoint: endpoint.to_string(),
            api_key: api_key.to_string(),
            model: model.to_string(),
        }
    } else {
        AiProviderConfig::OpenAiCompatible {
            endpoint: endpoint.to_string(),
            api_key: api_key.to_string(),
            model: model.to_string(),
        }
    }
}

enum MobileSink {
    None,
    Ssh(mpsc::UnboundedSender<ShellCommand>),
    Mosh(mpsc::UnboundedSender<MoshCmd>),
    Telnet(mpsc::UnboundedSender<TelnetCmd>),
}

#[derive(uniffi::Object)]
pub struct MobileTerminalSession {
    runtime: Arc<tokio::runtime::Runtime>,
    engine: Arc<Mutex<TerminalEngine>>,
    sink: Arc<Mutex<MobileSink>>,
    status: Arc<Mutex<String>>,
    cwd: Arc<Mutex<Option<String>>>,
    generation: Arc<AtomicU64>,
}

#[uniffi::export]
impl MobileTerminalSession {
    #[uniffi::constructor]
    pub fn new_emulator(cols: u32, rows: u32) -> Self {
        let rt = Arc::new(
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("runtime"),
        );
        Self {
            runtime: rt,
            engine: Arc::new(Mutex::new(TerminalEngine::new(
                cols.max(20) as usize,
                rows.max(6) as usize,
                2000,
            ))),
            sink: Arc::new(Mutex::new(MobileSink::None)),
            status: Arc::new(Mutex::new("Ready (Local Emulator)".into())),
            cwd: Arc::new(Mutex::new(None)),
            generation: Arc::new(AtomicU64::new(1)),
        }
    }

    #[uniffi::constructor]
    pub fn connect_host(
        core: Arc<NodusMobileCore>,
        vault_id: String,
        host_id: String,
        cols: u32,
        rows: u32,
    ) -> Result<Self, MobileError> {
        let (chain, khs) = resolve_mobile_chain(&core, &vault_id, &host_id)?;
        let eff = chain.last().unwrap().host.clone();
        let engine = Arc::new(Mutex::new(TerminalEngine::new(
            cols.max(20) as usize,
            rows.max(6) as usize,
            4000,
        )));
        let sink = Arc::new(Mutex::new(MobileSink::None));
        let status = Arc::new(Mutex::new("Connecting...".into()));
        let cwd = Arc::new(Mutex::new(None));
        let generation = Arc::new(AtomicU64::new(1));

        let engine_p = Arc::clone(&engine);
        let sink_p = Arc::clone(&sink);
        let status_p = Arc::clone(&status);
        let cwd_p = Arc::clone(&cwd);
        let gen_p = Arc::clone(&generation);

        core.runtime.spawn(async move {
            let rx_out = match eff.protocol {
                ProtocolKind::Telnet => {
                    match TelnetSession::connect(&eff.address, &eff.telnet, cols as u16, rows as u16)
                        .await
                    {
                        Ok(sess) => {
                            *sink_p.lock().unwrap() = MobileSink::Telnet(sess.cmd_sender());
                            *status_p.lock().unwrap() = "Connected (Telnet)".into();
                            gen_p.fetch_add(1, Ordering::Release);
                            sess.rx_output
                        }
                        Err(e) => {
                            *status_p.lock().unwrap() = format!("Disconnected: {e}");
                            gen_p.fetch_add(1, Ordering::Release);
                            return;
                        }
                    }
                }
                ProtocolKind::Mosh => {
                    match SshConnection::connect_chain(
                        &chain,
                        khs,
                        Arc::new(MobileTofuVerifier),
                        &MobileNoopPrompter,
                    )
                    .await
                    {
                        Ok(conn) => match bootstrap_mosh(&conn, &eff.mosh).await {
                            Ok(info) => match MoshSession::connect(info, eff.mosh.predict_mode).await
                            {
                                Ok(sess) => {
                                    *sink_p.lock().unwrap() = MobileSink::Mosh(sess.cmd_sender());
                                    *status_p.lock().unwrap() = "Connected (Mosh)".into();
                                    gen_p.fetch_add(1, Ordering::Release);
                                    sess.rx_output
                                }
                                Err(e) => {
                                    *status_p.lock().unwrap() = format!("Disconnected: {e}");
                                    gen_p.fetch_add(1, Ordering::Release);
                                    return;
                                }
                            },
                            Err(e) => {
                                *status_p.lock().unwrap() = format!("Disconnected: {e}");
                                gen_p.fetch_add(1, Ordering::Release);
                                return;
                            }
                        },
                        Err(e) => {
                            *status_p.lock().unwrap() = format!("Disconnected: {e}");
                            gen_p.fetch_add(1, Ordering::Release);
                            return;
                        }
                    }
                }
                _ => {
                    match SshConnection::connect_chain(
                        &chain,
                        khs,
                        Arc::new(MobileTofuVerifier),
                        &MobileNoopPrompter,
                    )
                    .await
                    {
                        Ok(conn) => {
                            match conn
                                .open_shell("xterm-256color", cols, rows, None)
                                .await
                            {
                                Ok(shell) => {
                                    *sink_p.lock().unwrap() = MobileSink::Ssh(shell.input_sender());
                                    *status_p.lock().unwrap() = "Connected (SSH)".into();
                                    gen_p.fetch_add(1, Ordering::Release);
                                    shell.rx_output
                                }
                                Err(e) => {
                                    *status_p.lock().unwrap() = format!("Disconnected: {e}");
                                    gen_p.fetch_add(1, Ordering::Release);
                                    return;
                                }
                            }
                        }
                        Err(e) => {
                            *status_p.lock().unwrap() = format!("Disconnected: {e}");
                            gen_p.fetch_add(1, Ordering::Release);
                            return;
                        }
                    }
                }
            };

            let mut rx = rx_out;
            let mut batch = Vec::with_capacity(8192);
            while let Some(chunk) = rx.recv().await {
                batch.clear();
                batch.extend_from_slice(&chunk);
                while batch.len() < 65_536 {
                    match rx.try_recv() {
                        Ok(more) => batch.extend_from_slice(&more),
                        Err(_) => break,
                    }
                }
                let outcome = engine_p.lock().unwrap().feed_bytes(&batch);
                if let Some(c) = outcome.cwd {
                    *cwd_p.lock().unwrap() = Some(c);
                }
                for reply in outcome.pty_replies {
                    match &*sink_p.lock().unwrap() {
                        MobileSink::Ssh(tx) => {
                            let _ = tx.send(ShellCommand::Input(reply));
                        }
                        MobileSink::Mosh(tx) => {
                            let _ = tx.send(MoshCmd::Keystroke(reply));
                        }
                        MobileSink::Telnet(tx) => {
                            let _ = tx.send(TelnetCmd::Data(reply));
                        }
                        MobileSink::None => {}
                    }
                }
                gen_p.fetch_add(1, Ordering::Release);
            }
            *status_p.lock().unwrap() = "Disconnected".into();
            gen_p.fetch_add(1, Ordering::Release);
        });

        Ok(Self {
            runtime: Arc::clone(&core.runtime),
            engine,
            sink,
            status,
            cwd,
            generation,
        })
    }

    pub fn feed_raw_bytes(&self, bytes: Vec<u8>) {
        if bytes.is_empty() {
            return;
        }
        let outcome = self.engine.lock().unwrap().feed_bytes(&bytes);
        if let Some(c) = outcome.cwd {
            *self.cwd.lock().unwrap() = Some(c);
        }
        self.generation.fetch_add(1, Ordering::Release);
    }

    pub fn send_input(&self, bytes: Vec<u8>) {
        if bytes.is_empty() {
            return;
        }
        match &*self.sink.lock().unwrap() {
            MobileSink::Ssh(tx) => {
                let _ = tx.send(ShellCommand::Input(bytes));
            }
            MobileSink::Mosh(tx) => {
                let _ = tx.send(MoshCmd::Keystroke(bytes));
            }
            MobileSink::Telnet(tx) => {
                let _ = tx.send(TelnetCmd::Data(bytes));
            }
            MobileSink::None => {
                let _ = self.engine.lock().unwrap().feed_bytes(&bytes);
                self.generation.fetch_add(1, Ordering::Release);
            }
        }
    }

    pub fn send_special_key(&self, key_name: String, ctrl: bool, alt: bool, shift: bool) {
        let tkey = match key_name.to_ascii_lowercase().as_str() {
            "esc" | "escape" => TerminalKey::Escape,
            "tab" => TerminalKey::Tab,
            "enter" | "return" => TerminalKey::Enter,
            "backspace" => TerminalKey::Backspace,
            "up" => TerminalKey::Up,
            "down" => TerminalKey::Down,
            "left" => TerminalKey::Left,
            "right" => TerminalKey::Right,
            "home" => TerminalKey::Home,
            "end" => TerminalKey::End,
            s if s.chars().count() == 1 => TerminalKey::Char(s.chars().next().unwrap()),
            _ => return,
        };
        let encoded = self.engine.lock().unwrap().encode_key(
            tkey,
            TermMods {
                ctrl,
                alt,
                shift,
                super_key: false,
            },
        );
        self.send_input(encoded);
    }

    pub fn resize(&self, cols: u32, rows: u32) {
        let c = cols.max(20) as usize;
        let r = rows.max(6) as usize;
        self.engine.lock().unwrap().resize(c, r);
        self.generation.fetch_add(1, Ordering::Release);
        match &*self.sink.lock().unwrap() {
            MobileSink::Ssh(tx) => {
                let _ = tx.send(ShellCommand::Resize {
                    cols: c as u32,
                    rows: r as u32,
                });
            }
            MobileSink::Mosh(tx) => {
                let _ = tx.send(MoshCmd::Resize {
                    cols: c as u32,
                    rows: r as u32,
                });
            }
            MobileSink::Telnet(tx) => {
                let _ = tx.send(TelnetCmd::Resize {
                    cols: c as u16,
                    rows: r as u16,
                });
            }
            MobileSink::None => {}
        }
    }

    pub fn snapshot_if_dirty(&self, last_seq: u64, theme_id: String) -> Option<MobileTerminalSnapshot> {
        let seq = self.generation.load(Ordering::Acquire);
        if seq == last_seq {
            return None;
        }
        Some(self.build_snapshot(seq, &theme_id))
    }

    pub fn snapshot_lines(&self, theme_id: String) -> MobileTerminalSnapshot {
        let seq = self.generation.load(Ordering::Acquire);
        self.build_snapshot(seq, &theme_id)
    }

    fn build_snapshot(&self, seq: u64, theme_id: &str) -> MobileTerminalSnapshot {
        let theme = find_theme(theme_id).unwrap_or_else(|| find_theme("termius-dark").unwrap());
        let snap = self.engine.lock().unwrap().snapshot(&theme);
        let lines = snap
            .lines
            .into_iter()
            .map(|r| {
                r.cells
                    .into_iter()
                    .map(|c| if c.ch == '\0' { ' ' } else { c.ch })
                    .collect::<String>()
            })
            .collect();
        MobileTerminalSnapshot {
            seq,
            cols: snap.cols as u32,
            rows: snap.rows as u32,
            cursor_row: snap.cursor_row as u32,
            cursor_col: snap.cursor_col as u32,
            lines,
            status: self.status.lock().unwrap().clone(),
            cwd: self.cwd.lock().unwrap().clone(),
        }
    }

    pub fn status(&self) -> String {
        self.status.lock().unwrap().clone()
    }

    pub fn disconnect(&self) {
        let _ = &self.runtime;
        *self.sink.lock().unwrap() = MobileSink::None;
        *self.status.lock().unwrap() = "Disconnected".into();
        self.generation.fetch_add(1, Ordering::Release);
    }
}

#[derive(uniffi::Object)]
pub struct MobileSftpSession {
    runtime: Arc<tokio::runtime::Runtime>,
    sftp: Arc<SftpClient>,
}

#[uniffi::export]
impl MobileSftpSession {
    #[uniffi::constructor]
    pub fn connect_host(
        core: Arc<NodusMobileCore>,
        vault_id: String,
        host_id: String,
    ) -> Result<Self, MobileError> {
        let (chain, khs) = resolve_mobile_chain(&core, &vault_id, &host_id)?;
        let sftp = core
            .runtime
            .block_on(async {
                let conn = Arc::new(
                    SshConnection::connect_chain(
                        &chain,
                        khs,
                        Arc::new(MobileTofuVerifier),
                        &MobileNoopPrompter,
                    )
                    .await?,
                );
                SftpClient::connect(conn).await
            })
            .map_err(m_err)?;
        Ok(Self {
            runtime: Arc::clone(&core.runtime),
            sftp,
        })
    }

    pub fn list_dir(&self, path: String) -> Result<Vec<MobileSftpEntry>, MobileError> {
        let entries = self
            .runtime
            .block_on(async { self.sftp.read_dir(&path).await })
            .map_err(m_err)?;
        Ok(entries
            .into_iter()
            .map(|e| MobileSftpEntry {
                name: e.name,
                full_path: e.path,
                is_dir: e.kind == nodus_sftp::EntryKind::Directory,
                size: e.size,
                permissions: e.permissions,
            })
            .collect())
    }

    pub fn read_text(&self, path: String) -> Result<String, MobileError> {
        self.runtime
            .block_on(async { self.sftp.read_file_text(&path).await })
            .map_err(m_err)
    }

    pub fn write_text(&self, path: String, content: String) -> Result<(), MobileError> {
        self.runtime
            .block_on(async { self.sftp.write_file_atomic(&path, content.as_bytes()).await })
            .map_err(m_err)
    }

    pub fn mkdir(&self, path: String) -> Result<(), MobileError> {
        self.runtime
            .block_on(async { self.sftp.mkdir(&path).await })
            .map_err(m_err)
    }

    pub fn remove(&self, path: String) -> Result<(), MobileError> {
        self.runtime
            .block_on(async { self.sftp.remove_recursive(&path).await })
            .map_err(m_err)
    }
}

#[derive(uniffi::Object)]
pub struct MobileTunnelController {
    runtime: Arc<tokio::runtime::Runtime>,
    tm: Arc<TunnelManager>,
}

#[uniffi::export]
impl MobileTunnelController {
    #[uniffi::constructor]
    pub fn new() -> Result<Self, MobileError> {
        let runtime = Arc::new(
            tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .worker_threads(1)
                .build()
                .map_err(m_err)?,
        );
        Ok(Self {
            runtime,
            tm: Arc::new(TunnelManager::new()),
        })
    }

    pub fn start_tunnel(
        &self,
        core: Arc<NodusMobileCore>,
        vault_id: String,
        tunnel_id: String,
    ) -> Result<String, MobileError> {
        let vid = Uuid::parse_str(&vault_id).map_err(m_err)?;
        let tid = Uuid::parse_str(&tunnel_id).map_err(m_err)?;
        let rule = {
            let guard = core.store.lock().unwrap();
            let s = guard
                .as_ref()
                .ok_or_else(|| MobileError::Message { msg: "vault locked".into() })?;
            s.list_tunnels(vid)
                .map_err(m_err)?
                .into_iter()
                .find(|t| t.id == tid)
                .ok_or_else(|| MobileError::Message { msg: "tunnel not found".into() })?
        };
        let (chain, khs) = resolve_mobile_chain(&core, &vault_id, &rule.host_id.to_string())?;
        let bound = core
            .runtime
            .block_on(async {
                let conn = Arc::new(
                    SshConnection::connect_chain(
                        &chain,
                        khs,
                        Arc::new(MobileTofuVerifier),
                        &MobileNoopPrompter,
                    )
                    .await?,
                );
                self.tm.start_tunnel(rule, conn).await
            })
            .map_err(m_err)?;
        Ok(bound.to_string())
    }

    pub fn stop_all(&self) {
        self.runtime.block_on(async {
            for st in self.tm.stats().await {
                let _ = self.tm.stop_tunnel(st.rule_id).await;
            }
        });
    }

    pub fn stats_json(&self) -> Result<String, MobileError> {
        let stats = self.runtime.block_on(async { self.tm.stats().await });
        let arr: Vec<serde_json::Value> = stats
            .into_iter()
            .map(|s| {
                serde_json::json!({
                    "rule_id": s.rule_id.to_string(),
                    "label": s.label,
                    "kind": format!("{:?}", s.kind),
                    "bind_addr": s.bind_addr,
                    "active_conns": s.active_conns,
                    "bytes_tx": s.bytes_tx,
                    "bytes_rx": s.bytes_rx,
                })
            })
            .collect();
        serde_json::to_string(&arr).map_err(m_err)
    }
}

#[derive(uniffi::Object)]
pub struct MobileShareSession {
    runtime: Arc<tokio::runtime::Runtime>,
    host: Mutex<Option<LiveShareHost>>,
    guest: Mutex<Option<LiveShareGuest>>,
    events: Arc<Mutex<Vec<String>>>,
}

#[uniffi::export]
impl MobileShareSession {
    #[uniffi::constructor]
    pub fn start_host(
        server_url: String,
        access_token: String,
        label: String,
        read_write: bool,
    ) -> Result<Self, MobileError> {
        let runtime = Arc::new(
            tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .worker_threads(1)
                .build()
                .map_err(m_err)?,
        );
        let client = SyncClient::new(&server_url).map_err(m_err)?;
        client.set_session(Some(nodus_sync::AuthSession {
            user_id: Uuid::nil(),
            email: String::new(),
            display_name: "Mobile Host".into(),
            access_token,
            refresh_token: String::new(),
            totp_enabled: false,
        }));
        let mode = if read_write { "read_write" } else { "read_only" };
        let (host, mut rx) = runtime
            .block_on(async { LiveShareHost::start(&client, &label, mode).await })
            .map_err(m_err)?;
        let events = Arc::new(Mutex::new(Vec::new()));
        let ev_clone = Arc::clone(&events);
        runtime.spawn(async move {
            while let Some(ev) = rx.recv().await {
                if let Ok(mut g) = ev_clone.lock() {
                    match ev {
                        HostShareEvent::GuestJoined { display_name, role, .. } => {
                            g.push(format!("joined:{display_name}:{role:?}"));
                        }
                        HostShareEvent::GuestInput { bytes, .. } => {
                            g.push(format!("input:{}", String::from_utf8_lossy(&bytes)));
                        }
                        HostShareEvent::Closed => {
                            g.push("closed".into());
                            break;
                        }
                        _ => {}
                    }
                }
            }
        });
        Ok(Self {
            runtime,
            host: Mutex::new(Some(host)),
            guest: Mutex::new(None),
            events,
        })
    }

    #[uniffi::constructor]
    pub fn join_guest(
        ws_url: String,
        session_id: String,
        join_code: String,
        display_name: String,
    ) -> Result<Self, MobileError> {
        let sid = Uuid::parse_str(&session_id).map_err(m_err)?;
        let runtime = Arc::new(
            tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .worker_threads(1)
                .build()
                .map_err(m_err)?,
        );
        let (guest, mut rx) = runtime
            .block_on(async { LiveShareGuest::connect(&ws_url, sid, &join_code, &display_name).await })
            .map_err(m_err)?;
        let events = Arc::new(Mutex::new(Vec::new()));
        let ev_clone = Arc::clone(&events);
        runtime.spawn(async move {
            while let Some(ev) = rx.recv().await {
                if let Ok(mut g) = ev_clone.lock() {
                    match ev {
                        GuestShareEvent::Output(b) => {
                            g.push(format!("output:{}", String::from_utf8_lossy(&b)));
                        }
                        GuestShareEvent::Rejected { reason } => {
                            g.push(format!("rejected:{reason}"));
                        }
                        GuestShareEvent::Closed => {
                            g.push("closed".into());
                            break;
                        }
                        _ => {}
                    }
                }
            }
        });
        Ok(Self {
            runtime,
            host: Mutex::new(None),
            guest: Mutex::new(Some(guest)),
            events,
        })
    }

    pub fn info(&self) -> Option<MobileShareInfo> {
        self.host.lock().unwrap().as_ref().map(|h| MobileShareInfo {
            session_id: h.session.session_id.to_string(),
            join_code: h.session.join_code.clone(),
            ws_url: h.session.ws_url.clone(),
        })
    }

    pub fn send_output(&self, bytes: Vec<u8>) -> Result<(), MobileError> {
        if let Some(h) = self.host.lock().unwrap().as_ref() {
            self.runtime
                .block_on(async { h.send_terminal_output(&bytes).await })
                .map_err(m_err)?;
        }
        Ok(())
    }

    pub fn send_input(&self, bytes: Vec<u8>) -> Result<(), MobileError> {
        if let Some(g) = self.guest.lock().unwrap().as_ref() {
            self.runtime
                .block_on(async { g.send_input(&bytes).await })
                .map_err(m_err)?;
        }
        Ok(())
    }

    pub fn poll_events(&self) -> Vec<String> {
        let mut g = self.events.lock().unwrap();
        std::mem::take(&mut *g)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn mobile_core_vault_crud_keys_snippets_ai_and_terminal_emulator() {
        let dir = tempdir().unwrap();
        let db = dir.path().join("mobile.db").to_string_lossy().into_owned();
        let core = NodusMobileCore::new(db).unwrap();
        assert!(!core.is_initialized());

        let rec_key = core.init_personal_fast("mobile-pw".into()).unwrap();
        assert!(core.is_initialized());
        assert!(core.is_unlocked());
        let vid = core.personal_vault_id().unwrap();

        let hid = core
            .upsert_host(
                vid.clone(),
                None,
                "prod-mobile-ssh".into(),
                "10.0.1.50".into(),
                2222,
                "ssh".into(),
                Some("deploy".into()),
                vec!["prod".into()],
            )
            .unwrap();
        let hosts = core.list_hosts(vid.clone()).unwrap();
        assert_eq!(hosts.len(), 1);
        assert_eq!(hosts[0].id, hid);
        assert_eq!(hosts[0].port, 2222);

        let key = core
            .generate_ssh_key(vid.clone(), "ios-enclave".into(), "ed25519".into())
            .unwrap();
        assert!(key.fingerprint_sha256.starts_with("SHA256:"));

        let _sid = core
            .add_snippet(
                vid.clone(),
                "Check Disk".into(),
                "df".into(),
                "df -h {{mount:/}}".into(),
            )
            .unwrap();
        let rendered = core
            .render_snippet_text("df -h {{mount:/}}".into(), "{\"mount\":\"/var\"}".into())
            .unwrap();
        assert_eq!(rendered, "df -h /var");

        // Biometric KEK lock/unlock roundtrip
        core.lock();
        assert!(!core.is_unlocked());
        let kek = core.unlock("mobile-pw".into()).unwrap();
        assert_eq!(kek.len(), 32);
        core.lock();
        core.unlock_with_kek(kek).unwrap();
        assert!(core.is_unlocked());

        // Recovery key resets password cleanly
        core.lock();
        core.recover_with_key(rec_key, "new-pw".into()).unwrap();
        core.lock();
        core.unlock("new-pw".into()).unwrap();

        // Redaction + Autocomplete + Emulator
        let red = core.redact_secrets("token=ghp_1234567890abcdefghijklmnop".into());
        assert!(!red.contains("ghp_"));
        assert!(!core.suggest_commands(Some(vid), None, "sys".into()).is_empty());

        let term = MobileTerminalSession::new_emulator(80, 24);
        let first = term.snapshot_if_dirty(0, "termius-dark".into()).unwrap();
        assert!(term.snapshot_if_dirty(first.seq, "termius-dark".into()).is_none());
        term.feed_raw_bytes(b"Hello Nodus Mobile\r\n".to_vec());
        let snap = term
            .snapshot_if_dirty(first.seq, "termius-dark".into())
            .expect("dirty snapshot after output");
        assert!(snap.seq > first.seq);
        assert!(snap.lines[0].contains("Hello Nodus Mobile"));
    }
}
