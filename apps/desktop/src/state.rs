use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use anyhow::{Context as _, Result, anyhow};
use chrono::Utc;
use nodus_core::{
    EffectiveHostConfig, Host, HostGroup, Identity, KeyAlgorithm, KnownHost, LogBookmark,
    MAX_SPLIT_PANES, MoshOptions, PortForwardRule, ProtocolKind, SerialOptions, SessionLogMeta,
    Snippet, SnippetPackage, SplitAxis, SplitNode, SshKeyRecord, SshOverrides, TelnetOptions,
    TerminalTheme, VaultEntity, builtin_themes, find_theme,
};
use nodus_crypto::{KdfParams, MasterKek, RecoveryKey};
use nodus_mosh::{MoshCmd, MoshSession, bootstrap_mosh};
use nodus_platform::{
    AppPaths, BiometricAuth, MemorySecretStore, OsSecretStore, SecretStore, clear_biometric_kek,
    load_biometric_kek, store_biometric_kek,
};
use nodus_serial::{SerialCmd, open_serial};
use nodus_sftp::{ConflictPolicy, RemoteEntry, SftpClient, TransferQueue};
use nodus_ssh::{
    AuthPrompter, HostKeyDecision, HostKeyPrompt, KnownHostVerifier, SshConnection, TunnelManager,
    deploy_public_key, generate_keypair,
};
use nodus_sync::{
    AuditEventRecord, HostShareEvent, LiveShareHost, LoginPayload, RegisterPayload, SyncClient,
    SyncEngine, TeamMember, TeamSummary, TotpEnrollInfo,
};
use nodus_ai::{AiProviderConfig, AutocompleteEngine};
use nodus_cloud::{CloudEndpointOverrides, CloudSyncReport, sync_integration_live};
use nodus_core::{CloudCredentials, CloudIntegration, IpPreference, Vault, VaultKind, VaultRole};
use nodus_crypto::{create_vault_key_grant, rotate_vault_key, VaultKey, VaultMemberTarget};
use nodus_telnet::{TelnetCmd, TelnetSession};
use nodus_terminal::{
    LocalPtySession, ProgramStatus, PtyCmd, SessionRecorder, TerminalEngine, TerminalGridSnapshot,
    TerminalKey,
};
use nodus_vault::importers::{
    putty::import_ppk_key,
    ssh_config::{export_ssh_config, import_ssh_config_str},
};
use nodus_vault::{
    OpaqueAuthHandle, VaultStore, export_vault_backup, import_vault_backup,
};
use std::rc::Rc;
use tokio::sync::mpsc;
use uuid::Uuid;

pub type RefreshCallback = Rc<dyn Fn(&mut gpui::Window, &mut gpui::App)>;
pub type VaultSnapshot = (
    Uuid,
    Vec<Host>,
    Vec<HostGroup>,
    Vec<SshKeyRecord>,
    Vec<Identity>,
    Vec<PortForwardRule>,
    Vec<Snippet>,
    Vec<SnippetPackage>,
    Vec<KnownHost>,
    Vec<LogBookmark>,
    Vec<SessionLogMeta>,
);

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VaultSection {
    Hosts,
    Keychain,
    PortForwarding,
    Snippets,
    KnownHosts,
    Logs,
    Cloud,
    TeamAudit,
    Settings,
}

#[derive(Debug, Clone)]
pub enum TabKind {
    Vaults,
    Workspace {
        workspace_id: Uuid,
    },
    Sftp {
        sftp_id: Uuid,
    },
    RemoteEditor {
        editor_id: Uuid,
    },
}

#[derive(Debug, Clone)]
pub struct DesktopTab {
    pub id: Uuid,
    pub title: String,
    pub pinned: bool,
    pub group_accent: Option<u32>,
    pub program_status: ProgramStatus,
    pub kind: TabKind,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConnectionStatus {
    Connecting,
    Connected,
    Disconnected(String),
}

pub enum SessionInputSink {
    Ssh(mpsc::UnboundedSender<nodus_ssh::ShellCommand>),
    Mosh(mpsc::UnboundedSender<MoshCmd>),
    Telnet(mpsc::UnboundedSender<TelnetCmd>),
    Serial(mpsc::UnboundedSender<SerialCmd>),
    Local(mpsc::UnboundedSender<PtyCmd>),
    Disconnected,
}

impl SessionInputSink {
    pub fn send_bytes(&self, bytes: Vec<u8>) {
        match self {
            SessionInputSink::Ssh(tx) => {
                let _ = tx.send(nodus_ssh::ShellCommand::Input(bytes));
            }
            SessionInputSink::Mosh(tx) => {
                let _ = tx.send(MoshCmd::Keystroke(bytes));
            }
            SessionInputSink::Telnet(tx) => {
                let _ = tx.send(TelnetCmd::Data(bytes));
            }
            SessionInputSink::Serial(tx) => {
                let _ = tx.send(SerialCmd::Input(bytes));
            }
            SessionInputSink::Local(tx) => {
                let _ = tx.send(PtyCmd::Input(bytes));
            }
            SessionInputSink::Disconnected => {}
        }
    }

    pub fn resize(&self, cols: u16, rows: u16) {
        match self {
            SessionInputSink::Ssh(tx) => {
                let _ = tx.send(nodus_ssh::ShellCommand::Resize {
                    cols: cols as u32,
                    rows: rows as u32,
                });
            }
            SessionInputSink::Mosh(tx) => {
                let _ = tx.send(MoshCmd::Resize {
                    cols: cols as u32,
                    rows: rows as u32,
                });
            }
            SessionInputSink::Telnet(tx) => {
                let _ = tx.send(TelnetCmd::Resize { cols, rows });
            }
            SessionInputSink::Local(tx) => {
                let _ = tx.send(PtyCmd::Resize { cols, rows });
            }
            SessionInputSink::Serial(_) | SessionInputSink::Disconnected => {}
        }
    }
    pub fn close(&self) {
        match self {
            SessionInputSink::Ssh(tx) => {
                let _ = tx.send(nodus_ssh::ShellCommand::Close);
            }
            SessionInputSink::Mosh(tx) => {
                let _ = tx.send(MoshCmd::Close);
            }
            SessionInputSink::Telnet(tx) => {
                let _ = tx.send(TelnetCmd::Close);
            }
            SessionInputSink::Serial(tx) => {
                let _ = tx.send(SerialCmd::Close);
            }
            SessionInputSink::Local(tx) => {
                let _ = tx.send(PtyCmd::Close);
            }
            SessionInputSink::Disconnected => {}
        }
    }
}

pub struct LiveTerminalPane {
    pub pane_id: Uuid,
    pub host_id: Option<Uuid>,
    pub quick_connect_target: Option<String>,
    pub title: String,
    pub protocol: ProtocolKind,
    pub group_accent: Option<u32>,
    pub theme_override: Option<String>,
    pub engine: Arc<Mutex<TerminalEngine>>,
    pub sink: Arc<Mutex<SessionInputSink>>,
    pub ssh_conn: Arc<Mutex<Option<Arc<SshConnection>>>>,
    pub sftp_client: Arc<Mutex<Option<Arc<SftpClient>>>>,
    pub status: Arc<Mutex<ConnectionStatus>>,
    pub status_badge: Arc<Mutex<ProgramStatus>>,
    pub cwd: Arc<Mutex<Option<String>>>,
    pub recorder: Arc<Mutex<Option<SessionRecorder>>>,
    pub share_mirror_tx: Arc<Mutex<Option<mpsc::UnboundedSender<Vec<u8>>>>>,
    pub render_epoch: Arc<AtomicU64>,
    pub ui_epoch: Arc<AtomicU64>,
    pub last_dirty_at: Arc<Mutex<Instant>>,
}

impl LiveTerminalPane {
    #[inline]
    pub fn render_epoch(&self) -> u64 {
        self.render_epoch.load(Ordering::Acquire)
    }

    #[inline]
    pub fn bump_dirty(&self) {
        self.render_epoch.fetch_add(1, Ordering::Release);
        self.ui_epoch.fetch_add(1, Ordering::Release);
        *self.last_dirty_at.lock().unwrap() = Instant::now();
    }

    pub fn snapshot(&self, theme: &TerminalTheme) -> TerminalGridSnapshot {
        self.engine.lock().unwrap().snapshot(theme)
    }

    pub fn send_input(&self, bytes: Vec<u8>) {
        if let Ok(mut rec) = self.recorder.lock()
            && let Some(r) = rec.as_mut()
        {
            let _ = r.record_input(&bytes);
        }
        self.sink.lock().unwrap().send_bytes(bytes);
        self.bump_dirty();
    }

    pub fn resize(&self, cols: usize, rows: usize) {
        self.engine.lock().unwrap().resize(cols, rows);
        self.sink
            .lock()
            .unwrap()
            .resize(cols.min(u16::MAX as usize) as u16, rows.min(u16::MAX as usize) as u16);
        self.bump_dirty();
    }

    pub fn paste_text(&self, text: &str) {
        let bytes = self.engine.lock().unwrap().wrap_paste(text);
        self.send_input(bytes);
    }
}

#[derive(Clone)]
pub struct WorkspaceTabState {
    pub root: SplitNode,
    pub focused_pane: Uuid,
    pub focus_mode: bool,
    pub snippets_open: bool,
    pub multiexec_enabled: bool,
    pub multiexec_selected: HashSet<Uuid>,
    pub live_share_url: Option<String>,
    pub live_share_session_id: Option<Uuid>,
    pub live_share_spectators_only: bool,
}

#[derive(Clone)]
pub enum SftpPaneTarget {
    Local(PathBuf),
    Remote {
        host_label: String,
        path: String,
        client: Arc<SftpClient>,
    },
}

pub struct SftpEntryRow {
    pub name: String,
    pub full_path: String,
    pub is_dir: bool,
    pub size: u64,
    pub permissions: u32,
    pub modified_epoch: Option<u64>,
}

pub struct SftpTabState {
    pub title: String,
    pub left_target: SftpPaneTarget,
    pub right_target: SftpPaneTarget,
    pub left_entries: Vec<SftpEntryRow>,
    pub right_entries: Vec<SftpEntryRow>,
    pub bookmarks: Vec<String>,
    pub conflict_policy: ConflictPolicy,
    pub status_message: Option<String>,
}

pub struct RemoteEditorTabState {
    pub title: String,
    pub remote_path: String,
    pub language: String,
    pub sftp: Arc<SftpClient>,
    pub initial_content: String,
    pub dirty: bool,
    pub status_message: Option<String>,
}

#[derive(Debug, Clone)]
pub struct SnippetExecutionOutcome {
    pub host_label: String,
    pub exit_code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
    pub error: Option<String>,
}

#[derive(Debug, Clone)]
pub struct DesktopPreferences {
    pub theme_id: String,
    pub font_family: String,
    pub font_size: f32,
    pub auto_lock_secs: u64,
    pub sync_server_url: String,
    pub sync_email: String,
    pub ai_endpoint: String,
    pub ai_model: String,
}

impl Default for DesktopPreferences {
    fn default() -> Self {
        Self {
            theme_id: "termius-dark".to_string(),
            font_family: if cfg!(target_os = "macos") {
                "Menlo".to_string()
            } else if cfg!(target_os = "windows") {
                "Consolas".to_string()
            } else {
                "DejaVu Sans Mono".to_string()
            },
            font_size: 13.5,
            auto_lock_secs: 900,
            sync_server_url: String::new(),
            sync_email: String::new(),
            ai_endpoint: String::new(),
            ai_model: "gpt-4o-mini".to_string(),
        }
    }
}

struct AcceptTofuDesktopVerifier;

#[async_trait::async_trait]
impl KnownHostVerifier for AcceptTofuDesktopVerifier {
    async fn on_unknown_host(&self, _prompt: HostKeyPrompt) -> HostKeyDecision {
        HostKeyDecision::TrustAndRemember
    }
}

struct DesktopNoopPrompter;

#[async_trait::async_trait]
impl AuthPrompter for DesktopNoopPrompter {
    async fn prompt_password(&self, _user: &str, _host: &str) -> Option<String> {
        None
    }
}

type AutocompleteCache = (Uuid, Option<Uuid>, Vec<String>, Vec<Snippet>);

/// Core shared state for `nodus-desktop`.
pub struct DesktopState {
    pub runtime: Arc<tokio::runtime::Runtime>,
    pub paths: AppPaths,
    pub secret_store: Box<dyn SecretStore>,
    pub store: Arc<Mutex<Option<VaultStore>>>,
    pub active_vault_id: Option<Uuid>,
    pub vault_section: VaultSection,
    pub tabs: Vec<DesktopTab>,
    pub active_tab_id: Uuid,
    pub workspaces: HashMap<Uuid, WorkspaceTabState>,
    pub panes: HashMap<Uuid, Arc<LiveTerminalPane>>,
    pub sftp_tabs: HashMap<Uuid, Arc<Mutex<SftpTabState>>>,
    pub editor_tabs: HashMap<Uuid, Arc<Mutex<RemoteEditorTabState>>>,
    pub tunnel_manager: Arc<TunnelManager>,
    pub transfer_queue: Arc<TransferQueue>,
    pub themes: Vec<TerminalTheme>,
    pub prefs: DesktopPreferences,
    pub last_activity: Instant,
    pub last_error: Option<String>,
    pub last_notice: Option<String>,
    pub command_palette_open: bool,
    pub first_run_recovery_key: Option<String>,
    pub sync_client: Option<SyncClient>,
    pub sync_teams: Vec<TeamSummary>,
    pub selected_team_id: Option<Uuid>,
    pub sync_members: Vec<TeamMember>,
    pub sync_audit: Vec<AuditEventRecord>,
    pub sync_audit_verified: Option<(bool, usize, String)>,
    pub sync_totp_enroll: Option<TotpEnrollInfo>,
    pub active_live_shares: HashMap<Uuid, Arc<LiveShareHost>>,
    pub ui_epoch: Arc<AtomicU64>,
    autocomplete_cache: Mutex<Option<AutocompleteCache>>,
    cached_tunnel_stats: Mutex<Vec<nodus_ssh::TunnelStatsSnapshot>>,
}

impl DesktopState {
    pub fn new(paths: AppPaths, use_memory_secrets: bool) -> Result<Self> {
        paths.ensure_dirs()?;
        let runtime = Arc::new(
            tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .worker_threads(4)
                .build()?,
        );
        let secret_store: Box<dyn SecretStore> = if use_memory_secrets {
            Box::new(MemorySecretStore::default())
        } else {
            Box::new(OsSecretStore::default_store(Some(paths.config_dir.clone())))
        };

        let store = if VaultStore::is_initialized(&paths.vault_db) {
            Some(VaultStore::open_locked(&paths.vault_db)?)
        } else {
            None
        };

        let vaults_tab_id = Uuid::now_v7();
        let prefs = load_preferences(&paths).unwrap_or_default();
        let mut themes = builtin_themes();
        load_custom_themes(&paths, &mut themes);

        Ok(Self {
            runtime,
            paths,
            secret_store,
            store: Arc::new(Mutex::new(store)),
            active_vault_id: None,
            vault_section: VaultSection::Hosts,
            tabs: vec![DesktopTab {
                id: vaults_tab_id,
                title: "Vaults".to_string(),
                pinned: true,
                group_accent: None,
                program_status: ProgramStatus::Idle,
                kind: TabKind::Vaults,
            }],
            active_tab_id: vaults_tab_id,
            workspaces: HashMap::new(),
            panes: HashMap::new(),
            sftp_tabs: HashMap::new(),
            editor_tabs: HashMap::new(),
            tunnel_manager: Arc::new(TunnelManager::new()),
            transfer_queue: Arc::new(TransferQueue::new()),
            themes,
            prefs,
            last_activity: Instant::now(),
            last_error: None,
            last_notice: None,
            command_palette_open: false,
            first_run_recovery_key: None,
            sync_client: None,
            sync_teams: Vec::new(),
            selected_team_id: None,
            sync_members: Vec::new(),
            sync_audit: Vec::new(),
            sync_audit_verified: None,
            sync_totp_enroll: None,
            active_live_shares: HashMap::new(),
            ui_epoch: Arc::new(AtomicU64::new(1)),
            autocomplete_cache: Mutex::new(None),
            cached_tunnel_stats: Mutex::new(Vec::new()),
        })
    }

    #[inline]
    pub fn ui_epoch(&self) -> u64 {
        self.ui_epoch.load(Ordering::Acquire)
    }

    #[inline]
    pub fn bump_ui_epoch(&self) {
        self.ui_epoch.fetch_add(1, Ordering::Release);
    }

    pub fn invalidate_autocomplete_cache(&self) {
        *self.autocomplete_cache.lock().unwrap() = None;
    }

    pub fn zoom_font(&mut self, delta: f32) {
        self.prefs.font_size = (self.prefs.font_size + delta).clamp(10.0, 28.0);
        let _ = save_preferences(&self.paths, &self.prefs);
        self.bump_ui_epoch();
    }

    pub fn reset_font(&mut self) {
        self.prefs.font_size = 13.5;
        let _ = save_preferences(&self.paths, &self.prefs);
        self.bump_ui_epoch();
    }

    pub fn is_initialized(&self) -> bool {
        self.store.lock().unwrap().is_some()
            || VaultStore::is_initialized(&self.paths.vault_db)
    }

    pub fn is_unlocked(&self) -> bool {
        self.store
            .lock()
            .unwrap()
            .as_ref()
            .is_some_and(VaultStore::is_unlocked)
    }

    pub fn current_theme(&self) -> TerminalTheme {
        self.themes
            .iter()
            .find(|t| t.id == self.prefs.theme_id)
            .cloned()
            .or_else(|| find_theme(&self.prefs.theme_id))
            .unwrap_or_else(|| builtin_themes().into_iter().next().unwrap())
    }

    pub fn set_theme(&mut self, theme_id: &str) {
        self.prefs.theme_id = theme_id.to_string();
        let _ = save_preferences(&self.paths, &self.prefs);
        self.bump_ui_epoch();
    }

    pub fn import_custom_theme_json(&mut self, json: &str) -> Result<TerminalTheme> {
        let t = TerminalTheme::from_json(json)?;
        if let Some(existing) = self.themes.iter_mut().find(|x| x.id == t.id) {
            *existing = t.clone();
        } else {
            self.themes.push(t.clone());
        }
        let custom_dir = self.paths.config_dir.join("themes");
        std::fs::create_dir_all(&custom_dir)?;
        std::fs::write(custom_dir.join(format!("{}.json", t.id)), t.to_json()?)?;
        self.set_theme(&t.id);
        Ok(t)
    }

    pub fn create_vault(&mut self, password: &str, enable_biometric: bool) -> Result<RecoveryKey> {
        let (mut store, rk) =
            VaultStore::init_personal(&self.paths.vault_db, password, KdfParams::interactive())?;
        let vid = store.personal_vault_id()?;
        if enable_biometric && let Ok(kek) = store.unlock(password) {
            let _ = store_biometric_kek(self.secret_store.as_ref(), &vid.to_string(), kek.as_bytes());
        }
        *self.store.lock().unwrap() = Some(store);
        self.active_vault_id = Some(vid);
        self.first_run_recovery_key = Some(rk.to_formatted_string());
        self.touch_activity();
        self.bump_ui_epoch();
        Ok(rk)
    }

    pub fn unlock_with_password(&mut self, password: &str, enable_biometric: bool) -> Result<()> {
        let mut guard = self.store.lock().unwrap();
        if guard.is_none() {
            *guard = Some(VaultStore::open_locked(&self.paths.vault_db)?);
        }
        let store = guard.as_mut().unwrap();
        let kek = store.unlock(password)?;
        let vid = store.personal_vault_id()?;
        if enable_biometric {
            let _ = store_biometric_kek(self.secret_store.as_ref(), &vid.to_string(), kek.as_bytes());
        }
        drop(guard);
        self.active_vault_id = Some(vid);
        self.touch_activity();
        self.last_error = None;
        self.bump_ui_epoch();
        Ok(())
    }

    pub fn has_biometric_enrollment(&self) -> bool {
        if !BiometricAuth::is_available() {
            return false;
        }
        let guard = self.store.lock().unwrap();
        let Some(store) = guard.as_ref() else {
            return false;
        };
        let Ok(vid) = store.peek_personal_vault_id() else {
            return false;
        };
        load_biometric_kek(self.secret_store.as_ref(), &vid.to_string())
            .ok()
            .flatten()
            .is_some()
    }

    pub fn unlock_with_biometrics(&mut self) -> Result<()> {
        BiometricAuth::authenticate("Unlock Nodus Encrypted Vault")?;
        let mut guard = self.store.lock().unwrap();
        if guard.is_none() {
            *guard = Some(VaultStore::open_locked(&self.paths.vault_db)?);
        }
        let store = guard.as_mut().unwrap();
        let vid = store.peek_personal_vault_id()?;
        let kek = load_biometric_kek(self.secret_store.as_ref(), &vid.to_string())?
            .ok_or_else(|| anyhow!("biometric unlock not enrolled yet"))?;
        store.unlock_with_kek(&MasterKek(*kek))?;
        drop(guard);
        self.active_vault_id = Some(vid);
        self.touch_activity();
        self.last_error = None;
        self.bump_ui_epoch();
        Ok(())
    }

    pub fn recover_vault(&mut self, recovery_str: &str, new_password: &str) -> Result<()> {
        let rk = RecoveryKey::from_formatted_string(recovery_str)?;
        let mut guard = self.store.lock().unwrap();
        if guard.is_none() {
            *guard = Some(VaultStore::open_locked(&self.paths.vault_db)?);
        }
        let store = guard.as_mut().unwrap();
        store.recover_with_recovery_key(&rk, new_password, KdfParams::interactive())?;
        let vid = store.personal_vault_id()?;
        let _ = clear_biometric_kek(self.secret_store.as_ref(), &vid.to_string());
        drop(guard);
        self.active_vault_id = Some(vid);
        self.touch_activity();
        self.last_error = None;
        self.bump_ui_epoch();
        Ok(())
    }

    pub fn lock(&mut self) {
        if let Some(store) = self.store.lock().unwrap().as_mut() {
            store.lock();
        }
        self.first_run_recovery_key = None;
        self.invalidate_autocomplete_cache();
        self.bump_ui_epoch();
    }

    pub fn touch_activity(&mut self) {
        self.last_activity = Instant::now();
    }

    pub fn check_auto_lock(&mut self) -> bool {
        if self.prefs.auto_lock_secs == 0 || !self.is_unlocked() {
            return false;
        }
        if self.last_activity.elapsed() >= Duration::from_secs(self.prefs.auto_lock_secs) {
            self.lock();
            return true;
        }
        false
    }

    pub fn vaults_tab_id(&self) -> Uuid {
        self.tabs[0].id
    }

    pub fn select_tab(&mut self, tab_id: Uuid) {
        if self.tabs.iter().any(|t| t.id == tab_id) {
            self.active_tab_id = tab_id;
            self.bump_ui_epoch();
        }
    }

    pub fn select_tab_index(&mut self, idx: usize) {
        if let Some(tab) = self.tabs.get(idx) {
            self.active_tab_id = tab.id;
            self.bump_ui_epoch();
        }
    }

    pub fn close_tab(&mut self, tab_id: Uuid) {
        if let Some(idx) = self.tabs.iter().position(|t| t.id == tab_id) {
            if self.tabs[idx].pinned {
                return;
            }
            let removed = self.tabs.remove(idx);
            match removed.kind {
                TabKind::Workspace { workspace_id } => {
                    self.stop_workspace_live_share(workspace_id);
                    if let Some(ws) = self.workspaces.remove(&workspace_id) {
                        for pid in ws.root.leaf_ids() {
                            if let Some(pane) = self.panes.remove(&pid) {
                                pane.sink.lock().unwrap().close();
                            }
                        }
                    }
                }
                TabKind::Sftp { sftp_id } => {
                    self.sftp_tabs.remove(&sftp_id);
                }
                TabKind::RemoteEditor { editor_id } => {
                    self.editor_tabs.remove(&editor_id);
                }
                TabKind::Vaults => {}
            }
            if self.active_tab_id == tab_id {
                let next_idx = idx.saturating_sub(1);
                self.active_tab_id = self.tabs[next_idx].id;
            }
            self.bump_ui_epoch();
        }
    }

    /// Open a brand new Workspace tab connected to `host_id` (or Local shell if `None`).
    pub fn open_workspace_for_host(&mut self, host_id: Option<Uuid>) -> Result<Uuid> {
        let pane_id = Uuid::now_v7();
        let pane = self.spawn_pane_for_host_with_id(pane_id, host_id)?;
        let title = pane.title.clone();
        let accent = pane.group_accent;
        self.panes.insert(pane_id, pane);

        let ws_id = Uuid::now_v7();
        let ws = WorkspaceTabState {
            root: SplitNode::Leaf {
                pane_id,
                host_id,
                title: title.clone(),
            },
            focused_pane: pane_id,
            focus_mode: false,
            snippets_open: false,
            multiexec_enabled: false,
            multiexec_selected: HashSet::from([pane_id]),
            live_share_url: None,
            live_share_session_id: None,
            live_share_spectators_only: true,
        };
        self.workspaces.insert(ws_id, ws);

        let tab_id = Uuid::now_v7();
        self.tabs.push(DesktopTab {
            id: tab_id,
            title,
            pinned: false,
            group_accent: accent,
            program_status: ProgramStatus::Idle,
            kind: TabKind::Workspace {
                workspace_id: ws_id,
            },
        });
        self.active_tab_id = tab_id;
        self.touch_activity();
        self.bump_ui_epoch();
        Ok(tab_id)
    }

    /// Parse `[ssh|mosh|telnet] [user@]host[:port] [-p port]` into `(user, host, port, proto)`.
    pub fn parse_quick_connect(raw: &str) -> Option<(Option<String>, String, u16, ProtocolKind)> {
        let tokens: Vec<&str> = raw.split_whitespace().collect();
        if tokens.is_empty() {
            return None;
        }
        let mut idx = 0;
        let proto = match tokens[0].to_ascii_lowercase().as_str() {
            "ssh" => {
                idx += 1;
                ProtocolKind::Ssh
            }
            "mosh" => {
                idx += 1;
                ProtocolKind::Mosh
            }
            "telnet" => {
                idx += 1;
                ProtocolKind::Telnet
            }
            _ => ProtocolKind::Ssh,
        };
        if idx >= tokens.len() {
            return None;
        }
        let target_tok = tokens[idx];
        idx += 1;
        let has_explicit_marker = idx > 1 || target_tok.contains('@') || target_tok.contains(':');
        if !has_explicit_marker && target_tok != "localhost" && !target_tok.contains('.') {
            return None;
        }

        let (user, host_port) = if let Some((u, rest)) = target_tok.split_once('@') {
            if u.is_empty() || rest.is_empty() {
                return None;
            }
            (Some(u.to_string()), rest)
        } else {
            (None, target_tok)
        };

        let mut port_override: Option<u16> = None;
        let host = if host_port.starts_with('[') {
            if let Some((h, rest)) = host_port.strip_prefix('[').and_then(|s| s.split_once(']')) {
                if let Some(p_str) = rest.strip_prefix(':') {
                    port_override = p_str.parse::<u16>().ok();
                }
                h.to_string()
            } else {
                return None;
            }
        } else if let Some((h, p_str)) = host_port.rsplit_once(':')
            && let Ok(p) = p_str.parse::<u16>()
        {
            port_override = Some(p);
            h.to_string()
        } else {
            host_port.to_string()
        };

        if host.is_empty() {
            return None;
        }

        while idx + 1 < tokens.len() {
            if tokens[idx] == "-p"
                && let Ok(p) = tokens[idx + 1].parse::<u16>()
            {
                port_override = Some(p);
            }
            idx += 1;
        }

        let default_port = if proto == ProtocolKind::Telnet { 23 } else { 22 };
        Some((user, host, port_override.unwrap_or(default_port), proto))
    }

    pub fn open_quick_connect(&mut self, raw: &str, save_to_vault: bool) -> Result<Uuid> {
        let (user, address, port, protocol) = Self::parse_quick_connect(raw)
            .ok_or_else(|| anyhow!("Use format [ssh|mosh|telnet] [user@]host[:port]"))?;
        let vid = self
            .active_vault_id
            .ok_or_else(|| anyhow!("unlock vault first"))?;

        let label = match &user {
            Some(u) => format!("{u}@{address}"),
            None => address.clone(),
        };

        if save_to_vault {
            let hid = {
                let mut guard = self.store.lock().unwrap();
                let store = guard.as_mut().ok_or_else(|| anyhow!("vault is locked"))?;
                let hlc = store.next_hlc()?;
                let mut host = Host {
                    id: Uuid::now_v7(),
                    vault_id: vid,
                    group_id: None,
                    label: label.clone(),
                    address: address.clone(),
                    protocol,
                    username_override: user.clone(),
                    identity_id: None,
                    jump_chain: None,
                    proxy: None,
                    ssh: SshOverrides {
                        port: Some(port),
                        ..Default::default()
                    },
                    mosh: MoshOptions::default(),
                    telnet: TelnetOptions {
                        port,
                        ..Default::default()
                    },
                    serial: SerialOptions::default(),
                    terminal_theme_id: None,
                    startup_snippet_id: None,
                    env: BTreeMap::new(),
                    tags: vec!["quick-connect".into()],
                    notes: String::new(),
                    cloud_origin: None,
                    stale: false,
                    updated_hlc: hlc,
                    deleted: false,
                };
                if protocol != ProtocolKind::Ssh {
                    host.ssh.port = None;
                }
                let hid = host.id;
                store.put_entity(VaultEntity::Host(host))?;
                hid
            };
            return self.open_workspace_for_host(Some(hid));
        }

        // Transient direct connect without saving host entry
        let pane_id = Uuid::now_v7();
        let pane = self.spawn_quick_connect_pane(pane_id, raw, user, address, port, protocol)?;
        let label = pane.title.clone();
        self.panes.insert(pane_id, pane);

        let ws_id = Uuid::now_v7();
        self.workspaces.insert(
            ws_id,
            WorkspaceTabState {
                root: SplitNode::Leaf {
                    pane_id,
                    host_id: None,
                    title: label.clone(),
                },
                focused_pane: pane_id,
                focus_mode: false,
                snippets_open: false,
                multiexec_enabled: false,
                multiexec_selected: HashSet::from([pane_id]),
                live_share_url: None,
                live_share_session_id: None,
                live_share_spectators_only: true,
            },
        );
        let tab_id = Uuid::now_v7();
        self.tabs.push(DesktopTab {
            id: tab_id,
            title: label,
            pinned: false,
            group_accent: None,
            program_status: ProgramStatus::Idle,
            kind: TabKind::Workspace {
                workspace_id: ws_id,
            },
        });
        self.active_tab_id = tab_id;
        self.touch_activity();
        self.bump_ui_epoch();
        Ok(tab_id)
    }

    pub fn duplicate_host(&mut self, host_id: Uuid) -> Result<Uuid> {
        let vid = self
            .active_vault_id
            .ok_or_else(|| anyhow!("unlock vault first"))?;
        let mut guard = self.store.lock().unwrap();
        let store = guard.as_mut().ok_or_else(|| anyhow!("vault is locked"))?;
        let mut host = store.get_host(vid, host_id)?;
        let new_id = Uuid::now_v7();
        host.id = new_id;
        host.label = format!("{} (copy)", host.label);
        host.cloud_origin = None;
        host.updated_hlc = store.next_hlc()?;
        store.put_entity(VaultEntity::Host(host))?;
        self.bump_ui_epoch();
        Ok(new_id)
    }

    pub fn reconnect_pane(&mut self, pane_id: Uuid) -> Result<()> {
        let (host_id, qc_target) = {
            let old = self
                .panes
                .get(&pane_id)
                .ok_or_else(|| anyhow!("pane not found"))?;
            old.sink.lock().unwrap().close();
            (old.host_id, old.quick_connect_target.clone())
        };
        let replacement = if host_id.is_none()
            && let Some(raw) = qc_target
        {
            let (user, address, port, protocol) = Self::parse_quick_connect(&raw)
                .ok_or_else(|| anyhow!("invalid quick connect target"))?;
            self.spawn_quick_connect_pane(pane_id, &raw, user, address, port, protocol)?
        } else {
            self.spawn_pane_for_host_with_id(pane_id, host_id)?
        };
        self.panes.insert(pane_id, replacement);
        self.bump_ui_epoch();
        Ok(())
    }

    fn spawn_quick_connect_pane(
        &self,
        pane_id: Uuid,
        raw: &str,
        user: Option<String>,
        address: String,
        port: u16,
        protocol: ProtocolKind,
    ) -> Result<Arc<LiveTerminalPane>> {
        let vid = self
            .active_vault_id
            .ok_or_else(|| anyhow!("unlock vault first"))?;
        let label = match &user {
            Some(u) => format!("{u}@{address}"),
            None => address.clone(),
        };
        let guard = self.store.lock().unwrap();
        let store = guard.as_ref().ok_or_else(|| anyhow!("vault is locked"))?;
        let khs = Arc::new(RwLock::new(store.list_known_hosts(vid)?));
        drop(guard);

        let transient_host = Host {
            id: Uuid::now_v7(),
            vault_id: vid,
            group_id: None,
            label: label.clone(),
            address,
            protocol,
            username_override: user.clone(),
            identity_id: None,
            jump_chain: None,
            proxy: None,
            ssh: SshOverrides {
                port: Some(port),
                ..Default::default()
            },
            mosh: MoshOptions::default(),
            telnet: TelnetOptions {
                port,
                ..Default::default()
            },
            serial: SerialOptions::default(),
            terminal_theme_id: None,
            startup_snippet_id: None,
            env: BTreeMap::new(),
            tags: vec![],
            notes: String::new(),
            cloud_origin: None,
            stale: false,
            updated_hlc: nodus_core::HlcTimestamp::now("quick"),
            deleted: false,
        };
        let eff = EffectiveHostConfig::resolve(&transient_host, &HashMap::new())?;
        let default_user = std::env::var("USER")
            .or_else(|_| std::env::var("USERNAME"))
            .unwrap_or_else(|_| "root".into());
        let handle = OpaqueAuthHandle::unauthenticated(eff.clone(), user.unwrap_or(default_user));

        let pane = Arc::new(LiveTerminalPane {
            pane_id,
            host_id: None,
            quick_connect_target: Some(raw.to_string()),
            title: label,
            protocol,
            group_accent: None,
            theme_override: None,
            engine: Arc::new(Mutex::new(TerminalEngine::new(100, 32, 10_000))),
            sink: Arc::new(Mutex::new(SessionInputSink::Disconnected)),
            ssh_conn: Arc::new(Mutex::new(None)),
            sftp_client: Arc::new(Mutex::new(None)),
            status: Arc::new(Mutex::new(ConnectionStatus::Connecting)),
            status_badge: Arc::new(Mutex::new(ProgramStatus::Idle)),
            cwd: Arc::new(Mutex::new(None)),
            recorder: Arc::new(Mutex::new(None)),
            share_mirror_tx: Arc::new(Mutex::new(None)),
            render_epoch: Arc::new(AtomicU64::new(1)),
            ui_epoch: Arc::clone(&self.ui_epoch),
            last_dirty_at: Arc::new(Mutex::new(Instant::now())),
        });
        self.spawn_remote_protocol_task(
            Arc::clone(&pane),
            transient_host,
            eff,
            vec![handle],
            khs,
            None,
            Arc::clone(&self.store),
        );
        Ok(pane)
    }

    pub fn split_focused_pane(
        &mut self,
        workspace_id: Uuid,
        axis: SplitAxis,
        host_id: Option<Uuid>,
    ) -> Result<Uuid> {
        let existing_count = self
            .workspaces
            .get(&workspace_id)
            .ok_or_else(|| anyhow!("workspace not found"))?
            .root
            .pane_count();
        if existing_count >= MAX_SPLIT_PANES {
            return Err(anyhow!("maximum split pane limit ({MAX_SPLIT_PANES}) reached"));
        }

        let created_id = Uuid::now_v7();
        let pane = self.spawn_pane_for_host_with_id(created_id, host_id)?;
        let new_title = pane.title.clone();
        self.panes.insert(created_id, pane);

        let ws = self.workspaces.get_mut(&workspace_id).unwrap();
        let target = ws.focused_pane;
        ws.root
            .split_pane_with_id(target, created_id, axis, host_id, &new_title)?;
        ws.focused_pane = created_id;
        ws.multiexec_selected.insert(created_id);
        ws.focus_mode = false;
        self.bump_ui_epoch();
        Ok(created_id)
    }

    pub fn close_workspace_pane(&mut self, workspace_id: Uuid, pane_id: Uuid) -> Result<()> {
        let ws = self
            .workspaces
            .get_mut(&workspace_id)
            .ok_or_else(|| anyhow!("workspace not found"))?;
        ws.root.close_pane(pane_id)?;
        if let Some(pane) = self.panes.remove(&pane_id) {
            pane.sink.lock().unwrap().close();
        }
        ws.multiexec_selected.remove(&pane_id);
        if ws.focused_pane == pane_id
            && let Some(first) = ws.root.leaf_ids().first().copied()
        {
            ws.focused_pane = first;
        }
        self.bump_ui_epoch();
        Ok(())
    }

    pub fn open_sftp_for_host(&mut self, host_id: Uuid) -> Result<Uuid> {
        let vid = self
            .active_vault_id
            .ok_or_else(|| anyhow!("no active vault unlocked"))?;
        let guard = self.store.lock().unwrap();
        let store = guard
            .as_ref()
            .ok_or_else(|| anyhow!("vault locked"))?;
        let host = store.get_host(vid, host_id)?;
        let chain = resolve_jump_chain(store, vid, host_id)?;
        let khs = Arc::new(RwLock::new(store.list_known_hosts(vid)?));
        drop(guard);

        let rt = self.runtime.clone();
        let store_ref = Arc::clone(&self.store);
        let ui_epoch = Arc::clone(&self.ui_epoch);
        let sftp_arc = rt.block_on(async move {
            let conn = SshConnection::connect_chain(
                &chain,
                khs,
                Arc::new(AcceptTofuDesktopVerifier),
                &DesktopNoopPrompter,
            )
            .await?;
            persist_newly_trusted_hosts(&store_ref, vid, &conn.newly_trusted_hosts, &ui_epoch);
            SftpClient::connect(Arc::new(conn)).await.map_err(anyhow::Error::from)
        })?;
        let initial_remote = rt.block_on(sftp_arc.read_dir("."))?;

        let local_root = dirs::home_dir().unwrap_or_else(|| PathBuf::from("/"));
        let local_entries = list_local_dir(&local_root).unwrap_or_default();
        let right_entries = remote_entries_to_rows(&initial_remote, ".");

        let sftp_id = Uuid::now_v7();
        let state = SftpTabState {
            title: format!("SFTP · {}", host.label),
            left_target: SftpPaneTarget::Local(local_root),
            right_target: SftpPaneTarget::Remote {
                host_label: host.label.clone(),
                path: ".".to_string(),
                client: sftp_arc,
            },
            left_entries: local_entries,
            right_entries,
            bookmarks: vec![".".into(), "/etc".into(), "/var/log".into(), "/tmp".into()],
            conflict_policy: ConflictPolicy::Overwrite,
            status_message: Some("Connected via SFTP".into()),
        };
        let state_arc = Arc::new(Mutex::new(state));
        self.sftp_tabs.insert(sftp_id, state_arc);

        let tab_id = Uuid::now_v7();
        self.tabs.push(DesktopTab {
            id: tab_id,
            title: format!("SFTP · {}", host.label),
            pinned: false,
            group_accent: None,
            program_status: ProgramStatus::Idle,
            kind: TabKind::Sftp { sftp_id },
        });
        self.active_tab_id = tab_id;
        Ok(tab_id)
    }

    pub fn open_remote_editor(
        &mut self,
        sftp: Arc<SftpClient>,
        remote_path: &str,
        host_label: &str,
    ) -> Result<Uuid> {
        let text = self
            .runtime
            .block_on(sftp.read_file_text(remote_path))
            .context("reading remote text file")?;
        let file_name = remote_path
            .rsplit('/')
            .next()
            .unwrap_or(remote_path)
            .to_string();
        let language = detect_language_from_path(remote_path);

        let editor_id = Uuid::now_v7();
        let editor_state = RemoteEditorTabState {
            title: format!("{file_name} ({host_label})"),
            remote_path: remote_path.to_string(),
            language,
            sftp,
            initial_content: text,
            dirty: false,
            status_message: None,
        };
        self.editor_tabs
            .insert(editor_id, Arc::new(Mutex::new(editor_state)));

        let tab_id = Uuid::now_v7();
        self.tabs.push(DesktopTab {
            id: tab_id,
            title: format!("{file_name} · Edit"),
            pinned: false,
            group_accent: None,
            program_status: ProgramStatus::Idle,
            kind: TabKind::RemoteEditor { editor_id },
        });
        self.active_tab_id = tab_id;
        Ok(tab_id)
    }

    fn spawn_pane_for_host_with_id(
        &self,
        pane_id: Uuid,
        host_id: Option<Uuid>,
    ) -> Result<Arc<LiveTerminalPane>> {
        let engine = Arc::new(Mutex::new(TerminalEngine::new(100, 32, 10_000)));
        let sink = Arc::new(Mutex::new(SessionInputSink::Disconnected));
        let ssh_conn = Arc::new(Mutex::new(None));
        let sftp_client = Arc::new(Mutex::new(None));
        let status = Arc::new(Mutex::new(ConnectionStatus::Connecting));
        let status_badge = Arc::new(Mutex::new(ProgramStatus::Idle));
        let cwd = Arc::new(Mutex::new(None));
        let recorder = Arc::new(Mutex::new(None));
        let render_epoch = Arc::new(AtomicU64::new(1));
        let ui_epoch = Arc::clone(&self.ui_epoch);
        let last_dirty_at = Arc::new(Mutex::new(Instant::now()));

        if let Some(hid) = host_id {
            let vid = self
                .active_vault_id
                .ok_or_else(|| anyhow!("vault is locked"))?;
            let guard = self.store.lock().unwrap();
            let store = guard.as_ref().ok_or_else(|| anyhow!("vault is locked"))?;
            let host = store.get_host(vid, hid)?;
            let eff = store.get_effective_host(vid, hid)?;
            let group_accent = eff
                .terminal_theme_id
                .as_deref()
                .and_then(|id| self.themes.iter().find(|t| t.id == id))
                .and_then(|t| t.accent_border_color);
            let theme_override = eff.terminal_theme_id.clone();

            let chain = if matches!(host.protocol, ProtocolKind::Ssh | ProtocolKind::Mosh) {
                resolve_jump_chain(store, vid, hid)?
            } else {
                vec![]
            };
            let khs = Arc::new(RwLock::new(store.list_known_hosts(vid)?));
            let startup_cmd = eff.startup_snippet_id.and_then(|sid| {
                store
                    .list_snippets(vid)
                    .ok()?
                    .into_iter()
                    .find(|s| s.id == sid)
                    .map(|s| s.script)
            });
            drop(guard);

            if let Ok(rec) = SessionRecorder::create(&self.paths.logs_dir, Some(host.label.clone()), 100, 32) {
                *recorder.lock().unwrap() = Some(rec);
            }

            let pane = Arc::new(LiveTerminalPane {
                pane_id,
                host_id: Some(hid),
                quick_connect_target: None,
                title: host.label.clone(),
                protocol: host.protocol,
                group_accent,
                theme_override,
                engine: Arc::clone(&engine),
                sink: Arc::clone(&sink),
                ssh_conn: Arc::clone(&ssh_conn),
                sftp_client: Arc::clone(&sftp_client),
                status: Arc::clone(&status),
                status_badge: Arc::clone(&status_badge),
                cwd: Arc::clone(&cwd),
                recorder: Arc::clone(&recorder),
                share_mirror_tx: Arc::new(Mutex::new(None)),
                render_epoch: Arc::clone(&render_epoch),
                ui_epoch: Arc::clone(&ui_epoch),
                last_dirty_at: Arc::clone(&last_dirty_at),
            });

            self.spawn_remote_protocol_task(
                Arc::clone(&pane),
                host,
                eff,
                chain,
                khs,
                startup_cmd,
                Arc::clone(&self.store),
            );
            return Ok(pane);
        }

        // Local PTY session
        if let Ok(rec) = SessionRecorder::create(&self.paths.logs_dir, Some("Local".into()), 100, 32) {
            *recorder.lock().unwrap() = Some(rec);
        }
        let pty = {
            let _rt = self.runtime.enter();
            LocalPtySession::spawn(None, None, 100, 32, &BTreeMap::new())?
        };
        *sink.lock().unwrap() = SessionInputSink::Local(pty.cmd_sender());
        *status.lock().unwrap() = ConnectionStatus::Connected;

        let pane = Arc::new(LiveTerminalPane {
            pane_id,
            host_id: None,
            quick_connect_target: None,
            title: "Local Shell".to_string(),
            protocol: ProtocolKind::Local,
            group_accent: None,
            theme_override: None,
            engine,
            sink,
            ssh_conn,
            sftp_client,
            status,
            status_badge,
            cwd,
            recorder,
            share_mirror_tx: Arc::new(Mutex::new(None)),
            render_epoch,
            ui_epoch,
            last_dirty_at,
        });

        let pane_pump = Arc::clone(&pane);
        let store_ref = Arc::clone(&self.store);
        let logs_dir = self.paths.logs_dir.clone();
        self.runtime.spawn(async move {
            pump_output(pane_pump, pty.rx_output, store_ref, logs_dir).await;
        });
        Ok(pane)
    }

    #[allow(clippy::too_many_arguments)]
    fn spawn_remote_protocol_task(
        &self,
        pane: Arc<LiveTerminalPane>,
        host: Host,
        eff: EffectiveHostConfig,
        chain: Vec<OpaqueAuthHandle>,
        khs: Arc<RwLock<Vec<KnownHost>>>,
        startup_cmd: Option<String>,
        store_ref: Arc<Mutex<Option<VaultStore>>>,
    ) {
        let logs_dir = self.paths.logs_dir.clone();
        let ui_epoch = Arc::clone(&self.ui_epoch);
        self.runtime.spawn(async move {
            match host.protocol {
                ProtocolKind::Local => {
                    match LocalPtySession::spawn(None, None, 100, 32, &eff.env) {
                        Ok(pty) => {
                            *pane.sink.lock().unwrap() = SessionInputSink::Local(pty.cmd_sender());
                            *pane.status.lock().unwrap() = ConnectionStatus::Connected;
                            pane.bump_dirty();
                            if let Some(cmd) = startup_cmd {
                                let _ = pty.cmd_sender().send(PtyCmd::Input(format!("{cmd}\r").into_bytes()));
                            }
                            pump_output(pane, pty.rx_output, store_ref, logs_dir).await;
                        }
                        Err(e) => {
                            *pane.status.lock().unwrap() =
                                ConnectionStatus::Disconnected(e.to_string());
                            pane.bump_dirty();
                        }
                    }
                }
                ProtocolKind::Telnet => {
                    match TelnetSession::connect(&host.address, &eff.telnet, 100, 32).await {
                        Ok(sess) => {
                            *pane.sink.lock().unwrap() = SessionInputSink::Telnet(sess.cmd_sender());
                            *pane.status.lock().unwrap() = ConnectionStatus::Connected;
                            pane.bump_dirty();
                            pump_output(pane, sess.rx_output, store_ref, logs_dir).await;
                        }
                        Err(e) => {
                            *pane.status.lock().unwrap() =
                                ConnectionStatus::Disconnected(e.to_string());
                            pane.bump_dirty();
                        }
                    }
                }
                ProtocolKind::Serial => match open_serial(&eff.serial) {
                    Ok(sess) => {
                        *pane.sink.lock().unwrap() = SessionInputSink::Serial(sess.cmd_sender());
                        *pane.status.lock().unwrap() = ConnectionStatus::Connected;
                        pane.bump_dirty();
                        pump_output(pane, sess.rx_output, store_ref, logs_dir).await;
                    }
                    Err(e) => {
                        *pane.status.lock().unwrap() =
                            ConnectionStatus::Disconnected(e.to_string());
                        pane.bump_dirty();
                    }
                },
                ProtocolKind::Mosh => {
                    match SshConnection::connect_chain(
                        &chain,
                        khs,
                        Arc::new(AcceptTofuDesktopVerifier),
                        &DesktopNoopPrompter,
                    )
                    .await
                    {
                        Ok(conn) => {
                            persist_newly_trusted_hosts(&store_ref, host.vault_id, &conn.newly_trusted_hosts, &ui_epoch);
                            let conn = Arc::new(conn);
                            match bootstrap_mosh(&conn, &eff.mosh).await {
                                Ok(info) => match MoshSession::connect(info, eff.mosh.predict_mode).await {
                                    Ok(sess) => {
                                        *pane.sink.lock().unwrap() =
                                            SessionInputSink::Mosh(sess.cmd_sender());
                                        *pane.ssh_conn.lock().unwrap() = Some(conn);
                                        *pane.status.lock().unwrap() = ConnectionStatus::Connected;
                                        pane.bump_dirty();
                                        pump_output(pane, sess.rx_output, store_ref, logs_dir).await;
                                    }
                                    Err(e) => {
                                        *pane.status.lock().unwrap() =
                                            ConnectionStatus::Disconnected(e.to_string());
                                        pane.bump_dirty();
                                    }
                                },
                                Err(e) => {
                                    *pane.status.lock().unwrap() =
                                        ConnectionStatus::Disconnected(e.to_string());
                                    pane.bump_dirty();
                                }
                            }
                        }
                        Err(e) => {
                            *pane.status.lock().unwrap() =
                                ConnectionStatus::Disconnected(e.to_string());
                            pane.bump_dirty();
                        }
                    }
                }
                ProtocolKind::Ssh => {
                    match SshConnection::connect_chain(
                        &chain,
                        khs,
                        Arc::new(AcceptTofuDesktopVerifier),
                        &DesktopNoopPrompter,
                    )
                    .await
                    {
                        Ok(conn) => {
                            persist_newly_trusted_hosts(&store_ref, host.vault_id, &conn.newly_trusted_hosts, &ui_epoch);
                            let conn = Arc::new(conn);
                            match conn.open_shell("xterm-256color", 100, 32, None).await {
                                Ok(shell) => {
                                    let tx = shell.input_sender();
                                    *pane.sink.lock().unwrap() = SessionInputSink::Ssh(tx.clone());
                                    *pane.ssh_conn.lock().unwrap() = Some(Arc::clone(&conn));
                                    *pane.status.lock().unwrap() = ConnectionStatus::Connected;
                                    pane.bump_dirty();
                                    if let Some(cmd) = startup_cmd {
                                        let _ = tx.send(nodus_ssh::ShellCommand::Input(
                                            format!("{cmd}\r").into_bytes(),
                                        ));
                                    }
                                    if let Ok(sftp) = SftpClient::connect(conn).await {
                                        *pane.sftp_client.lock().unwrap() = Some(sftp);
                                    }
                                    pump_output(pane, shell.rx_output, store_ref, logs_dir).await;
                                }
                                Err(e) => {
                                    *pane.status.lock().unwrap() =
                                        ConnectionStatus::Disconnected(e.to_string());
                                    pane.bump_dirty();
                                }
                            }
                        }
                        Err(e) => {
                            *pane.status.lock().unwrap() =
                                ConnectionStatus::Disconnected(e.to_string());
                            pane.bump_dirty();
                        }
                    }
                }
            }
        });
    }

    /// Execute a snippet across one or more hosts concurrently over SSH.
    pub fn run_snippet_multi_host(
        &self,
        vid: Uuid,
        host_ids: &[Uuid],
        rendered_script: &str,
    ) -> Result<Vec<SnippetExecutionOutcome>> {
        let guard = self.store.lock().unwrap();
        let store = guard.as_ref().ok_or_else(|| anyhow!("vault is locked"))?;
        let khs = Arc::new(RwLock::new(store.list_known_hosts(vid)?));
        let mut jobs = Vec::new();
        for &hid in host_ids {
            let host = store.get_host(vid, hid)?;
            let chain = resolve_jump_chain(store, vid, hid)?;
            jobs.push((hid, host.label, chain));
        }
        drop(guard);

        let script = rendered_script.to_string();
        let rt = self.runtime.clone();
        let store_ref = Arc::clone(&self.store);
        let ui_epoch = Arc::clone(&self.ui_epoch);
        Ok(rt.block_on(async move {
            let mut handles = Vec::new();
            for (_hid, label, chain) in jobs {
                let khs_c = Arc::clone(&khs);
                let cmd = script.clone();
                let store_c = Arc::clone(&store_ref);
                let epoch_c = Arc::clone(&ui_epoch);
                handles.push(tokio::spawn(async move {
                    match SshConnection::connect_chain(
                        &chain,
                        khs_c,
                        Arc::new(AcceptTofuDesktopVerifier),
                        &DesktopNoopPrompter,
                    )
                    .await
                    {
                        Ok(conn) => {
                            persist_newly_trusted_hosts(&store_c, vid, &conn.newly_trusted_hosts, &epoch_c);
                            match conn.exec_command(&cmd, &BTreeMap::new()).await {
                            Ok(out) => SnippetExecutionOutcome {
                                host_label: label,
                                exit_code: out.exit_code.map(|c| c as i32),
                                stdout: String::from_utf8_lossy(&out.stdout).to_string(),
                                stderr: String::from_utf8_lossy(&out.stderr).to_string(),
                                error: None,
                            },
                            Err(e) => SnippetExecutionOutcome {
                                host_label: label,
                                exit_code: None,
                                stdout: String::new(),
                                stderr: String::new(),
                                error: Some(e.to_string()),
                            },
                        }
                        }
                        Err(e) => SnippetExecutionOutcome {
                            host_label: label,
                            exit_code: None,
                            stdout: String::new(),
                            stderr: String::new(),
                            error: Some(e.to_string()),
                        },
                    }
                }));
            }
            let mut results = Vec::new();
            for h in handles {
                if let Ok(r) = h.await {
                    results.push(r);
                }
            }
            results
        }))
    }

    pub fn import_ssh_config(&mut self, custom_path: Option<PathBuf>) -> Result<String> {
        let vid = self
            .active_vault_id
            .ok_or_else(|| anyhow!("vault locked"))?;
        let path = custom_path.unwrap_or_else(|| {
            dirs::home_dir()
                .unwrap_or_else(|| PathBuf::from("."))
                .join(".ssh/config")
        });
        let content = std::fs::read_to_string(&path)
            .with_context(|| format!("reading {}", path.display()))?;
        let mut guard = self.store.lock().unwrap();
        let store = guard.as_mut().ok_or_else(|| anyhow!("vault locked"))?;
        let existing_keys = store.list_keys(vid)?;
        let hlc = store.next_hlc()?;
        let res = import_ssh_config_str(&content, path.parent(), vid, &existing_keys, hlc)?;
        let (hc, ic, tc) = (res.hosts.len(), res.identities.len(), res.tunnels.len());
        for i in res.identities {
            store.put_entity(VaultEntity::Identity(i))?;
        }
        for h in res.hosts {
            store.put_entity(VaultEntity::Host(h))?;
        }
        for t in res.tunnels {
            store.put_entity(VaultEntity::PortForward(t))?;
        }
        Ok(format!(
            "Imported {hc} hosts, {ic} identities, {tc} tunnels from {}",
            path.display()
        ))
    }

    pub fn export_ssh_config_text(&self) -> Result<String> {
        let vid = self
            .active_vault_id
            .ok_or_else(|| anyhow!("vault locked"))?;
        let guard = self.store.lock().unwrap();
        let store = guard.as_ref().ok_or_else(|| anyhow!("vault locked"))?;
        let groups: HashMap<Uuid, HostGroup> = store
            .list_groups(vid)?
            .into_iter()
            .map(|g| (g.id, g))
            .collect();
        let effs: Vec<EffectiveHostConfig> = store
            .list_hosts(vid)?
            .iter()
            .map(|h| EffectiveHostConfig::resolve(h, &groups))
            .collect::<std::result::Result<Vec<_>, _>>()?;
        let idents = store.list_identities(vid)?;
        let tunnels = store.list_tunnels(vid)?;
        Ok(export_ssh_config(&effs, &idents, &tunnels))
    }

    pub fn export_backup_to_file(&self, out_path: &PathBuf, backup_password: &str) -> Result<()> {
        let vid = self
            .active_vault_id
            .ok_or_else(|| anyhow!("vault locked"))?;
        let guard = self.store.lock().unwrap();
        let store = guard.as_ref().ok_or_else(|| anyhow!("vault locked"))?;
        let bytes = export_vault_backup(store, vid, backup_password, KdfParams::interactive())?;
        std::fs::write(out_path, bytes)?;
        Ok(())
    }

    pub fn import_backup_from_file(&mut self, in_path: &PathBuf, backup_password: &str) -> Result<usize> {
        let vid = self
            .active_vault_id
            .ok_or_else(|| anyhow!("vault locked"))?;
        let bytes = std::fs::read(in_path)?;
        let mut guard = self.store.lock().unwrap();
        let store = guard.as_mut().ok_or_else(|| anyhow!("vault locked"))?;
        Ok(import_vault_backup(store, vid, backup_password, &bytes)?)
    }

    pub fn generate_and_store_key(&mut self, label: &str, alg: KeyAlgorithm) -> Result<SshKeyRecord> {
        let vid = self
            .active_vault_id
            .ok_or_else(|| anyhow!("vault locked"))?;
        let mut guard = self.store.lock().unwrap();
        let store = guard.as_mut().ok_or_else(|| anyhow!("vault locked"))?;
        let hlc = store.next_hlc()?;
        let rec = generate_keypair(vid, label, alg, None, hlc)?;
        store.put_entity(VaultEntity::SshKey(rec.clone()))?;
        Ok(rec)
    }

    pub fn import_ppk_and_store(
        &mut self,
        label: &str,
        raw_ppk: &str,
        passphrase: Option<String>,
    ) -> Result<SshKeyRecord> {
        let vid = self
            .active_vault_id
            .ok_or_else(|| anyhow!("vault locked"))?;
        let mut guard = self.store.lock().unwrap();
        let store = guard.as_mut().ok_or_else(|| anyhow!("vault locked"))?;
        let hlc = store.next_hlc()?;
        let rec = import_ppk_key(raw_ppk, passphrase, label, vid, hlc)?;
        store.put_entity(VaultEntity::SshKey(rec.clone()))?;
        Ok(rec)
    }

    pub fn deploy_key_to_host(&self, key_id: Uuid, host_id: Uuid) -> Result<()> {
        let vid = self
            .active_vault_id
            .ok_or_else(|| anyhow!("vault locked"))?;
        let guard = self.store.lock().unwrap();
        let store = guard.as_ref().ok_or_else(|| anyhow!("vault locked"))?;
        let key = store
            .list_keys(vid)?
            .into_iter()
            .find(|k| k.id == key_id)
            .ok_or_else(|| anyhow!("key not found"))?;
        let chain = resolve_jump_chain(store, vid, host_id)?;
        let khs = Arc::new(RwLock::new(store.list_known_hosts(vid)?));
        drop(guard);

        let store_ref = Arc::clone(&self.store);
        let ui_epoch = Arc::clone(&self.ui_epoch);
        self.runtime.block_on(async move {
            let conn = SshConnection::connect_chain(
                &chain,
                khs,
                Arc::new(AcceptTofuDesktopVerifier),
                &DesktopNoopPrompter,
            )
            .await?;
            persist_newly_trusted_hosts(&store_ref, vid, &conn.newly_trusted_hosts, &ui_epoch);
            deploy_public_key(&conn, &key.public_key_openssh)
                .await
                .map_err(anyhow::Error::from)
        })
    }

    pub fn start_tunnel_rule(&self, rule: PortForwardRule) -> Result<String> {
        let vid = rule.vault_id;
        let guard = self.store.lock().unwrap();
        let store = guard.as_ref().ok_or_else(|| anyhow!("vault locked"))?;
        let chain = resolve_jump_chain(store, vid, rule.host_id)?;
        let khs = Arc::new(RwLock::new(store.list_known_hosts(vid)?));
        drop(guard);

        let tm = Arc::clone(&self.tunnel_manager);
        let store_ref = Arc::clone(&self.store);
        let ui_epoch = Arc::clone(&self.ui_epoch);
        let addr = self.runtime.block_on(async move {
            let conn = SshConnection::connect_chain(
                &chain,
                khs,
                Arc::new(AcceptTofuDesktopVerifier),
                &DesktopNoopPrompter,
            )
            .await?;
            persist_newly_trusted_hosts(&store_ref, vid, &conn.newly_trusted_hosts, &ui_epoch);
            tm.start_tunnel(rule, Arc::new(conn))
                .await
                .map_err(anyhow::Error::from)
        })?;
        Ok(addr.to_string())
    }

    pub fn stop_tunnel_rule(&self, rule_id: Uuid) -> Result<()> {
        let tm = Arc::clone(&self.tunnel_manager);
        self.runtime.block_on(async move {
            tm.stop_tunnel(rule_id).await.map_err(anyhow::Error::from)
        })
    }

    /// Upload clipboard image bytes via pane's SFTP channel and paste its remote path into the terminal!
    pub fn paste_image_to_pane(&self, pane: &Arc<LiveTerminalPane>, bytes: Vec<u8>, ext: &str) -> Result<String> {
        let sftp_opt = pane.sftp_client.lock().unwrap().clone();
        let sftp = sftp_opt.ok_or_else(|| anyhow!("no SFTP session attached to this SSH pane"))?;
        let fname = format!(
            "/tmp/nodus-paste-{}.{ext}",
            Utc::now().timestamp_millis()
        );
        let path_ret = fname.clone();
        self.runtime.block_on(async move {
            sftp.write_file_atomic(&fname, &bytes)
                .await
                .map_err(anyhow::Error::from)
        })?;
        pane.paste_text(&path_ret);
        Ok(path_ret)
    }

    pub fn add_log_bookmark(
        &self,
        host_id: Uuid,
        title: impl Into<String>,
        excerpt: impl Into<String>,
        line_offset: u64,
    ) -> Result<()> {
        let vid = self
            .active_vault_id
            .ok_or_else(|| anyhow!("vault locked"))?;
        let mut guard = self.store.lock().unwrap();
        let store = guard.as_mut().ok_or_else(|| anyhow!("vault locked"))?;
        let hlc = store.next_hlc()?;
        let bm = LogBookmark {
            id: Uuid::now_v7(),
            vault_id: vid,
            host_id,
            session_log_id: None,
            title: title.into(),
            excerpt: excerpt.into(),
            line_offset,
            created_at: Utc::now(),
            tags: vec![],
            updated_hlc: hlc,
            deleted: false,
        };
        store.put_entity(VaultEntity::LogBookmark(bm))?;
        Ok(())
    }

    pub fn list_vault_counts(&self) -> (usize, usize, usize, usize, usize, usize) {
        let Some(vid) = self.active_vault_id else {
            return (0, 0, 0, 0, 0, 0);
        };
        let guard = self.store.lock().unwrap();
        let Some(store) = guard.as_ref().filter(|s| s.is_unlocked()) else {
            return (0, 0, 0, 0, 0, 0);
        };
        let hosts = store.list_hosts(vid).map(|v| v.len()).unwrap_or(0);
        let keys_idents = store.list_keys(vid).map(|v| v.len()).unwrap_or(0)
            + store.list_identities(vid).map(|v| v.len()).unwrap_or(0);
        let tunnels = store.list_tunnels(vid).map(|v| v.len()).unwrap_or(0);
        let snippets = store.list_snippets(vid).map(|v| v.len()).unwrap_or(0);
        let known_hosts = store.list_known_hosts(vid).map(|v| v.len()).unwrap_or(0);
        let logs = store.list_session_logs().map(|v| v.len()).unwrap_or(0);
        (hosts, keys_idents, tunnels, snippets, known_hosts, logs)
    }

    pub fn list_vault_snapshot(&self) -> Option<VaultSnapshot> {
        let vid = self.active_vault_id?;
        let guard = self.store.lock().unwrap();
        let store = guard.as_ref()?;
        if !store.is_unlocked() {
            return None;
        }
        Some((
            vid,
            store.list_hosts(vid).unwrap_or_default(),
            store.list_groups(vid).unwrap_or_default(),
            store.list_keys(vid).unwrap_or_default(),
            store.list_identities(vid).unwrap_or_default(),
            store.list_tunnels(vid).unwrap_or_default(),
            store.list_snippets(vid).unwrap_or_default(),
            store.list_snippet_packages(vid).unwrap_or_default(),
            store.list_known_hosts(vid).unwrap_or_default(),
            store.list_log_bookmarks(vid).unwrap_or_default(),
            store.list_session_logs().unwrap_or_default(),
        ))
    }

    pub fn tunnel_stats(&self) -> Vec<nodus_ssh::TunnelStatsSnapshot> {
        if let Some(fresh) = self.tunnel_manager.try_stats() {
            let mut cache = self.cached_tunnel_stats.lock().unwrap();
            *cache = fresh.clone();
            return fresh;
        }
        self.cached_tunnel_stats.lock().unwrap().clone()
    }

    pub fn sync_auth(&mut self, server_url: &str, email: &str, password: &str, totp_code: Option<String>, register: bool) -> Result<()> {
        let server_url = server_url.trim().trim_end_matches('/').to_string();
        if server_url.is_empty() || email.trim().is_empty() || password.is_empty() {
            return Err(anyhow!("server URL, email, and password are required"));
        }
        let client = SyncClient::new(&server_url)?;
        let (uid, xpub, epub) = {
            let guard = self.store.lock().unwrap();
            let st = guard.as_ref().ok_or_else(|| anyhow!("unlock vault first"))?;
            let keys = st.identity_keys()?;
            (
                st.user_id()?,
                keys.x25519_public.to_bytes(),
                keys.ed25519_verifying.to_bytes(),
            )
        };

        let sess = self.runtime.block_on(async {
            if register {
                client
                    .register(RegisterPayload {
                        user_id: Some(uid),
                        email: email.trim().to_string(),
                        password: password.to_string(),
                        display_name: None,
                        x25519_pub: xpub,
                        ed25519_pub: epub,
                        encrypted_identity_bundle: None,
                    })
                    .await
            } else {
                let s = client
                    .login(LoginPayload {
                        email: email.trim().to_string(),
                        password: password.to_string(),
                        totp_code,
                    })
                    .await?;
                client.update_my_keys(xpub, epub, None).await?;
                Ok(s)
            }
        })?;

        self.prefs.sync_server_url = server_url.clone();
        self.prefs.sync_email = sess.email.clone();
        let _ = save_preferences(&self.paths, &self.prefs);
        if let Some(st) = self.store.lock().unwrap().as_ref() {
            let _ = st.set_sync_server_url(&server_url);
        }
        self.sync_client = Some(client);
        self.refresh_sync_teams()?;
        self.last_notice = Some(format!("Signed in as {} ({server_url})", sess.email));
        Ok(())
    }

    pub fn sync_now(&mut self) -> Result<String> {
        let client = self
            .sync_client
            .clone()
            .ok_or_else(|| anyhow!("sign in to a Nodus sync server first"))?;
        let mut guard = self.store.lock().unwrap();
        let store = guard.as_mut().ok_or_else(|| anyhow!("unlock vault first"))?;
        let rep = self
            .runtime
            .block_on(async { SyncEngine::sync_now(&client, store).await })?;
        drop(guard);
        let _ = self.refresh_sync_teams();
        let msg = format!(
            "Synced {} vault(s): pushed {}, pulled {}, conflicts {}",
            rep.vaults_synced,
            rep.pushed,
            rep.pulled,
            rep.conflicts.len()
        );
        self.last_notice = Some(msg.clone());
        Ok(msg)
    }

    pub fn sync_enroll_totp(&mut self) -> Result<()> {
        let client = self
            .sync_client
            .clone()
            .ok_or_else(|| anyhow!("sign in first"))?;
        let info = self.runtime.block_on(async { client.enroll_totp().await })?;
        self.sync_totp_enroll = Some(info);
        self.last_notice = Some("TOTP secret generated; enter a 6-digit code to verify".into());
        Ok(())
    }

    pub fn sync_verify_totp(&mut self, code: &str) -> Result<()> {
        let client = self
            .sync_client
            .clone()
            .ok_or_else(|| anyhow!("sign in first"))?;
        let enabled = self
            .runtime
            .block_on(async { client.verify_totp_enroll(code).await })?;
        if enabled {
            self.sync_totp_enroll = None;
            self.last_notice = Some("2FA TOTP enabled for account".into());
        }
        Ok(())
    }

    pub fn refresh_sync_teams(&mut self) -> Result<()> {
        let Some(client) = self.sync_client.clone() else {
            return Ok(());
        };
        let teams = self.runtime.block_on(async { client.list_teams().await })?;
        if self.selected_team_id.is_none() || !teams.iter().any(|t| Some(t.team_id) == self.selected_team_id) {
            self.selected_team_id = teams.first().map(|t| t.team_id);
        }
        self.sync_teams = teams;
        if let Some(tid) = self.selected_team_id {
            self.sync_members = self
                .runtime
                .block_on(async { client.list_team_members(tid).await })
                .unwrap_or_default();
        } else {
            self.sync_members.clear();
        }
        Ok(())
    }

    pub fn select_sync_team(&mut self, team_id: Uuid) -> Result<()> {
        self.selected_team_id = Some(team_id);
        if let Some(client) = self.sync_client.clone() {
            self.sync_members = self
                .runtime
                .block_on(async { client.list_team_members(team_id).await })
                .unwrap_or_default();
            self.sync_audit = self
                .runtime
                .block_on(async { client.list_audit_events(Some(team_id), Some(100)).await })
                .unwrap_or_default();
        }
        Ok(())
    }

    pub fn sync_create_team(&mut self, name: &str) -> Result<()> {
        let client = self
            .sync_client
            .clone()
            .ok_or_else(|| anyhow!("sign in first"))?;
        let t = self
            .runtime
            .block_on(async { client.create_team(name).await })?;
        self.selected_team_id = Some(t.team_id);
        self.refresh_sync_teams()?;
        self.last_notice = Some(format!("Created team '{}'", t.name));
        Ok(())
    }

    pub fn sync_create_team_vault(&mut self, team_id: Uuid, name: &str) -> Result<()> {
        let client = self
            .sync_client
            .clone()
            .ok_or_else(|| anyhow!("sign in first"))?;
        let sess = client
            .current_session()
            .ok_or_else(|| anyhow!("not authenticated"))?;
        let mut guard = self.store.lock().unwrap();
        let store = guard.as_mut().ok_or_else(|| anyhow!("unlock vault first"))?;
        let keys = store.identity_keys()?.clone();
        let vault_id = Uuid::now_v7();
        let vk = VaultKey::random()?;
        let grant = create_vault_key_grant(
            vault_id,
            1,
            &vk,
            sess.user_id,
            &keys.x25519_public.to_bytes(),
            VaultRole::Owner,
            sess.user_id,
            &keys,
        )?;
        self.runtime
            .block_on(async { client.create_team_vault(team_id, vault_id, name, &grant).await })?;
        let now = Utc::now();
        store.upsert_team_vault_from_grant(
            Vault {
                id: vault_id,
                name: name.to_string(),
                kind: VaultKind::Team,
                org_id: Some(team_id),
                key_epoch: 1,
                role: VaultRole::Owner,
                created_at: now,
                updated_at: now,
            },
            &grant,
            &keys.ed25519_verifying.to_bytes(),
        )?;
        drop(guard);
        self.active_vault_id = Some(vault_id);
        self.last_notice = Some(format!("Created E2EE team vault '{name}'"));
        Ok(())
    }

    pub fn sync_invite_member(&mut self, team_id: Uuid, email: &str, role: VaultRole) -> Result<()> {
        let client = self
            .sync_client
            .clone()
            .ok_or_else(|| anyhow!("sign in first"))?;
        let sess = client
            .current_session()
            .ok_or_else(|| anyhow!("not authenticated"))?;
        let member = self
            .runtime
            .block_on(async { client.add_team_member(team_id, email, role, vec![]).await })?;
        let guard = self.store.lock().unwrap();
        let store = guard.as_ref().ok_or_else(|| anyhow!("unlock vault first"))?;
        let keys = store.identity_keys()?.clone();
        let mut grants = Vec::new();
        for v in store.list_vaults()? {
            if v.org_id == Some(team_id)
                && let Ok(vk) = store.vault_key(v.id, v.key_epoch)
                && let Ok(g) = create_vault_key_grant(
                    v.id,
                    v.key_epoch,
                    &vk,
                    member.user_id,
                    &member.x25519_pub,
                    role,
                    sess.user_id,
                    &keys,
                )
            {
                grants.push(g);
            }
        }
        drop(guard);
        if !grants.is_empty() {
            self.runtime
                .block_on(async { client.add_team_member(team_id, email, role, grants).await })?;
        }
        self.refresh_sync_teams()?;
        self.last_notice = Some(format!("Invited {email} as {}", role.as_str()));
        Ok(())
    }

    pub fn sync_revoke_member_and_rotate(&mut self, team_id: Uuid, target_user_id: Uuid) -> Result<()> {
        let client = self
            .sync_client
            .clone()
            .ok_or_else(|| anyhow!("sign in first"))?;
        let sess = client
            .current_session()
            .ok_or_else(|| anyhow!("not authenticated"))?;
        self.runtime
            .block_on(async { client.remove_team_member(team_id, target_user_id).await })?;
        let remaining_members = self
            .runtime
            .block_on(async { client.list_team_members(team_id).await })?;
        let targets: Vec<VaultMemberTarget> = remaining_members
            .iter()
            .map(|m| VaultMemberTarget {
                user_id: m.user_id,
                x25519_pub: m.x25519_pub,
                role: m.role,
            })
            .collect();

        let mut guard = self.store.lock().unwrap();
        let store = guard.as_mut().ok_or_else(|| anyhow!("unlock vault first"))?;
        let keys = store.identity_keys()?.clone();
        let vaults = store.list_vaults()?;
        let mut rotated_count = 0usize;
        for v in vaults {
            if v.org_id == Some(team_id) && v.role.has(nodus_core::VaultPermission::ROTATE_KEYS) {
                let (new_epoch, _nk, grants) =
                    rotate_vault_key(v.id, v.key_epoch, &targets, sess.user_id, &keys)?;
                self.runtime
                    .block_on(async { client.rotate_vault_keys(v.id, new_epoch, grants.clone()).await })?;
                if let Some(my_grant) = grants.into_iter().find(|g| g.recipient_user_id == sess.user_id) {
                    let mut nv = v.clone();
                    nv.key_epoch = new_epoch;
                    nv.updated_at = Utc::now();
                    store.upsert_team_vault_from_grant(nv, &my_grant, &keys.ed25519_verifying.to_bytes())?;
                }
                rotated_count += 1;
            }
        }
        drop(guard);
        self.refresh_sync_teams()?;
        self.last_notice = Some(format!("Revoked member and rotated {rotated_count} team vault key(s)"));
        Ok(())
    }

    pub fn sync_load_audit(&mut self, team_id: Option<Uuid>) -> Result<()> {
        let client = self
            .sync_client
            .clone()
            .ok_or_else(|| anyhow!("sign in first"))?;
        self.sync_audit = self
            .runtime
            .block_on(async { client.list_audit_events(team_id, Some(200)).await })?;
        Ok(())
    }

    pub fn sync_verify_audit(&mut self, team_id: Option<Uuid>) -> Result<()> {
        let client = self
            .sync_client
            .clone()
            .ok_or_else(|| anyhow!("sign in first"))?;
        let res = self
            .runtime
            .block_on(async { client.verify_audit(team_id).await })?;
        self.sync_audit_verified = Some((res.valid, res.count, res.head_hash_hex.clone()));
        self.last_notice = Some(if res.valid {
            format!("Audit chain VERIFIED ({} events, head {})", res.count, &res.head_hash_hex[..12.min(res.head_hash_hex.len())])
        } else {
            "AUDIT CHAIN TAMPER DETECTED!".into()
        });
        Ok(())
    }

    pub fn sync_export_audit_csv(&self, team_id: Option<Uuid>) -> Result<String> {
        let client = self
            .sync_client
            .clone()
            .ok_or_else(|| anyhow!("sign in first"))?;
        Ok(self.runtime.block_on(async { client.export_audit_csv(team_id).await })?)
    }

    pub fn start_workspace_live_share(&mut self, ws_id: Uuid, spectators_only: bool) -> Result<String> {
        let client = self
            .sync_client
            .clone()
            .ok_or_else(|| anyhow!("sign in to a Nodus sync server in Team & Audit before starting Live Share"))?;
        let focused_pane_id = self
            .workspaces
            .get(&ws_id)
            .map(|w| w.focused_pane)
            .ok_or_else(|| anyhow!("workspace not found"))?;
        let pane = self
            .panes
            .get(&focused_pane_id)
            .cloned()
            .ok_or_else(|| anyhow!("pane not found"))?;

        let mode = if spectators_only { "read_only" } else { "read_write" };
        let label = format!("Live Share: {}", pane.title);
        let (host, mut ev_rx) = self
            .runtime
            .block_on(async { LiveShareHost::start(&client, &label, mode).await })?;
        let host_arc = Arc::new(host);
        let share_token = format!(
            "{} | code={}",
            host_arc.session.ws_url, host_arc.session.join_code
        );
        let sid = host_arc.session.session_id;

        // Wire live terminal output -> encrypted E2EE LiveShareHost stream, and Collaborator input -> pane!
        let (out_tx, mut out_rx) = mpsc::unbounded_channel::<Vec<u8>>();
        *pane.share_mirror_tx.lock().unwrap() = Some(out_tx);
        let host_out = Arc::clone(&host_arc);
        self.runtime.spawn(async move {
            while let Some(chunk) = out_rx.recv().await {
                let _ = host_out.send_terminal_output(&chunk).await;
            }
        });
        let pane_in = Arc::clone(&pane);
        self.runtime.spawn(async move {
            while let Some(ev) = ev_rx.recv().await {
                match ev {
                    HostShareEvent::GuestInput { bytes, .. } => {
                        pane_in.send_input(bytes);
                    }
                    HostShareEvent::Closed => break,
                    _ => {}
                }
            }
        });

        self.active_live_shares.insert(ws_id, host_arc);
        if let Some(w) = self.workspaces.get_mut(&ws_id) {
            w.live_share_url = Some(share_token.clone());
            w.live_share_session_id = Some(sid);
            w.live_share_spectators_only = spectators_only;
        }
        Ok(share_token)
    }

    pub fn stop_workspace_live_share(&mut self, ws_id: Uuid) {
        if let Some(host) = self.active_live_shares.remove(&ws_id)
            && let Some(client) = self.sync_client.clone()
        {
            let _ = self.runtime.block_on(async { host.close(&client).await });
        }
        if let Some(w) = self.workspaces.get_mut(&ws_id) {
            if let Some(p) = self.panes.get(&w.focused_pane) {
                *p.share_mirror_tx.lock().unwrap() = None;
            }
            w.live_share_url = None;
            w.live_share_session_id = None;
        }
    }

    pub fn set_workspace_live_share_spectators_only(&mut self, ws_id: Uuid, spectators_only: bool) {
        if let Some(host) = self.active_live_shares.get(&ws_id) {
            host.set_local_allow_input(!spectators_only);
        }
        if let Some(w) = self.workspaces.get_mut(&ws_id) {
            w.live_share_spectators_only = spectators_only;
        }
    }

    pub fn list_cloud_integrations(&self) -> Vec<CloudIntegration> {
        let Some(vid) = self.active_vault_id else {
            return Vec::new();
        };
        self.store
            .lock()
            .unwrap()
            .as_ref()
            .and_then(|s| s.list_cloud_integrations(vid).ok())
            .unwrap_or_default()
    }

    pub fn add_aws_cloud_integration(
        &mut self,
        name: String,
        access_key_id: String,
        secret_access_key: String,
        regions: Vec<String>,
        include_lightsail: bool,
    ) -> Result<()> {
        let vid = self
            .active_vault_id
            .ok_or_else(|| anyhow!("unlock vault first"))?;
        let mut guard = self.store.lock().unwrap();
        let store = guard.as_mut().ok_or_else(|| anyhow!("vault locked"))?;
        let hlc = store.next_hlc()?;
        let ci = CloudIntegration {
            id: Uuid::now_v7(),
            vault_id: vid,
            name: name.clone(),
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
        store.put_entity(VaultEntity::CloudIntegration(ci))?;
        drop(guard);
        self.last_notice = Some(format!("Added AWS cloud integration '{name}'"));
        Ok(())
    }

    pub fn add_do_cloud_integration(&mut self, name: String, api_token: String) -> Result<()> {
        let vid = self
            .active_vault_id
            .ok_or_else(|| anyhow!("unlock vault first"))?;
        let mut guard = self.store.lock().unwrap();
        let store = guard.as_mut().ok_or_else(|| anyhow!("vault locked"))?;
        let hlc = store.next_hlc()?;
        let ci = CloudIntegration {
            id: Uuid::now_v7(),
            vault_id: vid,
            name: name.clone(),
            target_group_id: None,
            tag_filter: vec![],
            credentials: CloudCredentials::DigitalOcean { api_token },
            default_identity_id: None,
            last_sync_at: None,
            updated_hlc: hlc,
            deleted: false,
        };
        store.put_entity(VaultEntity::CloudIntegration(ci))?;
        drop(guard);
        self.last_notice = Some(format!("Added DigitalOcean cloud integration '{name}'"));
        Ok(())
    }

    pub fn sync_cloud_integration(&mut self, integration_id: Uuid) -> Result<CloudSyncReport> {
        let vid = self
            .active_vault_id
            .ok_or_else(|| anyhow!("unlock vault first"))?;
        let mut ci = self
            .list_cloud_integrations()
            .into_iter()
            .find(|c| c.id == integration_id)
            .ok_or_else(|| anyhow!("cloud integration not found"))?;
        let mut guard = self.store.lock().unwrap();
        let store = guard.as_mut().ok_or_else(|| anyhow!("vault locked"))?;
        let rep = self.runtime.block_on(async {
            sync_integration_live(store, vid, &mut ci, &CloudEndpointOverrides::default()).await
        })?;
        drop(guard);
        self.last_notice = Some(format!(
            "Cloud sync '{}': created={}, updated={}, stale={}",
            ci.name, rep.created, rep.updated, rep.marked_stale
        ));
        Ok(rep)
    }

    pub fn record_terminal_command(&self, host_id: Option<Uuid>, line: &str) {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            return;
        }
        let (Some(vid), Some(hid)) = (self.active_vault_id, host_id) else {
            return;
        };
        if let Some(store) = self.store.lock().unwrap().as_ref()
            && store.is_unlocked()
        {
            let _ = store.record_host_command(vid, hid, trimmed);
            self.invalidate_autocomplete_cache();
        }
    }

    pub fn autocomplete_ghost(&self, host_id: Option<Uuid>, prefix: &str) -> Option<String> {
        let vid = self.active_vault_id?;
        if let Some((c_vid, c_hid, hist, snips)) = self.autocomplete_cache.lock().unwrap().as_ref()
            && *c_vid == vid
            && *c_hid == host_id
        {
            return AutocompleteEngine::ghost_suffix(prefix, hist, snips);
        }
        let (history, snippets) = {
            let guard = self.store.lock().unwrap();
            match guard.as_ref() {
                Some(store) if store.is_unlocked() => (
                    host_id
                        .and_then(|h| store.list_host_commands(vid, h, 50).ok())
                        .unwrap_or_default(),
                    store.list_snippets(vid).unwrap_or_default(),
                ),
                _ => return None,
            }
        };
        let ghost = AutocompleteEngine::ghost_suffix(prefix, &history, &snippets);
        *self.autocomplete_cache.lock().unwrap() = Some((vid, host_id, history, snippets));
        ghost
    }

    pub fn resolve_ai_provider(&self) -> Result<AiProviderConfig> {
        let api_key = std::env::var("NODUS_AI_API_KEY")
            .ok()
            .or_else(|| {
                self.secret_store
                    .get_secret("nodus.ai.api_key")
                    .ok()
                    .flatten()
                    .and_then(|z| String::from_utf8(z.to_vec()).ok())
            })
            .unwrap_or_default();
        let ep = self.prefs.ai_endpoint.trim();
        let model = if self.prefs.ai_model.trim().is_empty() {
            "gpt-4o-mini".to_string()
        } else {
            self.prefs.ai_model.trim().to_string()
        };
        if ep.is_empty() {
            if let Some(sc) = &self.sync_client
                && let Some(sess) = sc.current_session()
            {
                return Ok(AiProviderConfig::NodusServerProxy {
                    base_url: sc.base_url().to_string(),
                    access_token: sess.access_token,
                    team_id: self.selected_team_id,
                    model,
                });
            }
            return Err(anyhow!(
                "Configure AI endpoint in Settings or sign in to a Nodus server"
            ));
        }
        if ep.contains("11434") {
            Ok(AiProviderConfig::Ollama {
                endpoint: ep.to_string(),
                model,
            })
        } else if ep.contains("anthropic.com") {
            Ok(AiProviderConfig::Anthropic {
                endpoint: ep.to_string(),
                api_key,
                model,
            })
        } else {
            Ok(AiProviderConfig::OpenAiCompatible {
                endpoint: ep.to_string(),
                api_key,
                model,
            })
        }
    }
}

async fn pump_output(
    pane: Arc<LiveTerminalPane>,
    mut rx_output: mpsc::UnboundedReceiver<Vec<u8>>,
    store_ref: Arc<Mutex<Option<VaultStore>>>,
    _logs_dir: PathBuf,
) {
    let started_at = Utc::now();
    let mut batch = Vec::with_capacity(8192);
    while let Some(chunk) = rx_output.recv().await {
        batch.clear();
        batch.extend_from_slice(&chunk);
        while batch.len() < 65_536 {
            match rx_output.try_recv() {
                Ok(more) => batch.extend_from_slice(&more),
                Err(_) => break,
            }
        }
        if let Ok(mut rec) = pane.recorder.lock()
            && let Some(r) = rec.as_mut()
        {
            let _ = r.record_output(&batch);
        }
        if let Ok(mirror) = pane.share_mirror_tx.lock()
            && let Some(tx) = mirror.as_ref()
        {
            let _ = tx.send(batch.clone());
        }
        let outcome = pane.engine.lock().unwrap().feed_bytes(&batch);
        if let Some(cwd) = outcome.cwd {
            *pane.cwd.lock().unwrap() = Some(cwd);
        }
        if let Some(st) = outcome.program_status {
            *pane.status_badge.lock().unwrap() = st;
        }
        for reply in outcome.pty_replies {
            pane.sink.lock().unwrap().send_bytes(reply);
        }
        pane.bump_dirty();
    }

    *pane.status.lock().unwrap() = ConnectionStatus::Disconnected("Session ended".into());
    pane.bump_dirty();
    if let Ok(mut rec_guard) = pane.recorder.lock()
        && let Some(mut rec) = rec_guard.take()
    {
        let _ = rec.flush();
        if let Ok(guard) = store_ref.lock()
            && let Some(store) = guard.as_ref()
            && store.is_unlocked()
        {
            let _ = store.save_session_log_meta(&SessionLogMeta {
                id: Uuid::now_v7(),
                host_id: pane.host_id,
                host_label: pane.title.clone(),
                started_at,
                ended_at: Some(Utc::now()),
                text_log_path: rec.text_path().to_string_lossy().to_string(),
                cast_log_path: Some(rec.cast_path().to_string_lossy().to_string()),
                byte_count: rec.bytes_written(),
            });
        }
    }
}

fn persist_newly_trusted_hosts(
    store_ref: &Arc<Mutex<Option<VaultStore>>>,
    vid: Uuid,
    newly_trusted: &[KnownHost],
    ui_epoch: &Arc<AtomicU64>,
) {
    if newly_trusted.is_empty() {
        return;
    }
    let Ok(mut guard) = store_ref.lock() else {
        return;
    };
    let Some(store) = guard.as_mut() else {
        return;
    };
    if !store.is_unlocked() {
        return;
    }
    let mut saved = false;
    for kh in newly_trusted {
        if let Ok(hlc) = store.next_hlc() {
            let mut rec = kh.clone();
            rec.vault_id = vid;
            rec.updated_hlc = hlc;
            if store.put_entity(VaultEntity::KnownHost(rec)).is_ok() {
                saved = true;
            }
        }
    }
    if saved {
        ui_epoch.fetch_add(1, Ordering::Release);
    }
}

fn resolve_jump_chain(
    store: &VaultStore,
    vid: Uuid,
    host_id: Uuid,
) -> Result<Vec<OpaqueAuthHandle>> {
    let target = store.resolve_auth_handle(vid, host_id)?;
    let mut chain = Vec::with_capacity(target.host.jump_chain.len() + 1);
    for hop in &target.host.jump_chain {
        chain.push(store.resolve_auth_handle(vid, hop.host_id)?);
    }
    chain.push(target);
    Ok(chain)
}

pub fn list_local_dir(path: &std::path::Path) -> Result<Vec<SftpEntryRow>> {
    let mut out = Vec::new();
    for entry in std::fs::read_dir(path)? {
        let entry = entry?;
        let meta = entry.metadata()?;
        let modified_epoch = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| d.as_secs());
        #[cfg(unix)]
        let perms = {
            use std::os::unix::fs::PermissionsExt;
            meta.permissions().mode() & 0o777
        };
        #[cfg(not(unix))]
        let perms = if meta.is_dir() { 0o755 } else { 0o644 };
        out.push(SftpEntryRow {
            name: entry.file_name().to_string_lossy().to_string(),
            full_path: entry.path().to_string_lossy().to_string(),
            is_dir: meta.is_dir(),
            size: meta.len(),
            permissions: perms,
            modified_epoch,
        });
    }
    out.sort_by(|a, b| b.is_dir.cmp(&a.is_dir).then_with(|| a.name.cmp(&b.name)));
    Ok(out)
}

pub fn remote_entries_to_rows(entries: &[RemoteEntry], base_dir: &str) -> Vec<SftpEntryRow> {
    let mut rows: Vec<SftpEntryRow> = entries
        .iter()
        .filter(|e| e.name != "." && e.name != "..")
        .map(|e| {
            let clean_base = base_dir.trim_end_matches('/');
            let full_path = if clean_base.is_empty() || clean_base == "." {
                e.name.clone()
            } else {
                format!("{clean_base}/{}", e.name)
            };
            SftpEntryRow {
                name: e.name.clone(),
                full_path,
                is_dir: matches!(e.kind, nodus_sftp::EntryKind::Directory),
                size: e.size,
                permissions: e.permissions & 0o777,
                modified_epoch: e.mtime.map(|m| m as u64),
            }
        })
        .collect();
    rows.sort_by(|a, b| b.is_dir.cmp(&a.is_dir).then_with(|| a.name.cmp(&b.name)));
    rows
}

pub fn detect_language_from_path(path: &str) -> String {
    let ext = path.rsplit('.').next().unwrap_or("").to_lowercase();
    match ext.as_str() {
        "rs" => "rust",
        "py" => "python",
        "js" => "javascript",
        "ts" | "tsx" => "typescript",
        "sh" | "bash" | "zsh" => "bash",
        "yaml" | "yml" => "yaml",
        "toml" => "toml",
        "json" => "json",
        "conf" | "ini" | "service" => "ini",
        "md" => "markdown",
        "sql" => "sql",
        "go" => "go",
        _ => "text",
    }
    .to_string()
}

pub fn format_bytes(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} B")
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}

fn load_preferences(paths: &AppPaths) -> Result<DesktopPreferences> {
    let p = paths.config_dir.join("desktop-prefs.json");
    let raw = std::fs::read_to_string(p)?;
    let json: serde_json::Value = serde_json::from_str(&raw)?;
    Ok(DesktopPreferences {
        theme_id: json["theme_id"].as_str().unwrap_or("termius-dark").into(),
        font_family: json["font_family"].as_str().unwrap_or("Menlo").into(),
        font_size: json["font_size"].as_f64().unwrap_or(13.5) as f32,
        auto_lock_secs: json["auto_lock_secs"].as_u64().unwrap_or(900),
        sync_server_url: json["sync_server_url"].as_str().unwrap_or("").into(),
        sync_email: json["sync_email"].as_str().unwrap_or("").into(),
        ai_endpoint: json["ai_endpoint"].as_str().unwrap_or("").into(),
        ai_model: json["ai_model"].as_str().unwrap_or("gpt-4o-mini").into(),
    })
}

pub fn save_preferences(paths: &AppPaths, prefs: &DesktopPreferences) -> Result<()> {
    let p = paths.config_dir.join("desktop-prefs.json");
    let json = serde_json::json!({
        "theme_id": prefs.theme_id,
        "font_family": prefs.font_family,
        "font_size": prefs.font_size,
        "auto_lock_secs": prefs.auto_lock_secs,
        "sync_server_url": prefs.sync_server_url,
        "sync_email": prefs.sync_email,
        "ai_endpoint": prefs.ai_endpoint,
        "ai_model": prefs.ai_model,
    });
    std::fs::write(p, serde_json::to_string_pretty(&json)?)?;
    Ok(())
}

fn load_custom_themes(paths: &AppPaths, themes: &mut Vec<TerminalTheme>) {
    let custom_dir = paths.config_dir.join("themes");
    let Ok(rd) = std::fs::read_dir(custom_dir) else {
        return;
    };
    for entry in rd.flatten() {
        if entry.path().extension().is_some_and(|e| e == "json")
            && let Ok(raw) = std::fs::read_to_string(entry.path())
            && let Ok(t) = TerminalTheme::from_json(&raw)
        {
            if let Some(ex) = themes.iter_mut().find(|x| x.id == t.id) {
                *ex = t;
            } else {
                themes.push(t);
            }
        }
    }
}

/// Convert a GPUI KeyDownEvent to `nodus_terminal::TerminalKey`.
pub fn gpui_key_to_terminal(key: &str, key_char: Option<&str>) -> Option<TerminalKey> {
    match key {
        "enter" | "return" => Some(TerminalKey::Enter),
        "tab" => Some(TerminalKey::Tab),
        "backspace" => Some(TerminalKey::Backspace),
        "escape" => Some(TerminalKey::Escape),
        "up" => Some(TerminalKey::Up),
        "down" => Some(TerminalKey::Down),
        "left" => Some(TerminalKey::Left),
        "right" => Some(TerminalKey::Right),
        "home" => Some(TerminalKey::Home),
        "end" => Some(TerminalKey::End),
        "insert" => Some(TerminalKey::Insert),
        "delete" => Some(TerminalKey::Delete),
        "pageup" => Some(TerminalKey::PageUp),
        "pagedown" => Some(TerminalKey::PageDown),
        "space" => Some(TerminalKey::Char(' ')),
        k if k.starts_with('f') && k.len() <= 3 => k[1..].parse::<u8>().ok().map(TerminalKey::F),
        _ => {
            if let Some(kc) = key_char
                && let Some(ch) = kc.chars().next()
                && !ch.is_control()
            {
                return Some(TerminalKey::Char(ch));
            }
            if key.chars().count() == 1 {
                key.chars().next().map(TerminalKey::Char)
            } else {
                None
            }
        }
    }
}
