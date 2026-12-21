use anyhow::{anyhow, bail, Context, Result};
use clap::{Args, Parser, Subcommand, ValueEnum};
use crossterm::event::{Event as TermEvent, EventStream, KeyCode, KeyModifiers};
use crossterm::terminal::{disable_raw_mode, enable_raw_mode, size as term_size};
use futures::StreamExt;
use nodus_ai::{AiClient, AiProviderConfig, AutocompleteEngine, SecretRedactor};
use nodus_cloud::{sync_integration_live, CloudEndpointOverrides};
use nodus_core::{
    extract_variables, render_snippet, CloudCredentials, CloudIntegration, EffectiveHostConfig,
    HlcTimestamp, Host, HostGroup, IpPreference, KeyAlgorithm, KnownHost, MoshOptions,
    PortForwardKind, PortForwardRule, ProtocolKind, SerialOptions, Snippet, SshOverrides,
    TelnetOptions, Vault, VaultEntity, VaultKind, VaultPermission, VaultRole,
};
use nodus_crypto::{
    create_vault_key_grant, rotate_vault_key, KdfParams, RecoveryKey, VaultKey, VaultMemberTarget,
};
use nodus_mosh::{bootstrap_mosh, MoshSession};
use nodus_serial::{list_serial_ports, open_serial};
use nodus_sftp::{ConflictPolicy, SftpClient, TransferQueue};
use nodus_ssh::{
    deploy_public_key, generate_keypair, AuthPrompter, HostKeyDecision, HostKeyPrompt,
    KnownHostVerifier, SshConnection, TunnelManager,
};
use nodus_sync::{
    AuthSession, GuestShareEvent, HostShareEvent, LiveShareGuest, LiveShareHost, LoginPayload,
    RegisterPayload, ShareParticipantRole, SyncClient, SyncEngine,
};
use nodus_telnet::TelnetSession;
use nodus_terminal::{LocalPtySession, SessionRecorder};
use nodus_vault::{
    export_vault_backup, import_vault_backup,
    importers::{
        putty::import_ppk_key,
        ssh_config::{export_ssh_config, import_ssh_config_str},
    },
    OpaqueAuthHandle, VaultStore,
};
use std::collections::{BTreeMap, HashMap};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use uuid::Uuid;

#[derive(Parser)]
#[command(name = "nodus", version, about = "Nodus — Encrypted SSH, SFTP, Mosh & Infrastructure Manager")]
struct Cli {
    /// Path to encrypted SQLite vault database
    #[arg(long, env = "NODUS_DB", global = true)]
    db: Option<PathBuf>,

    /// Master vault password (for non-interactive automation; prefers NODUS_PASSWORD env)
    #[arg(long, env = "NODUS_PASSWORD", global = true)]
    password: Option<String>,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    Vault {
        #[command(subcommand)]
        cmd: VaultCmd,
    },
    Host {
        #[command(subcommand)]
        cmd: HostCmd,
    },
    Key {
        #[command(subcommand)]
        cmd: KeyCmd,
    },
    Snippet {
        #[command(subcommand)]
        cmd: SnippetCmd,
    },
    Connect {
        /// Saved host label, UUID, `local`, or `user@host[:port]`
        target: String,
        /// Optional log directory for plain + asciicast v2 (.cast) recording
        #[arg(long)]
        record_dir: Option<PathBuf>,
    },
    Sftp {
        target: String,
        #[command(subcommand)]
        cmd: SftpCmd,
    },
    Tunnel {
        #[command(subcommand)]
        cmd: TunnelCmd,
    },
    Serial {
        #[command(subcommand)]
        cmd: SerialCmd,
    },
    Login {
        #[arg(long)]
        server: String,
        #[arg(long)]
        email: String,
        #[arg(long)]
        account_password: String,
        #[arg(long)]
        totp: Option<String>,
        #[arg(long)]
        register: bool,
    },
    Sync,
    Team {
        #[command(subcommand)]
        cmd: TeamCmd,
    },
    Audit {
        #[arg(long)]
        team_id: Option<Uuid>,
        #[command(subcommand)]
        cmd: AuditCmd,
    },
    Share {
        #[command(subcommand)]
        cmd: ShareCmd,
    },
    Cloud {
        #[command(subcommand)]
        cmd: CloudCmd,
    },
    Ai {
        #[arg(long, env = "NODUS_AI_ENDPOINT", default_value = "http://localhost:11434")]
        endpoint: String,
        #[arg(long, env = "NODUS_AI_API_KEY", default_value = "")]
        api_key: String,
        #[arg(long, env = "NODUS_AI_MODEL", default_value = "llama3.2")]
        model: String,
        #[command(subcommand)]
        cmd: AiCmd,
    },
}

#[derive(Subcommand)]
enum VaultCmd {
    Init,
    Status,
    Export {
        #[arg(long)]
        out: PathBuf,
        #[arg(long)]
        backup_password: String,
    },
    Import {
        #[arg(long = "in")]
        input: PathBuf,
        #[arg(long)]
        backup_password: String,
    },
    Recover {
        #[arg(long)]
        recovery_key: String,
        #[arg(long)]
        new_password: String,
    },
}

#[derive(Copy, Clone, ValueEnum)]
enum CliProtocol {
    Ssh,
    Mosh,
    Telnet,
    Serial,
    Local,
}

impl From<CliProtocol> for ProtocolKind {
    fn from(value: CliProtocol) -> Self {
        match value {
            CliProtocol::Ssh => ProtocolKind::Ssh,
            CliProtocol::Mosh => ProtocolKind::Mosh,
            CliProtocol::Telnet => ProtocolKind::Telnet,
            CliProtocol::Serial => ProtocolKind::Serial,
            CliProtocol::Local => ProtocolKind::Local,
        }
    }
}

#[derive(Subcommand)]
enum HostCmd {
    Ls,
    Add(HostAddArgs),
    Show {
        target: String,
    },
    Rm {
        target: String,
    },
    ImportSshConfig {
        #[arg(long)]
        path: Option<PathBuf>,
    },
    ExportSshConfig,
}

#[derive(Args)]
struct HostAddArgs {
    label: String,
    address: String,
    #[arg(long, default_value_t = 22)]
    port: u16,
    #[arg(long)]
    user: Option<String>,
    #[arg(long, value_enum, default_value_t = CliProtocol::Ssh)]
    protocol: CliProtocol,
}

#[derive(Copy, Clone, ValueEnum)]
enum CliKeyAlg {
    Ed25519,
    EcdsaP256,
    EcdsaP384,
    Rsa,
}

#[derive(Subcommand)]
enum KeyCmd {
    Ls,
    Gen {
        label: String,
        #[arg(long, value_enum, default_value_t = CliKeyAlg::Ed25519)]
        alg: CliKeyAlg,
    },
    ImportPpk {
        label: String,
        path: PathBuf,
        #[arg(long)]
        passphrase: Option<String>,
    },
    Deploy {
        key_label: String,
        host_target: String,
    },
}

#[derive(Subcommand)]
enum SnippetCmd {
    Ls,
    Add {
        name: String,
        #[arg(long)]
        script: String,
        #[arg(long, default_value = "")]
        desc: String,
    },
    Render {
        name: String,
        #[arg(long = "var", value_name = "KEY=VAL")]
        vars: Vec<String>,
    },
    Run {
        name: String,
        #[arg(long = "host")]
        hosts: Vec<String>,
        #[arg(long)]
        group: Option<String>,
        #[arg(long = "var", value_name = "KEY=VAL")]
        vars: Vec<String>,
    },
}

#[derive(Subcommand)]
enum SftpCmd {
    Ls {
        #[arg(default_value = ".")]
        path: String,
    },
    Get {
        remote_path: String,
        local_path: PathBuf,
    },
    Put {
        local_path: PathBuf,
        remote_path: String,
    },
    Rm {
        remote_path: String,
    },
    Chmod {
        mode: String,
        remote_path: String,
    },
}

#[derive(Copy, Clone, ValueEnum)]
enum CliTunnelKind {
    Local,
    Remote,
    Dynamic,
}

#[derive(Subcommand)]
enum TunnelCmd {
    Ls,
    Add {
        label: String,
        host: String,
        #[arg(long, value_enum, default_value_t = CliTunnelKind::Local)]
        kind: CliTunnelKind,
        #[arg(long, default_value = "127.0.0.1")]
        bind_addr: String,
        #[arg(long)]
        bind_port: u16,
        #[arg(long, default_value = "127.0.0.1")]
        target_host: String,
        #[arg(long, default_value_t = 0)]
        target_port: u16,
    },
    Up {
        label: String,
    },
}

#[derive(Subcommand)]
enum SerialCmd {
    Ports,
}

#[derive(Subcommand)]
enum TeamCmd {
    Ls,
    Create {
        name: String,
    },
    CreateVault {
        team_id: Uuid,
        name: String,
    },
    Members {
        team_id: Uuid,
    },
    Invite {
        team_id: Uuid,
        email: String,
        #[arg(long, default_value = "operator")]
        role: String,
    },
    Revoke {
        team_id: Uuid,
        user_id: Uuid,
    },
}

#[derive(Subcommand)]
enum AuditCmd {
    Ls {
        #[arg(long, default_value_t = 50)]
        limit: i64,
    },
    Verify,
    Csv,
}

#[derive(Subcommand)]
enum ShareCmd {
    Start {
        label: String,
        #[arg(long, default_value = "read_only")]
        mode: String,
    },
    Join {
        ws_url: String,
        session_id: Uuid,
        join_code: String,
        #[arg(long, default_value = "Guest")]
        name: String,
    },
}

#[derive(Subcommand)]
enum CloudCmd {
    Ls,
    AddAws {
        name: String,
        #[arg(long, env = "AWS_ACCESS_KEY_ID")]
        access_key: String,
        #[arg(long, env = "AWS_SECRET_ACCESS_KEY")]
        secret_key: String,
        #[arg(long, default_value = "us-east-1")]
        regions: String,
        #[arg(long)]
        lightsail: bool,
    },
    AddDo {
        name: String,
        #[arg(long, env = "DIGITALOCEAN_TOKEN")]
        token: String,
    },
    Sync {
        #[arg(long)]
        integration_id: Option<Uuid>,
    },
}

#[derive(Subcommand)]
enum AiCmd {
    Suggest {
        prefix: String,
    },
    Redact {
        text: String,
    },
    Ask {
        prompt: String,
        #[arg(long, default_value = "Linux POSIX shell")]
        os: String,
    },
    Explain {
        excerpt: String,
    },
}

#[derive(serde::Serialize, serde::Deserialize)]
struct CliSavedSession {
    server_url: String,
    session: AuthSession,
}

fn session_file_path(db_path: &Path) -> PathBuf {
    db_path
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join("sync-session.json")
}

fn save_cli_session(db_path: &Path, server_url: &str, session: &AuthSession) -> Result<()> {
    let p = session_file_path(db_path);
    if let Some(parent) = p.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let data = serde_json::to_vec_pretty(&CliSavedSession {
        server_url: server_url.to_string(),
        session: session.clone(),
    })?;
    std::fs::write(&p, data)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

fn load_cli_client(db_path: &Path) -> Result<SyncClient> {
    let p = session_file_path(db_path);
    let raw = std::fs::read(&p)
        .with_context(|| format!("not logged in (run `nodus login` first; missing {})", p.display()))?;
    let saved: CliSavedSession = serde_json::from_slice(&raw)?;
    let client = SyncClient::new(&saved.server_url)?;
    client.set_session(Some(saved.session));
    Ok(client)
}

struct CliPrompter;

#[async_trait::async_trait]
impl AuthPrompter for CliPrompter {
    async fn prompt_password(&self, user: &str, host: &str) -> Option<String> {
        eprint!("{user}@{host}'s password: ");
        let mut s = String::new();
        std::io::stdin().read_line(&mut s).ok()?;
        Some(s.trim_end_matches(['\r', '\n']).to_string())
    }
}

fn default_db_path() -> PathBuf {
    if let Some(home) = std::env::var_os("HOME") {
        PathBuf::from(home).join(".local/share/nodus/vault.db")
    } else {
        PathBuf::from("nodus-vault.db")
    }
}

fn require_password(cli: &Cli) -> Result<String> {
    if let Some(p) = &cli.password {
        return Ok(p.clone());
    }
    eprint!("Vault Master Password: ");
    let mut line = String::new();
    std::io::stdin().read_line(&mut line)?;
    let trimmed = line.trim_end_matches(['\r', '\n']).to_string();
    if trimmed.is_empty() {
        bail!("empty password provided");
    }
    Ok(trimmed)
}

fn open_and_unlock(cli: &Cli, db_path: &Path) -> Result<VaultStore> {
    let pw = require_password(cli)?;
    let mut store = VaultStore::open_locked(db_path).context("failed to open vault database")?;
    store.unlock(&pw).context("failed to unlock vault")?;
    Ok(store)
}

fn find_host_by_label_or_id(store: &VaultStore, vid: Uuid, target: &str) -> Result<Host> {
    let hosts = store.list_hosts(vid)?;
    if let Ok(uuid) = Uuid::parse_str(target)
        && let Some(h) = hosts.iter().find(|h| h.id == uuid)
    {
        return Ok(h.clone());
    }
    hosts
        .into_iter()
        .find(|h| h.label == target)
        .ok_or_else(|| anyhow!("host '{target}' not found"))
}

fn resolve_jump_chain_handles(
    store: &VaultStore,
    vid: Uuid,
    host_id: Uuid,
) -> Result<Vec<OpaqueAuthHandle>> {
    let target_handle = store.resolve_auth_handle(vid, host_id)?;
    let mut chain = Vec::with_capacity(target_handle.host.jump_chain.len() + 1);
    for hop in &target_handle.host.jump_chain {
        chain.push(store.resolve_auth_handle(vid, hop.host_id)?);
    }
    chain.push(target_handle);
    Ok(chain)
}

struct CliTofuVerifier;

#[async_trait::async_trait]
impl KnownHostVerifier for CliTofuVerifier {
    async fn on_unknown_host(&self, _prompt: HostKeyPrompt) -> HostKeyDecision {
        HostKeyDecision::TrustAndRemember
    }
}

fn persist_cli_known_hosts(store: &mut VaultStore, vid: Uuid, newly_trusted: &[KnownHost]) {
    for kh in newly_trusted {
        if let Ok(hlc) = store.next_hlc() {
            let mut rec = kh.clone();
            rec.vault_id = vid;
            rec.updated_hlc = hlc;
            let _ = store.put_entity(VaultEntity::KnownHost(rec));
        }
    }
}

fn parse_direct_ssh_target(raw: &str) -> Option<(Option<String>, String, u16)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.contains(char::is_whitespace) {
        return None;
    }
    let has_marker = trimmed.contains('@') || trimmed.contains(':') || trimmed.contains('.');
    if !has_marker && trimmed != "localhost" {
        return None;
    }
    let (user, host_port) = if let Some((u, rest)) = trimmed.split_once('@') {
        if u.is_empty() || rest.is_empty() {
            return None;
        }
        (Some(u.to_string()), rest)
    } else {
        (None, trimmed)
    };
    let (host, port) = if host_port.starts_with('[') {
        let (h, rest) = host_port.strip_prefix('[')?.split_once(']')?;
        let p = if rest.is_empty() {
            22
        } else {
            rest.strip_prefix(':')?.parse::<u16>().ok()?
        };
        (h.to_string(), p)
    } else if let Some((h, p_str)) = host_port.rsplit_once(':') {
        let p = p_str.parse::<u16>().ok()?;
        (h.to_string(), p)
    } else {
        (host_port.to_string(), 22)
    };
    if host.is_empty() {
        return None;
    }
    Some((user, host, port))
}

async fn connect_ssh_for_host(
    store: &mut VaultStore,
    vid: Uuid,
    target: &str,
) -> Result<(Host, Arc<SshConnection>)> {
    let host = find_host_by_label_or_id(store, vid, target)?;
    let chain = resolve_jump_chain_handles(store, vid, host.id)?;
    let khs: Arc<RwLock<Vec<KnownHost>>> = Arc::new(RwLock::new(store.list_known_hosts(vid)?));
    let conn = SshConnection::connect_chain(
        &chain,
        khs,
        Arc::new(CliTofuVerifier),
        &CliPrompter,
    )
    .await?;
    persist_cli_known_hosts(store, vid, &conn.newly_trusted_hosts);
    Ok((host, Arc::new(conn)))
}

struct RawTermGuard;
impl Drop for RawTermGuard {
    fn drop(&mut self) {
        let _ = disable_raw_mode();
    }
}

fn key_event_to_bytes(ev: crossterm::event::KeyEvent) -> Option<Vec<u8>> {
    match ev.code {
        KeyCode::Char(c) => {
            if ev.modifiers.contains(KeyModifiers::CONTROL) && c.is_ascii_alphabetic() {
                Some(vec![(c.to_ascii_lowercase() as u8) - b'a' + 1])
            } else {
                let mut b = [0u8; 4];
                Some(c.encode_utf8(&mut b).as_bytes().to_vec())
            }
        }
        KeyCode::Enter => Some(b"\r".to_vec()),
        KeyCode::Backspace => Some(vec![0x7f]),
        KeyCode::Tab => Some(b"\t".to_vec()),
        KeyCode::Esc => Some(vec![0x1b]),
        KeyCode::Up => Some(b"\x1b[A".to_vec()),
        KeyCode::Down => Some(b"\x1b[B".to_vec()),
        KeyCode::Right => Some(b"\x1b[C".to_vec()),
        KeyCode::Left => Some(b"\x1b[D".to_vec()),
        _ => None,
    }
}

async fn run_raw_tty_bridge(
    mut rx_output: tokio::sync::mpsc::UnboundedReceiver<Vec<u8>>,
    send_input: impl Fn(Vec<u8>),
    on_resize: impl Fn(u16, u16),
    mut recorder: Option<SessionRecorder>,
) -> Result<()> {
    enable_raw_mode()?;
    let _guard = RawTermGuard;
    let mut events = EventStream::new();
    let mut stdout = std::io::stdout();

    loop {
        tokio::select! {
            out = rx_output.recv() => {
                match out {
                    Some(bytes) => {
                        if let Some(rec) = recorder.as_mut() {
                            let _ = rec.record_output(&bytes);
                        }
                        stdout.write_all(&bytes)?;
                        stdout.flush()?;
                    }
                    None => break,
                }
            }
            ev = events.next() => {
                match ev {
                    Some(Ok(TermEvent::Key(k))) => {
                        if let Some(bytes) = key_event_to_bytes(k) {
                            if let Some(rec) = recorder.as_mut() {
                                let _ = rec.record_input(&bytes);
                            }
                            send_input(bytes);
                        }
                    }
                    Some(Ok(TermEvent::Resize(c, r))) => {
                        on_resize(c, r);
                    }
                    None => break,
                    _ => {}
                }
            }
        }
    }
    if let Some(mut rec) = recorder {
        let _ = rec.flush();
    }
    Ok(())
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    let db_path = cli.db.clone().unwrap_or_else(default_db_path);

    match &cli.command {
        Commands::Vault { cmd } => match cmd {
            VaultCmd::Init => {
                let pw = require_password(&cli)?;
                let (store, rk) = VaultStore::init_personal(&db_path, &pw, KdfParams::interactive())?;
                println!("Initialized encrypted vault at {}", store.db_path().display());
                println!("Personal Vault ID: {}", store.personal_vault_id()?);
                println!("Recovery Key (store securely offline):\n{}", rk.to_formatted_string());
            }
            VaultCmd::Status => {
                if !VaultStore::is_initialized(&db_path) {
                    println!("Status: uninitialized ({})", db_path.display());
                    return Ok(());
                }
                let store = open_and_unlock(&cli, &db_path)?;
                let vid = store.personal_vault_id()?;
                println!("Status: initialized & unlocked ({})", db_path.display());
                println!("Vaults: {}", store.list_vaults()?.len());
                println!(
                    "Personal Vault ({vid}): {} hosts, {} keys, {} snippets, {} pending sync items",
                    store.list_hosts(vid)?.len(),
                    store.list_keys(vid)?.len(),
                    store.list_snippets(vid)?.len(),
                    store.pending_outbox(Some(vid))?.len(),
                );
            }
            VaultCmd::Export { out, backup_password } => {
                let store = open_and_unlock(&cli, &db_path)?;
                let vid = store.personal_vault_id()?;
                let bytes = export_vault_backup(&store, vid, backup_password, KdfParams::interactive())?;
                std::fs::write(out, &bytes)?;
                println!("Exported encrypted backup ({} bytes) to {}", bytes.len(), out.display());
            }
            VaultCmd::Import { input, backup_password } => {
                let mut store = open_and_unlock(&cli, &db_path)?;
                let vid = store.personal_vault_id()?;
                let bytes = std::fs::read(input)?;
                let count = import_vault_backup(&mut store, vid, backup_password, &bytes)?;
                println!("Imported {count} entities into vault {vid}");
            }
            VaultCmd::Recover { recovery_key, new_password } => {
                let rk = RecoveryKey::from_formatted_string(recovery_key)?;
                let mut store = VaultStore::open_locked(&db_path)?;
                store.recover_with_recovery_key(&rk, new_password, KdfParams::interactive())?;
                println!("Recovered vault and updated master password at {}", db_path.display());
            }
        },
        Commands::Host { cmd } => {
            let mut store = open_and_unlock(&cli, &db_path)?;
            let vid = store.personal_vault_id()?;
            match cmd {
                HostCmd::Ls => {
                    for h in store.list_hosts(vid)? {
                        let port = if h.protocol == ProtocolKind::Telnet {
                            h.telnet.port
                        } else {
                            h.ssh.port.unwrap_or(22)
                        };
                        println!(
                            "{}\t{}\t{:?}\t{}:{}",
                            h.id, h.label, h.protocol, h.address, port
                        );
                    }
                }
                HostCmd::Add(args) => {
                    let hlc = store.next_hlc()?;
                    let mut host = Host::new_ssh(vid, &args.label, &args.address, hlc);
                    host.protocol = args.protocol.into();
                    host.ssh.port = Some(args.port);
                    host.telnet.port = args.port;
                    host.username_override = args.user.clone();
                    let id = host.id;
                    store.put_entity(VaultEntity::Host(host))?;
                    println!("Added host '{}' ({id})", args.label);
                }
                HostCmd::Show { target } => {
                    let host = find_host_by_label_or_id(&store, vid, target)?;
                    let eff = store.get_effective_host(vid, host.id)?;
                    println!("{}", serde_json::to_string_pretty(&eff)?);
                }
                HostCmd::Rm { target } => {
                    let host = find_host_by_label_or_id(&store, vid, target)?;
                    store.delete_entity(vid, host.id)?;
                    println!("Deleted host '{}'", host.label);
                }
                HostCmd::ImportSshConfig { path } => {
                    let cfg_path = path.clone().unwrap_or_else(|| {
                        PathBuf::from(std::env::var_os("HOME").unwrap_or_default()).join(".ssh/config")
                    });
                    let content = std::fs::read_to_string(&cfg_path)
                        .with_context(|| format!("reading {}", cfg_path.display()))?;
                    let existing_keys = store.list_keys(vid)?;
                    let hlc = store.next_hlc()?;
                    let imported = import_ssh_config_str(
                        &content,
                        cfg_path.parent(),
                        vid,
                        &existing_keys,
                        hlc,
                    )?;
                    let hc = imported.hosts.len();
                    let ic = imported.identities.len();
                    let tc = imported.tunnels.len();
                    for ident in imported.identities {
                        store.put_entity(VaultEntity::Identity(ident))?;
                    }
                    for host in imported.hosts {
                        store.put_entity(VaultEntity::Host(host))?;
                    }
                    for tunnel in imported.tunnels {
                        store.put_entity(VaultEntity::PortForward(tunnel))?;
                    }
                    for warn in imported.warnings {
                        eprintln!("warning: {warn}");
                    }
                    println!("Imported {hc} hosts, {ic} identities, {tc} tunnels");
                }
                HostCmd::ExportSshConfig => {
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
                    print!("{}", export_ssh_config(&effs, &idents, &tunnels));
                }
            }
        }
        Commands::Key { cmd } => {
            let mut store = open_and_unlock(&cli, &db_path)?;
            let vid = store.personal_vault_id()?;
            match cmd {
                KeyCmd::Ls => {
                    for k in store.list_keys(vid)? {
                        println!("{}\t{}\t{:?}\t{}", k.id, k.label, k.algorithm, k.fingerprint_sha256);
                    }
                }
                KeyCmd::Gen { label, alg } => {
                    let key_alg = match alg {
                        CliKeyAlg::Ed25519 => KeyAlgorithm::Ed25519,
                        CliKeyAlg::EcdsaP256 => KeyAlgorithm::EcdsaP256,
                        CliKeyAlg::EcdsaP384 => KeyAlgorithm::EcdsaP384,
                        CliKeyAlg::Rsa => KeyAlgorithm::Rsa,
                    };
                    let hlc = store.next_hlc()?;
                    let rec = generate_keypair(vid, label, key_alg, None, hlc)?;
                    let fp = rec.fingerprint_sha256.clone();
                    let id = rec.id;
                    store.put_entity(VaultEntity::SshKey(rec))?;
                    println!("Generated key '{label}' ({id}) {fp}");
                }
                KeyCmd::ImportPpk { label, path, passphrase } => {
                    let raw = std::fs::read_to_string(path)?;
                    let hlc = store.next_hlc()?;
                    let rec = import_ppk_key(&raw, passphrase.clone(), label, vid, hlc)?;
                    let fp = rec.fingerprint_sha256.clone();
                    let id = rec.id;
                    store.put_entity(VaultEntity::SshKey(rec))?;
                    println!("Imported PPK key '{label}' ({id}) {fp}");
                }
                KeyCmd::Deploy { key_label, host_target } => {
                    let key = store
                        .list_keys(vid)?
                        .into_iter()
                        .find(|k| k.label == *key_label)
                        .ok_or_else(|| anyhow!("key '{key_label}' not found"))?;
                    let (_, conn) = connect_ssh_for_host(&mut store, vid, host_target).await?;
                    deploy_public_key(&conn, &key.public_key_openssh).await?;
                    println!("Deployed public key '{}' to '{}'", key.label, host_target);
                }
            }
        }
        Commands::Snippet { cmd } => {
            let mut store = open_and_unlock(&cli, &db_path)?;
            let vid = store.personal_vault_id()?;
            match cmd {
                SnippetCmd::Ls => {
                    for s in store.list_snippets(vid)? {
                        let vars = extract_variables(&s.script)
                            .into_iter()
                            .map(|v| v.name)
                            .collect::<Vec<_>>()
                            .join(",");
                        println!("{}\t{}\tvars=[{}]", s.id, s.name, vars);
                    }
                }
                SnippetCmd::Add { name, script, desc } => {
                    let hlc = store.next_hlc()?;
                    let snip = Snippet {
                        id: Uuid::now_v7(),
                        vault_id: vid,
                        package_id: None,
                        name: name.clone(),
                        description: desc.clone(),
                        script: script.clone(),
                        tags: vec![],
                        updated_hlc: hlc,
                        deleted: false,
                    };
                    let id = snip.id;
                    store.put_entity(VaultEntity::Snippet(snip))?;
                    println!("Added snippet '{name}' ({id})");
                }
                SnippetCmd::Render { name, vars } => {
                    let snip = store
                        .list_snippets(vid)?
                        .into_iter()
                        .find(|s| s.name == *name)
                        .ok_or_else(|| anyhow!("snippet '{name}' not found"))?;
                    let map = parse_var_map(vars)?;
                    let rendered = render_snippet(&snip.script, &map)?;
                    print!("{rendered}");
                }
                SnippetCmd::Run { name, hosts, group, vars } => {
                    let snip = store
                        .list_snippets(vid)?
                        .into_iter()
                        .find(|s| s.name == *name)
                        .ok_or_else(|| anyhow!("snippet '{name}' not found"))?;
                    let map = parse_var_map(vars)?;
                    let rendered = render_snippet(&snip.script, &map)?;

                    let all_hosts = store.list_hosts(vid)?;
                    let groups = store.list_groups(vid)?;
                    let group_id = group.as_ref().and_then(|gn| {
                        groups.iter().find(|g| g.name == *gn).map(|g| g.id)
                    });

                    let mut target_hosts = Vec::new();
                    for h in &all_hosts {
                        if hosts.iter().any(|t| t == &h.label || t == &h.id.to_string())
                            || group_id.is_some_and(|gid| h.group_id == Some(gid))
                        {
                            target_hosts.push(h.clone());
                        }
                    }
                    if target_hosts.is_empty() {
                        bail!("no matching hosts found");
                    }

                    let khs: Arc<RwLock<Vec<KnownHost>>> =
                        Arc::new(RwLock::new(store.list_known_hosts(vid)?));
                    let mut handles = Vec::new();
                    for h in target_hosts {
                        let chain = resolve_jump_chain_handles(&store, vid, h.id)?;
                        let kh_clone = Arc::clone(&khs);
                        let cmd = rendered.clone();
                        let label = h.label.clone();
                        handles.push(tokio::spawn(async move {
                            let conn = SshConnection::connect_chain(
                                &chain,
                                kh_clone,
                                Arc::new(CliTofuVerifier),
                                &CliPrompter,
                            )
                            .await?;
                            let trusted = conn.newly_trusted_hosts.clone();
                            let out = conn.exec_command(&cmd, &BTreeMap::new()).await?;
                            Ok::<(String, nodus_ssh::ExecOutput, Vec<KnownHost>), anyhow::Error>((
                                label, out, trusted,
                            ))
                        }));
                    }
                    for j in handles {
                        let (label, out, trusted) = j.await??;
                        persist_cli_known_hosts(&mut store, vid, &trusted);
                        println!("=== [{label}] (exit={:?}) ===", out.exit_code);
                        print!("{}", String::from_utf8_lossy(&out.stdout));
                        if !out.stderr.is_empty() {
                            eprint!("{}", String::from_utf8_lossy(&out.stderr));
                        }
                    }
                }
            }
        }
        Commands::Connect { target, record_dir } => {
            let (cols, rows) = term_size().unwrap_or((80, 24));
            let recorder = match record_dir {
                Some(dir) => Some(SessionRecorder::create(
                    dir,
                    Some(target.clone()),
                    cols as usize,
                    rows as usize,
                )?),
                None => None,
            };

            if target == "local" {
                let pty = LocalPtySession::spawn(None, None, cols, rows, &BTreeMap::new())?;
                let tx = pty.cmd_sender();
                let tx2 = tx.clone();
                run_raw_tty_bridge(
                    pty.rx_output,
                    move |b| {
                        let _ = tx.send(nodus_terminal::PtyCmd::Input(b));
                    },
                    move |c, r| {
                        let _ = tx2.send(nodus_terminal::PtyCmd::Resize { cols: c, rows: r });
                    },
                    recorder,
                )
                .await?;
                return Ok(());
            }

            let direct_spec = parse_direct_ssh_target(target);
            let can_try_vault = VaultStore::is_initialized(&db_path)
                && (cli.password.is_some() || direct_spec.is_none());

            let (mut store_opt, vid_opt, host_opt) = if can_try_vault {
                let st = open_and_unlock(&cli, &db_path)?;
                let vid = st.personal_vault_id()?;
                match find_host_by_label_or_id(&st, vid, target) {
                    Ok(h) => (Some(st), Some(vid), Some(h)),
                    Err(_) if direct_spec.is_some() => (Some(st), Some(vid), None),
                    Err(e) => return Err(e),
                }
            } else if direct_spec.is_some() {
                (None, None, None)
            } else {
                let st = open_and_unlock(&cli, &db_path)?;
                let vid = st.personal_vault_id()?;
                let h = find_host_by_label_or_id(&st, vid, target)?;
                (Some(st), Some(vid), Some(h))
            };

            let Some(host) = host_opt else {
                let (user, address, port) = direct_spec
                    .ok_or_else(|| anyhow!("host '{target}' not found"))?;
                let transient_host = Host {
                    id: Uuid::now_v7(),
                    vault_id: vid_opt.unwrap_or_else(Uuid::nil),
                    group_id: None,
                    label: target.to_string(),
                    address,
                    protocol: ProtocolKind::Ssh,
                    username_override: user.clone(),
                    identity_id: None,
                    jump_chain: None,
                    proxy: None,
                    ssh: SshOverrides {
                        port: Some(port),
                        ..Default::default()
                    },
                    mosh: MoshOptions::default(),
                    telnet: TelnetOptions::default(),
                    serial: SerialOptions::default(),
                    terminal_theme_id: None,
                    startup_snippet_id: None,
                    env: BTreeMap::new(),
                    tags: vec![],
                    notes: String::new(),
                    cloud_origin: None,
                    stale: false,
                    updated_hlc: HlcTimestamp::now("cli"),
                    deleted: false,
                };
                let eff = EffectiveHostConfig::resolve(&transient_host, &HashMap::new())?;
                let default_user = std::env::var("USER")
                    .or_else(|_| std::env::var("USERNAME"))
                    .unwrap_or_else(|_| "root".into());
                let handle =
                    OpaqueAuthHandle::unauthenticated(eff, user.unwrap_or(default_user));
                let khs: Arc<RwLock<Vec<KnownHost>>> = match (store_opt.as_ref(), vid_opt) {
                    (Some(st), Some(vid)) => Arc::new(RwLock::new(st.list_known_hosts(vid)?)),
                    _ => Arc::new(RwLock::new(Vec::new())),
                };
                let conn = SshConnection::connect_chain(
                    &[handle],
                    khs,
                    Arc::new(CliTofuVerifier),
                    &CliPrompter,
                )
                .await?;
                if let (Some(st), Some(vid)) = (store_opt.as_mut(), vid_opt) {
                    persist_cli_known_hosts(st, vid, &conn.newly_trusted_hosts);
                }
                let shell = conn
                    .open_shell("xterm-256color", cols as u32, rows as u32, None)
                    .await?;
                let tx = shell.input_sender();
                let tx2 = tx.clone();
                run_raw_tty_bridge(
                    shell.rx_output,
                    move |b| {
                        let _ = tx.send(nodus_ssh::ShellCommand::Input(b));
                    },
                    move |c, r| {
                        let _ = tx2.send(nodus_ssh::ShellCommand::Resize {
                            cols: c as u32,
                            rows: r as u32,
                        });
                    },
                    recorder,
                )
                .await?;
                return Ok(());
            };
            let store = store_opt.as_mut().expect("saved host requires unlocked vault");
            let vid = vid_opt.expect("saved host requires vault id");

            match host.protocol {
                ProtocolKind::Local => {
                    let pty = LocalPtySession::spawn(None, None, cols, rows, &host.env)?;
                    let tx = pty.cmd_sender();
                    let tx2 = tx.clone();
                    run_raw_tty_bridge(
                        pty.rx_output,
                        move |b| {
                            let _ = tx.send(nodus_terminal::PtyCmd::Input(b));
                        },
                        move |c, r| {
                            let _ = tx2.send(nodus_terminal::PtyCmd::Resize { cols: c, rows: r });
                        },
                        recorder,
                    )
                    .await?;
                }
                ProtocolKind::Telnet => {
                    let sess = TelnetSession::connect(&host.address, &host.telnet, cols, rows).await?;
                    let tx = sess.cmd_sender();
                    let tx2 = tx.clone();
                    run_raw_tty_bridge(
                        sess.rx_output,
                        move |b| {
                            let _ = tx.send(nodus_telnet::TelnetCmd::Data(b));
                        },
                        move |c, r| {
                            let _ = tx2.send(nodus_telnet::TelnetCmd::Resize { cols: c, rows: r });
                        },
                        recorder,
                    )
                    .await?;
                }
                ProtocolKind::Serial => {
                    let sess = open_serial(&host.serial)?;
                    let tx = sess.cmd_sender();
                    run_raw_tty_bridge(
                        sess.rx_output,
                        move |b| {
                            let _ = tx.send(nodus_serial::SerialCmd::Input(b));
                        },
                        |_, _| {},
                        recorder,
                    )
                    .await?;
                }
                ProtocolKind::Mosh => {
                    let (_, conn) = connect_ssh_for_host(store, vid, target).await?;
                    let info = bootstrap_mosh(&conn, &host.mosh).await?;
                    let sess = MoshSession::connect(info, host.mosh.predict_mode).await?;
                    let tx = sess.cmd_sender();
                    let tx2 = tx.clone();
                    run_raw_tty_bridge(
                        sess.rx_output,
                        move |b| {
                            let _ = tx.send(nodus_mosh::MoshCmd::Keystroke(b));
                        },
                        move |c, r| {
                            let _ = tx2.send(nodus_mosh::MoshCmd::Resize {
                                cols: c as u32,
                                rows: r as u32,
                            });
                        },
                        recorder,
                    )
                    .await?;
                }
                ProtocolKind::Ssh => {
                    let (_, conn) = connect_ssh_for_host(store, vid, target).await?;
                    let shell = conn
                        .open_shell("xterm-256color", cols as u32, rows as u32, None)
                        .await?;
                    let tx = shell.input_sender();
                    let tx2 = tx.clone();
                    run_raw_tty_bridge(
                        shell.rx_output,
                        move |b| {
                            let _ = tx.send(nodus_ssh::ShellCommand::Input(b));
                        },
                        move |c, r| {
                            let _ = tx2.send(nodus_ssh::ShellCommand::Resize {
                                cols: c as u32,
                                rows: r as u32,
                            });
                        },
                        recorder,
                    )
                    .await?;
                }
            }
        }
        Commands::Sftp { target, cmd } => {
            let mut store = open_and_unlock(&cli, &db_path)?;
            let vid = store.personal_vault_id()?;
            let (_, conn) = connect_ssh_for_host(&mut store, vid, target).await?;
            let sftp = SftpClient::connect(conn).await?;
            let queue = TransferQueue::new();
            match cmd {
                SftpCmd::Ls { path } => {
                    for e in sftp.read_dir(path).await? {
                        println!("{:?}\t{:o}\t{}\t{}", e.kind, e.permissions & 0o777, e.size, e.name);
                    }
                }
                SftpCmd::Get { remote_path, local_path } => {
                    let p = queue
                        .download_file(&sftp, remote_path, local_path, true, ConflictPolicy::Overwrite, None)
                        .await?;
                    println!("Downloaded {} bytes -> {}", p.bytes_done, p.destination);
                }
                SftpCmd::Put { local_path, remote_path } => {
                    let p = queue
                        .upload_file(&sftp, local_path, remote_path, true, ConflictPolicy::Overwrite, None)
                        .await?;
                    println!("Uploaded {} bytes -> {}", p.bytes_done, p.destination);
                }
                SftpCmd::Rm { remote_path } => {
                    sftp.remove_recursive(remote_path).await?;
                    println!("Removed {remote_path}");
                }
                SftpCmd::Chmod { mode, remote_path } => {
                    let parsed = u32::from_str_radix(mode.trim_start_matches("0o"), 8)?;
                    sftp.chmod(remote_path, parsed).await?;
                    println!("chmod {mode} {remote_path}");
                }
            }
        }
        Commands::Tunnel { cmd } => {
            let mut store = open_and_unlock(&cli, &db_path)?;
            let vid = store.personal_vault_id()?;
            match cmd {
                TunnelCmd::Ls => {
                    for t in store.list_tunnels(vid)? {
                        println!(
                            "{}\t{}\t{:?}\t{}:{} -> {}:{}",
                            t.id, t.label, t.kind, t.bind_address, t.bind_port, t.target_host, t.target_port
                        );
                    }
                }
                TunnelCmd::Add {
                    label,
                    host,
                    kind,
                    bind_addr,
                    bind_port,
                    target_host,
                    target_port,
                } => {
                    let h = find_host_by_label_or_id(&store, vid, host)?;
                    let hlc = store.next_hlc()?;
                    let rule = PortForwardRule {
                        id: Uuid::now_v7(),
                        vault_id: vid,
                        label: label.clone(),
                        kind: match kind {
                            CliTunnelKind::Local => PortForwardKind::Local,
                            CliTunnelKind::Remote => PortForwardKind::Remote,
                            CliTunnelKind::Dynamic => PortForwardKind::DynamicSocks,
                        },
                        host_id: h.id,
                        bind_address: bind_addr.clone(),
                        bind_port: *bind_port,
                        target_host: target_host.clone(),
                        target_port: *target_port,
                        auto_start: false,
                        tags: vec![],
                        updated_hlc: hlc,
                        deleted: false,
                    };
                    let id = rule.id;
                    store.put_entity(VaultEntity::PortForward(rule))?;
                    println!("Added tunnel '{label}' ({id})");
                }
                TunnelCmd::Up { label } => {
                    let rule = store
                        .list_tunnels(vid)?
                        .into_iter()
                        .find(|t| t.label == *label)
                        .ok_or_else(|| anyhow!("tunnel '{label}' not found"))?;
                    let host = store.get_host(vid, rule.host_id)?;
                    let (_, conn) = connect_ssh_for_host(&mut store, vid, &host.label).await?;
                    let tm = TunnelManager::new();
                    let bound = tm.start_tunnel(rule, conn).await?;
                    println!("Tunnel '{label}' listening on {bound} (Ctrl+C to stop)");
                    tokio::signal::ctrl_c().await?;
                }
            }
        }
        Commands::Serial { cmd } => match cmd {
            SerialCmd::Ports => {
                for p in list_serial_ports()? {
                    println!(
                        "{}\t{}\tVID={:?} PID={:?}",
                        p.port_name, p.description, p.vid, p.pid
                    );
                }
            }
        },
        Commands::Login {
            server,
            email,
            account_password,
            totp,
            register,
        } => {
            let store = open_and_unlock(&cli, &db_path)?;
            let uid = store.user_id()?;
            let keys = store.identity_keys()?;
            let client = SyncClient::new(server)?;
            let sess = if *register {
                client
                    .register(RegisterPayload {
                        user_id: Some(uid),
                        email: email.clone(),
                        password: account_password.clone(),
                        display_name: None,
                        x25519_pub: keys.x25519_public.to_bytes(),
                        ed25519_pub: keys.ed25519_verifying.to_bytes(),
                        encrypted_identity_bundle: None,
                    })
                    .await?
            } else {
                let s = client
                    .login(LoginPayload {
                        email: email.clone(),
                        password: account_password.clone(),
                        totp_code: totp.clone(),
                    })
                    .await?;
                client
                    .update_my_keys(
                        keys.x25519_public.to_bytes(),
                        keys.ed25519_verifying.to_bytes(),
                        None,
                    )
                    .await?;
                s
            };
            store.set_sync_server_url(server)?;
            save_cli_session(&db_path, server, &sess)?;
            println!("Logged in as {} ({})", sess.email, sess.user_id);
        }
        Commands::Sync => {
            let mut store = open_and_unlock(&cli, &db_path)?;
            let client = load_cli_client(&db_path)?;
            let rep = SyncEngine::sync_now(&client, &mut store).await?;
            println!(
                "Synced {} vault(s): pushed={} pulled={} conflicts={}",
                rep.vaults_synced,
                rep.pushed,
                rep.pulled,
                rep.conflicts.len()
            );
        }
        Commands::Team { cmd } => {
            let client = load_cli_client(&db_path)?;
            match cmd {
                TeamCmd::Ls => {
                    for t in client.list_teams().await? {
                        println!("{}\t{}\t{:?}", t.team_id, t.name, t.role);
                    }
                }
                TeamCmd::Create { name } => {
                    let t = client.create_team(name).await?;
                    println!("Created team '{}' ({})", t.name, t.team_id);
                }
                TeamCmd::CreateVault { team_id, name } => {
                    let mut store = open_and_unlock(&cli, &db_path)?;
                    let sess = client.current_session().context("not logged in")?;
                    let keys = store.identity_keys()?.clone();
                    let vid = Uuid::now_v7();
                    let vk = VaultKey::random()?;
                    let grant = create_vault_key_grant(
                        vid,
                        1,
                        &vk,
                        sess.user_id,
                        &keys.x25519_public.to_bytes(),
                        VaultRole::Owner,
                        sess.user_id,
                        &keys,
                    )?;
                    client.create_team_vault(*team_id, vid, name, &grant).await?;
                    store.upsert_team_vault_from_grant(
                        Vault {
                            id: vid,
                            name: name.clone(),
                            kind: VaultKind::Team,
                            org_id: Some(*team_id),
                            key_epoch: 1,
                            role: VaultRole::Owner,
                            created_at: chrono::Utc::now(),
                            updated_at: chrono::Utc::now(),
                        },
                        &grant,
                        &keys.ed25519_verifying.to_bytes(),
                    )?;
                    println!("Created team vault '{name}' ({vid})");
                }
                TeamCmd::Members { team_id } => {
                    for m in client.list_team_members(*team_id).await? {
                        println!("{}\t{}\t{}\t{:?}", m.user_id, m.email, m.display_name, m.role);
                    }
                }
                TeamCmd::Invite {
                    team_id,
                    email,
                    role,
                } => {
                    let parsed_role =
                        VaultRole::parse(role).ok_or_else(|| anyhow!("invalid role '{role}'"))?;
                    let store = open_and_unlock(&cli, &db_path)?;
                    let sess = client.current_session().context("not logged in")?;
                    let member = client
                        .add_team_member(*team_id, email, parsed_role, vec![])
                        .await?;
                    let keys = store.identity_keys()?;
                    let mut grants = Vec::new();
                    for v in store.list_vaults()? {
                        if v.org_id == Some(*team_id)
                            && let Ok(vk) = store.vault_key(v.id, v.key_epoch)
                            && let Ok(g) = create_vault_key_grant(
                                v.id,
                                v.key_epoch,
                                &vk,
                                member.user_id,
                                &member.x25519_pub,
                                parsed_role,
                                sess.user_id,
                                keys,
                            )
                        {
                            grants.push(g);
                        }
                    }
                    if !grants.is_empty() {
                        client
                            .add_team_member(*team_id, email, parsed_role, grants)
                            .await?;
                    }
                    println!("Invited {email} as {}", parsed_role.as_str());
                }
                TeamCmd::Revoke { team_id, user_id } => {
                    let mut store = open_and_unlock(&cli, &db_path)?;
                    let sess = client.current_session().context("not logged in")?;
                    client.remove_team_member(*team_id, *user_id).await?;
                    let remaining = client.list_team_members(*team_id).await?;
                    let targets: Vec<VaultMemberTarget> = remaining
                        .iter()
                        .map(|m| VaultMemberTarget {
                            user_id: m.user_id,
                            x25519_pub: m.x25519_pub,
                            role: m.role,
                        })
                        .collect();
                    let keys = store.identity_keys()?.clone();
                    for v in store.list_vaults()? {
                        if v.org_id == Some(*team_id) && v.role.has(VaultPermission::ROTATE_KEYS) {
                            let (ep, _nk, grants) =
                                rotate_vault_key(v.id, v.key_epoch, &targets, sess.user_id, &keys)?;
                            client.rotate_vault_keys(v.id, ep, grants.clone()).await?;
                            if let Some(mg) = grants.into_iter().find(|g| g.recipient_user_id == sess.user_id) {
                                let mut nv = v.clone();
                                nv.key_epoch = ep;
                                store.upsert_team_vault_from_grant(
                                    nv,
                                    &mg,
                                    &keys.ed25519_verifying.to_bytes(),
                                )?;
                            }
                            println!("Rotated vault {} to epoch {ep}", v.id);
                        }
                    }
                    println!("Revoked user {user_id}");
                }
            }
        }
        Commands::Audit { team_id, cmd } => {
            let client = load_cli_client(&db_path)?;
            match cmd {
                AuditCmd::Ls { limit } => {
                    for ev in client.list_audit_events(*team_id, Some(*limit)).await? {
                        println!(
                            "#{}\t{}\t{}\t{}\t{}",
                            ev.seq,
                            ev.action,
                            ev.actor_email.as_deref().unwrap_or("system"),
                            ev.target_id,
                            ev.entry_hash_hex
                        );
                    }
                }
                AuditCmd::Verify => {
                    let res = client.verify_audit(*team_id).await?;
                    println!(
                        "valid={} count={} head={}",
                        res.valid, res.count, res.head_hash_hex
                    );
                    if !res.valid {
                        bail!("audit log hash chain verification failed!");
                    }
                }
                AuditCmd::Csv => {
                    print!("{}", client.export_audit_csv(*team_id).await?);
                }
            }
        }
        Commands::Share { cmd } => match cmd {
            ShareCmd::Start { label, mode } => {
                let client = load_cli_client(&db_path)?;
                let (host, mut ev_rx) = LiveShareHost::start(&client, label, mode).await?;
                println!(
                    "Live Share Ready!\n  session_id={}\n  join_code={}\n  ws_url={}",
                    host.session.session_id, host.session.join_code, host.session.ws_url
                );
                let _ = ShareParticipantRole::Spectator;
                while let Some(ev) = ev_rx.recv().await {
                    match ev {
                        HostShareEvent::GuestJoined {
                            guest_id,
                            display_name,
                            role,
                        } => eprintln!("Guest joined: {display_name} ({guest_id}, {role:?})"),
                        HostShareEvent::GuestInput { guest_id, bytes } => {
                            let _ = std::io::stdout().write_all(&bytes);
                            let _ = std::io::stdout().flush();
                            let _ = guest_id;
                        }
                        HostShareEvent::Closed => break,
                        _ => {}
                    }
                }
            }
            ShareCmd::Join {
                ws_url,
                session_id,
                join_code,
                name,
            } => {
                let (_guest, mut rx) =
                    LiveShareGuest::connect(ws_url, *session_id, join_code, name).await?;
                while let Some(ev) = rx.recv().await {
                    match ev {
                        GuestShareEvent::Output(bytes) => {
                            let _ = std::io::stdout().write_all(&bytes);
                            let _ = std::io::stdout().flush();
                        }
                        GuestShareEvent::Rejected { reason } => {
                            eprintln!("[rejected: {reason}]");
                        }
                        GuestShareEvent::Closed => break,
                        _ => {}
                    }
                }
            }
        },
        Commands::Cloud { cmd } => {
            let mut store = open_and_unlock(&cli, &db_path)?;
            let vid = store.personal_vault_id()?;
            match cmd {
                CloudCmd::Ls => {
                    for ci in store.list_cloud_integrations(vid)? {
                        println!("{}\t{}\tlast_sync={:?}", ci.id, ci.name, ci.last_sync_at);
                    }
                }
                CloudCmd::AddAws {
                    name,
                    access_key,
                    secret_key,
                    regions,
                    lightsail,
                } => {
                    let hlc = store.next_hlc()?;
                    let regs: Vec<String> = regions
                        .split(',')
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_string)
                        .collect();
                    let ci = CloudIntegration {
                        id: Uuid::now_v7(),
                        vault_id: vid,
                        name: name.clone(),
                        target_group_id: None,
                        tag_filter: vec![],
                        credentials: CloudCredentials::Aws {
                            access_key_id: access_key.clone(),
                            secret_access_key: secret_key.clone(),
                            session_token: None,
                            role_arn: None,
                            regions: regs,
                            ip_preference: IpPreference::PublicThenPrivate,
                            include_lightsail: *lightsail,
                        },
                        default_identity_id: None,
                        last_sync_at: None,
                        updated_hlc: hlc,
                        deleted: false,
                    };
                    let id = ci.id;
                    store.put_entity(VaultEntity::CloudIntegration(ci))?;
                    println!("Added AWS integration '{name}' ({id})");
                }
                CloudCmd::AddDo { name, token } => {
                    let hlc = store.next_hlc()?;
                    let ci = CloudIntegration {
                        id: Uuid::now_v7(),
                        vault_id: vid,
                        name: name.clone(),
                        target_group_id: None,
                        tag_filter: vec![],
                        credentials: CloudCredentials::DigitalOcean {
                            api_token: token.clone(),
                        },
                        default_identity_id: None,
                        last_sync_at: None,
                        updated_hlc: hlc,
                        deleted: false,
                    };
                    let id = ci.id;
                    store.put_entity(VaultEntity::CloudIntegration(ci))?;
                    println!("Added DigitalOcean integration '{name}' ({id})");
                }
                CloudCmd::Sync { integration_id } => {
                    let all = store.list_cloud_integrations(vid)?;
                    for mut ci in all {
                        if integration_id.is_none_or(|id| id == ci.id) {
                            let rep = sync_integration_live(
                                &mut store,
                                vid,
                                &mut ci,
                                &CloudEndpointOverrides::default(),
                            )
                            .await?;
                            println!(
                                "Synced '{}': created={} updated={} stale={}",
                                ci.name, rep.created, rep.updated, rep.marked_stale
                            );
                        }
                    }
                }
            }
        }
        Commands::Ai {
            endpoint,
            api_key,
            model,
            cmd,
        } => match cmd {
            AiCmd::Suggest { prefix } => {
                let snippets = if VaultStore::is_initialized(&db_path) && cli.password.is_some() {
                    let s = open_and_unlock(&cli, &db_path)?;
                    let vid = s.personal_vault_id()?;
                    s.list_snippets(vid).unwrap_or_default()
                } else {
                    Vec::new()
                };
                for s in AutocompleteEngine::suggest(prefix, &[], &snippets, 10) {
                    println!(
                        "{}\t# {}",
                        s.command,
                        s.description.as_deref().unwrap_or("")
                    );
                }
            }
            AiCmd::Redact { text } => {
                let res = SecretRedactor::redact(text);
                println!("redactions={}\n{}", res.redactions_count, res.text);
            }
            AiCmd::Ask { prompt, os } => {
                let cfg = build_cli_ai_provider(endpoint, api_key, model);
                let comp = AiClient::command_from_prompt(&cfg, os, prompt).await?;
                println!("{}", comp.content);
            }
            AiCmd::Explain { excerpt } => {
                let cfg = build_cli_ai_provider(endpoint, api_key, model);
                let comp = AiClient::explain_error(&cfg, excerpt).await?;
                println!("{}", comp.content);
            }
        },
    }

    Ok(())
}

fn build_cli_ai_provider(endpoint: &str, api_key: &str, model: &str) -> AiProviderConfig {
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

fn parse_var_map(vars: &[String]) -> Result<BTreeMap<String, String>> {
    let mut map = BTreeMap::new();
    for kv in vars {
        let (k, v) = kv
            .split_once('=')
            .ok_or_else(|| anyhow!("invalid --var '{kv}', expected KEY=VAL"))?;
        map.insert(k.to_string(), v.to_string());
    }
    Ok(map)
}

#[cfg(test)]
mod tests {
    use super::parse_direct_ssh_target;

    #[test]
    fn parse_direct_ssh_target_handles_valid_and_label_inputs() {
        assert_eq!(
            parse_direct_ssh_target("ubuntu@10.0.1.5"),
            Some((Some("ubuntu".into()), "10.0.1.5".into(), 22))
        );
        assert_eq!(
            parse_direct_ssh_target("ubuntu@10.0.1.5:2222"),
            Some((Some("ubuntu".into()), "10.0.1.5".into(), 2222))
        );
        assert_eq!(
            parse_direct_ssh_target("admin@[::1]:2200"),
            Some((Some("admin".into()), "::1".into(), 2200))
        );
        assert_eq!(
            parse_direct_ssh_target("[::1]:2200"),
            Some((None, "::1".into(), 2200))
        );
        assert_eq!(
            parse_direct_ssh_target("localhost"),
            Some((None, "localhost".into(), 22))
        );
        assert_eq!(
            parse_direct_ssh_target("127.0.0.1:2222"),
            Some((None, "127.0.0.1".into(), 2222))
        );
        assert_eq!(
            parse_direct_ssh_target("example.com"),
            Some((None, "example.com".into(), 22))
        );
        assert_eq!(parse_direct_ssh_target("prod-web"), None);
        assert_eq!(parse_direct_ssh_target("user@"), None);
        assert_eq!(parse_direct_ssh_target("@host"), None);
        assert_eq!(parse_direct_ssh_target("host:notaport"), None);
    }
}
