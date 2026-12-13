use anyhow::{anyhow, bail, Context, Result};
use clap::{Args, Parser, Subcommand, ValueEnum};
use nodus_core::{
    compute_sha256_fingerprint, extract_variables, render_snippet, EffectiveHostConfig, Host,
    HostGroup, KeyAlgorithm, ProtocolKind, Snippet, SshKeyRecord, VaultEntity,
};
use nodus_crypto::{KdfParams, RecoveryKey};
use nodus_vault::{
    export_vault_backup, import_vault_backup,
    importers::{
        putty::import_ppk_key,
        ssh_config::{export_ssh_config, import_ssh_config_str},
    },
    VaultStore,
};
use ssh_key::{
    encoding::Encode,
    getrandom::SysRng,
    rand_core::UnwrapErr,
    Algorithm, EcdsaCurve, LineEnding, PrivateKey,
};
use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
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

fn main() -> Result<()> {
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
                        println!(
                            "{}\t{}\t{:?}\t{}:{}",
                            h.id,
                            h.label,
                            h.protocol,
                            h.address,
                            h.ssh.port.unwrap_or(22)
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
                    let (ssh_alg, key_alg) = match alg {
                        CliKeyAlg::Ed25519 => (Algorithm::Ed25519, KeyAlgorithm::Ed25519),
                        CliKeyAlg::EcdsaP256 => (
                            Algorithm::Ecdsa { curve: EcdsaCurve::NistP256 },
                            KeyAlgorithm::EcdsaP256,
                        ),
                        CliKeyAlg::EcdsaP384 => (
                            Algorithm::Ecdsa { curve: EcdsaCurve::NistP384 },
                            KeyAlgorithm::EcdsaP384,
                        ),
                        CliKeyAlg::Rsa => (Algorithm::Rsa { hash: None }, KeyAlgorithm::Rsa),
                    };
                    let mut rng = UnwrapErr(SysRng);
                    let priv_key = PrivateKey::random(&mut rng, ssh_alg)?;
                    let pub_openssh = priv_key.public_key().to_openssh()?;
                    let pem = priv_key.to_openssh(LineEnding::LF)?;
                    let mut wire = Vec::new();
                    let _ = priv_key.public_key().key_data().encode(&mut wire);
                    let fp = compute_sha256_fingerprint(&wire);
                    let hlc = store.next_hlc()?;
                    let rec = SshKeyRecord {
                        id: Uuid::now_v7(),
                        vault_id: vid,
                        label: label.clone(),
                        algorithm: key_alg,
                        public_key_openssh: pub_openssh,
                        private_key_openssh: Some(pem.to_string()),
                        passphrase: None,
                        certificate_openssh: None,
                        fido2_application: None,
                        fingerprint_sha256: fp.clone(),
                        tags: vec![],
                        updated_hlc: hlc,
                        deleted: false,
                    };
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
                    let mut map = BTreeMap::new();
                    for kv in vars {
                        let (k, v) = kv
                            .split_once('=')
                            .ok_or_else(|| anyhow!("invalid --var '{kv}', expected KEY=VAL"))?;
                        map.insert(k.to_string(), v.to_string());
                    }
                    let rendered = render_snippet(&snip.script, &map)?;
                    print!("{rendered}");
                }
            }
        }
    }

    Ok(())
}
