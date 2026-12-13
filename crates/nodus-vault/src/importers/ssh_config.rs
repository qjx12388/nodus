use nodus_core::{
    EffectiveHostConfig, HlcTimestamp, Host, Identity, JumpHop, PortForwardKind, PortForwardRule,
    ProxyConfig, SshKeyRecord, SshOverrides,
};
use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use uuid::Uuid;

use crate::error::Result;

#[derive(Debug, Clone)]
pub struct ImportedSshConfig {
    pub hosts: Vec<Host>,
    pub identities: Vec<Identity>,
    pub tunnels: Vec<PortForwardRule>,
    pub warnings: Vec<String>,
}

#[derive(Default, Clone)]
struct RawHostBlock {
    patterns: Vec<String>,
    hostname: Option<String>,
    user: Option<String>,
    port: Option<u16>,
    identity_file: Option<String>,
    proxy_jump: Option<String>,
    proxy_command: Option<String>,
    forward_agent: Option<bool>,
    compression: Option<bool>,
    server_alive_interval: Option<u16>,
    server_alive_count_max: Option<u8>,
    send_env: Vec<String>,
    local_forwards: Vec<(String, u16, String, u16)>,
    remote_forwards: Vec<(String, u16, String, u16)>,
    dynamic_forwards: Vec<(String, u16)>,
}

fn expand_tilde(raw: &str) -> PathBuf {
    if let Some(rest) = raw.strip_prefix("~/")
        && let Some(home) = std::env::var_os("HOME")
    {
        return PathBuf::from(home).join(rest);
    }
    PathBuf::from(raw)
}

fn parse_blocks(content: &str, base_dir: Option<&Path>, blocks: &mut Vec<RawHostBlock>, warnings: &mut Vec<String>) {
    let mut current: Option<RawHostBlock> = None;

    for raw_line in content.lines() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let mut parts = line.splitn(2, |c: char| c.is_whitespace() || c == '=');
        let key = parts.next().unwrap_or("").trim().to_ascii_lowercase();
        let val = parts.next().unwrap_or("").trim().trim_matches('"').to_string();
        if key.is_empty() || val.is_empty() {
            continue;
        }

        if key == "include" {
            for pat in val.split_whitespace() {
                let expanded = if Path::new(pat).is_absolute() {
                    PathBuf::from(pat)
                } else if pat.starts_with("~/") {
                    expand_tilde(pat)
                } else if let Some(dir) = base_dir {
                    dir.join(pat)
                } else {
                    PathBuf::from(pat)
                };
                if let Ok(inc) = std::fs::read_to_string(&expanded) {
                    parse_blocks(&inc, expanded.parent(), blocks, warnings);
                }
            }
            continue;
        }

        if key == "host" {
            if let Some(prev) = current.take() {
                blocks.push(prev);
            }
            let patterns = val.split_whitespace().map(ToString::to_string).collect();
            current = Some(RawHostBlock {
                patterns,
                ..Default::default()
            });
            continue;
        }

        if key == "match" {
            if let Some(prev) = current.take() {
                blocks.push(prev);
            }
            current = None;
            warnings.push(format!("Skipped unsupported Match block: {line}"));
            continue;
        }

        let Some(blk) = current.as_mut() else {
            continue;
        };

        match key.as_str() {
            "hostname" => blk.hostname = Some(val),
            "user" => blk.user = Some(val),
            "port" => {
                if let Ok(p) = val.parse::<u16>() {
                    blk.port = Some(p);
                }
            }
            "identityfile" => blk.identity_file = Some(val),
            "proxyjump" => blk.proxy_jump = Some(val),
            "proxycommand" => blk.proxy_command = Some(val),
            "forwardagent" => blk.forward_agent = Some(val.eq_ignore_ascii_case("yes")),
            "compression" => blk.compression = Some(val.eq_ignore_ascii_case("yes")),
            "serveraliveinterval" => {
                if let Ok(s) = val.parse::<u16>() {
                    blk.server_alive_interval = Some(s);
                }
            }
            "serveralivecountmax" => {
                if let Ok(c) = val.parse::<u8>() {
                    blk.server_alive_count_max = Some(c);
                }
            }
            "sendenv" => {
                blk.send_env.extend(val.split_whitespace().map(ToString::to_string));
            }
            "localforward" => {
                if let Some(parsed) = parse_forward_spec(&val) {
                    blk.local_forwards.push(parsed);
                }
            }
            "remoteforward" => {
                if let Some(parsed) = parse_forward_spec(&val) {
                    blk.remote_forwards.push(parsed);
                }
            }
            "dynamicforward" => {
                if let Some((bind_addr, bind_port)) = parse_bind_spec(&val) {
                    blk.dynamic_forwards.push((bind_addr, bind_port));
                }
            }
            _ => {}
        }
    }

    if let Some(prev) = current.take() {
        blocks.push(prev);
    }
}

fn parse_bind_spec(spec: &str) -> Option<(String, u16)> {
    if let Some((addr, port_s)) = spec.rsplit_once(':') {
        let port = port_s.parse::<u16>().ok()?;
        let clean = if addr.is_empty() {
            "127.0.0.1".to_string()
        } else {
            addr.trim_matches(['[', ']']).to_string()
        };
        Some((clean, port))
    } else {
        let port = spec.parse::<u16>().ok()?;
        Some(("127.0.0.1".to_string(), port))
    }
}

fn parse_forward_spec(val: &str) -> Option<(String, u16, String, u16)> {
    let mut parts = val.split_whitespace();
    let bind = parts.next()?;
    let target = parts.next()?;
    let (bind_addr, bind_port) = parse_bind_spec(bind)?;
    let (target_host, target_port_s) = target.rsplit_once(':')?;
    let target_port = target_port_s.parse::<u16>().ok()?;
    Some((
        bind_addr,
        bind_port,
        target_host.trim_matches(['[', ']']).to_string(),
        target_port,
    ))
}

pub fn import_ssh_config_str(
    content: &str,
    base_dir: Option<&Path>,
    vault_id: Uuid,
    existing_keys: &[SshKeyRecord],
    hlc: HlcTimestamp,
) -> Result<ImportedSshConfig> {
    let mut blocks = Vec::new();
    let mut warnings = Vec::new();
    parse_blocks(content, base_dir, &mut blocks, &mut warnings);

    let mut wildcard_defaults: Option<RawHostBlock> = None;
    let mut concrete_blocks = Vec::new();
    for b in blocks {
        if b.patterns.iter().any(|p| p == "*") {
            wildcard_defaults = Some(b);
        } else {
            concrete_blocks.push(b);
        }
    }

    let mut hosts = Vec::new();
    let mut identities = Vec::new();
    let mut tunnels = Vec::new();
    let mut ident_cache: HashMap<(String, Option<String>), Uuid> = HashMap::new();
    let mut label_to_host_id: HashMap<String, Uuid> = HashMap::new();
    let mut pending_jumps: Vec<(usize, String)> = Vec::new();

    for b in concrete_blocks {
        let Some(label) = b.patterns.iter().find(|p| !p.contains('*') && !p.contains('?')).cloned() else {
            continue;
        };
        let address = b
            .hostname
            .clone()
            .or_else(|| wildcard_defaults.as_ref().and_then(|w| w.hostname.clone()))
            .unwrap_or_else(|| label.clone());

        let user = b
            .user
            .clone()
            .or_else(|| wildcard_defaults.as_ref().and_then(|w| w.user.clone()));

        let ident_file = b
            .identity_file
            .clone()
            .or_else(|| wildcard_defaults.as_ref().and_then(|w| w.identity_file.clone()));

        let identity_id = if let Some(u) = &user {
            let cache_key = (u.clone(), ident_file.clone());
            if let Some(&id) = ident_cache.get(&cache_key) {
                Some(id)
            } else {
                let matched_key = ident_file.as_ref().and_then(|path| {
                    let fname = Path::new(path).file_name().and_then(|s| s.to_str()).unwrap_or(path);
                    existing_keys
                        .iter()
                        .find(|k| k.label == fname || k.label == *path)
                        .map(|k| k.id)
                });
                let ident = Identity {
                    id: Uuid::now_v7(),
                    vault_id,
                    label: format!("{u}@ssh-config"),
                    username: u.clone(),
                    password: None,
                    key_id: matched_key,
                    tags: vec!["ssh-config".into()],
                    updated_hlc: hlc.clone(),
                    deleted: false,
                };
                let id = ident.id;
                ident_cache.insert(cache_key, id);
                identities.push(ident);
                Some(id)
            }
        } else {
            None
        };

        let mut host = Host::new_ssh(vault_id, &label, address, hlc.clone());
        host.username_override = user;
        host.identity_id = identity_id;
        host.ssh = SshOverrides {
            port: b.port.or_else(|| wildcard_defaults.as_ref().and_then(|w| w.port)),
            keepalive_secs: b
                .server_alive_interval
                .or_else(|| wildcard_defaults.as_ref().and_then(|w| w.server_alive_interval)),
            server_alive_count_max: b
                .server_alive_count_max
                .or_else(|| wildcard_defaults.as_ref().and_then(|w| w.server_alive_count_max)),
            compression: b
                .compression
                .or_else(|| wildcard_defaults.as_ref().and_then(|w| w.compression)),
            agent_forwarding: b
                .forward_agent
                .or_else(|| wildcard_defaults.as_ref().and_then(|w| w.forward_agent)),
            send_env: if b.send_env.is_empty() {
                None
            } else {
                Some(b.send_env.clone())
            },
            ..Default::default()
        };
        if let Some(cmd) = b.proxy_command {
            host.proxy = Some(ProxyConfig::ProxyCommand { command: cmd });
        }
        host.tags.push("ssh-config".into());

        label_to_host_id.insert(label, host.id);
        let idx = hosts.len();
        if let Some(pj) = b.proxy_jump {
            pending_jumps.push((idx, pj));
        }

        for (bind_address, bind_port, target_host, target_port) in b.local_forwards {
            tunnels.push(PortForwardRule {
                id: Uuid::now_v7(),
                vault_id,
                label: format!("L:{bind_port}->{target_host}:{target_port}"),
                kind: PortForwardKind::Local,
                host_id: host.id,
                bind_address,
                bind_port,
                target_host,
                target_port,
                auto_start: false,
                tags: vec!["ssh-config".into()],
                updated_hlc: hlc.clone(),
                deleted: false,
            });
        }
        for (bind_address, bind_port, target_host, target_port) in b.remote_forwards {
            tunnels.push(PortForwardRule {
                id: Uuid::now_v7(),
                vault_id,
                label: format!("R:{bind_port}->{target_host}:{target_port}"),
                kind: PortForwardKind::Remote,
                host_id: host.id,
                bind_address,
                bind_port,
                target_host,
                target_port,
                auto_start: false,
                tags: vec!["ssh-config".into()],
                updated_hlc: hlc.clone(),
                deleted: false,
            });
        }
        for (bind_address, bind_port) in b.dynamic_forwards {
            tunnels.push(PortForwardRule {
                id: Uuid::now_v7(),
                vault_id,
                label: format!("SOCKS:{bind_port}"),
                kind: PortForwardKind::DynamicSocks,
                host_id: host.id,
                bind_address,
                bind_port,
                target_host: String::new(),
                target_port: 0,
                auto_start: false,
                tags: vec!["ssh-config".into()],
                updated_hlc: hlc.clone(),
                deleted: false,
            });
        }

        hosts.push(host);
    }

    for (idx, pj) in pending_jumps {
        let mut chain = Vec::new();
        for hop in pj.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            let hop_host = hop.rsplit_once('@').map(|(_, h)| h).unwrap_or(hop);
            if let Some(&hop_id) = label_to_host_id.get(hop_host) {
                chain.push(JumpHop { host_id: hop_id });
            } else {
                warnings.push(format!(
                    "ProxyJump target '{hop}' for host '{}' not found in ssh config",
                    hosts[idx].label
                ));
            }
        }
        if !chain.is_empty() {
            hosts[idx].jump_chain = Some(chain);
        }
    }

    Ok(ImportedSshConfig {
        hosts,
        identities,
        tunnels,
        warnings,
    })
}

pub fn export_ssh_config(
    hosts: &[EffectiveHostConfig],
    identities: &[Identity],
    tunnels: &[PortForwardRule],
) -> String {
    let ident_map: BTreeMap<Uuid, &Identity> = identities.iter().map(|i| (i.id, i)).collect();
    let host_label_map: BTreeMap<Uuid, &str> =
        hosts.iter().map(|h| (h.host_id, h.label.as_str())).collect();

    let mut out = String::from("# Generated by Nodus\n\n");
    for h in hosts {
        let alias = h.label.replace(' ', "-");
        out.push_str(&format!("Host {alias}\n"));
        out.push_str(&format!("    HostName {}\n", h.address));
        let user = h
            .username_override
            .as_deref()
            .or_else(|| h.identity_id.and_then(|id| ident_map.get(&id).map(|i| i.username.as_str())));
        if let Some(u) = user {
            out.push_str(&format!("    User {u}\n"));
        }
        if h.ssh.port != 22 {
            out.push_str(&format!("    Port {}\n", h.ssh.port));
        }
        if h.ssh.compression {
            out.push_str("    Compression yes\n");
        }
        if h.ssh.agent_forwarding {
            out.push_str("    ForwardAgent yes\n");
        }
        if h.ssh.keepalive_secs > 0 {
            out.push_str(&format!("    ServerAliveInterval {}\n", h.ssh.keepalive_secs));
        }
        if !h.jump_chain.is_empty() {
            let hops: Vec<String> = h
                .jump_chain
                .iter()
                .filter_map(|hop| host_label_map.get(&hop.host_id).map(|l| l.replace(' ', "-")))
                .collect();
            if !hops.is_empty() {
                out.push_str(&format!("    ProxyJump {}\n", hops.join(",")));
            }
        }
        if let ProxyConfig::ProxyCommand { command } = &h.proxy {
            out.push_str(&format!("    ProxyCommand {command}\n"));
        }
        for t in tunnels.iter().filter(|t| t.host_id == h.host_id) {
            match t.kind {
                PortForwardKind::Local => out.push_str(&format!(
                    "    LocalForward {}:{} {}:{}\n",
                    t.bind_address, t.bind_port, t.target_host, t.target_port
                )),
                PortForwardKind::Remote => out.push_str(&format!(
                    "    RemoteForward {}:{} {}:{}\n",
                    t.bind_address, t.bind_port, t.target_host, t.target_port
                )),
                PortForwardKind::DynamicSocks => {
                    out.push_str(&format!("    DynamicForward {}:{}\n", t.bind_address, t.bind_port))
                }
            }
        }
        out.push('\n');
    }
    out
}
