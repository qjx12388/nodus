use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};
use uuid::Uuid;

use crate::cloud::CloudOrigin;
use crate::error::{CoreError, Result};
use crate::hlc::HlcTimestamp;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum ProtocolKind {
    #[default]
    Ssh,
    Mosh,
    Telnet,
    Serial,
    Local,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum MoshPredictMode {
    #[default]
    Adaptive,
    Always,
    Never,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum SerialParity {
    #[default]
    None,
    Odd,
    Even,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum SerialFlowControl {
    #[default]
    None,
    Software,
    Hardware,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum SerialLineEnding {
    #[default]
    Lf,
    Cr,
    CrLf,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SshOptions {
    pub port: u16,
    pub keepalive_secs: u16,
    pub server_alive_count_max: u8,
    pub connect_timeout_secs: u16,
    pub compression: bool,
    pub agent_forwarding: bool,
    pub x11_forwarding: bool,
    pub prefer_pq_kex: bool,
    pub charset: String,
    pub send_env: Vec<String>,
}

impl Default for SshOptions {
    fn default() -> Self {
        Self {
            port: 22,
            keepalive_secs: 30,
            server_alive_count_max: 3,
            connect_timeout_secs: 15,
            compression: false,
            agent_forwarding: false,
            x11_forwarding: false,
            prefer_pq_kex: true,
            charset: "UTF-8".to_string(),
            send_env: vec!["LANG".to_string(), "LC_*".to_string()],
        }
    }
}

/// Optional per-host SSH overrides; unset fields inherit from ancestor groups.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct SshOverrides {
    pub port: Option<u16>,
    pub keepalive_secs: Option<u16>,
    pub server_alive_count_max: Option<u8>,
    pub connect_timeout_secs: Option<u16>,
    pub compression: Option<bool>,
    pub agent_forwarding: Option<bool>,
    pub x11_forwarding: Option<bool>,
    pub prefer_pq_kex: Option<bool>,
    pub charset: Option<String>,
    pub send_env: Option<Vec<String>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MoshOptions {
    pub udp_port_range: Option<String>,
    pub server_path: String,
    pub predict_mode: MoshPredictMode,
}

impl Default for MoshOptions {
    fn default() -> Self {
        Self {
            udp_port_range: None,
            server_path: "mosh-server".to_string(),
            predict_mode: MoshPredictMode::Adaptive,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TelnetOptions {
    pub port: u16,
    pub term_type: String,
}

impl Default for TelnetOptions {
    fn default() -> Self {
        Self {
            port: 23,
            term_type: "xterm-256color".to_string(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SerialOptions {
    pub port_path: String,
    pub baud_rate: u32,
    pub data_bits: u8,
    pub parity: SerialParity,
    pub stop_bits: u8,
    pub flow_control: SerialFlowControl,
    pub local_echo: bool,
    pub line_ending: SerialLineEnding,
}

impl Default for SerialOptions {
    fn default() -> Self {
        Self {
            port_path: String::new(),
            baud_rate: 115_200,
            data_bits: 8,
            parity: SerialParity::None,
            stop_bits: 1,
            flow_control: SerialFlowControl::None,
            local_echo: false,
            line_ending: SerialLineEnding::Lf,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JumpHop {
    pub host_id: Uuid,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum ProxyConfig {
    #[default]
    None,
    HttpConnect {
        host: String,
        port: u16,
        username: Option<String>,
        password: Option<String>,
    },
    Socks4 {
        host: String,
        port: u16,
    },
    Socks5 {
        host: String,
        port: u16,
        username: Option<String>,
        password: Option<String>,
    },
    ProxyCommand {
        command: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostGroup {
    pub id: Uuid,
    pub vault_id: Uuid,
    pub parent_id: Option<Uuid>,
    pub name: String,
    pub description: String,
    pub tags: Vec<String>,
    pub default_identity_id: Option<Uuid>,
    pub default_jump_chain: Option<Vec<JumpHop>>,
    pub default_proxy: Option<ProxyConfig>,
    pub default_ssh: SshOverrides,
    pub default_terminal_theme_id: Option<String>,
    pub default_startup_snippet_id: Option<Uuid>,
    pub default_env: BTreeMap<String, String>,
    pub updated_hlc: HlcTimestamp,
    pub deleted: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Host {
    pub id: Uuid,
    pub vault_id: Uuid,
    pub group_id: Option<Uuid>,
    pub label: String,
    pub address: String,
    pub protocol: ProtocolKind,
    pub username_override: Option<String>,
    pub identity_id: Option<Uuid>,
    pub jump_chain: Option<Vec<JumpHop>>,
    pub proxy: Option<ProxyConfig>,
    pub ssh: SshOverrides,
    pub mosh: MoshOptions,
    pub telnet: TelnetOptions,
    pub serial: SerialOptions,
    pub terminal_theme_id: Option<String>,
    pub startup_snippet_id: Option<Uuid>,
    pub env: BTreeMap<String, String>,
    pub tags: Vec<String>,
    pub notes: String,
    pub cloud_origin: Option<CloudOrigin>,
    pub stale: bool,
    pub updated_hlc: HlcTimestamp,
    pub deleted: bool,
}

impl Host {
    pub fn new_ssh(
        vault_id: Uuid,
        label: impl Into<String>,
        address: impl Into<String>,
        hlc: HlcTimestamp,
    ) -> Self {
        Self {
            id: Uuid::now_v7(),
            vault_id,
            group_id: None,
            label: label.into(),
            address: address.into(),
            protocol: ProtocolKind::Ssh,
            username_override: None,
            identity_id: None,
            jump_chain: None,
            proxy: None,
            ssh: SshOverrides::default(),
            mosh: MoshOptions::default(),
            telnet: TelnetOptions::default(),
            serial: SerialOptions::default(),
            terminal_theme_id: None,
            startup_snippet_id: None,
            env: BTreeMap::new(),
            tags: Vec::new(),
            notes: String::new(),
            cloud_origin: None,
            stale: false,
            updated_hlc: hlc,
            deleted: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum FieldSource {
    Direct,
    InheritedFrom { group_id: Uuid, group_name: String },
    Default,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EffectiveProvenance {
    pub identity_id: FieldSource,
    pub jump_chain: FieldSource,
    pub proxy: FieldSource,
    pub ssh_port: FieldSource,
    pub keepalive_secs: FieldSource,
    pub compression: FieldSource,
    pub agent_forwarding: FieldSource,
    pub terminal_theme_id: FieldSource,
    pub startup_snippet_id: FieldSource,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EffectiveHostConfig {
    pub host_id: Uuid,
    pub vault_id: Uuid,
    pub label: String,
    pub address: String,
    pub protocol: ProtocolKind,
    pub username_override: Option<String>,
    pub identity_id: Option<Uuid>,
    pub jump_chain: Vec<JumpHop>,
    pub proxy: ProxyConfig,
    pub ssh: SshOptions,
    pub mosh: MoshOptions,
    pub telnet: TelnetOptions,
    pub serial: SerialOptions,
    pub terminal_theme_id: Option<String>,
    pub startup_snippet_id: Option<Uuid>,
    pub env: BTreeMap<String, String>,
    pub provenance: EffectiveProvenance,
}

impl EffectiveHostConfig {
    /// Resolve all inheritable properties across ancestor `HostGroup`s (root -> nearest parent -> host).
    pub fn resolve(host: &Host, groups_by_id: &HashMap<Uuid, HostGroup>) -> Result<Self> {
        let mut chain: Vec<&HostGroup> = Vec::new();
        let mut seen = HashSet::new();
        let mut cursor = host.group_id;
        while let Some(gid) = cursor {
            if !seen.insert(gid) {
                return Err(CoreError::GroupCycle(gid));
            }
            if let Some(group) = groups_by_id.get(&gid) {
                chain.push(group);
                cursor = group.parent_id;
            } else {
                break;
            }
        }
        // Reverse so root group is applied first and nearest parent / host override wins.
        chain.reverse();

        let defaults = SshOptions::default();

        let mut identity_id = None;
        let mut identity_src = FieldSource::Default;
        let mut jump_chain = Vec::new();
        let mut jump_src = FieldSource::Default;
        let mut proxy = ProxyConfig::None;
        let mut proxy_src = FieldSource::Default;
        let mut terminal_theme_id = None;
        let mut theme_src = FieldSource::Default;
        let mut startup_snippet_id = None;
        let mut snippet_src = FieldSource::Default;
        let mut env = BTreeMap::new();

        let mut ssh = defaults.clone();
        let mut port_src = FieldSource::Default;
        let mut keepalive_src = FieldSource::Default;
        let mut compression_src = FieldSource::Default;
        let mut agent_fwd_src = FieldSource::Default;

        for g in &chain {
            let src = || FieldSource::InheritedFrom {
                group_id: g.id,
                group_name: g.name.clone(),
            };
            if let Some(id) = g.default_identity_id {
                identity_id = Some(id);
                identity_src = src();
            }
            if let Some(jc) = &g.default_jump_chain {
                jump_chain = jc.clone();
                jump_src = src();
            }
            if let Some(p) = &g.default_proxy {
                proxy = p.clone();
                proxy_src = src();
            }
            if let Some(t) = &g.default_terminal_theme_id {
                terminal_theme_id = Some(t.clone());
                theme_src = src();
            }
            if let Some(s) = g.default_startup_snippet_id {
                startup_snippet_id = Some(s);
                snippet_src = src();
            }
            for (k, v) in &g.default_env {
                env.insert(k.clone(), v.clone());
            }

            if let Some(p) = g.default_ssh.port {
                ssh.port = p;
                port_src = src();
            }
            if let Some(k) = g.default_ssh.keepalive_secs {
                ssh.keepalive_secs = k;
                keepalive_src = src();
            }
            if let Some(c) = g.default_ssh.server_alive_count_max {
                ssh.server_alive_count_max = c;
            }
            if let Some(t) = g.default_ssh.connect_timeout_secs {
                ssh.connect_timeout_secs = t;
            }
            if let Some(c) = g.default_ssh.compression {
                ssh.compression = c;
                compression_src = src();
            }
            if let Some(a) = g.default_ssh.agent_forwarding {
                ssh.agent_forwarding = a;
                agent_fwd_src = src();
            }
            if let Some(x) = g.default_ssh.x11_forwarding {
                ssh.x11_forwarding = x;
            }
            if let Some(pq) = g.default_ssh.prefer_pq_kex {
                ssh.prefer_pq_kex = pq;
            }
            if let Some(ch) = &g.default_ssh.charset {
                ssh.charset = ch.clone();
            }
            if let Some(se) = &g.default_ssh.send_env {
                ssh.send_env = se.clone();
            }
        }

        if let Some(id) = host.identity_id {
            identity_id = Some(id);
            identity_src = FieldSource::Direct;
        }
        if let Some(jc) = &host.jump_chain {
            jump_chain = jc.clone();
            jump_src = FieldSource::Direct;
        }
        if let Some(p) = &host.proxy {
            proxy = p.clone();
            proxy_src = FieldSource::Direct;
        }
        if let Some(t) = &host.terminal_theme_id {
            terminal_theme_id = Some(t.clone());
            theme_src = FieldSource::Direct;
        }
        if let Some(s) = host.startup_snippet_id {
            startup_snippet_id = Some(s);
            snippet_src = FieldSource::Direct;
        }
        for (k, v) in &host.env {
            env.insert(k.clone(), v.clone());
        }

        if let Some(p) = host.ssh.port {
            ssh.port = p;
            port_src = FieldSource::Direct;
        }
        if let Some(k) = host.ssh.keepalive_secs {
            ssh.keepalive_secs = k;
            keepalive_src = FieldSource::Direct;
        }
        if let Some(c) = host.ssh.server_alive_count_max {
            ssh.server_alive_count_max = c;
        }
        if let Some(t) = host.ssh.connect_timeout_secs {
            ssh.connect_timeout_secs = t;
        }
        if let Some(c) = host.ssh.compression {
            ssh.compression = c;
            compression_src = FieldSource::Direct;
        }
        if let Some(a) = host.ssh.agent_forwarding {
            ssh.agent_forwarding = a;
            agent_fwd_src = FieldSource::Direct;
        }
        if let Some(x) = host.ssh.x11_forwarding {
            ssh.x11_forwarding = x;
        }
        if let Some(pq) = host.ssh.prefer_pq_kex {
            ssh.prefer_pq_kex = pq;
        }
        if let Some(ch) = &host.ssh.charset {
            ssh.charset = ch.clone();
        }
        if let Some(se) = &host.ssh.send_env {
            ssh.send_env = se.clone();
        }

        Ok(Self {
            host_id: host.id,
            vault_id: host.vault_id,
            label: host.label.clone(),
            address: host.address.clone(),
            protocol: host.protocol,
            username_override: host.username_override.clone(),
            identity_id,
            jump_chain,
            proxy,
            ssh,
            mosh: host.mosh.clone(),
            telnet: host.telnet.clone(),
            serial: host.serial.clone(),
            terminal_theme_id,
            startup_snippet_id,
            env,
            provenance: EffectiveProvenance {
                identity_id: identity_src,
                jump_chain: jump_src,
                proxy: proxy_src,
                ssh_port: port_src,
                keepalive_secs: keepalive_src,
                compression: compression_src,
                agent_forwarding: agent_fwd_src,
                terminal_theme_id: theme_src,
                startup_snippet_id: snippet_src,
            },
        })
    }
}
