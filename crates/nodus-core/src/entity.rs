use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::cloud::CloudIntegration;
use crate::hlc::HlcTimestamp;
use crate::host::{Host, HostGroup};
use crate::keychain::{Identity, KnownHost, SshKeyRecord};
use crate::logs::LogBookmark;
use crate::snippet::{Snippet, SnippetPackage};
use crate::tunnel::PortForwardRule;
use crate::workspace::Workspace;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum EntityType {
    Host,
    HostGroup,
    SshKey,
    Identity,
    KnownHost,
    Snippet,
    SnippetPackage,
    PortForward,
    Workspace,
    LogBookmark,
    CloudIntegration,
}

impl EntityType {
    pub fn as_str(self) -> &'static str {
        match self {
            EntityType::Host => "host",
            EntityType::HostGroup => "host_group",
            EntityType::SshKey => "ssh_key",
            EntityType::Identity => "identity",
            EntityType::KnownHost => "known_host",
            EntityType::Snippet => "snippet",
            EntityType::SnippetPackage => "snippet_package",
            EntityType::PortForward => "port_forward",
            EntityType::Workspace => "workspace",
            EntityType::LogBookmark => "log_bookmark",
            EntityType::CloudIntegration => "cloud_integration",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "host" => Some(Self::Host),
            "host_group" => Some(Self::HostGroup),
            "ssh_key" => Some(Self::SshKey),
            "identity" => Some(Self::Identity),
            "known_host" => Some(Self::KnownHost),
            "snippet" => Some(Self::Snippet),
            "snippet_package" => Some(Self::SnippetPackage),
            "port_forward" => Some(Self::PortForward),
            "workspace" => Some(Self::Workspace),
            "log_bookmark" => Some(Self::LogBookmark),
            "cloud_integration" => Some(Self::CloudIntegration),
            _ => None,
        }
    }
}

#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum VaultEntity {
    Host(Host),
    HostGroup(HostGroup),
    SshKey(SshKeyRecord),
    Identity(Identity),
    KnownHost(KnownHost),
    Snippet(Snippet),
    SnippetPackage(SnippetPackage),
    PortForward(PortForwardRule),
    Workspace(Workspace),
    LogBookmark(LogBookmark),
    CloudIntegration(CloudIntegration),
}

impl VaultEntity {
    pub fn id(&self) -> Uuid {
        match self {
            Self::Host(x) => x.id,
            Self::HostGroup(x) => x.id,
            Self::SshKey(x) => x.id,
            Self::Identity(x) => x.id,
            Self::KnownHost(x) => x.id,
            Self::Snippet(x) => x.id,
            Self::SnippetPackage(x) => x.id,
            Self::PortForward(x) => x.id,
            Self::Workspace(x) => x.id,
            Self::LogBookmark(x) => x.id,
            Self::CloudIntegration(x) => x.id,
        }
    }

    pub fn vault_id(&self) -> Uuid {
        match self {
            Self::Host(x) => x.vault_id,
            Self::HostGroup(x) => x.vault_id,
            Self::SshKey(x) => x.vault_id,
            Self::Identity(x) => x.vault_id,
            Self::KnownHost(x) => x.vault_id,
            Self::Snippet(x) => x.vault_id,
            Self::SnippetPackage(x) => x.vault_id,
            Self::PortForward(x) => x.vault_id,
            Self::Workspace(x) => x.vault_id,
            Self::LogBookmark(x) => x.vault_id,
            Self::CloudIntegration(x) => x.vault_id,
        }
    }

    pub fn entity_type(&self) -> EntityType {
        match self {
            Self::Host(_) => EntityType::Host,
            Self::HostGroup(_) => EntityType::HostGroup,
            Self::SshKey(_) => EntityType::SshKey,
            Self::Identity(_) => EntityType::Identity,
            Self::KnownHost(_) => EntityType::KnownHost,
            Self::Snippet(_) => EntityType::Snippet,
            Self::SnippetPackage(_) => EntityType::SnippetPackage,
            Self::PortForward(_) => EntityType::PortForward,
            Self::Workspace(_) => EntityType::Workspace,
            Self::LogBookmark(_) => EntityType::LogBookmark,
            Self::CloudIntegration(_) => EntityType::CloudIntegration,
        }
    }

    pub fn updated_hlc(&self) -> &HlcTimestamp {
        match self {
            Self::Host(x) => &x.updated_hlc,
            Self::HostGroup(x) => &x.updated_hlc,
            Self::SshKey(x) => &x.updated_hlc,
            Self::Identity(x) => &x.updated_hlc,
            Self::KnownHost(x) => &x.updated_hlc,
            Self::Snippet(x) => &x.updated_hlc,
            Self::SnippetPackage(x) => &x.updated_hlc,
            Self::PortForward(x) => &x.updated_hlc,
            Self::Workspace(x) => &x.updated_hlc,
            Self::LogBookmark(x) => &x.updated_hlc,
            Self::CloudIntegration(x) => &x.updated_hlc,
        }
    }

    pub fn is_deleted(&self) -> bool {
        match self {
            Self::Host(x) => x.deleted,
            Self::HostGroup(x) => x.deleted,
            Self::SshKey(x) => x.deleted,
            Self::Identity(x) => x.deleted,
            Self::KnownHost(x) => x.deleted,
            Self::Snippet(x) => x.deleted,
            Self::SnippetPackage(x) => x.deleted,
            Self::PortForward(x) => x.deleted,
            Self::Workspace(x) => x.deleted,
            Self::LogBookmark(x) => x.deleted,
            Self::CloudIntegration(x) => x.deleted,
        }
    }

    pub fn mark_deleted(&mut self, hlc: HlcTimestamp) {
        match self {
            Self::Host(x) => {
                x.deleted = true;
                x.updated_hlc = hlc;
            }
            Self::HostGroup(x) => {
                x.deleted = true;
                x.updated_hlc = hlc;
            }
            Self::SshKey(x) => {
                x.deleted = true;
                x.updated_hlc = hlc;
            }
            Self::Identity(x) => {
                x.deleted = true;
                x.updated_hlc = hlc;
            }
            Self::KnownHost(x) => {
                x.deleted = true;
                x.updated_hlc = hlc;
            }
            Self::Snippet(x) => {
                x.deleted = true;
                x.updated_hlc = hlc;
            }
            Self::SnippetPackage(x) => {
                x.deleted = true;
                x.updated_hlc = hlc;
            }
            Self::PortForward(x) => {
                x.deleted = true;
                x.updated_hlc = hlc;
            }
            Self::Workspace(x) => {
                x.deleted = true;
                x.updated_hlc = hlc;
            }
            Self::LogBookmark(x) => {
                x.deleted = true;
                x.updated_hlc = hlc;
            }
            Self::CloudIntegration(x) => {
                x.deleted = true;
                x.updated_hlc = hlc;
            }
        }
    }

    pub fn contains_secret(&self) -> bool {
        match self {
            Self::SshKey(k) => k.private_key_openssh.is_some() || k.passphrase.is_some(),
            Self::Identity(i) => i.password.is_some(),
            Self::CloudIntegration(_) => true,
            Self::Host(h) => matches!(
                h.proxy,
                Some(crate::host::ProxyConfig::HttpConnect {
                    password: Some(_),
                    ..
                }) | Some(crate::host::ProxyConfig::Socks5 {
                    password: Some(_),
                    ..
                })
            ),
            _ => false,
        }
    }
}
