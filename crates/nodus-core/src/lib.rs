pub mod cloud;
pub mod entity;
pub mod error;
pub mod hlc;
pub mod host;
pub mod keychain;
pub mod logs;
pub mod snippet;
pub mod theme;
pub mod tunnel;
pub mod vault;
pub mod workspace;

pub use cloud::*;
pub use entity::*;
pub use error::*;
pub use hlc::*;
pub use host::*;
pub use keychain::*;
pub use logs::*;
pub use snippet::*;
pub use theme::*;
pub use tunnel::*;
pub use vault::*;
pub use workspace::*;

/// Returns `true` if `url` targets a loopback host (`localhost`, `127.0.0.0/8`, or `::1`).
pub fn is_loopback_url(url: &str) -> bool {
    let after_scheme = url
        .split_once("://")
        .map(|(_, rest)| rest)
        .unwrap_or(url);
    let authority = after_scheme
        .split(['/', '?', '#'])
        .next()
        .unwrap_or("");
    let host_port = authority
        .rsplit_once('@')
        .map(|(_, hp)| hp)
        .unwrap_or(authority);
    let host = if let Some(rest) = host_port.strip_prefix('[') {
        rest.split(']').next().unwrap_or("")
    } else {
        host_port.split(':').next().unwrap_or("")
    };
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    host.parse::<std::net::IpAddr>()
        .is_ok_and(|ip| ip.is_loopback())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::{BTreeMap, HashMap};
    use uuid::Uuid;

    #[test]
    fn operator_role_allows_connect_forbids_reveal_and_write() {
        let role = VaultRole::Operator;
        assert!(role.has(VaultPermission::READ_METADATA));
        assert!(role.has(VaultPermission::CONNECT));
        assert!(role.has(VaultPermission::RUN_SNIPPET));
        assert!(role.has(VaultPermission::SFTP));
        assert!(!role.has(VaultPermission::REVEAL_SECRET));
        assert!(!role.has(VaultPermission::WRITE_ITEMS));
        assert!(!role.has(VaultPermission::MANAGE_MEMBERS));
    }

    #[test]
    fn recursive_group_inheritance_and_cycle_detection() {
        let vault_id = Uuid::now_v7();
        let root_id = Uuid::now_v7();
        let child_id = Uuid::now_v7();
        let root_ident = Uuid::now_v7();
        let child_snip = Uuid::now_v7();
        let hlc = HlcTimestamp::new(1000, 0, "node-a");

        let mut root_env = BTreeMap::new();
        root_env.insert("ENV".to_string(), "prod".to_string());
        root_env.insert("TEAM".to_string(), "platform".to_string());

        let root_group = HostGroup {
            id: root_id,
            vault_id,
            parent_id: None,
            name: "Production".into(),
            description: String::new(),
            tags: vec![],
            default_identity_id: Some(root_ident),
            default_jump_chain: None,
            default_proxy: None,
            default_ssh: SshOverrides {
                port: Some(2222),
                compression: Some(true),
                ..Default::default()
            },
            default_terminal_theme_id: Some("production-red-alert".into()),
            default_startup_snippet_id: None,
            default_env: root_env,
            updated_hlc: hlc.clone(),
            deleted: false,
        };

        let mut child_env = BTreeMap::new();
        child_env.insert("TEAM".to_string(), "payments".to_string());

        let child_group = HostGroup {
            id: child_id,
            vault_id,
            parent_id: Some(root_id),
            name: "EU-West".into(),
            description: String::new(),
            tags: vec![],
            default_identity_id: None,
            default_jump_chain: None,
            default_proxy: None,
            default_ssh: SshOverrides {
                keepalive_secs: Some(10),
                ..Default::default()
            },
            default_terminal_theme_id: None,
            default_startup_snippet_id: Some(child_snip),
            default_env: child_env,
            updated_hlc: hlc.clone(),
            deleted: false,
        };

        let mut host = Host::new_ssh(vault_id, "api-01", "10.0.1.5", hlc.clone());
        host.group_id = Some(child_id);
        host.ssh.port = Some(2200);

        let mut groups = HashMap::new();
        groups.insert(root_id, root_group);
        groups.insert(child_id, child_group);

        let eff = EffectiveHostConfig::resolve(&host, &groups).unwrap();
        assert_eq!(eff.identity_id, Some(root_ident));
        assert_eq!(
            eff.provenance.identity_id,
            FieldSource::InheritedFrom {
                group_id: root_id,
                group_name: "Production".into()
            }
        );
        assert_eq!(eff.ssh.port, 2200);
        assert_eq!(eff.provenance.ssh_port, FieldSource::Direct);
        assert_eq!(eff.ssh.keepalive_secs, 10);
        assert_eq!(eff.startup_snippet_id, Some(child_snip));
        assert_eq!(
            eff.terminal_theme_id.as_deref(),
            Some("production-red-alert")
        );
        assert_eq!(eff.env.get("ENV").map(String::as_str), Some("prod"));
        assert_eq!(eff.env.get("TEAM").map(String::as_str), Some("payments"));

        // Verify cycle detection
        groups.get_mut(&root_id).unwrap().parent_id = Some(child_id);
        assert!(matches!(
            EffectiveHostConfig::resolve(&host, &groups),
            Err(CoreError::GroupCycle(_))
        ));
    }

    #[test]
    fn workspace_split_caps_at_16_panes_and_collapses_on_close() {
        let mut layout = SplitNode::single(None, "pane-1");
        let first_id = layout.leaf_ids()[0];
        let mut ids = vec![first_id];

        for i in 2..=MAX_SPLIT_PANES {
            let target = *ids.last().unwrap();
            let new_id = layout
                .split_pane(target, SplitAxis::Horizontal, None, format!("pane-{i}"))
                .unwrap();
            ids.push(new_id);
        }
        assert_eq!(layout.pane_count(), MAX_SPLIT_PANES);

        let err = layout
            .split_pane(ids[0], SplitAxis::Vertical, None, "overflow")
            .unwrap_err();
        assert!(matches!(
            err,
            CoreError::MaxSplitPanesReached { max: 16 }
        ));

        layout.close_pane(ids.pop().unwrap()).unwrap();
        assert_eq!(layout.pane_count(), 15);
    }

    #[test]
    fn snippet_variable_extraction_and_rendering() {
        let script = "systemctl {{action:restart}} {{service}} && journalctl -u {{service}} -n {{lines:50}}";
        let vars = extract_variables(script);
        assert_eq!(vars.len(), 3);
        assert_eq!(vars[0].name, "action");
        assert_eq!(vars[0].default_value.as_deref(), Some("restart"));
        assert_eq!(vars[1].name, "service");
        assert_eq!(vars[1].default_value, None);

        let mut vals = BTreeMap::new();
        assert!(matches!(
            render_snippet(script, &vals),
            Err(CoreError::MissingSnippetVariable(ref v)) if v == "service"
        ));

        vals.insert("service".into(), "nginx".into());
        let rendered = render_snippet(script, &vals).unwrap();
        assert_eq!(
            rendered,
            "systemctl restart nginx && journalctl -u nginx -n 50"
        );
    }

    #[test]
    fn builtin_themes_include_25_plus_and_roundtrip_json() {
        let themes = builtin_themes();
        assert!(themes.len() >= 25);
        let prod = find_theme("production-red-alert").unwrap();
        let json = prod.to_json().unwrap();
        let parsed = TerminalTheme::from_json(&json).unwrap();
        assert_eq!(prod, parsed);
    }

    #[test]
    fn is_loopback_url_matches_local_addresses_only() {
        for url in [
            "http://127.0.0.1:8787",
            "http://localhost:11434/api/chat",
            "http://[::1]:8080",
            "http://u:p@127.0.0.1:9000/x",
            "http://127.1.2.3:80/foo",
            "http://LOCALHOST/bar",
        ] {
            assert!(is_loopback_url(url), "expected loopback for {url}");
        }
        for url in [
            "https://api.openai.com/v1",
            "https://localhost.example.com",
            "https://127.0.0.1.evil.com",
            "http://10.0.0.1:8787",
            "http://[::2]:8080",
        ] {
            assert!(!is_loopback_url(url), "expected non-loopback for {url}");
        }
    }
}
