pub mod cloud;
pub mod hosts;
pub mod keychain;
pub mod known_hosts;
pub mod logs;
pub mod port_forwarding;
pub mod settings;
pub mod snippets;
pub mod team_audit;

use std::collections::{BTreeMap, HashSet};
use std::sync::{Arc, Mutex};

use gpui::{
    AppContext as _, Context, Entity, InteractiveElement as _, IntoElement, ParentElement as _,
    Render, StatefulInteractiveElement as _, Styled, Window, div, prelude::FluentBuilder as _, px,
};
use gpui_component::button::{Button, ButtonVariants as _};
use gpui_component::input::{InputEvent, InputState, TextareaState};
use gpui_component::{ActiveTheme as _, StyledExt as _, h_flex, v_flex};
use gpui_kit_assets::IconName;
use nodus_core::{KeyAlgorithm, PortForwardKind, ProtocolKind, VaultRole};
use nodus_terminal::{AsciicastRecording, TerminalEngine};
use uuid::Uuid;

use crate::state::{DesktopState, RefreshCallback, SnippetExecutionOutcome, VaultSection};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostSortMode {
    LabelAsc,
    Protocol,
    Address,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostDrawerMode {
    Hidden,
    Inspector,
    Create,
    Edit(Uuid),
}

pub struct VaultView {
    pub desktop_state: Arc<Mutex<DesktopState>>,
    pub on_refresh: RefreshCallback,

    // Hosts & Groups state
    pub host_search_input: Entity<InputState>,
    pub selected_group_filter: Option<Uuid>,
    pub selected_host_id: Option<Uuid>,
    pub host_grid_mode: bool,
    pub host_sort_mode: HostSortMode,
    pub host_drawer_mode: HostDrawerMode,
    pub host_advanced_open: bool,
    pub show_group_form: bool,
    pub show_key_form: bool,
    pub show_ident_form: bool,
    pub show_ppk_form: bool,
    pub show_tunnel_form: bool,
    pub show_snippet_form: bool,
    pub show_theme_json: bool,
    pub show_cloud_aws_form: bool,
    pub show_cloud_do_form: bool,
    pub new_host_label: Entity<InputState>,
    pub new_host_addr: Entity<InputState>,
    pub new_host_port: Entity<InputState>,
    pub new_host_user: Entity<InputState>,
    pub new_host_tags: Entity<InputState>,
    pub new_host_keepalive: Entity<InputState>,
    pub new_host_notes: Entity<TextareaState>,
    pub new_host_protocol: ProtocolKind,
    pub new_host_group_id: Option<Uuid>,
    pub new_host_identity_id: Option<Uuid>,
    pub new_host_jump_host_id: Option<Uuid>,
    pub new_host_theme_id: Option<String>,
    pub new_host_startup_snippet_id: Option<Uuid>,
    pub new_host_compression: bool,
    pub new_host_agent_fwd: bool,
    pub new_group_name: Entity<InputState>,
    pub new_group_default_port: Entity<InputState>,

    // Keychain state
    pub new_key_label: Entity<InputState>,
    pub new_key_alg: KeyAlgorithm,
    pub ppk_label: Entity<InputState>,
    pub ppk_content: Entity<TextareaState>,
    pub ppk_passphrase: Entity<InputState>,
    pub new_ident_label: Entity<InputState>,
    pub new_ident_user: Entity<InputState>,
    pub new_ident_pass: Entity<InputState>,
    pub deploy_target_host_id: Option<Uuid>,
    pub revealed_key_public: Option<(String, String)>,

    // Port forwarding state
    pub new_tunnel_label: Entity<InputState>,
    pub new_tunnel_kind: PortForwardKind,
    pub new_tunnel_bind_port: Entity<InputState>,
    pub new_tunnel_target_host: Entity<InputState>,
    pub new_tunnel_target_port: Entity<InputState>,
    pub new_tunnel_host_id: Option<Uuid>,

    // Snippets state
    pub new_snip_name: Entity<InputState>,
    pub new_snip_desc: Entity<InputState>,
    pub new_snip_script: Entity<TextareaState>,
    pub selected_snippet_id: Option<Uuid>,
    pub snip_var_inputs: BTreeMap<String, String>,
    pub snip_var_key: Entity<InputState>,
    pub snip_var_val: Entity<InputState>,
    pub snip_target_hosts: HashSet<Uuid>,
    pub snip_outcomes: Vec<SnippetExecutionOutcome>,

    // Logs & Replay state
    pub selected_log_path: Option<String>,
    pub selected_log_text: Option<String>,
    pub cast_recording: Option<AsciicastRecording>,
    pub cast_frame_cursor: usize,
    pub cast_playing: bool,
    pub cast_speed: f64,
    pub cast_engine: Arc<Mutex<TerminalEngine>>,

    // Settings inputs
    pub custom_theme_json: Entity<TextareaState>,
    pub ssh_config_path_input: Entity<InputState>,
    pub backup_path_input: Entity<InputState>,
    pub backup_pass_input: Entity<InputState>,
    pub ssh_export_preview: Option<String>,
    pub sync_url_input: Entity<InputState>,
    pub sync_email_input: Entity<InputState>,
    pub sync_password_input: Entity<InputState>,
    pub sync_totp_input: Entity<InputState>,
    pub new_team_name_input: Entity<InputState>,
    pub new_team_vault_input: Entity<InputState>,
    pub invite_email_input: Entity<InputState>,
    pub invite_role: VaultRole,
    pub ai_endpoint_input: Entity<InputState>,
    pub ai_model_input: Entity<InputState>,
    pub ai_api_key_input: Entity<InputState>,

    // Cloud inputs
    pub cloud_aws_name_input: Entity<InputState>,
    pub cloud_aws_ak_input: Entity<InputState>,
    pub cloud_aws_sk_input: Entity<InputState>,
    pub cloud_aws_regions_input: Entity<InputState>,
    pub cloud_aws_lightsail: bool,
    pub cloud_do_name_input: Entity<InputState>,
    pub cloud_do_token_input: Entity<InputState>,
    _subs: Vec<gpui::Subscription>,
}

impl VaultView {
    pub fn new(
        desktop_state: Arc<Mutex<DesktopState>>,
        on_refresh: RefreshCallback,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let (sync_url, sync_email, ai_ep, ai_model, backup_default) = {
            let ds = desktop_state.lock().unwrap();
            (
                ds.prefs.sync_server_url.clone(),
                ds.prefs.sync_email.clone(),
                ds.prefs.ai_endpoint.clone(),
                ds.prefs.ai_model.clone(),
                ds.paths
                    .data_dir
                    .join("backup.nodusvault")
                    .to_string_lossy()
                    .to_string(),
            )
        };

        let host_search_input = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder("Search hosts, tags, or type user@host[:port] to quick connect...")
        });
        let sub_host_search = cx.subscribe_in(&host_search_input, window, |this, _, ev: &InputEvent, window, cx| {
            match ev {
                InputEvent::Change => {
                    cx.notify();
                }
                InputEvent::PressEnter { .. } => {
                    let raw = this.host_search_input.read(cx).value().trim().to_string();
                    if DesktopState::parse_quick_connect(&raw).is_some() {
                        {
                            let mut ds = this.desktop_state.lock().unwrap();
                            if let Err(e) = ds.open_quick_connect(&raw, false) {
                                ds.last_error = Some(e.to_string());
                            }
                        }
                        (this.on_refresh)(window, cx);
                    }
                }
                _ => {}
            }
        });
        let new_host_label = cx.new(|cx| InputState::new(window, cx).placeholder("Label (e.g. prod-web-01)"));
        let new_host_addr = cx.new(|cx| InputState::new(window, cx).placeholder("Host / IP (e.g. 10.0.1.24)"));
        let new_host_port = cx.new(|cx| {
            let mut i = InputState::new(window, cx).placeholder("Port");
            i.set_value("22", window, cx);
            i
        });
        let new_host_user = cx.new(|cx| InputState::new(window, cx).placeholder("Username (optional)"));
        let new_host_tags = cx.new(|cx| InputState::new(window, cx).placeholder("Tags comma-separated"));
        let new_host_keepalive = cx.new(|cx| {
            let mut i = InputState::new(window, cx).placeholder("Keepalive (s)");
            i.set_value("30", window, cx);
            i
        });
        let new_host_notes = cx.new(|cx| TextareaState::new(window, cx).placeholder("Runbook / host notes..."));
        let new_group_name = cx.new(|cx| InputState::new(window, cx).placeholder("New Group Name"));
        let new_group_default_port = cx.new(|cx| InputState::new(window, cx).placeholder("Default SSH Port (optional)"));

        let new_key_label = cx.new(|cx| InputState::new(window, cx).placeholder("Key Label (e.g. prod-ed25519)"));
        let ppk_label = cx.new(|cx| InputState::new(window, cx).placeholder("Imported PPK Label"));
        let ppk_content = cx.new(|cx| TextareaState::new(window, cx).placeholder("Paste PuTTY-User-File-3 contents..."));
        let ppk_passphrase = cx.new(|cx| InputState::new(window, cx).placeholder("PPK Passphrase (optional)").masked(true));
        let new_ident_label = cx.new(|cx| InputState::new(window, cx).placeholder("Identity Label"));
        let new_ident_user = cx.new(|cx| InputState::new(window, cx).placeholder("Username (e.g. ubuntu)"));
        let new_ident_pass = cx.new(|cx| InputState::new(window, cx).placeholder("Password (optional)").masked(true));

        let new_tunnel_label = cx.new(|cx| InputState::new(window, cx).placeholder("Tunnel Label (e.g. Postgres Prod)"));
        let new_tunnel_bind_port = cx.new(|cx| {
            let mut i = InputState::new(window, cx).placeholder("Bind Port");
            i.set_value("15432", window, cx);
            i
        });
        let new_tunnel_target_host = cx.new(|cx| {
            let mut i = InputState::new(window, cx).placeholder("Target Host");
            i.set_value("127.0.0.1", window, cx);
            i
        });
        let new_tunnel_target_port = cx.new(|cx| {
            let mut i = InputState::new(window, cx).placeholder("Target Port");
            i.set_value("5432", window, cx);
            i
        });

        let new_snip_name = cx.new(|cx| InputState::new(window, cx).placeholder("Snippet Name"));
        let new_snip_desc = cx.new(|cx| InputState::new(window, cx).placeholder("Description"));
        let new_snip_script = cx.new(|cx| {
            TextareaState::new(window, cx).placeholder("e.g. journalctl -u {{service:nginx}} -n {{lines:50}}")
        });
        let snip_var_key = cx.new(|cx| InputState::new(window, cx).placeholder("var name"));
        let snip_var_val = cx.new(|cx| InputState::new(window, cx).placeholder("value"));

        let custom_theme_json = cx.new(|cx| TextareaState::new(window, cx).placeholder("Paste Nodus JSON theme..."));
        let ssh_config_path_input = cx.new(|cx| InputState::new(window, cx).placeholder("~/.ssh/config (leave blank for default)"));
        let backup_path_input = cx.new(|cx| {
            let mut i = InputState::new(window, cx).placeholder("Backup path");
            i.set_value(&backup_default, window, cx);
            i
        });
        let backup_pass_input = cx.new(|cx| InputState::new(window, cx).placeholder("Backup Password").masked(true));
        let sync_url_input = cx.new(|cx| {
            let mut i = InputState::new(window, cx).placeholder("http://127.0.0.1:8787");
            i.set_value(&sync_url, window, cx);
            i
        });
        let sync_email_input = cx.new(|cx| {
            let mut i = InputState::new(window, cx).placeholder("Email");
            i.set_value(&sync_email, window, cx);
            i
        });
        let sync_password_input = cx.new(|cx| InputState::new(window, cx).placeholder("Account Password").masked(true));
        let sync_totp_input = cx.new(|cx| InputState::new(window, cx).placeholder("2FA code"));
        let new_team_name_input = cx.new(|cx| InputState::new(window, cx).placeholder("New Team Name (e.g. Platform Ops)"));
        let new_team_vault_input = cx.new(|cx| InputState::new(window, cx).placeholder("Team Vault Name (e.g. Prod Fleet)"));
        let invite_email_input = cx.new(|cx| InputState::new(window, cx).placeholder("Member Email"));
        let ai_endpoint_input = cx.new(|cx| {
            let mut i = InputState::new(window, cx).placeholder("https://api.openai.com/v1 or http://localhost:11434");
            i.set_value(&ai_ep, window, cx);
            i
        });
        let ai_model_input = cx.new(|cx| {
            let mut i = InputState::new(window, cx).placeholder("gpt-4o-mini");
            i.set_value(&ai_model, window, cx);
            i
        });
        let ai_api_key_input = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder("API Key (keychain)")
                .masked(true)
        });
        let cloud_aws_name_input = cx.new(|cx| InputState::new(window, cx).placeholder("Account Name (e.g. AWS Prod)"));
        let cloud_aws_ak_input = cx.new(|cx| InputState::new(window, cx).placeholder("AWS Access Key ID"));
        let cloud_aws_sk_input = cx.new(|cx| InputState::new(window, cx).placeholder("AWS Secret Access Key").masked(true));
        let cloud_aws_regions_input = cx.new(|cx| {
            let mut i = InputState::new(window, cx).placeholder("us-east-1,us-west-2");
            i.set_value("us-east-1", window, cx);
            i
        });
        let cloud_do_name_input = cx.new(|cx| InputState::new(window, cx).placeholder("Name (e.g. DO Production)"));
        let cloud_do_token_input = cx.new(|cx| InputState::new(window, cx).placeholder("DigitalOcean Personal Access Token").masked(true));

        Self {
            desktop_state,
            on_refresh,
            host_search_input,
            selected_group_filter: None,
            selected_host_id: None,
            host_grid_mode: true,
            host_sort_mode: HostSortMode::LabelAsc,
            host_drawer_mode: HostDrawerMode::Hidden,
            host_advanced_open: false,
            show_group_form: false,
            show_key_form: false,
            show_ident_form: false,
            show_ppk_form: false,
            show_tunnel_form: false,
            show_snippet_form: false,
            show_theme_json: false,
            show_cloud_aws_form: false,
            show_cloud_do_form: false,
            new_host_label,
            new_host_addr,
            new_host_port,
            new_host_user,
            new_host_tags,
            new_host_keepalive,
            new_host_notes,
            new_host_protocol: ProtocolKind::Ssh,
            new_host_group_id: None,
            new_host_identity_id: None,
            new_host_jump_host_id: None,
            new_host_theme_id: None,
            new_host_startup_snippet_id: None,
            new_host_compression: false,
            new_host_agent_fwd: false,
            new_group_name,
            new_group_default_port,
            new_key_label,
            new_key_alg: KeyAlgorithm::Ed25519,
            ppk_label,
            ppk_content,
            ppk_passphrase,
            new_ident_label,
            new_ident_user,
            new_ident_pass,
            deploy_target_host_id: None,
            revealed_key_public: None,
            new_tunnel_label,
            new_tunnel_kind: PortForwardKind::Local,
            new_tunnel_bind_port,
            new_tunnel_target_host,
            new_tunnel_target_port,
            new_tunnel_host_id: None,
            new_snip_name,
            new_snip_desc,
            new_snip_script,
            selected_snippet_id: None,
            snip_var_inputs: BTreeMap::new(),
            snip_var_key,
            snip_var_val,
            snip_target_hosts: HashSet::new(),
            snip_outcomes: Vec::new(),
            selected_log_path: None,
            selected_log_text: None,
            cast_recording: None,
            cast_frame_cursor: 0,
            cast_playing: false,
            cast_speed: 1.0,
            cast_engine: Arc::new(Mutex::new(TerminalEngine::new(96, 26, 2000))),
            custom_theme_json,
            ssh_config_path_input,
            backup_path_input,
            backup_pass_input,
            ssh_export_preview: None,
            sync_url_input,
            sync_email_input,
            sync_password_input,
            sync_totp_input,
            new_team_name_input,
            new_team_vault_input,
            invite_email_input,
            invite_role: VaultRole::Operator,
            ai_endpoint_input,
            ai_model_input,
            ai_api_key_input,
            cloud_aws_name_input,
            cloud_aws_ak_input,
            cloud_aws_sk_input,
            cloud_aws_regions_input,
            cloud_aws_lightsail: true,
            cloud_do_name_input,
            cloud_do_token_input,
            _subs: vec![sub_host_search],
        }
    }

    /// Advance asciicast replay when `cast_playing` is active; returns `true` if UI should repaint.
    pub fn tick_replay(&mut self, theme: &nodus_core::TerminalTheme) -> bool {
        if !self.cast_playing {
            return false;
        }
        let Some(rec) = &self.cast_recording else {
            self.cast_playing = false;
            return true;
        };
        let steps = (self.cast_speed.max(1.0) as usize).min(8);
        let mut eng = self.cast_engine.lock().unwrap();
        let mut advanced = false;
        for _ in 0..steps {
            if let Some(frame) = rec.frames.get(self.cast_frame_cursor) {
                if frame.event_type == "o" {
                    let _ = eng.feed_bytes(frame.data.as_bytes());
                }
                self.cast_frame_cursor += 1;
                advanced = true;
            } else {
                self.cast_playing = false;
                advanced = true;
                break;
            }
        }
        let _ = theme;
        advanced
    }
}

impl Render for VaultView {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let (section, vaults, active_vid, counts, sync_email, is_authed) = {
            let st = self.desktop_state.lock().unwrap();
            let vaults = st
                .store
                .lock()
                .unwrap()
                .as_ref()
                .and_then(|s| s.list_vaults().ok())
                .unwrap_or_default();
            let (sync_email, is_authed) = if let Some(sc) = &st.sync_client
                && let Some(sess) = sc.current_session()
            {
                (sess.email, true)
            } else if !st.prefs.sync_email.trim().is_empty() {
                (st.prefs.sync_email.clone(), false)
            } else {
                ("Not signed in".into(), false)
            };
            (
                st.vault_section.clone(),
                vaults,
                st.active_vault_id,
                st.list_vault_counts(),
                sync_email,
                is_authed,
            )
        };

        let (cnt_hosts, cnt_keys, cnt_tunnels, cnt_snips, cnt_kh, cnt_logs) = counts;
        let nav_items: [(VaultSection, &str, IconName, Option<usize>); 9] = [
            (VaultSection::Hosts, "Hosts", IconName::Server, Some(cnt_hosts)),
            (VaultSection::Keychain, "Keychain", IconName::KeyRound, Some(cnt_keys)),
            (VaultSection::PortForwarding, "Port Forwarding", IconName::Network, Some(cnt_tunnels)),
            (VaultSection::Snippets, "Snippets", IconName::Code, Some(cnt_snips)),
            (VaultSection::KnownHosts, "Known Hosts", IconName::ShieldCheck, Some(cnt_kh)),
            (VaultSection::Logs, "Logs & Replay", IconName::Bookmark, Some(cnt_logs)),
            (VaultSection::Cloud, "Cloud Sync", IconName::Cloud, None),
            (VaultSection::TeamAudit, "Team & Audit", IconName::Users, None),
            (VaultSection::Settings, "Settings", IconName::Settings, None),
        ];

        let main_panel = match section {
            VaultSection::Hosts => hosts::render_hosts_panel(self, window, cx),
            VaultSection::Keychain => keychain::render_keychain_panel(self, window, cx),
            VaultSection::PortForwarding => port_forwarding::render_tunnels_panel(self, window, cx),
            VaultSection::Snippets => snippets::render_snippets_panel(self, window, cx),
            VaultSection::KnownHosts => known_hosts::render_known_hosts_panel(self, window, cx),
            VaultSection::Logs => logs::render_logs_panel(self, window, cx),
            VaultSection::Cloud => cloud::render_cloud_panel(self, window, cx),
            VaultSection::TeamAudit => team_audit::render_team_audit_panel(self, window, cx),
            VaultSection::Settings => settings::render_settings_panel(self, window, cx),
        };

        h_flex()
            .size_full()
            .bg(cx.theme().background)
            // Left Sidebar
            .child(
                v_flex()
                    .w(px(236.))
                    .h_full()
                    .p_3()
                    .gap_3()
                    .bg(cx.theme().sidebar)
                    .border_r_1()
                    .border_color(cx.theme().border)
                    .child(
                        v_flex()
                            .gap_1p5()
                            .child(
                                div()
                                    .text_xs()
                                    .font_bold()
                                    .text_color(cx.theme().muted_foreground)
                                    .child("VAULTS"),
                            )
                            .children(vaults.into_iter().map(|v| {
                                let vid = v.id;
                                let is_cur = active_vid == Some(vid);
                                let subtitle = if is_cur {
                                    format!("{cnt_hosts} hosts · {cnt_keys} keys")
                                } else {
                                    v.role.as_str().to_string()
                                };
                                h_flex()
                                    .id(("vault-switch", vid.as_u128() as u64))
                                    .p_2p5()
                                    .gap_2p5()
                                    .items_center()
                                    .rounded_lg()
                                    .border_1()
                                    .bg(cx.theme().background)
                                    .border_color(if is_cur {
                                        cx.theme().primary.opacity(0.55)
                                    } else {
                                        cx.theme().border
                                    })
                                    .cursor_pointer()
                                    .when(!is_cur, |el| el.hover(|s| s.bg(cx.theme().sidebar_accent)))
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        this.desktop_state.lock().unwrap().active_vault_id = Some(vid);
                                        this.selected_host_id = None;
                                        this.selected_group_filter = None;
                                        cx.notify();
                                    }))
                                    .child(
                                        div()
                                            .text_color(if is_cur {
                                                cx.theme().primary
                                            } else {
                                                cx.theme().muted_foreground
                                            })
                                            .child(IconName::ShieldCheck),
                                    )
                                    .child(
                                        v_flex()
                                            .flex_1()
                                            .overflow_hidden()
                                            .child(
                                                div()
                                                    .text_xs()
                                                    .font_bold()
                                                    .text_color(cx.theme().foreground)
                                                    .truncate()
                                                    .child(v.name),
                                            )
                                            .child(
                                                div()
                                                    .text_xs()
                                                    .text_color(cx.theme().muted_foreground)
                                                    .truncate()
                                                    .child(subtitle),
                                            ),
                                    )
                            })),
                    )
                    .child(
                        v_flex()
                            .flex_1()
                            .gap_1()
                            .child(
                                div()
                                    .text_xs()
                                    .font_bold()
                                    .text_color(cx.theme().muted_foreground)
                                    .child("NAVIGATION"),
                            )
                            .children(nav_items.into_iter().enumerate().map(|(idx, (sec, label, icon, badge))| {
                                let active = sec == section;
                                let target_sec = sec.clone();
                                h_flex()
                                    .id(("vault-nav", idx))
                                    .w_full()
                                    .px_2p5()
                                    .py_1p5()
                                    .gap_2()
                                    .items_center()
                                    .justify_between()
                                    .rounded_md()
                                    .cursor_pointer()
                                    .when(active, |el| {
                                        el.bg(cx.theme().primary.opacity(0.12))
                                            .text_color(cx.theme().primary)
                                            .font_semibold()
                                    })
                                    .when(!active, |el| {
                                        el.text_color(cx.theme().foreground)
                                            .hover(|s| s.bg(cx.theme().sidebar_accent))
                                    })
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        this.desktop_state.lock().unwrap().vault_section = target_sec.clone();
                                        cx.notify();
                                    }))
                                    .child(
                                        h_flex()
                                            .gap_2()
                                            .items_center()
                                            .child(icon)
                                            .child(div().text_sm().child(label)),
                                    )
                                    .when_some(badge.filter(|n| *n > 0), |el, n| {
                                        el.child(
                                            div()
                                                .px_1p5()
                                                .py_0p5()
                                                .rounded_full()
                                                .bg(cx.theme().secondary)
                                                .text_xs()
                                                .text_color(cx.theme().muted_foreground)
                                                .child(n.to_string()),
                                        )
                                    })
                            })),
                    )
                    // Termius-style Account & Sync status card at bottom of sidebar
                    .child(
                        v_flex()
                            .p_2p5()
                            .gap_1p5()
                            .rounded_lg()
                            .border_1()
                            .border_color(cx.theme().border)
                            .bg(cx.theme().background)
                            .child(
                                h_flex()
                                    .justify_between()
                                    .items_center()
                                    .child(div().text_xs().font_bold().child("E2EE SYNC"))
                                    .child(
                                        div()
                                            .text_xs()
                                            .text_color(if is_authed {
                                                cx.theme().primary
                                            } else {
                                                cx.theme().muted_foreground
                                            })
                                            .child(if is_authed { "Connected" } else { "Offline" }),
                                    ),
                            )
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(cx.theme().muted_foreground)
                                    .truncate()
                                    .child(sync_email),
                            )
                            .child(if is_authed {
                                Button::new("sidebar-sync-now")
                                    .primary()
                                    .compact()
                                    .w_full()
                                    .label("Sync Vault Now")
                                    .on_click(cx.listener(|this, _, window, cx| {
                                        let res = this.desktop_state.lock().unwrap().sync_now();
                                        if let Err(e) = res {
                                            this.desktop_state.lock().unwrap().last_error = Some(e.to_string());
                                        }
                                        (this.on_refresh)(window, cx);
                                    }))
                            } else {
                                Button::new("sidebar-open-sync")
                                    .secondary()
                                    .compact()
                                    .w_full()
                                    .label("Sign In / Teams")
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.desktop_state.lock().unwrap().vault_section = VaultSection::TeamAudit;
                                        cx.notify();
                                    }))
                            }),
                    ),
            )
            // Main Content
            .child(div().flex_1().h_full().p_5().overflow_hidden().child(main_panel))
    }
}
