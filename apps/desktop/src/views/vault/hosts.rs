use std::collections::{BTreeMap, HashMap};

use gpui::{
    AnyElement, Context, InteractiveElement as _, IntoElement, ParentElement as _,
    StatefulInteractiveElement as _, Styled, Window, div, prelude::FluentBuilder as _, px,
};
use gpui_component::button::{Button, ButtonVariants as _};
use gpui_component::input::Input;
use gpui_component::{ActiveTheme as _, StyledExt as _, h_flex, v_flex};
use gpui_kit_assets::IconName;
use nodus_core::{
    EffectiveHostConfig, FieldSource, Host, HostGroup, MoshOptions, ProtocolKind, SerialOptions,
    SshOverrides, TelnetOptions, VaultEntity,
};
use uuid::Uuid;

use super::VaultView;

pub fn render_hosts_panel(
    view: &mut VaultView,
    _window: &mut Window,
    cx: &mut Context<VaultView>,
) -> AnyElement {
    let snap = view.desktop_state.lock().unwrap().list_vault_snapshot();
    let Some((vid, hosts, groups, ..)) = snap else {
        return div().child("Vault locked").into_any_element();
    };

    let groups_map: HashMap<Uuid, HostGroup> = groups.iter().map(|g| (g.id, g.clone())).collect();
    let query = view.host_search_input.read(cx).value().trim().to_lowercase();

    let filtered_hosts: Vec<Host> = hosts
        .iter()
        .filter(|h| {
            let group_ok = view
                .selected_group_filter
                .is_none_or(|gid| h.group_id == Some(gid));
            let query_ok = query.is_empty()
                || h.label.to_lowercase().contains(&query)
                || h.address.to_lowercase().contains(&query)
                || h.tags.iter().any(|t| t.to_lowercase().contains(&query));
            group_ok && query_ok
        })
        .cloned()
        .collect();

    let selected_host = view
        .selected_host_id
        .and_then(|hid| hosts.iter().find(|h| h.id == hid).cloned())
        .or_else(|| filtered_hosts.first().cloned());

    let effective_cfg = selected_host
        .as_ref()
        .and_then(|h| EffectiveHostConfig::resolve(h, &groups_map).ok());

    v_flex()
        .size_full()
        .gap_3()
        .child(
            h_flex()
                .justify_between()
                .items_center()
                .child(div().text_lg().font_bold().child(format!("Hosts ({})", filtered_hosts.len())))
                .child(
                    h_flex()
                        .gap_2()
                        .items_center()
                        .child(div().w(px(260.)).child(Input::new(&view.host_search_input)))
                        .child(
                            Button::new("quick-local-shell")
                                .secondary()
                                .icon(IconName::Terminal)
                                .label("Local Shell")
                                .on_click(cx.listener(|this, _, window, cx| {
                                    let mut ds = this.desktop_state.lock().unwrap();
                                    if let Err(e) = ds.open_workspace_for_host(None) {
                                        ds.last_error = Some(e.to_string());
                                    }
                                    drop(ds);
                                    (this.on_refresh)(window, cx);
                                })),
                        ),
                ),
        )
        // Quick create host / group bar
        .child(
            v_flex()
                .p_3()
                .gap_2()
                .rounded_md()
                .border_1()
                .border_color(cx.theme().border)
                .bg(cx.theme().sidebar)
                .child(
                    h_flex()
                        .gap_2()
                        .items_center()
                        .child(div().w(px(150.)).child(Input::new(&view.new_host_label)))
                        .child(div().w(px(170.)).child(Input::new(&view.new_host_addr)))
                        .child(div().w(px(70.)).child(Input::new(&view.new_host_port)))
                        .child(div().w(px(120.)).child(Input::new(&view.new_host_user)))
                        .child(div().w(px(130.)).child(Input::new(&view.new_host_tags)))
                        .child(
                            Button::new("cycle-proto")
                                .secondary()
                                .compact()
                                .label(format!("{:?}", view.new_host_protocol))
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.new_host_protocol = match this.new_host_protocol {
                                        ProtocolKind::Ssh => ProtocolKind::Mosh,
                                        ProtocolKind::Mosh => ProtocolKind::Telnet,
                                        ProtocolKind::Telnet => ProtocolKind::Serial,
                                        ProtocolKind::Serial => ProtocolKind::Local,
                                        ProtocolKind::Local => ProtocolKind::Ssh,
                                    };
                                    cx.notify();
                                })),
                        )
                        .child(
                            Button::new("add-host-btn")
                                .primary()
                                .compact()
                                .icon(IconName::Plus)
                                .label("Add Host")
                                .on_click(cx.listener(move |this, _, window, cx| {
                                    let label = this.new_host_label.read(cx).value().trim().to_string();
                                    let addr = this.new_host_addr.read(cx).value().trim().to_string();
                                    if label.is_empty() || addr.is_empty() {
                                        return;
                                    }
                                    let port: u16 = this
                                        .new_host_port
                                        .read(cx)
                                        .value()
                                        .trim()
                                        .parse()
                                        .unwrap_or(22);
                                    let user = this.new_host_user.read(cx).value().trim().to_string();
                                    let tags: Vec<String> = this
                                        .new_host_tags
                                        .read(cx)
                                        .value()
                                        .split(',')
                                        .map(|s| s.trim().to_string())
                                        .filter(|s| !s.is_empty())
                                        .collect();
                                    let proto = this.new_host_protocol;
                                    let gid = this.selected_group_filter;

                                    {
                                        let ds = this.desktop_state.lock().unwrap();
                                        let mut guard = ds.store.lock().unwrap();
                                        if let Some(store) = guard.as_mut()
                                            && let Ok(hlc) = store.next_hlc()
                                        {
                                            let host = Host {
                                                id: Uuid::now_v7(),
                                                vault_id: vid,
                                                group_id: gid,
                                                label,
                                                address: addr.clone(),
                                                protocol: proto,
                                                username_override: (!user.is_empty()).then_some(user),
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
                                                serial: SerialOptions {
                                                    port_path: addr,
                                                    ..Default::default()
                                                },
                                                terminal_theme_id: None,
                                                startup_snippet_id: None,
                                                env: BTreeMap::new(),
                                                tags,
                                                notes: String::new(),
                                                cloud_origin: None,
                                                stale: false,
                                                updated_hlc: hlc,
                                                deleted: false,
                                            };
                                            let hid = host.id;
                                            let _ = store.put_entity(VaultEntity::Host(host));
                                            this.selected_host_id = Some(hid);
                                        }
                                    }
                                    this.new_host_label.update(cx, |i, cx| i.set_value("", window, cx));
                                    this.new_host_addr.update(cx, |i, cx| i.set_value("", window, cx));
                                    cx.notify();
                                })),
                        ),
                )
                .child(
                    h_flex()
                        .gap_2()
                        .items_center()
                        .child(div().w(px(200.)).child(Input::new(&view.new_group_name)))
                        .child(div().w(px(170.)).child(Input::new(&view.new_group_default_port)))
                        .child(
                            Button::new("add-group-btn")
                                .secondary()
                                .compact()
                                .label("+ Add Group")
                                .on_click(cx.listener(move |this, _, window, cx| {
                                    let name = this.new_group_name.read(cx).value().trim().to_string();
                                    if name.is_empty() {
                                        return;
                                    }
                                    let def_port: Option<u16> =
                                        this.new_group_default_port.read(cx).value().trim().parse().ok();
                                    let parent_id = this.selected_group_filter;
                                    {
                                        let ds = this.desktop_state.lock().unwrap();
                                        let mut guard = ds.store.lock().unwrap();
                                        if let Some(store) = guard.as_mut()
                                            && let Ok(hlc) = store.next_hlc()
                                        {
                                            let grp = HostGroup {
                                                id: Uuid::now_v7(),
                                                vault_id: vid,
                                                parent_id,
                                                name,
                                                description: String::new(),
                                                tags: vec![],
                                                default_identity_id: None,
                                                default_jump_chain: None,
                                                default_proxy: None,
                                                default_ssh: SshOverrides {
                                                    port: def_port,
                                                    ..Default::default()
                                                },
                                                default_terminal_theme_id: None,
                                                default_startup_snippet_id: None,
                                                default_env: BTreeMap::new(),
                                                updated_hlc: hlc,
                                                deleted: false,
                                            };
                                            let gid = grp.id;
                                            let _ = store.put_entity(VaultEntity::HostGroup(grp));
                                            this.selected_group_filter = Some(gid);
                                        }
                                    }
                                    this.new_group_name.update(cx, |i, cx| i.set_value("", window, cx));
                                    this.new_group_default_port.update(cx, |i, cx| i.set_value("", window, cx));
                                    cx.notify();
                                })),
                        ),
                ),
        )
        // Main Split: Groups Tree | Hosts Grid | Inheritance Inspector
        .child(
            h_flex()
                .flex_1()
                .gap_3()
                .overflow_hidden()
                // Groups column
                .child(
                    v_flex()
                        .id("groups-col")
                        .w(px(190.))
                        .h_full()
                        .p_2()
                        .gap_1()
                        .overflow_y_scroll()
                        .rounded_md()
                        .border_1()
                        .border_color(cx.theme().border)
                        .child(div().text_xs().font_bold().text_color(cx.theme().muted_foreground).child("GROUPS"))
                        .child(
                            Button::new("grp-all")
                                .w_full()
                                .justify_start()
                                .compact()
                                .when(view.selected_group_filter.is_none(), |b| b.secondary())
                                .when(view.selected_group_filter.is_some(), |b| b.ghost())
                                .label("All Hosts")
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.selected_group_filter = None;
                                    cx.notify();
                                })),
                        )
                        .children(groups.into_iter().map(|g| {
                            let gid = g.id;
                            let sel = view.selected_group_filter == Some(gid);
                            Button::new(("grp-item", gid.as_u128() as u64))
                                .w_full()
                                .justify_start()
                                .compact()
                                .when(sel, |b| b.secondary())
                                .when(!sel, |b| b.ghost())
                                .label(if g.parent_id.is_some() {
                                    format!("  ↳ {}", g.name)
                                } else {
                                    g.name
                                })
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    this.selected_group_filter = Some(gid);
                                    cx.notify();
                                }))
                        })),
                )
                // Hosts list
                .child(
                    v_flex()
                        .id("hosts-list")
                        .flex_1()
                        .h_full()
                        .gap_2()
                        .overflow_y_scroll()
                        .children(filtered_hosts.into_iter().map(|h| {
                            let hid = h.id;
                            let is_sel = selected_host.as_ref().is_some_and(|s| s.id == hid);
                            h_flex()
                                .id(("host-card", hid.as_u128() as u64))
                                .p_3()
                                .justify_between()
                                .items_center()
                                .rounded_md()
                                .border_1()
                                .when(is_sel, |el| el.border_color(cx.theme().primary).bg(cx.theme().list_active))
                                .when(!is_sel, |el| {
                                    el.border_color(cx.theme().border)
                                        .bg(cx.theme().sidebar)
                                        .hover(|s| s.bg(cx.theme().list_hover))
                                })
                                .on_click(cx.listener(move |this, ev: &gpui::ClickEvent, window, cx| {
                                    this.selected_host_id = Some(hid);
                                    if ev.click_count() == 2 {
                                        let mut ds = this.desktop_state.lock().unwrap();
                                        if let Err(e) = ds.open_workspace_for_host(Some(hid)) {
                                            ds.last_error = Some(e.to_string());
                                        }
                                        drop(ds);
                                        (this.on_refresh)(window, cx);
                                    } else {
                                        cx.notify();
                                    }
                                }))
                                .child(
                                    v_flex()
                                        .gap_0p5()
                                        .child(
                                            h_flex()
                                                .gap_2()
                                                .items_center()
                                                .child(div().text_sm().font_semibold().child(h.label))
                                                .child(
                                                    div()
                                                        .px_1p5()
                                                        .py_0p5()
                                                        .rounded_sm()
                                                        .bg(cx.theme().secondary)
                                                        .text_xs()
                                                        .child(format!("{:?}", h.protocol)),
                                                ),
                                        )
                                        .child(
                                            div()
                                                .text_xs()
                                                .text_color(cx.theme().muted_foreground)
                                                .child(format!(
                                                    "{}{} {}",
                                                    h.username_override
                                                        .as_deref()
                                                        .map(|u| format!("{u}@"))
                                                        .unwrap_or_default(),
                                                    h.address,
                                                    h.tags
                                                        .iter()
                                                        .map(|t| format!("#{t}"))
                                                        .collect::<Vec<_>>()
                                                        .join(" ")
                                                )),
                                        ),
                                )
                                .child(
                                    h_flex()
                                        .gap_1()
                                        .child(
                                            Button::new(("connect-host", hid.as_u128() as u64))
                                                .primary()
                                                .compact()
                                                .icon(IconName::Play)
                                                .label("Connect")
                                                .on_click(cx.listener(move |this, _, window, cx| {
                                                    let mut ds = this.desktop_state.lock().unwrap();
                                                    if let Err(e) = ds.open_workspace_for_host(Some(hid)) {
                                                        ds.last_error = Some(e.to_string());
                                                    }
                                                    drop(ds);
                                                    (this.on_refresh)(window, cx);
                                                })),
                                        )
                                        .when(h.protocol == ProtocolKind::Ssh, |el| {
                                            el.child(
                                                Button::new(("sftp-host", hid.as_u128() as u64))
                                                    .secondary()
                                                    .compact()
                                                    .icon(IconName::Folder)
                                                    .label("SFTP")
                                                    .on_click(cx.listener(move |this, _, window, cx| {
                                                        let mut ds = this.desktop_state.lock().unwrap();
                                                        if let Err(e) = ds.open_sftp_for_host(hid) {
                                                            ds.last_error = Some(e.to_string());
                                                        }
                                                        drop(ds);
                                                        (this.on_refresh)(window, cx);
                                                    })),
                                            )
                                        })
                                        .child(
                                            Button::new(("del-host", hid.as_u128() as u64))
                                                .ghost()
                                                .compact()
                                                .icon(IconName::Trash)
                                                .on_click(cx.listener(move |this, _, _, cx| {
                                                    let ds = this.desktop_state.lock().unwrap();
                                                    if let Some(store) = ds.store.lock().unwrap().as_mut() {
                                                        let _ = store.delete_entity(vid, hid);
                                                    }
                                                    cx.notify();
                                                })),
                                        ),
                                )
                        })),
                )
                // Effective Host Inheritance Provenance Inspector
                .when_some(effective_cfg, |el, eff| {
                    el.child(
                        v_flex()
                            .w(px(280.))
                            .h_full()
                            .p_3()
                            .gap_2()
                            .rounded_md()
                            .border_1()
                            .border_color(cx.theme().border)
                            .bg(cx.theme().sidebar)
                            .child(div().text_xs().font_bold().child("INHERITANCE INSPECTOR"))
                            .child(div().text_sm().font_semibold().child(eff.label.clone()))
                            .child(provenance_row("SSH Port", &eff.ssh.port.to_string(), &eff.provenance.ssh_port, cx))
                            .child(provenance_row("Keepalive (s)", &eff.ssh.keepalive_secs.to_string(), &eff.provenance.keepalive_secs, cx))
                            .child(provenance_row("Compression", &eff.ssh.compression.to_string(), &eff.provenance.compression, cx))
                            .child(provenance_row("Agent Fwd", &eff.ssh.agent_forwarding.to_string(), &eff.provenance.agent_forwarding, cx))
                            .child(provenance_row("Jump Hops", &eff.jump_chain.len().to_string(), &eff.provenance.jump_chain, cx))
                            .child(provenance_row("Theme", eff.terminal_theme_id.as_deref().unwrap_or("(Global)"), &eff.provenance.terminal_theme_id, cx)),
                    )
                }),
        )
        .into_any_element()
}

fn provenance_row(label: &str, value: &str, src: &FieldSource, cx: &gpui::App) -> impl IntoElement {
    let origin = match src {
        FieldSource::Direct => "Host override".to_string(),
        FieldSource::InheritedFrom { group_name, .. } => format!("Group: {group_name}"),
        FieldSource::Default => "Default".to_string(),
    };
    v_flex()
        .p_2()
        .rounded_sm()
        .bg(cx.theme().background)
        .child(
            h_flex()
                .justify_between()
                .child(div().text_xs().font_medium().child(label.to_string()))
                .child(div().text_xs().font_bold().child(value.to_string())),
        )
        .child(div().text_xs().text_color(cx.theme().muted_foreground).child(origin))
}
