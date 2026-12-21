use std::collections::{BTreeMap, HashMap};

use gpui::{
    AnyElement, Context, InteractiveElement as _, IntoElement, ParentElement as _,
    StatefulInteractiveElement as _, Styled, Window, div, prelude::FluentBuilder as _, px,
};
use gpui_component::button::{Button, ButtonVariants as _};
use gpui_component::input::{Input, Textarea};
use gpui_component::{ActiveTheme as _, StyledExt as _, h_flex, v_flex};
use gpui_kit_assets::IconName;
use nodus_core::{
    EffectiveHostConfig, FieldSource, Host, HostGroup, Identity, JumpHop, MoshOptions,
    ProtocolKind, SerialOptions, Snippet, SshOverrides, TelnetOptions, TerminalTheme, VaultEntity,
};
use uuid::Uuid;

use super::{HostDrawerMode, HostSortMode, VaultView};
use crate::state::DesktopState;

fn populate_editor(
    view: &mut VaultView,
    host: Option<&Host>,
    default_group: Option<Uuid>,
    window: &mut Window,
    cx: &mut Context<VaultView>,
) {
    if let Some(h) = host {
        view.new_host_label.update(cx, |i, cx| i.set_value(&h.label, window, cx));
        view.new_host_addr.update(cx, |i, cx| i.set_value(&h.address, window, cx));
        let port = match h.protocol {
            ProtocolKind::Telnet => h.telnet.port,
            _ => h.ssh.port.unwrap_or(22),
        };
        view.new_host_port.update(cx, |i, cx| i.set_value(port.to_string(), window, cx));
        view.new_host_user.update(cx, |i, cx| {
            i.set_value(h.username_override.as_deref().unwrap_or(""), window, cx);
        });
        view.new_host_tags.update(cx, |i, cx| i.set_value(h.tags.join(", "), window, cx));
        view.new_host_keepalive.update(cx, |i, cx| {
            let ka = h.ssh.keepalive_secs.map(|v| v.to_string()).unwrap_or_default();
            i.set_value(&ka, window, cx);
        });
        view.new_host_notes.update(cx, |i, cx| i.set_value(&h.notes, window, cx));
        view.new_host_protocol = h.protocol;
        view.new_host_group_id = h.group_id;
        view.new_host_identity_id = h.identity_id;
        view.new_host_jump_host_id = h
            .jump_chain
            .as_ref()
            .and_then(|c| c.first())
            .map(|j| j.host_id);
        view.new_host_theme_id = h.terminal_theme_id.clone();
        view.new_host_startup_snippet_id = h.startup_snippet_id;
        view.new_host_compression = h.ssh.compression.unwrap_or(false);
        view.new_host_agent_fwd = h.ssh.agent_forwarding.unwrap_or(false);
    } else {
        view.new_host_label.update(cx, |i, cx| i.set_value("", window, cx));
        view.new_host_addr.update(cx, |i, cx| i.set_value("", window, cx));
        view.new_host_port.update(cx, |i, cx| i.set_value("22", window, cx));
        view.new_host_user.update(cx, |i, cx| i.set_value("", window, cx));
        view.new_host_tags.update(cx, |i, cx| i.set_value("", window, cx));
        view.new_host_keepalive.update(cx, |i, cx| i.set_value("30", window, cx));
        view.new_host_notes.update(cx, |i, cx| i.set_value("", window, cx));
        view.new_host_protocol = ProtocolKind::Ssh;
        view.new_host_group_id = default_group;
        view.new_host_identity_id = None;
        view.new_host_jump_host_id = None;
        view.new_host_theme_id = None;
        view.new_host_startup_snippet_id = None;
        view.new_host_compression = false;
        view.new_host_agent_fwd = false;
    }
}

pub fn render_hosts_panel(
    view: &mut VaultView,
    _window: &mut Window,
    cx: &mut Context<VaultView>,
) -> AnyElement {
    let (snap, themes) = {
        let ds = view.desktop_state.lock().unwrap();
        (ds.list_vault_snapshot(), ds.themes.clone())
    };
    let Some((vid, hosts, groups, _keys, idents, _tunnels, snippets, ..)) = snap else {
        return div().child("Vault locked").into_any_element();
    };

    let groups_map: HashMap<Uuid, HostGroup> = groups.iter().map(|g| (g.id, g.clone())).collect();
    let mut group_counts: HashMap<Uuid, usize> = HashMap::new();
    for h in &hosts {
        if let Some(gid) = h.group_id {
            *group_counts.entry(gid).or_insert(0) += 1;
        }
    }

    let raw_query = view.host_search_input.read(cx).value().trim().to_string();
    let query = raw_query.to_lowercase();
    let quick_target = DesktopState::parse_quick_connect(&raw_query);

    let mut filtered_hosts: Vec<Host> = hosts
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

    match view.host_sort_mode {
        HostSortMode::LabelAsc => filtered_hosts.sort_by_key(|a| a.label.to_lowercase()),
        HostSortMode::Protocol => filtered_hosts.sort_by_key(|a| (format!("{:?}", a.protocol), a.label.clone())),
        HostSortMode::Address => filtered_hosts.sort_by_key(|a| (a.address.clone(), a.label.clone())),
    }

    let selected_host = view
        .selected_host_id
        .and_then(|hid| hosts.iter().find(|h| h.id == hid).cloned());
    let effective_cfg = selected_host
        .as_ref()
        .and_then(|h| EffectiveHostConfig::resolve(h, &groups_map).ok());

    let page_title = view
        .selected_group_filter
        .and_then(|gid| groups_map.get(&gid).map(|g| g.name.clone()))
        .unwrap_or_else(|| "Hosts".to_string());

    let sort_label = match view.host_sort_mode {
        HostSortMode::LabelAsc => "Sort: A–Z",
        HostSortMode::Protocol => "Sort: Proto",
        HostSortMode::Address => "Sort: Address",
    };

    let grid_mode = view.host_grid_mode;
    let total_hosts = hosts.len();
    let filtered_count = filtered_hosts.len();

    v_flex()
        .size_full()
        .gap_3()
        // Page Header
        .child(
            h_flex()
                .justify_between()
                .items_center()
                .gap_3()
                .child(
                    v_flex()
                        .gap_0p5()
                        .child(
                            h_flex()
                                .gap_2()
                                .items_center()
                                .child(div().text_xl().font_bold().child(page_title))
                                .child(
                                    div()
                                        .px_2()
                                        .py_0p5()
                                        .rounded_full()
                                        .bg(cx.theme().secondary)
                                        .text_xs()
                                        .text_color(cx.theme().muted_foreground)
                                        .child(format!("{filtered_count}")),
                                ),
                        )
                        .child(
                            div()
                                .text_xs()
                                .text_color(cx.theme().muted_foreground)
                                .child("Manage SSH, Mosh, Telnet & Serial connections"),
                        ),
                )
                .child(
                    h_flex()
                        .gap_1p5()
                        .items_center()
                        .child(
                            Button::new("new-host-drawer-btn")
                                .primary()
                                .compact()
                                .icon(IconName::Plus)
                                .label("New Host")
                                .on_click(cx.listener(|this, _, window, cx| {
                                    let grp = this.selected_group_filter;
                                    populate_editor(this, None, grp, window, cx);
                                    this.host_drawer_mode = HostDrawerMode::Create;
                                    cx.notify();
                                })),
                        )
                        .child(
                            Button::new("toggle-grid-list")
                                .secondary()
                                .compact()
                                .icon(if grid_mode {
                                    IconName::LayoutGrid
                                } else {
                                    IconName::List
                                })
                                .tooltip(if grid_mode {
                                    "Switch to List view"
                                } else {
                                    "Switch to Grid view"
                                })
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.host_grid_mode = !this.host_grid_mode;
                                    cx.notify();
                                })),
                        )
                        .child(
                            Button::new("cycle-host-sort")
                                .ghost()
                                .compact()
                                .label(sort_label)
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.host_sort_mode = match this.host_sort_mode {
                                        HostSortMode::LabelAsc => HostSortMode::Protocol,
                                        HostSortMode::Protocol => HostSortMode::Address,
                                        HostSortMode::Address => HostSortMode::LabelAsc,
                                    };
                                    cx.notify();
                                })),
                        ),
                ),
        )
        // Full-width search & quick connect bar
        .child(Input::new(&view.host_search_input))
        // Quick Connect Strip (shown below toolbar when filter parses as target)
        .when_some(quick_target, |el, (q_user, q_host, q_port, _)| {
            let qc_raw = raw_query.clone();
            let qc_raw_save = raw_query.clone();
            let disp = match q_user {
                Some(u) => format!("{u}@{q_host}:{q_port}"),
                None => format!("{q_host}:{q_port}"),
            };
            el.child(
                h_flex()
                    .p_2()
                    .gap_2()
                    .items_center()
                    .rounded_md()
                    .border_1()
                    .border_color(cx.theme().primary.opacity(0.45))
                    .bg(cx.theme().sidebar)
                    .child(div().text_xs().font_bold().text_color(cx.theme().primary).child("QUICK CONNECT"))
                    .child(div().text_xs().font_family("Menlo").child(disp.clone()))
                    .child(
                        Button::new("quick-connect-transient")
                            .primary()
                            .compact()
                            .icon(IconName::Zap)
                            .label(format!("Connect {disp}"))
                            .on_click(cx.listener(move |this, _, window, cx| {
                                let mut ds = this.desktop_state.lock().unwrap();
                                if let Err(e) = ds.open_quick_connect(&qc_raw, false) {
                                    ds.last_error = Some(e.to_string());
                                }
                                drop(ds);
                                (this.on_refresh)(window, cx);
                            })),
                    )
                    .child(
                        Button::new("quick-connect-save")
                            .secondary()
                            .compact()
                            .label("Save & Connect")
                            .on_click(cx.listener(move |this, _, window, cx| {
                                let mut ds = this.desktop_state.lock().unwrap();
                                if let Err(e) = ds.open_quick_connect(&qc_raw_save, true) {
                                    ds.last_error = Some(e.to_string());
                                }
                                drop(ds);
                                (this.on_refresh)(window, cx);
                            })),
                    ),
            )
        })
        // Horizontal group filter pills
        .child(
            h_flex()
                .gap_1p5()
                .flex_wrap()
                .items_center()
                .child(
                    Button::new("grp-all")
                        .compact()
                        .when(view.selected_group_filter.is_none(), |b| b.primary())
                        .when(view.selected_group_filter.is_some(), |b| b.secondary())
                        .label(format!("All ({total_hosts})"))
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.selected_group_filter = None;
                            cx.notify();
                        })),
                )
                .children(groups.iter().map(|g| {
                    let gid = g.id;
                    let sel = view.selected_group_filter == Some(gid);
                    let count = group_counts.get(&gid).copied().unwrap_or(0);
                    Button::new(("grp-item", gid.as_u128() as u64))
                        .compact()
                        .when(sel, |b| b.primary())
                        .when(!sel, |b| b.secondary())
                        .label(if g.parent_id.is_some() {
                            format!("↳ {} ({count})", g.name)
                        } else {
                            format!("{} ({count})", g.name)
                        })
                        .on_click(cx.listener(move |this, _, _, cx| {
                            this.selected_group_filter = Some(gid);
                            cx.notify();
                        }))
                }))
                .child(
                    Button::new("toggle-group-form-btn")
                        .when(view.show_group_form, |b| b.primary())
                        .when(!view.show_group_form, |b| b.ghost())
                        .compact()
                        .icon(IconName::Plus)
                        .label("Group")
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.show_group_form = !this.show_group_form;
                            cx.notify();
                        })),
                ),
        )
        // Collapsible Add Group Strip
        .when(view.show_group_form, |el| {
            el.child(
                h_flex()
                    .p_2p5()
                    .gap_2()
                    .items_center()
                    .rounded_md()
                    .border_1()
                    .border_color(cx.theme().border)
                    .bg(cx.theme().sidebar)
                    .child(div().text_xs().font_bold().child("NEW GROUP"))
                    .child(div().w(px(220.)).child(Input::new(&view.new_group_name)))
                    .child(div().w(px(160.)).child(Input::new(&view.new_group_default_port)))
                    .child(
                        Button::new("add-group-btn")
                            .primary()
                            .compact()
                            .label("Create Group")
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
                                    ds.bump_ui_epoch();
                                }
                                this.new_group_name.update(cx, |i, cx| i.set_value("", window, cx));
                                this.new_group_default_port.update(cx, |i, cx| i.set_value("", window, cx));
                                this.show_group_form = false;
                                cx.notify();
                            })),
                    )
                    .child(
                        Button::new("cancel-group-btn")
                            .ghost()
                            .compact()
                            .icon(IconName::X)
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.show_group_form = false;
                                cx.notify();
                            })),
                    ),
            )
        })
        // Main Workspace: Hosts Grid/List | Slide-Over Inspector & Editor Drawer
        .child(
            h_flex()
                .flex_1()
                .gap_3()
                .overflow_hidden()
                // Center Hosts Area (Grid cards or Compact List)
                .child(
                    div()
                        .id("hosts-scroll-wrap")
                        .flex_1()
                        .h_full()
                        .overflow_y_scroll()
                        .when(total_hosts == 0, |el| {
                            el.child(
                                v_flex()
                                    .w_full()
                                    .py_10()
                                    .p_8()
                                    .gap_3()
                                    .items_center()
                                    .justify_center()
                                    .rounded_xl()
                                    .border_1()
                                    .border_color(cx.theme().border)
                                    .bg(cx.theme().sidebar)
                                    .child(
                                        div()
                                            .p_3()
                                            .rounded_full()
                                            .bg(cx.theme().primary.opacity(0.14))
                                            .text_color(cx.theme().primary)
                                            .child(IconName::Server),
                                    )
                                    .child(div().text_base().font_bold().child("No hosts yet"))
                                    .child(
                                        div()
                                            .text_xs()
                                            .text_color(cx.theme().muted_foreground)
                                            .child("Add a server to save credentials, or type user@host in the search bar above."),
                                    )
                                    .child(
                                        h_flex()
                                            .pt_1()
                                            .gap_2()
                                            .child(
                                                Button::new("empty-add-host")
                                                    .primary()
                                                    .icon(IconName::Plus)
                                                    .label("Add First Host")
                                                    .on_click(cx.listener(|this, _, window, cx| {
                                                        let grp = this.selected_group_filter;
                                                        populate_editor(this, None, grp, window, cx);
                                                        this.host_drawer_mode = HostDrawerMode::Create;
                                                        cx.notify();
                                                    })),
                                            )
                                            .child(
                                                Button::new("empty-local-shell")
                                                    .secondary()
                                                    .icon(IconName::Terminal)
                                                    .label("Open Local Shell")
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
                        })
                        .when(total_hosts > 0 && filtered_hosts.is_empty(), |el| {
                            el.child(
                                v_flex()
                                    .p_8()
                                    .gap_3()
                                    .items_center()
                                    .justify_center()
                                    .rounded_xl()
                                    .border_1()
                                    .border_color(cx.theme().border)
                                    .bg(cx.theme().sidebar)
                                    .child(div().text_sm().font_semibold().child("No hosts match your filter"))
                                    .child(
                                        div()
                                            .text_xs()
                                            .text_color(cx.theme().muted_foreground)
                                            .child("Try a different search term or reset the group filter."),
                                    )
                                    .child(
                                        Button::new("clear-host-filter")
                                            .secondary()
                                            .compact()
                                            .label("Clear Filter")
                                            .on_click(cx.listener(|this, _, window, cx| {
                                                this.host_search_input.update(cx, |i, cx| i.set_value("", window, cx));
                                                this.selected_group_filter = None;
                                                cx.notify();
                                            })),
                                    ),
                            )
                        })
                        .when(!filtered_hosts.is_empty() && grid_mode, |el| {
                            el.child(
                                h_flex()
                                    .flex_wrap()
                                    .gap_2p5()
                                    .items_start()
                                    .children(filtered_hosts.iter().map(|h| render_host_card(view, h, &groups_map, selected_host.as_ref().map(|s| s.id), cx))),
                            )
                        })
                        .when(!filtered_hosts.is_empty() && !grid_mode, |el| {
                            el.child(
                                v_flex()
                                    .gap_1p5()
                                    .children(filtered_hosts.iter().map(|h| render_host_row(view, h, &groups_map, selected_host.as_ref().map(|s| s.id), cx))),
                            )
                        }),
                )
                // Right Slide-Over Drawer (Inspector OR Create/Edit Host)
                .when(view.host_drawer_mode != HostDrawerMode::Hidden, |el| {
                    el.child(render_right_drawer(
                        view,
                        vid,
                        selected_host.as_ref(),
                        effective_cfg.as_ref(),
                        &hosts,
                        &groups,
                        &idents,
                        &snippets,
                        &themes,
                        cx,
                    ))
                }),
        )
        .into_any_element()
}

fn render_host_card(
    _view: &VaultView,
    h: &Host,
    groups_map: &HashMap<Uuid, HostGroup>,
    selected_id: Option<Uuid>,
    cx: &mut Context<VaultView>,
) -> AnyElement {
    let hid = h.id;
    let is_sel = selected_id == Some(hid);
    let grp_name = h.group_id.and_then(|gid| groups_map.get(&gid)).map(|g| g.name.clone());
    let host_clone = h.clone();
    let user_prefix = h
        .username_override
        .as_deref()
        .map(|u| format!("{u}@"))
        .unwrap_or_default();
    let port_num = match h.protocol {
        ProtocolKind::Telnet => h.telnet.port,
        _ => h.ssh.port.unwrap_or(22),
    };
    let subtitle = format!("{user_prefix}{}:{port_num}", h.address);

    let has_chips = grp_name.is_some() || !h.tags.is_empty();
    v_flex()
        .id(("host-card", hid.as_u128() as u64))
        .w(px(305.))
        .p_4()
        .gap_2p5()
        .rounded_lg()
        .border_1()
        .cursor_pointer()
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
                this.host_drawer_mode = HostDrawerMode::Inspector;
                cx.notify();
            }
        }))
        .child(
            h_flex()
                .justify_between()
                .items_center()
                .gap_2()
                .child(
                    h_flex()
                        .flex_1()
                        .gap_2()
                        .items_center()
                        .overflow_hidden()
                        .child(
                            div()
                                .w(px(8.))
                                .h(px(8.))
                                .rounded_full()
                                .bg(cx.theme().primary),
                        )
                        .child(div().text_sm().font_bold().truncate().child(h.label.clone())),
                )
                .child(
                    div()
                        .px_1p5()
                        .py_0p5()
                        .rounded_sm()
                        .bg(cx.theme().secondary)
                        .text_xs()
                        .text_color(cx.theme().muted_foreground)
                        .child(format!("{:?}", h.protocol)),
                ),
        )
        .child(
            div()
                .text_xs()
                .font_family("Menlo")
                .text_color(cx.theme().muted_foreground)
                .truncate()
                .child(subtitle),
        )
        .when(has_chips, |el| {
            el.child(
                h_flex()
                    .gap_1()
                    .flex_wrap()
                    .when_some(grp_name, |el2, gn| {
                        el2.child(
                            div()
                                .px_1p5()
                                .py_0p5()
                                .rounded_sm()
                                .bg(cx.theme().background)
                                .text_xs()
                                .text_color(cx.theme().muted_foreground)
                                .child(gn),
                        )
                    })
                    .children(h.tags.iter().take(3).map(|t| {
                        div()
                            .px_1p5()
                            .py_0p5()
                            .rounded_sm()
                            .bg(cx.theme().primary.opacity(0.14))
                            .text_xs()
                            .text_color(cx.theme().primary)
                            .child(format!("#{t}"))
                    })),
            )
        })
        .child(
            h_flex()
                .pt_1()
                .gap_1p5()
                .justify_between()
                .items_center()
                .child(
                    Button::new(("card-edit", hid.as_u128() as u64))
                        .ghost()
                        .compact()
                        .icon(IconName::FilePenLine)
                        .tooltip("Edit Host")
                        .on_click(cx.listener(move |this, _, window, cx| {
                            cx.stop_propagation();
                            this.selected_host_id = Some(hid);
                            populate_editor(this, Some(&host_clone), host_clone.group_id, window, cx);
                            this.host_drawer_mode = HostDrawerMode::Edit(hid);
                            cx.notify();
                        })),
                )
                .child(
                    h_flex()
                        .gap_1p5()
                        .when(h.protocol == ProtocolKind::Ssh, |el| {
                            el.child(
                                Button::new(("card-sftp", hid.as_u128() as u64))
                                    .secondary()
                                    .compact()
                                    .icon(IconName::Folder)
                                    .label("SFTP")
                                    .on_click(cx.listener(move |this, _, window, cx| {
                                        cx.stop_propagation();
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
                            Button::new(("card-conn", hid.as_u128() as u64))
                                .primary()
                                .compact()
                                .icon(IconName::Play)
                                .label("Connect")
                                .on_click(cx.listener(move |this, _, window, cx| {
                                    cx.stop_propagation();
                                    let mut ds = this.desktop_state.lock().unwrap();
                                    if let Err(e) = ds.open_workspace_for_host(Some(hid)) {
                                        ds.last_error = Some(e.to_string());
                                    }
                                    drop(ds);
                                    (this.on_refresh)(window, cx);
                                })),
                        ),
                ),
        )
        .into_any_element()
}

fn render_host_row(
    _view: &VaultView,
    h: &Host,
    groups_map: &HashMap<Uuid, HostGroup>,
    selected_id: Option<Uuid>,
    cx: &mut Context<VaultView>,
) -> AnyElement {
    let hid = h.id;
    let is_sel = selected_id == Some(hid);
    let host_clone = h.clone();
    let grp_txt = h
        .group_id
        .and_then(|gid| groups_map.get(&gid))
        .map(|g| format!(" · {}", g.name))
        .unwrap_or_default();

    h_flex()
        .id(("host-row", hid.as_u128() as u64))
        .px_3()
        .py_2()
        .justify_between()
        .items_center()
        .rounded_md()
        .border_1()
        .cursor_pointer()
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
                this.host_drawer_mode = HostDrawerMode::Inspector;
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
                        .child(div().text_sm().font_semibold().child(h.label.clone()))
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
                            "{}{}{grp_txt} {}",
                            h.username_override.as_deref().map(|u| format!("{u}@")).unwrap_or_default(),
                            h.address,
                            h.tags.iter().map(|t| format!("#{t}")).collect::<Vec<_>>().join(" ")
                        )),
                ),
        )
        .child(
            h_flex()
                .gap_1()
                .child(
                    Button::new(("row-conn", hid.as_u128() as u64))
                        .primary()
                        .compact()
                        .icon(IconName::Play)
                        .label("Connect")
                        .on_click(cx.listener(move |this, _, window, cx| {
                            cx.stop_propagation();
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
                        Button::new(("row-sftp", hid.as_u128() as u64))
                            .secondary()
                            .compact()
                            .icon(IconName::Folder)
                            .label("SFTP")
                            .on_click(cx.listener(move |this, _, window, cx| {
                                cx.stop_propagation();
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
                    Button::new(("row-edit", hid.as_u128() as u64))
                        .ghost()
                        .compact()
                        .icon(IconName::FilePenLine)
                        .on_click(cx.listener(move |this, _, window, cx| {
                            cx.stop_propagation();
                            this.selected_host_id = Some(hid);
                            populate_editor(this, Some(&host_clone), host_clone.group_id, window, cx);
                            this.host_drawer_mode = HostDrawerMode::Edit(hid);
                            cx.notify();
                        })),
                ),
        )
        .into_any_element()
}

#[allow(clippy::too_many_arguments)]
fn render_right_drawer(
    view: &mut VaultView,
    vid: Uuid,
    selected_host: Option<&Host>,
    effective_cfg: Option<&EffectiveHostConfig>,
    all_hosts: &[Host],
    groups: &[HostGroup],
    idents: &[Identity],
    snippets: &[Snippet],
    themes: &[TerminalTheme],
    cx: &mut Context<VaultView>,
) -> AnyElement {
    match view.host_drawer_mode.clone() {
        HostDrawerMode::Hidden => div().into_any_element(),
        HostDrawerMode::Inspector => {
            let (Some(host), Some(eff)) = (selected_host, effective_cfg) else {
                return v_flex()
                    .w(px(330.))
                    .h_full()
                    .p_3()
                    .gap_2()
                    .rounded_md()
                    .border_1()
                    .border_color(cx.theme().border)
                    .bg(cx.theme().sidebar)
                    .child(div().text_xs().child("Select a host to inspect."))
                    .into_any_element();
            };
            let hid = host.id;
            let host_clone = host.clone();
            v_flex()
                .id("host-inspector-drawer")
                .w(px(330.))
                .h_full()
                .p_3()
                .gap_2()
                .overflow_y_scroll()
                .rounded_md()
                .border_1()
                .border_color(cx.theme().border)
                .bg(cx.theme().sidebar)
                .child(
                    h_flex()
                        .justify_between()
                        .items_center()
                        .child(div().text_xs().font_bold().child("HOST INSPECTOR"))
                        .child(
                            Button::new("close-inspector")
                                .ghost()
                                .compact()
                                .icon(IconName::X)
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.host_drawer_mode = HostDrawerMode::Hidden;
                                    cx.notify();
                                })),
                        ),
                )
                .child(div().text_base().font_bold().child(eff.label.clone()))
                .child(
                    div()
                        .text_xs()
                        .font_family("Menlo")
                        .text_color(cx.theme().muted_foreground)
                        .child(format!("{:?} · {}", eff.protocol, eff.address)),
                )
                .child(
                    h_flex()
                        .gap_1p5()
                        .flex_wrap()
                        .child(
                            Button::new("insp-conn")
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
                        .child(
                            Button::new("insp-edit")
                                .secondary()
                                .compact()
                                .icon(IconName::FilePenLine)
                                .label("Edit")
                                .on_click(cx.listener(move |this, _, window, cx| {
                                    populate_editor(this, Some(&host_clone), host_clone.group_id, window, cx);
                                    this.host_drawer_mode = HostDrawerMode::Edit(hid);
                                    cx.notify();
                                })),
                        )
                        .child(
                            Button::new("insp-dup")
                                .ghost()
                                .compact()
                                .label("Duplicate")
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    let res = this.desktop_state.lock().unwrap().duplicate_host(hid);
                                    if let Ok(new_id) = res {
                                        this.selected_host_id = Some(new_id);
                                    }
                                    cx.notify();
                                })),
                        )
                        .child(
                            Button::new("insp-del")
                                .danger()
                                .compact()
                                .icon(IconName::Trash)
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    let ds = this.desktop_state.lock().unwrap();
                                    if let Some(store) = ds.store.lock().unwrap().as_mut() {
                                        let _ = store.delete_entity(vid, hid);
                                    }
                                    ds.bump_ui_epoch();
                                    this.selected_host_id = None;
                                    this.host_drawer_mode = HostDrawerMode::Hidden;
                                    cx.notify();
                                })),
                        ),
                )
                .child(provenance_row("SSH Port", &eff.ssh.port.to_string(), &eff.provenance.ssh_port, cx))
                .child(provenance_row("Keepalive (s)", &eff.ssh.keepalive_secs.to_string(), &eff.provenance.keepalive_secs, cx))
                .child(provenance_row("Compression", &eff.ssh.compression.to_string(), &eff.provenance.compression, cx))
                .child(provenance_row("Agent Fwd", &eff.ssh.agent_forwarding.to_string(), &eff.provenance.agent_forwarding, cx))
                .child(provenance_row("Jump Hops", &eff.jump_chain.len().to_string(), &eff.provenance.jump_chain, cx))
                .child(provenance_row("Theme", eff.terminal_theme_id.as_deref().unwrap_or("(Global)"), &eff.provenance.terminal_theme_id, cx))
                .when(!host.notes.trim().is_empty(), |el| {
                    el.child(
                        v_flex()
                            .p_2()
                            .gap_1()
                            .rounded_sm()
                            .bg(cx.theme().background)
                            .child(div().text_xs().font_bold().child("NOTES"))
                            .child(div().text_xs().child(host.notes.clone())),
                    )
                })
                .into_any_element()
        }
        HostDrawerMode::Create | HostDrawerMode::Edit(_) => {
            let edit_id = match view.host_drawer_mode {
                HostDrawerMode::Edit(id) => Some(id),
                _ => None,
            };
            let existing_created = edit_id
                .and_then(|id| all_hosts.iter().find(|h| h.id == id).cloned());

            let adv_open = view.host_advanced_open;
            v_flex()
                .id("host-editor-drawer")
                .w(px(360.))
                .h_full()
                .p_4()
                .gap_3()
                .rounded_lg()
                .border_1()
                .border_color(cx.theme().primary.opacity(0.6))
                .bg(cx.theme().sidebar)
                .child(
                    h_flex()
                        .justify_between()
                        .items_center()
                        .child(
                            div()
                                .text_sm()
                                .font_bold()
                                .child(if edit_id.is_some() { "Edit Host" } else { "New Host" }),
                        )
                        .child(
                            Button::new("close-editor")
                                .ghost()
                                .compact()
                                .icon(IconName::X)
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.host_drawer_mode = if this.selected_host_id.is_some() {
                                        HostDrawerMode::Inspector
                                    } else {
                                        HostDrawerMode::Hidden
                                    };
                                    cx.notify();
                                })),
                        ),
                )
                .child(
                    v_flex()
                        .id("host-editor-body")
                        .flex_1()
                        .gap_2p5()
                        .overflow_y_scroll()
                        .child(
                            v_flex()
                                .gap_1()
                                .child(field_label("Label", cx))
                                .child(Input::new(&view.new_host_label)),
                        )
                        .child(
                            v_flex()
                                .gap_1()
                                .child(field_label("Address & Port", cx))
                                .child(
                                    h_flex()
                                        .gap_1p5()
                                        .child(div().flex_1().child(Input::new(&view.new_host_addr)))
                                        .child(div().w(px(76.)).child(Input::new(&view.new_host_port))),
                                ),
                        )
                        .child(
                            v_flex()
                                .gap_1()
                                .child(field_label("Username & Protocol", cx))
                                .child(
                                    h_flex()
                                        .gap_1p5()
                                        .items_center()
                                        .child(div().flex_1().child(Input::new(&view.new_host_user)))
                                        .child(
                                            Button::new("ed-cycle-proto")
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
                                        ),
                                ),
                        )
                        .child(
                            v_flex()
                                .gap_1()
                                .child(field_label("Tags", cx))
                                .child(Input::new(&view.new_host_tags)),
                        )
                        // Group selector chips
                        .child(
                            v_flex()
                                .gap_1()
                                .child(field_label("Group", cx))
                                .child(
                                    h_flex()
                                        .gap_1()
                                        .flex_wrap()
                                        .child(
                                            Button::new("ed-grp-none")
                                                .compact()
                                                .when(view.new_host_group_id.is_none(), |b| b.secondary())
                                                .when(view.new_host_group_id.is_some(), |b| b.ghost())
                                                .label("None")
                                                .on_click(cx.listener(|this, _, _, cx| {
                                                    this.new_host_group_id = None;
                                                    cx.notify();
                                                })),
                                        )
                                        .children(groups.iter().map(|g| {
                                            let gid = g.id;
                                            let sel = view.new_host_group_id == Some(gid);
                                            Button::new(("ed-grp", gid.as_u128() as u64))
                                                .compact()
                                                .when(sel, |b| b.secondary())
                                                .when(!sel, |b| b.ghost())
                                                .label(g.name.clone())
                                                .on_click(cx.listener(move |this, _, _, cx| {
                                                    this.new_host_group_id = Some(gid);
                                                    cx.notify();
                                                }))
                                        })),
                                ),
                        )
                        // Identity selector chips
                        .child(
                            v_flex()
                                .gap_1()
                                .child(field_label("Identity", cx))
                                .child(
                                    h_flex()
                                        .gap_1()
                                        .flex_wrap()
                                        .child(
                                            Button::new("ed-id-none")
                                                .compact()
                                                .when(view.new_host_identity_id.is_none(), |b| b.secondary())
                                                .when(view.new_host_identity_id.is_some(), |b| b.ghost())
                                                .label("Default / Agent")
                                                .on_click(cx.listener(|this, _, _, cx| {
                                                    this.new_host_identity_id = None;
                                                    cx.notify();
                                                })),
                                        )
                                        .children(idents.iter().map(|id| {
                                            let iid = id.id;
                                            let sel = view.new_host_identity_id == Some(iid);
                                            Button::new(("ed-ident", iid.as_u128() as u64))
                                                .compact()
                                                .when(sel, |b| b.secondary())
                                                .when(!sel, |b| b.ghost())
                                                .label(id.label.clone())
                                                .on_click(cx.listener(move |this, _, _, cx| {
                                                    this.new_host_identity_id = Some(iid);
                                                    cx.notify();
                                                }))
                                        })),
                                ),
                        )
                        // Jump Bastion selector chips
                        .child(
                            v_flex()
                                .gap_1()
                                .child(field_label("Jump Host", cx))
                                .child(
                                    h_flex()
                                        .gap_1()
                                        .flex_wrap()
                                        .child(
                                            Button::new("ed-jump-none")
                                                .compact()
                                                .when(view.new_host_jump_host_id.is_none(), |b| b.secondary())
                                                .when(view.new_host_jump_host_id.is_some(), |b| b.ghost())
                                                .label("Direct")
                                                .on_click(cx.listener(|this, _, _, cx| {
                                                    this.new_host_jump_host_id = None;
                                                    cx.notify();
                                                })),
                                        )
                                        .children(
                                            all_hosts
                                                .iter()
                                                .filter(|h| h.protocol == ProtocolKind::Ssh && Some(h.id) != edit_id)
                                                .take(6)
                                                .map(|h| {
                                                    let jid = h.id;
                                                    let sel = view.new_host_jump_host_id == Some(jid);
                                                    Button::new(("ed-jump", jid.as_u128() as u64))
                                                        .compact()
                                                        .when(sel, |b| b.secondary())
                                                        .when(!sel, |b| b.ghost())
                                                        .label(h.label.clone())
                                                        .on_click(cx.listener(move |this, _, _, cx| {
                                                            this.new_host_jump_host_id = Some(jid);
                                                            cx.notify();
                                                        }))
                                                }),
                                        ),
                                ),
                        )
                        .child(
                            v_flex()
                                .gap_1()
                                .child(field_label("Notes", cx))
                                .child(div().h(px(64.)).child(Textarea::new(&view.new_host_notes))),
                        )
                        // Collapsible Advanced Options
                        .child(
                            v_flex()
                                .gap_2()
                                .pt_1()
                                .border_t_1()
                                .border_color(cx.theme().border)
                                .child(
                                    h_flex()
                                        .id("ed-advanced-toggle")
                                        .gap_1p5()
                                        .items_center()
                                        .cursor_pointer()
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            this.host_advanced_open = !this.host_advanced_open;
                                            cx.notify();
                                        }))
                                        .child(if adv_open {
                                            IconName::ChevronDown
                                        } else {
                                            IconName::ChevronRight
                                        })
                                        .child(
                                            div()
                                                .text_xs()
                                                .font_semibold()
                                                .text_color(cx.theme().muted_foreground)
                                                .child("Advanced Options"),
                                        ),
                                )
                                .when(adv_open, |el| {
                                    el.child(
                                        h_flex()
                                            .gap_1p5()
                                            .items_center()
                                            .flex_wrap()
                                            .child(field_label("Keepalive (s)", cx))
                                            .child(div().w(px(72.)).child(Input::new(&view.new_host_keepalive)))
                                            .child(
                                                Button::new("ed-comp-toggle")
                                                    .compact()
                                                    .when(view.new_host_compression, |b| b.primary())
                                                    .when(!view.new_host_compression, |b| b.secondary())
                                                    .label("Compress")
                                                    .on_click(cx.listener(|this, _, _, cx| {
                                                        this.new_host_compression = !this.new_host_compression;
                                                        cx.notify();
                                                    })),
                                            )
                                            .child(
                                                Button::new("ed-agent-toggle")
                                                    .compact()
                                                    .when(view.new_host_agent_fwd, |b| b.primary())
                                                    .when(!view.new_host_agent_fwd, |b| b.secondary())
                                                    .label("Agent Fwd")
                                                    .on_click(cx.listener(|this, _, _, cx| {
                                                        this.new_host_agent_fwd = !this.new_host_agent_fwd;
                                                        cx.notify();
                                                    })),
                                            ),
                                    )
                                    .child(
                                        v_flex()
                                            .gap_1()
                                            .child(field_label("Theme", cx))
                                            .child(
                                                h_flex()
                                                    .gap_1()
                                                    .flex_wrap()
                                                    .child(
                                                        Button::new("ed-th-glob")
                                                            .compact()
                                                            .when(view.new_host_theme_id.is_none(), |b| b.secondary())
                                                            .when(view.new_host_theme_id.is_some(), |b| b.ghost())
                                                            .label("Global")
                                                            .on_click(cx.listener(|this, _, _, cx| {
                                                                this.new_host_theme_id = None;
                                                                cx.notify();
                                                            })),
                                                    )
                                                    .children(themes.iter().take(6).enumerate().map(|(i, t)| {
                                                        let tid = t.id.clone();
                                                        let sel = view.new_host_theme_id.as_deref() == Some(&tid);
                                                        Button::new(("ed-th", i))
                                                            .compact()
                                                            .when(sel, |b| b.secondary())
                                                            .when(!sel, |b| b.ghost())
                                                            .label(t.name.clone())
                                                            .on_click(cx.listener(move |this, _, _, cx| {
                                                                this.new_host_theme_id = Some(tid.clone());
                                                                cx.notify();
                                                            }))
                                                    })),
                                            ),
                                    )
                                    .when(!snippets.is_empty(), |el2| {
                                        el2.child(
                                            v_flex()
                                                .gap_1()
                                                .child(field_label("Startup Snippet", cx))
                                                .child(
                                                    h_flex()
                                                        .gap_1()
                                                        .flex_wrap()
                                                        .child(
                                                            Button::new("ed-sn-none")
                                                                .compact()
                                                                .when(view.new_host_startup_snippet_id.is_none(), |b| b.secondary())
                                                                .when(view.new_host_startup_snippet_id.is_some(), |b| b.ghost())
                                                                .label("No Startup")
                                                                .on_click(cx.listener(|this, _, _, cx| {
                                                                    this.new_host_startup_snippet_id = None;
                                                                    cx.notify();
                                                                })),
                                                        )
                                                        .children(snippets.iter().take(5).map(|s| {
                                                            let sid = s.id;
                                                            let sel = view.new_host_startup_snippet_id == Some(sid);
                                                            Button::new(("ed-sn", sid.as_u128() as u64))
                                                                .compact()
                                                                .when(sel, |b| b.secondary())
                                                                .when(!sel, |b| b.ghost())
                                                                .label(s.name.clone())
                                                                .on_click(cx.listener(move |this, _, _, cx| {
                                                                    this.new_host_startup_snippet_id = Some(sid);
                                                                    cx.notify();
                                                                }))
                                                        })),
                                                ),
                                        )
                                    })
                                }),
                        ),
                )
                .child(
                    h_flex()
                        .gap_2()
                        .pt_2()
                        .border_t_1()
                        .border_color(cx.theme().border)
                        .child(
                            Button::new("cancel-host-drawer-btn")
                                .secondary()
                                .label("Cancel")
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.host_drawer_mode = if this.selected_host_id.is_some() {
                                        HostDrawerMode::Inspector
                                    } else {
                                        HostDrawerMode::Hidden
                                    };
                                    cx.notify();
                                })),
                        )
                        .child(
                            Button::new("save-host-drawer-btn")
                                .primary()
                                .flex_1()
                                .icon(IconName::Check)
                                .label(if edit_id.is_some() { "Save Changes" } else { "Save Host" })
                                .on_click(cx.listener(move |this, _, window, cx| {
                                    let label = this.new_host_label.read(cx).value().trim().to_string();
                                    let addr = this.new_host_addr.read(cx).value().trim().to_string();
                                    if label.is_empty() || addr.is_empty() {
                                        this.desktop_state.lock().unwrap().last_error =
                                            Some("Host label and address are required".into());
                                        (this.on_refresh)(window, cx);
                                        return;
                                    }
                                    let port: u16 = this.new_host_port.read(cx).value().trim().parse().unwrap_or(22);
                                    let user = this.new_host_user.read(cx).value().trim().to_string();
                                    let keepalive: Option<u16> = this.new_host_keepalive.read(cx).value().trim().parse().ok();
                                    let tags: Vec<String> = this
                                        .new_host_tags
                                        .read(cx)
                                        .value()
                                        .split(',')
                                        .map(|s| s.trim().to_string())
                                        .filter(|s| !s.is_empty())
                                        .collect();
                                    let notes = this.new_host_notes.read(cx).value().to_string();
                                    let proto = this.new_host_protocol;
                                    let gid = this.new_host_group_id;
                                    let iid = this.new_host_identity_id;
                                    let jump_chain = this.new_host_jump_host_id.map(|j| vec![JumpHop { host_id: j }]);
                                    let theme_id = this.new_host_theme_id.clone();
                                    let startup_snippet_id = this.new_host_startup_snippet_id;
                                    let comp = this.new_host_compression;
                                    let agent = this.new_host_agent_fwd;

                                    let saved_id = {
                                        let ds = this.desktop_state.lock().unwrap();
                                        let mut guard = ds.store.lock().unwrap();
                                        if let Some(store) = guard.as_mut()
                                            && let Ok(hlc) = store.next_hlc()
                                        {
                                            let hid = edit_id.unwrap_or_else(Uuid::now_v7);
                                            let base = existing_created.clone();
                                            let mut host = Host {
                                                id: hid,
                                                vault_id: vid,
                                                group_id: gid,
                                                label,
                                                address: addr.clone(),
                                                protocol: proto,
                                                username_override: (!user.is_empty()).then_some(user),
                                                identity_id: iid,
                                                jump_chain,
                                                proxy: base.as_ref().and_then(|b| b.proxy.clone()),
                                                ssh: SshOverrides {
                                                    port: Some(port),
                                                    keepalive_secs: keepalive,
                                                    compression: Some(comp),
                                                    agent_forwarding: Some(agent),
                                                    ..base.as_ref().map(|b| b.ssh.clone()).unwrap_or_default()
                                                },
                                                mosh: base.as_ref().map(|b| b.mosh.clone()).unwrap_or_else(MoshOptions::default),
                                                telnet: TelnetOptions {
                                                    port,
                                                    ..base.as_ref().map(|b| b.telnet.clone()).unwrap_or_default()
                                                },
                                                serial: SerialOptions {
                                                    port_path: addr,
                                                    ..base.as_ref().map(|b| b.serial.clone()).unwrap_or_default()
                                                },
                                                terminal_theme_id: theme_id,
                                                startup_snippet_id,
                                                env: base.as_ref().map(|b| b.env.clone()).unwrap_or_default(),
                                                tags,
                                                notes,
                                                cloud_origin: base.as_ref().and_then(|b| b.cloud_origin.clone()),
                                                stale: false,
                                                updated_hlc: hlc,
                                                deleted: false,
                                            };
                                            if proto != ProtocolKind::Ssh {
                                                host.ssh.port = None;
                                            }
                                            let _ = store.put_entity(VaultEntity::Host(host));
                                            ds.bump_ui_epoch();
                                            Some(hid)
                                        } else {
                                            None
                                        }
                                    };
                                    if let Some(id) = saved_id {
                                        this.selected_host_id = Some(id);
                                        this.host_drawer_mode = HostDrawerMode::Inspector;
                                    }
                                    cx.notify();
                                })),
                        ),
                )
                .into_any_element()
        }
    }
}

fn field_label(label: &str, cx: &gpui::App) -> impl IntoElement {
    div()
        .text_xs()
        .font_medium()
        .text_color(cx.theme().muted_foreground)
        .child(label.to_string())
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
