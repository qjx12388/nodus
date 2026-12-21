use gpui::{
    AnyElement, Context, InteractiveElement as _, IntoElement, ParentElement as _,
    StatefulInteractiveElement as _, Styled, Window, div, prelude::FluentBuilder as _, px,
};
use gpui_component::button::{Button, ButtonVariants as _};
use gpui_component::input::Input;
use gpui_component::{ActiveTheme as _, StyledExt as _, h_flex, v_flex};
use gpui_kit_assets::IconName;
use nodus_core::{PortForwardKind, PortForwardRule, ProtocolKind, VaultEntity};
use uuid::Uuid;

use super::VaultView;
use crate::state::format_bytes;

pub fn render_tunnels_panel(
    view: &mut VaultView,
    _window: &mut Window,
    cx: &mut Context<VaultView>,
) -> AnyElement {
    let (snap, stats) = {
        let ds = view.desktop_state.lock().unwrap();
        (ds.list_vault_snapshot(), ds.tunnel_stats())
    };
    let Some((vid, hosts, _groups, _keys, _idents, tunnels, ..)) = snap else {
        return div().child("Vault locked").into_any_element();
    };

    let ssh_hosts: Vec<_> = hosts
        .iter()
        .filter(|h| h.protocol == ProtocolKind::Ssh)
        .cloned()
        .collect();
    let selected_host = view
        .new_tunnel_host_id
        .and_then(|id| ssh_hosts.iter().find(|h| h.id == id).cloned())
        .or_else(|| ssh_hosts.first().cloned());

    v_flex()
        .id("tunnels-scroll")
        .size_full()
        .gap_4()
        .overflow_y_scroll()
        .child(
            h_flex()
                .justify_between()
                .items_center()
                .gap_3()
                .child(
                    v_flex()
                        .gap_0p5()
                        .child(div().text_xl().font_bold().child("Port Forwarding"))
                        .child(
                            div()
                                .text_xs()
                                .text_color(cx.theme().muted_foreground)
                                .child("Manage local, remote & dynamic SOCKS5 SSH tunnels"),
                        ),
                )
                .child(
                    Button::new("toggle-tunnel-form")
                        .compact()
                        .primary()
                        .icon(IconName::Plus)
                        .label("New Tunnel")
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.show_tunnel_form = !this.show_tunnel_form;
                            cx.notify();
                        })),
                ),
        )
        // Collapsible tunnel creation card
        .when(view.show_tunnel_form, |el| {
            el.child(
                v_flex()
                    .p_4()
                    .gap_2()
                    .rounded_lg()
                    .border_1()
                    .border_color(cx.theme().primary.opacity(0.45))
                    .bg(cx.theme().sidebar)
                    .child(
                        h_flex()
                            .justify_between()
                            .items_center()
                            .child(div().text_xs().font_bold().child("CREATE PORT FORWARDING RULE"))
                            .child(
                                Button::new("close-tunnel-form")
                                    .ghost()
                                    .compact()
                                    .icon(IconName::X)
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.show_tunnel_form = false;
                                        cx.notify();
                                    })),
                            ),
                    )
                    .when(ssh_hosts.is_empty(), |el2| {
                        el2.child(
                            div()
                                .text_xs()
                                .text_color(cx.theme().muted_foreground)
                                .child("Add an SSH host first before creating a port forwarding rule."),
                        )
                    })
                    .child(
                        h_flex()
                            .gap_2()
                            .items_center()
                            .flex_wrap()
                            .child(div().w(px(180.)).child(Input::new(&view.new_tunnel_label)))
                            .child(
                                Button::new("tunnel-kind-cycle")
                                    .secondary()
                                    .compact()
                                    .label(match view.new_tunnel_kind {
                                        PortForwardKind::Local => "Local (-L)",
                                        PortForwardKind::Remote => "Remote (-R)",
                                        PortForwardKind::DynamicSocks => "Dynamic SOCKS5 (-D)",
                                    })
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.new_tunnel_kind = match this.new_tunnel_kind {
                                            PortForwardKind::Local => PortForwardKind::Remote,
                                            PortForwardKind::Remote => PortForwardKind::DynamicSocks,
                                            PortForwardKind::DynamicSocks => PortForwardKind::Local,
                                        };
                                        cx.notify();
                                    })),
                            )
                            .child(div().w(px(80.)).child(Input::new(&view.new_tunnel_bind_port)))
                            .when(view.new_tunnel_kind != PortForwardKind::DynamicSocks, |el2| {
                                el2.child(div().w(px(140.)).child(Input::new(&view.new_tunnel_target_host)))
                                    .child(div().w(px(80.)).child(Input::new(&view.new_tunnel_target_port)))
                            })
                            .when_some(selected_host.clone(), |el2, sh| {
                                let hid = sh.id;
                                el2.child(
                                    Button::new("add-tunnel-btn")
                                        .primary()
                                        .compact()
                                        .icon(IconName::Plus)
                                        .label("Add Rule")
                                        .on_click(cx.listener(move |this, _, window, cx| {
                                            let label = this.new_tunnel_label.read(cx).value().trim().to_string();
                                            if label.is_empty() {
                                                return;
                                            }
                                            let bind_port: u16 = this.new_tunnel_bind_port.read(cx).value().trim().parse().unwrap_or(15432);
                                            let target_host = this.new_tunnel_target_host.read(cx).value().trim().to_string();
                                            let target_port: u16 = this.new_tunnel_target_port.read(cx).value().trim().parse().unwrap_or(5432);
                                            let kind = this.new_tunnel_kind;
                                            {
                                                let ds = this.desktop_state.lock().unwrap();
                                                if let Some(store) = ds.store.lock().unwrap().as_mut()
                                                    && let Ok(hlc) = store.next_hlc()
                                                {
                                                    let rule = PortForwardRule {
                                                        id: Uuid::now_v7(),
                                                        vault_id: vid,
                                                        label,
                                                        kind,
                                                        host_id: hid,
                                                        bind_address: "127.0.0.1".into(),
                                                        bind_port,
                                                        target_host: if kind == PortForwardKind::DynamicSocks {
                                                            "0.0.0.0".into()
                                                        } else {
                                                            target_host
                                                        },
                                                        target_port: if kind == PortForwardKind::DynamicSocks {
                                                            0
                                                        } else {
                                                            target_port
                                                        },
                                                        auto_start: false,
                                                        tags: vec![],
                                                        updated_hlc: hlc,
                                                        deleted: false,
                                                    };
                                                    let _ = store.put_entity(VaultEntity::PortForward(rule));
                                                }
                                            }
                                            this.new_tunnel_label.update(cx, |i, cx| i.set_value("", window, cx));
                                            this.show_tunnel_form = false;
                                            cx.notify();
                                        })),
                                )
                            }),
                    )
                    .when(!ssh_hosts.is_empty(), |el2| {
                        el2.child(
                            h_flex()
                                .gap_2()
                                .child(div().text_xs().text_color(cx.theme().muted_foreground).child("Via SSH Host:"))
                                .children(ssh_hosts.iter().take(6).map(|h| {
                                    let hid = h.id;
                                    let sel = selected_host.as_ref().is_some_and(|s| s.id == hid);
                                    Button::new(("thost-pick", hid.as_u128() as u64))
                                        .compact()
                                        .when(sel, |b| b.primary())
                                        .when(!sel, |b| b.ghost())
                                        .label(h.label.clone())
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            this.new_tunnel_host_id = Some(hid);
                                            cx.notify();
                                        }))
                                })),
                        )
                    }),
            )
        })
        .when(tunnels.is_empty() && !view.show_tunnel_form, |el| {
            el.child(
                v_flex()
                    .p_8()
                    .gap_2()
                    .items_center()
                    .rounded_xl()
                    .border_1()
                    .border_color(cx.theme().border)
                    .bg(cx.theme().sidebar)
                    .child(div().text_sm().font_semibold().child("No port forwarding rules yet"))
                    .child(
                        div()
                            .text_xs()
                            .text_color(cx.theme().muted_foreground)
                            .child(if ssh_hosts.is_empty() {
                                "Add an SSH host in Hosts first, then create a tunnel rule."
                            } else {
                                "Forward local ports, remote ports, or run a dynamic SOCKS5 proxy over SSH."
                            }),
                    )
                    .child(
                        Button::new("empty-new-tunnel")
                            .primary()
                            .compact()
                            .icon(IconName::Plus)
                            .label("New Tunnel")
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.show_tunnel_form = true;
                                cx.notify();
                            })),
                    ),
            )
        })
        // Visual topology cards
        .child(
            v_flex()
                .gap_3()
                .children(tunnels.into_iter().map(|rule| {
                    let rid = rule.id;
                    let live = stats.iter().find(|s| s.rule_id == rid).cloned();
                    let host_label = hosts
                        .iter()
                        .find(|h| h.id == rule.host_id)
                        .map(|h| h.label.clone())
                        .unwrap_or_else(|| "Unknown Host".into());

                    let (client_node, dest_node) = match rule.kind {
                        PortForwardKind::Local => (
                            format!("Local {}:{}", rule.bind_address, rule.bind_port),
                            format!("{}:{}", rule.target_host, rule.target_port),
                        ),
                        PortForwardKind::Remote => (
                            format!("Remote {}:{}", rule.bind_address, rule.bind_port),
                            format!("Local {}:{}", rule.target_host, rule.target_port),
                        ),
                        PortForwardKind::DynamicSocks => (
                            format!("SOCKS5 {}:{}", rule.bind_address, rule.bind_port),
                            "Any Destination (*)".into(),
                        ),
                    };

                    v_flex()
                        .p_4()
                        .gap_3()
                        .rounded_lg()
                        .border_1()
                        .border_color(if live.is_some() {
                            cx.theme().success
                        } else {
                            cx.theme().border
                        })
                        .bg(cx.theme().sidebar)
                        .child(
                            h_flex()
                                .justify_between()
                                .items_center()
                                .child(
                                    h_flex()
                                        .gap_2()
                                        .items_center()
                                        .child(div().text_sm().font_bold().child(rule.label.clone()))
                                        .child(div().px_1p5().py_0p5().rounded_sm().bg(cx.theme().secondary).text_xs().child(format!("{:?}", rule.kind)))
                                        .when(live.is_some(), |el| {
                                            el.child(div().text_xs().text_color(cx.theme().success).child("● ACTIVE"))
                                        }),
                                )
                                .child(
                                    h_flex()
                                        .gap_2()
                                        .when_none(&live, |el| {
                                            let r_clone = rule.clone();
                                            el.child(
                                                Button::new(("start-tun", rid.as_u128() as u64))
                                                    .primary()
                                                    .compact()
                                                    .icon(IconName::Play)
                                                    .label("Start")
                                                    .on_click(cx.listener(move |this, _, window, cx| {
                                                        let mut ds = this.desktop_state.lock().unwrap();
                                                        match ds.start_tunnel_rule(r_clone.clone()) {
                                                            Ok(addr) => ds.last_notice = Some(format!("Tunnel active on {addr}")),
                                                            Err(e) => ds.last_error = Some(format!("Tunnel error: {e}")),
                                                        }
                                                        drop(ds);
                                                        (this.on_refresh)(window, cx);
                                                    })),
                                            )
                                        })
                                        .when(live.is_some(), |el| {
                                            el.child(
                                                Button::new(("stop-tun", rid.as_u128() as u64))
                                                    .danger()
                                                    .compact()
                                                    .icon(IconName::Pause)
                                                    .label("Stop")
                                                    .on_click(cx.listener(move |this, _, window, cx| {
                                                        let _ = this.desktop_state.lock().unwrap().stop_tunnel_rule(rid);
                                                        (this.on_refresh)(window, cx);
                                                    })),
                                            )
                                        })
                                        .child(
                                            Button::new(("del-tun", rid.as_u128() as u64))
                                                .ghost()
                                                .compact()
                                                .icon(IconName::Trash)
                                                .on_click(cx.listener(move |this, _, _, cx| {
                                                    let ds = this.desktop_state.lock().unwrap();
                                                    if let Some(store) = ds.store.lock().unwrap().as_mut() {
                                                        let _ = store.delete_entity(vid, rid);
                                                    }
                                                    cx.notify();
                                                })),
                                        ),
                                ),
                        )
                        // Visual Diagram Row
                        .child(
                            h_flex()
                                .p_2p5()
                                .gap_3()
                                .items_center()
                                .rounded_md()
                                .bg(cx.theme().background)
                                .child(div().px_2().py_1().rounded_sm().bg(cx.theme().secondary).text_xs().font_family("Menlo").child(client_node))
                                .child(IconName::ArrowRight)
                                .child(div().px_2().py_1().rounded_sm().bg(cx.theme().primary.opacity(0.2)).text_xs().font_semibold().child(format!("SSH: {host_label}")))
                                .child(IconName::ArrowRight)
                                .child(div().px_2().py_1().rounded_sm().bg(cx.theme().secondary).text_xs().font_family("Menlo").child(dest_node)),
                        )
                        .when_some(live, |el, s| {
                            el.child(
                                div()
                                    .text_xs()
                                    .text_color(cx.theme().muted_foreground)
                                    .child(format!(
                                        "Listening {} · {} active conns · TX {} · RX {}",
                                        s.bind_addr,
                                        s.active_conns,
                                        format_bytes(s.bytes_tx),
                                        format_bytes(s.bytes_rx)
                                    )),
                            )
                        })
                })),
        )
        .into_any_element()
}
