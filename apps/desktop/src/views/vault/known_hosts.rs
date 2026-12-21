use gpui::{
    AnyElement, Context, InteractiveElement as _, IntoElement, ParentElement as _,
    StatefulInteractiveElement as _, Styled, Window, div, prelude::FluentBuilder as _,
};
use gpui_component::button::{Button, ButtonVariants as _};
use gpui_component::{ActiveTheme as _, StyledExt as _, h_flex, v_flex};
use gpui_kit_assets::IconName;

use super::VaultView;

pub fn render_known_hosts_panel(
    view: &mut VaultView,
    _window: &mut Window,
    cx: &mut Context<VaultView>,
) -> AnyElement {
    let snap = view.desktop_state.lock().unwrap().list_vault_snapshot();
    let Some((vid, _hosts, _groups, _keys, _idents, _tunnels, _snips, _pkgs, known_hosts, ..)) =
        snap
    else {
        return div().child("Vault locked").into_any_element();
    };

    v_flex()
        .id("known-hosts-scroll")
        .size_full()
        .gap_3()
        .overflow_y_scroll()
        .child(
            v_flex()
                .gap_0p5()
                .child(
                    h_flex()
                        .gap_2()
                        .items_center()
                        .child(div().text_xl().font_bold().child("Known Hosts"))
                        .child(
                            div()
                                .px_2()
                                .py_0p5()
                                .rounded_full()
                                .bg(cx.theme().secondary)
                                .text_xs()
                                .text_color(cx.theme().muted_foreground)
                                .child(known_hosts.len().to_string()),
                        ),
                )
                .child(
                    div()
                        .text_xs()
                        .text_color(cx.theme().muted_foreground)
                        .child("Pinned SSH host keys, SHA-256 fingerprints & Drunken Bishop verification"),
                ),
        )
        .when(known_hosts.is_empty(), |el| {
            el.child(
                div()
                    .p_4()
                    .rounded_lg()
                    .border_1()
                    .border_color(cx.theme().border)
                    .bg(cx.theme().sidebar)
                    .text_sm()
                    .text_color(cx.theme().muted_foreground)
                    .child("No known hosts pinned yet. Connecting via SSH or importing ~/.ssh/known_hosts records SHA-256 fingerprints and MITM guards."),
            )
        })
        .children(known_hosts.into_iter().map(|kh| {
            let khid = kh.id;
            v_flex()
                .p_4()
                .gap_2()
                .rounded_lg()
                .border_1()
                .border_color(cx.theme().border)
                .bg(cx.theme().sidebar)
                .child(
                    h_flex()
                        .justify_between()
                        .items_center()
                        .child(
                            h_flex()
                                .gap_2()
                                .items_center()
                                .child(
                                    div()
                                        .text_sm()
                                        .font_bold()
                                        .child(format!("{}:{} ({})", kh.host_pattern, kh.port, kh.key_type)),
                                )
                                .when(kh.is_cert_authority, |el| {
                                    el.child(
                                        div()
                                            .px_1p5()
                                            .py_0p5()
                                            .rounded_sm()
                                            .bg(cx.theme().primary.opacity(0.2))
                                            .text_xs()
                                            .child("@cert-authority"),
                                    )
                                }),
                        )
                        .child(
                            Button::new(("del-kh", khid.as_u128() as u64))
                                .danger()
                                .compact()
                                .icon(IconName::Trash)
                                .label("Remove")
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    let ds = this.desktop_state.lock().unwrap();
                                    if let Some(store) = ds.store.lock().unwrap().as_mut() {
                                        let _ = store.delete_entity(vid, khid);
                                    }
                                    cx.notify();
                                })),
                        ),
                )
                .child(
                    div()
                        .text_xs()
                        .font_family("Menlo")
                        .text_color(cx.theme().muted_foreground)
                        .child(kh.fingerprint_sha256),
                )
                .when(!kh.randomart.is_empty(), |el| {
                    el.child(
                        div()
                            .p_2()
                            .rounded_sm()
                            .bg(cx.theme().background)
                            .text_xs()
                            .font_family("Menlo")
                            .child(kh.randomart),
                    )
                })
        }))
        .into_any_element()
}
