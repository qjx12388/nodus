use gpui::{
    AnyElement, ClipboardItem, Context, InteractiveElement as _, IntoElement, ParentElement as _,
    StatefulInteractiveElement as _, Styled, Window, div, prelude::FluentBuilder as _, px,
};
use gpui_component::button::{Button, ButtonVariants as _};
use gpui_component::input::{Input, Textarea};
use gpui_component::{ActiveTheme as _, StyledExt as _, h_flex, v_flex};
use gpui_kit_assets::IconName;
use nodus_core::{Identity, KeyAlgorithm, VaultEntity};
use nodus_platform::Fido2Bridge;
use uuid::Uuid;

use super::VaultView;

pub fn render_keychain_panel(
    view: &mut VaultView,
    _window: &mut Window,
    cx: &mut Context<VaultView>,
) -> AnyElement {
    let snap = view.desktop_state.lock().unwrap().list_vault_snapshot();
    let Some((vid, hosts, _groups, keys, idents, ..)) = snap else {
        return div().child("Vault locked").into_any_element();
    };

    let agents = Fido2Bridge::discover_agents();
    let deploy_host = view
        .deploy_target_host_id
        .and_then(|id| hosts.iter().find(|h| h.id == id).cloned())
        .or_else(|| hosts.first().cloned());

    v_flex()
        .id("keychain-scroll")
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
                        .child(div().text_xl().font_bold().child("Keychain"))
                        .child(
                            div()
                                .text_xs()
                                .text_color(cx.theme().muted_foreground)
                                .child("SSH keys, certificates, identities, PuTTY imports & hardware FIDO2"),
                        ),
                )
                .child(
                    h_flex()
                        .gap_1p5()
                        .child(
                            Button::new("toggle-key-form")
                                .compact()
                                .primary()
                                .icon(IconName::Plus)
                                .label("Generate Key")
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.show_key_form = !this.show_key_form;
                                    cx.notify();
                                })),
                        )
                        .child(
                            Button::new("toggle-ident-form")
                                .compact()
                                .when(view.show_ident_form, |b| b.primary())
                                .when(!view.show_ident_form, |b| b.secondary())
                                .icon(IconName::Plus)
                                .label("Add Identity")
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.show_ident_form = !this.show_ident_form;
                                    cx.notify();
                                })),
                        )
                        .child(
                            Button::new("toggle-ppk-form")
                                .compact()
                                .when(view.show_ppk_form, |b| b.primary())
                                .when(!view.show_ppk_form, |b| b.secondary())
                                .label("Import .ppk")
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.show_ppk_form = !this.show_ppk_form;
                                    cx.notify();
                                })),
                        ),
                ),
        )
        // Agent & FIDO2 Hardware Status
        .child(
            v_flex()
                .p_4()
                .gap_2()
                .rounded_lg()
                .border_1()
                .border_color(cx.theme().border)
                .bg(cx.theme().sidebar)
                .child(div().text_xs().font_bold().child("SSH AGENTS & HARDWARE FIDO2 (sk-*)"))
                .when(agents.is_empty(), |el| {
                    el.child(div().text_xs().text_color(cx.theme().muted_foreground).child("No active SSH_AUTH_SOCK / Secretive / 1Password / YubiKey sockets detected"))
                })
                .children(agents.into_iter().map(|a| {
                    h_flex()
                        .justify_between()
                        .child(div().text_xs().child(format!("{} ({})", a.label, a.path.display())))
                        .child(div().text_xs().text_color(cx.theme().success).child(if a.hardware_fido2_supported {
                            "FIDO2 sk-* ready"
                        } else {
                            "Agent socket active"
                        }))
                })),
        )
        // Collapsible Generate Keypair
        .when(view.show_key_form, |el| {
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
                            .child(div().text_xs().font_bold().child("GENERATE SSH KEYPAIR"))
                            .child(
                                Button::new("close-key-form")
                                    .ghost()
                                    .compact()
                                    .icon(IconName::X)
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.show_key_form = false;
                                        cx.notify();
                                    })),
                            ),
                    )
                    .child(
                        h_flex()
                            .gap_2()
                            .child(div().flex_1().child(Input::new(&view.new_key_label)))
                            .child(
                                Button::new("key-alg-cycle")
                                    .secondary()
                                    .compact()
                                    .label(format!("{:?}", view.new_key_alg))
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.new_key_alg = match this.new_key_alg {
                                            KeyAlgorithm::Ed25519 => KeyAlgorithm::EcdsaP256,
                                            KeyAlgorithm::EcdsaP256 => KeyAlgorithm::EcdsaP384,
                                            KeyAlgorithm::EcdsaP384 => KeyAlgorithm::Rsa,
                                            _ => KeyAlgorithm::Ed25519,
                                        };
                                        cx.notify();
                                    })),
                            )
                            .child(
                                Button::new("gen-key-btn")
                                    .primary()
                                    .compact()
                                    .label("Generate")
                                    .on_click(cx.listener(|this, _, window, cx| {
                                        let label = this.new_key_label.read(cx).value().trim().to_string();
                                        if label.is_empty() {
                                            return;
                                        }
                                        let alg = this.new_key_alg;
                                        let mut ds = this.desktop_state.lock().unwrap();
                                        match ds.generate_and_store_key(&label, alg) {
                                            Ok(rec) => {
                                                ds.last_notice = Some(format!("Generated {} ({})", rec.label, rec.fingerprint_sha256));
                                                this.show_key_form = false;
                                            }
                                            Err(e) => ds.last_error = Some(e.to_string()),
                                        }
                                        drop(ds);
                                        this.new_key_label.update(cx, |i, cx| i.set_value("", window, cx));
                                        (this.on_refresh)(window, cx);
                                    })),
                            ),
                    ),
            )
        })
        // Collapsible Add Identity
        .when(view.show_ident_form, |el| {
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
                            .child(div().text_xs().font_bold().child("ADD IDENTITY (USERNAME / PASSWORD / KEY)"))
                            .child(
                                Button::new("close-ident-form")
                                    .ghost()
                                    .compact()
                                    .icon(IconName::X)
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.show_ident_form = false;
                                        cx.notify();
                                    })),
                            ),
                    )
                    .child(
                        h_flex()
                            .gap_2()
                            .child(div().flex_1().child(Input::new(&view.new_ident_label)))
                            .child(div().flex_1().child(Input::new(&view.new_ident_user)))
                            .child(div().flex_1().child(Input::new(&view.new_ident_pass)))
                            .child(
                                Button::new("add-ident-btn")
                                    .primary()
                                    .compact()
                                    .label("Add")
                                    .on_click(cx.listener(move |this, _, window, cx| {
                                        let label = this.new_ident_label.read(cx).value().trim().to_string();
                                        let user = this.new_ident_user.read(cx).value().trim().to_string();
                                        let pass = this.new_ident_pass.read(cx).value().to_string();
                                        if label.is_empty() || user.is_empty() {
                                            return;
                                        }
                                        {
                                            let ds = this.desktop_state.lock().unwrap();
                                            if let Some(store) = ds.store.lock().unwrap().as_mut()
                                                && let Ok(hlc) = store.next_hlc()
                                            {
                                                let ident = Identity {
                                                    id: Uuid::now_v7(),
                                                    vault_id: vid,
                                                    label,
                                                    username: user,
                                                    password: (!pass.is_empty()).then_some(pass),
                                                    key_id: None,
                                                    tags: vec![],
                                                    updated_hlc: hlc,
                                                    deleted: false,
                                                };
                                                let _ = store.put_entity(VaultEntity::Identity(ident));
                                            }
                                        }
                                        this.new_ident_label.update(cx, |i, cx| i.set_value("", window, cx));
                                        this.new_ident_user.update(cx, |i, cx| i.set_value("", window, cx));
                                        this.new_ident_pass.update(cx, |i, cx| i.set_value("", window, cx));
                                        this.show_ident_form = false;
                                        cx.notify();
                                    })),
                            ),
                    ),
            )
        })
        // Collapsible Import PuTTY .ppk
        .when(view.show_ppk_form, |el| {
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
                            .child(div().text_xs().font_bold().child("IMPORT PuTTY .PPK PRIVATE KEY"))
                            .child(
                                Button::new("close-ppk-form")
                                    .ghost()
                                    .compact()
                                    .icon(IconName::X)
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.show_ppk_form = false;
                                        cx.notify();
                                    })),
                            ),
                    )
                    .child(
                        h_flex()
                            .gap_2()
                            .child(div().w(px(180.)).child(Input::new(&view.ppk_label)))
                            .child(div().w(px(180.)).child(Input::new(&view.ppk_passphrase)))
                            .child(
                                Button::new("import-ppk-btn")
                                    .secondary()
                                    .compact()
                                    .label("Import PPK")
                                    .on_click(cx.listener(|this, _, window, cx| {
                                        let label = this.ppk_label.read(cx).value().trim().to_string();
                                        let raw = this.ppk_content.read(cx).value().to_string();
                                        let pass = this.ppk_passphrase.read(cx).value().to_string();
                                        if label.is_empty() || raw.trim().is_empty() {
                                            return;
                                        }
                                        let mut ds = this.desktop_state.lock().unwrap();
                                        match ds.import_ppk_and_store(
                                            &label,
                                            &raw,
                                            (!pass.is_empty()).then_some(pass),
                                        ) {
                                            Ok(rec) => {
                                                ds.last_notice = Some(format!("Imported PPK {} ({})", rec.label, rec.fingerprint_sha256));
                                                this.show_ppk_form = false;
                                            }
                                            Err(e) => ds.last_error = Some(e.to_string()),
                                        }
                                        drop(ds);
                                        this.ppk_label.update(cx, |i, cx| i.set_value("", window, cx));
                                        this.ppk_content.update(cx, |i, cx| i.set_value("", window, cx));
                                        (this.on_refresh)(window, cx);
                                    })),
                            ),
                    )
                    .child(div().h(px(76.)).child(Textarea::new(&view.ppk_content))),
            )
        })
        // One-click deploy target host selector
        .when(!hosts.is_empty(), |el| {
            el.child(
                h_flex()
                    .gap_2()
                    .items_center()
                    .child(div().text_xs().font_bold().child("Deploy Key Target:"))
                    .children(hosts.iter().take(6).map(|h| {
                        let hid = h.id;
                        let sel = deploy_host.as_ref().is_some_and(|d| d.id == hid);
                        Button::new(("deploy-target", hid.as_u128() as u64))
                            .compact()
                            .when(sel, |b| b.primary())
                            .when(!sel, |b| b.ghost())
                            .label(h.label.clone())
                            .on_click(cx.listener(move |this, _, _, cx| {
                                this.deploy_target_host_id = Some(hid);
                                cx.notify();
                            }))
                    })),
            )
        })
        // Stored Keys List
        .child(
            v_flex()
                .gap_2()
                .child(div().text_sm().font_bold().child(format!("SSH Keys & Certificates ({})", keys.len())))
                .when(keys.is_empty() && !view.show_key_form, |el| {
                    el.child(
                        v_flex()
                            .p_6()
                            .gap_2()
                            .items_center()
                            .rounded_lg()
                            .border_1()
                            .border_color(cx.theme().border)
                            .bg(cx.theme().sidebar)
                            .child(div().text_sm().font_semibold().child("No SSH keys yet"))
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(cx.theme().muted_foreground)
                                    .child("Generate an Ed25519 keypair or import a PuTTY .ppk key to authenticate with hosts."),
                            )
                            .child(
                                Button::new("empty-gen-key")
                                    .primary()
                                    .compact()
                                    .icon(IconName::Plus)
                                    .label("Generate Key")
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.show_key_form = true;
                                        cx.notify();
                                    })),
                            ),
                    )
                })
                .children(keys.into_iter().map(|k| {
                    let kid = k.id;
                    let pub_k = k.public_key_openssh.clone();
                    let label = k.label.clone();
                    let deploy_hid = deploy_host.as_ref().map(|h| h.id);
                    h_flex()
                        .p_3()
                        .justify_between()
                        .items_center()
                        .rounded_md()
                        .border_1()
                        .border_color(cx.theme().border)
                        .bg(cx.theme().sidebar)
                        .child(
                            v_flex()
                                .child(
                                    h_flex()
                                        .gap_2()
                                        .child(div().text_sm().font_semibold().child(k.label.clone()))
                                        .child(div().text_xs().text_color(cx.theme().primary).child(format!("{:?}", k.algorithm)))
                                        .when(k.certificate_openssh.is_some(), |el| {
                                            el.child(div().text_xs().text_color(cx.theme().success).child("[OpenSSH Cert]"))
                                        }),
                                )
                                .child(div().text_xs().font_family("Menlo").text_color(cx.theme().muted_foreground).child(k.fingerprint_sha256.clone())),
                        )
                        .child(
                            h_flex()
                                .gap_1()
                                .child(
                                    Button::new(("copy-pub", kid.as_u128() as u64))
                                        .compact()
                                        .secondary()
                                        .icon(IconName::Copy)
                                        .label("Copy Public")
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            cx.write_to_clipboard(ClipboardItem::new_string(pub_k.clone()));
                                            this.revealed_key_public = Some((label.clone(), pub_k.clone()));
                                            cx.notify();
                                        })),
                                )
                                .when_some(deploy_hid, |el, target_hid| {
                                    el.child(
                                        Button::new(("deploy-pub", kid.as_u128() as u64))
                                            .compact()
                                            .primary()
                                            .label("Deploy (ssh-copy-id)")
                                            .on_click(cx.listener(move |this, _, window, cx| {
                                                let mut ds = this.desktop_state.lock().unwrap();
                                                match ds.deploy_key_to_host(kid, target_hid) {
                                                    Ok(()) => ds.last_notice = Some("Deployed public key to remote authorized_keys".into()),
                                                    Err(e) => ds.last_error = Some(format!("Deploy failed: {e}")),
                                                }
                                                drop(ds);
                                                (this.on_refresh)(window, cx);
                                            })),
                                    )
                                }),
                        )
                })),
        )
        // Stored Identities List
        .child(
            v_flex()
                .gap_2()
                .child(div().text_sm().font_bold().child(format!("Identities ({})", idents.len())))
                .children(idents.into_iter().map(|i| {
                    h_flex()
                        .p_2p5()
                        .justify_between()
                        .rounded_md()
                        .border_1()
                        .border_color(cx.theme().border)
                        .bg(cx.theme().sidebar)
                        .child(div().text_xs().font_semibold().child(i.label.clone()))
                        .child(div().text_xs().text_color(cx.theme().muted_foreground).child(format!("user: {}", i.username)))
                })),
        )
        .into_any_element()
}
