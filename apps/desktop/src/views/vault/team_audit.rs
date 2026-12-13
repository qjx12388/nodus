use gpui::{
    AnyElement, ClipboardItem, Context, InteractiveElement as _, IntoElement, ParentElement as _,
    StatefulInteractiveElement as _, Styled, Window, div, prelude::FluentBuilder as _,
};
use gpui_component::button::{Button, ButtonVariants as _};
use gpui_component::input::Input;
use gpui_component::{ActiveTheme as _, Sizable as _, StyledExt as _, h_flex, v_flex};
use gpui_kit_assets::IconName;
use nodus_core::VaultRole;

use super::VaultView;

pub fn render_team_audit_panel(
    view: &mut VaultView,
    _window: &mut Window,
    cx: &mut Context<VaultView>,
) -> AnyElement {
    let (
        session_email,
        teams,
        selected_tid,
        members,
        audit_events,
        audit_verified,
        totp_enroll,
        invite_role,
    ) = {
        let ds = view.desktop_state.lock().unwrap();
        (
            ds.sync_client
                .as_ref()
                .and_then(|c| c.current_session())
                .map(|s| s.email),
            ds.sync_teams.clone(),
            ds.selected_team_id,
            ds.sync_members.clone(),
            ds.sync_audit.clone(),
            ds.sync_audit_verified.clone(),
            ds.sync_totp_enroll.clone(),
            view.invite_role,
        )
    };

    v_flex()
        .id("team-audit-scroll")
        .size_full()
        .gap_4()
        .overflow_y_scroll()
        .child(div().text_lg().font_bold().child("Self-Hosted E2EE Sync, Teams, RBAC & Audit Log"))
        // Account & Delta Sync
        .child(
            v_flex()
                .p_3()
                .gap_2()
                .rounded_md()
                .border_1()
                .border_color(cx.theme().border)
                .bg(cx.theme().sidebar)
                .child(div().text_xs().font_bold().child("CLOUD SYNC ACCOUNT (ZERO-KNOWLEDGE)"))
                .when_some(session_email.clone(), |el, em| {
                    el.child(
                        h_flex()
                            .gap_2()
                            .items_center()
                            .child(div().text_xs().font_semibold().child(format!("Signed in as {em}")))
                            .child(
                                Button::new("ta-sync-now")
                                    .compact()
                                    .primary()
                                    .icon(IconName::Cloud)
                                    .label("Sync Vaults Now")
                                    .on_click(cx.listener(|this, _, window, cx| {
                                        let res = this.desktop_state.lock().unwrap().sync_now();
                                        if let Err(e) = res {
                                            this.desktop_state.lock().unwrap().last_error = Some(e.to_string());
                                        }
                                        (this.on_refresh)(window, cx);
                                    })),
                            )
                            .child(
                                Button::new("ta-enroll-2fa")
                                    .compact()
                                    .secondary()
                                    .label("Enroll 2FA")
                                    .on_click(cx.listener(|this, _, window, cx| {
                                        if let Err(e) = this.desktop_state.lock().unwrap().sync_enroll_totp() {
                                            this.desktop_state.lock().unwrap().last_error = Some(e.to_string());
                                        }
                                        (this.on_refresh)(window, cx);
                                    })),
                            ),
                    )
                })
                .when_some(totp_enroll, |el, info| {
                    el.child(
                        v_flex()
                            .p_2()
                            .gap_1()
                            .rounded_md()
                            .bg(cx.theme().background)
                            .child(div().text_xs().font_family("Menlo").child(format!("Secret: {}", info.secret_base32)))
                            .child(
                                h_flex()
                                    .gap_2()
                                    .child(div().flex_1().child(Input::new(&view.sync_totp_input).small()))
                                    .child(
                                        Button::new("ta-verify-2fa")
                                            .compact()
                                            .primary()
                                            .label("Verify 2FA")
                                            .on_click(cx.listener(|this, _, window, cx| {
                                                let code = this.sync_totp_input.read(cx).value().to_string();
                                                if let Err(e) = this.desktop_state.lock().unwrap().sync_verify_totp(&code) {
                                                    this.desktop_state.lock().unwrap().last_error = Some(e.to_string());
                                                }
                                                (this.on_refresh)(window, cx);
                                            })),
                                    ),
                            ),
                    )
                })
                .child(
                    h_flex()
                        .gap_2()
                        .child(div().flex_1().child(Input::new(&view.sync_url_input).small()))
                        .child(div().flex_1().child(Input::new(&view.sync_email_input).small()))
                        .child(div().flex_1().child(Input::new(&view.sync_password_input).small()))
                        .child(div().w_24().child(Input::new(&view.sync_totp_input).small()))
                        .child(
                            Button::new("ta-login")
                                .compact()
                                .primary()
                                .label("Login")
                                .on_click(cx.listener(|this, _, window, cx| {
                                    let url = this.sync_url_input.read(cx).value().to_string();
                                    let email = this.sync_email_input.read(cx).value().to_string();
                                    let pw = this.sync_password_input.read(cx).value().to_string();
                                    let totp = {
                                        let s = this.sync_totp_input.read(cx).value().to_string();
                                        if s.trim().is_empty() { None } else { Some(s) }
                                    };
                                    if let Err(e) = this.desktop_state.lock().unwrap().sync_auth(&url, &email, &pw, totp, false) {
                                        this.desktop_state.lock().unwrap().last_error = Some(e.to_string());
                                    }
                                    (this.on_refresh)(window, cx);
                                })),
                        )
                        .child(
                            Button::new("ta-register")
                                .compact()
                                .secondary()
                                .label("Register")
                                .on_click(cx.listener(|this, _, window, cx| {
                                    let url = this.sync_url_input.read(cx).value().to_string();
                                    let email = this.sync_email_input.read(cx).value().to_string();
                                    let pw = this.sync_password_input.read(cx).value().to_string();
                                    if let Err(e) = this.desktop_state.lock().unwrap().sync_auth(&url, &email, &pw, None, true) {
                                        this.desktop_state.lock().unwrap().last_error = Some(e.to_string());
                                    }
                                    (this.on_refresh)(window, cx);
                                })),
                        ),
                ),
        )
        // Teams & RBAC
        .child(
            v_flex()
                .p_3()
                .gap_2()
                .rounded_md()
                .border_1()
                .border_color(cx.theme().border)
                .bg(cx.theme().sidebar)
                .child(div().text_xs().font_bold().child("TEAMS, VAULT GRANTS & KEY EPOCH ROTATION"))
                .child(
                    h_flex()
                        .gap_2()
                        .child(div().flex_1().child(Input::new(&view.new_team_name_input).small()))
                        .child(
                            Button::new("ta-create-team")
                                .compact()
                                .primary()
                                .label("Create Team")
                                .on_click(cx.listener(|this, _, window, cx| {
                                    let name = this.new_team_name_input.read(cx).value().to_string();
                                    if !name.trim().is_empty() {
                                        if let Err(e) = this.desktop_state.lock().unwrap().sync_create_team(&name) {
                                            this.desktop_state.lock().unwrap().last_error = Some(e.to_string());
                                        }
                                        this.new_team_name_input.update(cx, |i, cx| i.set_value("", window, cx));
                                    }
                                    (this.on_refresh)(window, cx);
                                })),
                        ),
                )
                .child(
                    h_flex()
                        .gap_1p5()
                        .flex_wrap()
                        .children(teams.into_iter().map(|t| {
                            let tid = t.team_id;
                            let active = Some(tid) == selected_tid;
                            Button::new(("ta-team", tid.as_u128() as u64))
                                .compact()
                                .when(active, |b| b.primary())
                                .when(!active, |b| b.ghost())
                                .label(format!("{} ({})", t.name, t.role.as_str()))
                                .on_click(cx.listener(move |this, _, window, cx| {
                                    if let Err(e) = this.desktop_state.lock().unwrap().select_sync_team(tid) {
                                        this.desktop_state.lock().unwrap().last_error = Some(e.to_string());
                                    }
                                    (this.on_refresh)(window, cx);
                                }))
                        })),
                )
                .when_some(selected_tid, |el, tid| {
                    el.child(
                        h_flex()
                            .gap_2()
                            .child(div().flex_1().child(Input::new(&view.new_team_vault_input).small()))
                            .child(
                                Button::new("ta-create-vault")
                                    .compact()
                                    .secondary()
                                    .label("Create Team Vault")
                                    .on_click(cx.listener(move |this, _, window, cx| {
                                        let vname = this.new_team_vault_input.read(cx).value().to_string();
                                        if !vname.trim().is_empty() {
                                            if let Err(e) = this.desktop_state.lock().unwrap().sync_create_team_vault(tid, &vname) {
                                                this.desktop_state.lock().unwrap().last_error = Some(e.to_string());
                                            }
                                            this.new_team_vault_input.update(cx, |i, cx| i.set_value("", window, cx));
                                        }
                                        (this.on_refresh)(window, cx);
                                    })),
                            ),
                    )
                    .child(
                        h_flex()
                            .gap_2()
                            .child(div().flex_1().child(Input::new(&view.invite_email_input).small()))
                            .child(
                                Button::new("ta-role-cycle")
                                    .compact()
                                    .ghost()
                                    .label(format!("Role: {}", invite_role.as_str()))
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.invite_role = match this.invite_role {
                                            VaultRole::Viewer => VaultRole::Operator,
                                            VaultRole::Operator => VaultRole::Editor,
                                            VaultRole::Editor => VaultRole::Admin,
                                            _ => VaultRole::Viewer,
                                        };
                                        cx.notify();
                                    })),
                            )
                            .child(
                                Button::new("ta-invite")
                                    .compact()
                                    .primary()
                                    .label("Invite + Wrap Keys")
                                    .on_click(cx.listener(move |this, _, window, cx| {
                                        let email = this.invite_email_input.read(cx).value().to_string();
                                        let role = this.invite_role;
                                        if !email.trim().is_empty() {
                                            if let Err(e) = this.desktop_state.lock().unwrap().sync_invite_member(tid, &email, role) {
                                                this.desktop_state.lock().unwrap().last_error = Some(e.to_string());
                                            }
                                            this.invite_email_input.update(cx, |i, cx| i.set_value("", window, cx));
                                        }
                                        (this.on_refresh)(window, cx);
                                    })),
                            ),
                    )
                    .children(members.into_iter().map(|m| {
                        let m_uid = m.user_id;
                        h_flex()
                            .px_2()
                            .py_1()
                            .justify_between()
                            .rounded_sm()
                            .bg(cx.theme().background)
                            .child(div().text_xs().child(format!("{} <{}> — {}", m.display_name, m.email, m.role.as_str())))
                            .when(m.role != VaultRole::Owner, |row| {
                                row.child(
                                    Button::new(("ta-revoke", m_uid.as_u128() as u64))
                                        .compact()
                                        .danger()
                                        .label("Revoke & Rotate Keys")
                                        .on_click(cx.listener(move |this, _, window, cx| {
                                            if let Err(e) = this.desktop_state.lock().unwrap().sync_revoke_member_and_rotate(tid, m_uid) {
                                                this.desktop_state.lock().unwrap().last_error = Some(e.to_string());
                                            }
                                            (this.on_refresh)(window, cx);
                                        })),
                                )
                            })
                    }))
                }),
        )
        // Hash-Chained Audit Log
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
                        .justify_between()
                        .child(div().text_xs().font_bold().child("TAMPER-EVIDENT AUDIT LOG (SHA-256 HASH CHAIN)"))
                        .child(
                            h_flex()
                                .gap_2()
                                .child(
                                    Button::new("ta-audit-refresh")
                                        .compact()
                                        .ghost()
                                        .label("Refresh")
                                        .on_click(cx.listener(|this, _, window, cx| {
                                            let mut ds = this.desktop_state.lock().unwrap();
                                            let tid = ds.selected_team_id;
                                            if let Err(e) = ds.sync_load_audit(tid) {
                                                ds.last_error = Some(e.to_string());
                                            }
                                            (this.on_refresh)(window, cx);
                                        })),
                                )
                                .child(
                                    Button::new("ta-audit-verify")
                                        .compact()
                                        .primary()
                                        .icon(IconName::ShieldCheck)
                                        .label("Verify Chain")
                                        .on_click(cx.listener(|this, _, window, cx| {
                                            let mut ds = this.desktop_state.lock().unwrap();
                                            let tid = ds.selected_team_id;
                                            if let Err(e) = ds.sync_verify_audit(tid) {
                                                ds.last_error = Some(e.to_string());
                                            }
                                            (this.on_refresh)(window, cx);
                                        })),
                                )
                                .child(
                                    Button::new("ta-audit-csv")
                                        .compact()
                                        .secondary()
                                        .label("Copy CSV")
                                        .on_click(cx.listener(|this, _, window, cx| {
                                            let res = {
                                                let ds = this.desktop_state.lock().unwrap();
                                                ds.sync_export_audit_csv(ds.selected_team_id)
                                            };
                                            match res {
                                                Ok(csv) => {
                                                    cx.write_to_clipboard(ClipboardItem::new_string(csv));
                                                    this.desktop_state.lock().unwrap().last_notice =
                                                        Some("Copied Audit CSV to clipboard".into());
                                                }
                                                Err(e) => {
                                                    this.desktop_state.lock().unwrap().last_error = Some(e.to_string());
                                                }
                                            }
                                            (this.on_refresh)(window, cx);
                                        })),
                                ),
                        ),
                )
                .when_some(audit_verified, |el, (valid, count, head)| {
                    el.child(div().text_xs().font_semibold().child(if valid {
                        format!("VERIFIED OK: {count} chained events (head: {head})")
                    } else {
                        format!("TAMPER DETECTED across {count} events!")
                    }))
                })
                .children(audit_events.into_iter().take(40).map(|ev| {
                    h_flex()
                        .px_2()
                        .py_1()
                        .justify_between()
                        .rounded_sm()
                        .bg(cx.theme().background)
                        .child(div().text_xs().font_family("Menlo").child(format!(
                            "#{} [{}] {} ({})",
                            ev.seq,
                            ev.action,
                            ev.actor_email.as_deref().unwrap_or("system"),
                            ev.target_id
                        )))
                        .child(div().text_xs().text_color(cx.theme().muted_foreground).child(
                            ev.entry_hash_hex.chars().take(12).collect::<String>(),
                        ))
                })),
        )
        .into_any_element()
}
