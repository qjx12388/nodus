use gpui::{
    AnyElement, App, InteractiveElement as _, IntoElement, ParentElement as _,
    StatefulInteractiveElement as _, Styled, Window, div, prelude::FluentBuilder as _, px,
};
use gpui_component::button::{Button, ButtonVariants as _};
use gpui_component::{ActiveTheme as _, StyledExt as _, h_flex};
use gpui_kit_assets::IconName;
use nodus_terminal::ProgramStatus;
use std::rc::Rc;
use std::sync::{Arc, Mutex};

use crate::state::{ConnectionStatus, DesktopState, RefreshCallback, TabKind, VaultSection};
use crate::theme_bridge::u32_to_hsla;

pub fn render_top_tabs_bar(
    ds_arc: &Arc<Mutex<DesktopState>>,
    on_refresh: RefreshCallback,
    window: &mut Window,
    cx: &mut App,
) -> AnyElement {
    let _ = window;
    let (tabs, active_id, pane_info, sync_label, is_synced) = {
        let st = ds_arc.lock().unwrap();
        let statuses: std::collections::HashMap<uuid::Uuid, (ProgramStatus, bool)> = st
            .workspaces
            .iter()
            .map(|(ws_id, ws)| {
                let pane = st.panes.get(&ws.focused_pane);
                let status = pane
                    .map(|p| p.status_badge.lock().unwrap().clone())
                    .unwrap_or(ProgramStatus::Idle);
                let connected = pane.is_some_and(|p| {
                    matches!(*p.status.lock().unwrap(), ConnectionStatus::Connected)
                });
                (*ws_id, (status, connected))
            })
            .collect();
        let (label, synced) = if let Some(sc) = &st.sync_client
            && let Some(sess) = sc.current_session()
        {
            (sess.email, true)
        } else if !st.prefs.sync_email.trim().is_empty() {
            (format!("{} (offline)", st.prefs.sync_email), false)
        } else {
            ("Local Vault".into(), false)
        };
        (st.tabs.clone(), st.active_tab_id, statuses, label, synced)
    };

    let ds_local = Arc::clone(ds_arc);
    let ds_pal = Arc::clone(ds_arc);
    let ds_sync = Arc::clone(ds_arc);
    let ds_lock = Arc::clone(ds_arc);
    let ref_local = Rc::clone(&on_refresh);
    let ref_pal = Rc::clone(&on_refresh);
    let ref_sync = Rc::clone(&on_refresh);
    let ref_lock = Rc::clone(&on_refresh);

    h_flex()
        .w_full()
        .h(px(44.))
        .px_3()
        .gap_2()
        .items_center()
        .justify_between()
        .bg(cx.theme().tab_bar)
        .border_b_1()
        .border_color(cx.theme().border)
        .child(
            h_flex()
                .gap_2()
                .items_center()
                .child(
                    div()
                        .w(px(8.))
                        .h(px(8.))
                        .rounded_full()
                        .bg(cx.theme().primary),
                )
                .child(
                    div()
                        .text_sm()
                        .font_bold()
                        .text_color(cx.theme().foreground)
                        .child("Nodus"),
                )
                .child(
                    div()
                        .w(px(1.))
                        .h(px(18.))
                        .mx_1()
                        .bg(cx.theme().border),
                ),
        )
        .child(
            h_flex()
                .flex_1()
                .gap_1p5()
                .overflow_x_hidden()
                .items_center()
                .children(tabs.into_iter().map(|tab| {
                    let selected = tab.id == active_id;
                    let is_vaults = matches!(tab.kind, TabKind::Vaults);
                    let tid = tab.id;
                    let ds_sel = Arc::clone(ds_arc);
                    let ds_cls = Arc::clone(ds_arc);
                    let ref_sel = Rc::clone(&on_refresh);
                    let ref_cls = Rc::clone(&on_refresh);

                    let (live_status, connected) = match &tab.kind {
                        TabKind::Workspace { workspace_id } => pane_info
                            .get(workspace_id)
                            .cloned()
                            .unwrap_or((ProgramStatus::Idle, false)),
                        _ => (tab.program_status.clone(), false),
                    };

                    let icon = match tab.kind {
                        TabKind::Vaults => IconName::Server,
                        TabKind::Workspace { .. } => IconName::SquareTerminal,
                        TabKind::Sftp { .. } => IconName::Folder,
                        TabKind::RemoteEditor { .. } => IconName::FileCode,
                    };

                    let status_dot = match live_status {
                        ProgramStatus::Working { .. } | ProgramStatus::WaitingForInput { .. } => {
                            Some((cx.theme().warning, "●"))
                        }
                        ProgramStatus::Done { exit_code: 0 } => Some((cx.theme().success, "✓")),
                        ProgramStatus::Done { .. } | ProgramStatus::Failed { .. } => {
                            Some((cx.theme().danger, "✕"))
                        }
                        ProgramStatus::Idle if connected => Some((cx.theme().primary, "•")),
                        ProgramStatus::Idle => None,
                    };

                    h_flex()
                        .id(("top-tab", tid.as_u128() as u64))
                        .h(px(30.))
                        .px_2p5()
                        .gap_1p5()
                        .items_center()
                        .rounded_md()
                        .cursor_pointer()
                        .when(selected, |el| {
                            el.bg(cx.theme().tab_active)
                                .border_1()
                                .border_color(if is_vaults {
                                    cx.theme().primary
                                } else {
                                    tab.group_accent.map(u32_to_hsla).unwrap_or(cx.theme().border)
                                })
                                .text_color(cx.theme().tab_active_foreground)
                        })
                        .when(!selected, |el| {
                            el.bg(cx.theme().tab)
                                .text_color(cx.theme().tab_foreground)
                                .hover(|s| s.bg(cx.theme().list_hover))
                        })
                        .on_click(move |_, window, cx| {
                            ds_sel.lock().unwrap().select_tab(tid);
                            (ref_sel)(window, cx);
                        })
                        .when(is_vaults && selected, |el| {
                            el.child(div().w(px(6.)).h(px(6.)).rounded_full().bg(cx.theme().primary))
                        })
                        .child(icon)
                        .child(
                            div()
                                .text_xs()
                                .font_semibold()
                                .max_w(px(170.))
                                .truncate()
                                .child(tab.title),
                        )
                        .when_some(status_dot, |el, (col, sym)| {
                            el.child(div().text_xs().text_color(col).child(sym))
                        })
                        .when(!tab.pinned, |el| {
                            el.child(
                                div()
                                    .id(("close-tab", tid.as_u128() as u64))
                                    .p_0p5()
                                    .rounded_sm()
                                    .hover(|s| s.bg(cx.theme().secondary))
                                    .on_click(move |_, window, cx| {
                                        cx.stop_propagation();
                                        ds_cls.lock().unwrap().close_tab(tid);
                                        (ref_cls)(window, cx);
                                    })
                                    .child(IconName::X),
                            )
                        })
                })),
        )
        .child(
            h_flex()
                .gap_1p5()
                .items_center()
                .child(
                    Button::new("new-local-tab")
                        .ghost()
                        .compact()
                        .icon(IconName::Plus)
                        .label("Local")
                        .on_click(move |_, window, cx| {
                            {
                                let mut s = ds_local.lock().unwrap();
                                if let Err(e) = s.open_workspace_for_host(None) {
                                    s.last_error = Some(e.to_string());
                                }
                            }
                            (ref_local)(window, cx);
                        }),
                )
                .child(
                    Button::new("open-cmd-palette")
                        .secondary()
                        .compact()
                        .icon(IconName::Search)
                        .label("Quick Connect (⌘K)")
                        .on_click(move |_, window, cx| {
                            {
                                let mut s = ds_pal.lock().unwrap();
                                s.command_palette_open = !s.command_palette_open;
                                s.bump_ui_epoch();
                            }
                            (ref_pal)(window, cx);
                        }),
                )
                .child(
                    Button::new("sync-pill-btn")
                        .ghost()
                        .compact()
                        .icon(if is_synced { IconName::Cloud } else { IconName::Shield })
                        .label(sync_label)
                        .tooltip("Open Team Sync & Account")
                        .on_click(move |_, window, cx| {
                            {
                                let mut s = ds_sync.lock().unwrap();
                                let vtid = s.vaults_tab_id();
                                s.select_tab(vtid);
                                s.vault_section = VaultSection::TeamAudit;
                                s.bump_ui_epoch();
                            }
                            (ref_sync)(window, cx);
                        }),
                )
                .child(
                    Button::new("lock-vault-btn")
                        .ghost()
                        .compact()
                        .icon(IconName::Lock)
                        .tooltip("Lock Vault (⌘L)")
                        .on_click(move |_, window, cx| {
                            ds_lock.lock().unwrap().lock();
                            (ref_lock)(window, cx);
                        }),
                ),
        )
        .into_any_element()
}
