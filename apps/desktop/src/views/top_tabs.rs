use gpui::{
    AnyElement, App, InteractiveElement as _, IntoElement, ParentElement as _,
    StatefulInteractiveElement as _, Styled, Window, div, prelude::FluentBuilder as _, px,
};
use gpui_component::button::{Button, ButtonVariants as _};
use gpui_component::{ActiveTheme as _, StyledExt as _, h_flex};
use gpui_kit_assets::IconName;
use nodus_terminal::ProgramStatus;
use std::sync::{Arc, Mutex};

use crate::state::{DesktopState, DesktopTab, TabKind};
use crate::theme_bridge::u32_to_hsla;

pub fn render_top_tabs_bar(
    ds_arc: &Arc<Mutex<DesktopState>>,
    window: &mut Window,
    cx: &mut App,
) -> AnyElement {
    let _ = window;
    let (tabs, active_id, pane_statuses): (Vec<DesktopTab>, uuid::Uuid, _) = {
        let st = ds_arc.lock().unwrap();
        let statuses: std::collections::HashMap<uuid::Uuid, ProgramStatus> = st
            .workspaces
            .iter()
            .map(|(ws_id, ws)| {
                let status = st
                    .panes
                    .get(&ws.focused_pane)
                    .map(|p| p.status_badge.lock().unwrap().clone())
                    .unwrap_or(ProgramStatus::Idle);
                (*ws_id, status)
            })
            .collect();
        (st.tabs.clone(), st.active_tab_id, statuses)
    };

    let ds_local = Arc::clone(ds_arc);
    let ds_pal = Arc::clone(ds_arc);
    let ds_lock = Arc::clone(ds_arc);

    h_flex()
        .w_full()
        .h(px(40.))
        .px_3()
        .gap_1()
        .items_center()
        .justify_between()
        .bg(cx.theme().tab_bar)
        .border_b_1()
        .border_color(cx.theme().border)
        .child(
            h_flex()
                .flex_1()
                .gap_1()
                .overflow_x_hidden()
                .items_center()
                .children(tabs.into_iter().map(|tab| {
                    let selected = tab.id == active_id;
                    let tid = tab.id;
                    let ds_sel = Arc::clone(ds_arc);
                    let ds_cls = Arc::clone(ds_arc);

                    let live_status = match &tab.kind {
                        TabKind::Workspace { workspace_id } => {
                            pane_statuses.get(workspace_id).cloned().unwrap_or(ProgramStatus::Idle)
                        }
                        _ => tab.program_status.clone(),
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
                                .border_color(tab.group_accent.map(u32_to_hsla).unwrap_or(cx.theme().border))
                                .text_color(cx.theme().tab_active_foreground)
                        })
                        .when(!selected, |el| {
                            el.bg(cx.theme().tab)
                                .text_color(cx.theme().tab_foreground)
                                .hover(|s| s.bg(cx.theme().list_hover))
                        })
                        .on_click(move |_, _, _| {
                            ds_sel.lock().unwrap().select_tab(tid);
                        })
                        .child(icon)
                        .child(
                            div()
                                .text_xs()
                                .font_medium()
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
                                    .on_click(move |_, _, cx| {
                                        cx.stop_propagation();
                                        ds_cls.lock().unwrap().close_tab(tid);
                                    })
                                    .child(IconName::X),
                            )
                        })
                })),
        )
        .child(
            h_flex()
                .gap_1()
                .items_center()
                .child(
                    Button::new("new-local-tab")
                        .ghost()
                        .compact()
                        .icon(IconName::Plus)
                        .label("Local")
                        .on_click(move |_, _, _| {
                            let mut s = ds_local.lock().unwrap();
                            if let Err(e) = s.open_workspace_for_host(None) {
                                s.last_error = Some(e.to_string());
                            }
                        }),
                )
                .child(
                    Button::new("open-cmd-palette")
                        .ghost()
                        .compact()
                        .icon(IconName::Search)
                        .label("⌘K")
                        .on_click(move |_, _, _| {
                            let mut s = ds_pal.lock().unwrap();
                            s.command_palette_open = !s.command_palette_open;
                        }),
                )
                .child(
                    Button::new("lock-vault-btn")
                        .ghost()
                        .compact()
                        .icon(IconName::Lock)
                        .tooltip("Lock Vault (⌘L)")
                        .on_click(move |_, _, _| {
                            ds_lock.lock().unwrap().lock();
                        }),
                ),
        )
        .into_any_element()
}
