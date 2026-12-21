use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use gpui::{
    AnyElement, AppContext as _, ClipboardItem, Context, Entity, Focusable as _,
    InteractiveElement as _, IntoElement, ParentElement as _, Render,
    StatefulInteractiveElement as _, Styled, Window, div, prelude::FluentBuilder as _, px,
};
use gpui_component::button::{Button, ButtonVariants as _};
use gpui_component::input::{Input, InputEvent, InputState};
use gpui_component::{ActiveTheme as _, StyledExt as _, h_flex, v_flex};
use gpui_kit_assets::IconName;
use nodus_core::{SplitAxis, SplitNode};
use uuid::Uuid;

use crate::state::{DesktopState, RefreshCallback, WorkspaceTabState};
use crate::views::terminal_view::TerminalView;

pub struct WorkspaceView {
    desktop_state: Arc<Mutex<DesktopState>>,
    workspace_id: Uuid,
    on_refresh: RefreshCallback,
    pane_views: HashMap<Uuid, Entity<TerminalView>>,
    last_focused_pane: Option<Uuid>,
    live_share_popover: bool,
    snippet_filter_input: Entity<InputState>,
    _sub: gpui::Subscription,
}

impl WorkspaceView {
    pub fn new(
        desktop_state: Arc<Mutex<DesktopState>>,
        workspace_id: Uuid,
        on_refresh: RefreshCallback,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let snippet_filter_input = cx.new(|cx| InputState::new(window, cx).placeholder("Filter snippets..."));
        let _sub = cx.subscribe_in(&snippet_filter_input, window, |_, _, ev: &InputEvent, _, cx| {
            if matches!(ev, InputEvent::Change) {
                cx.notify();
            }
        });
        Self {
            desktop_state,
            workspace_id,
            on_refresh,
            pane_views: HashMap::new(),
            last_focused_pane: None,
            live_share_popover: false,
            snippet_filter_input,
            _sub,
        }
    }

    fn ensure_pane_view(
        &mut self,
        pane_id: Uuid,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Option<Entity<TerminalView>> {
        if let Some(v) = self.pane_views.get(&pane_id) {
            return Some(v.clone());
        }
        let pane = self
            .desktop_state
            .lock()
            .unwrap()
            .panes
            .get(&pane_id)
            .cloned()?;
        let ds = Arc::clone(&self.desktop_state);
        let ws_id = self.workspace_id;
        let tv = cx.new(|cx| TerminalView::new(ds, ws_id, pane, window, cx));
        self.pane_views.insert(pane_id, tv.clone());
        Some(tv)
    }

    fn render_node(
        &mut self,
        node: &SplitNode,
        ws: &WorkspaceTabState,
        can_close: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        match node {
            SplitNode::Leaf { pane_id, title, .. } => {
                let pid = *pane_id;
                let is_focused = pid == ws.focused_pane;
                let in_multiexec = ws.multiexec_selected.contains(&pid);
                let tv_opt = self.ensure_pane_view(pid, window, cx);
                let ws_id = self.workspace_id;

                v_flex()
                    .id(("ws-pane", pid.as_u128() as u64))
                    .flex_1()
                    .size_full()
                    .min_w(px(120.))
                    .min_h(px(90.))
                    .when(ws.multiexec_enabled && in_multiexec, |el| {
                        el.border_2().border_color(cx.theme().warning)
                    })
                    .when(!(ws.multiexec_enabled && in_multiexec) && is_focused, |el| {
                        el.border_1().border_color(cx.theme().primary)
                    })
                    .when(!(ws.multiexec_enabled && in_multiexec) && !is_focused, |el| {
                        el.border_1().border_color(cx.theme().border)
                    })
                    .on_mouse_down(gpui::MouseButton::Left, cx.listener(move |this, _, _, cx| {
                        if let Some(ws) = this.desktop_state.lock().unwrap().workspaces.get_mut(&ws_id) {
                            ws.focused_pane = pid;
                        }
                        cx.notify();
                    }))
                    .when(can_close || ws.multiexec_enabled, |el| {
                        el.child(
                            h_flex()
                                .px_2()
                                .py_0p5()
                                .gap_1()
                                .justify_between()
                                .items_center()
                                .bg(if is_focused {
                                    cx.theme().secondary
                                } else {
                                    cx.theme().tab_bar
                                })
                                .border_b_1()
                                .border_color(cx.theme().border)
                                .child(
                                    h_flex()
                                        .gap_1p5()
                                        .items_center()
                                        .when(ws.multiexec_enabled, |el2| {
                                            el2.child(
                                                Button::new(("me-chk", pid.as_u128() as u64))
                                                    .compact()
                                                    .ghost()
                                                    .icon(if in_multiexec {
                                                        IconName::Check
                                                    } else {
                                                        IconName::Circle
                                                    })
                                                    .on_click(cx.listener(move |this, _, _, cx| {
                                                        if let Some(ws) =
                                                            this.desktop_state.lock().unwrap().workspaces.get_mut(&ws_id)
                                                        {
                                                            if ws.multiexec_selected.contains(&pid) {
                                                                ws.multiexec_selected.remove(&pid);
                                                            } else {
                                                                ws.multiexec_selected.insert(pid);
                                                            }
                                                        }
                                                        cx.notify();
                                                    })),
                                            )
                                        })
                                        .child(div().text_xs().font_medium().child(title.clone())),
                                )
                                .when(can_close, |el2| {
                                    el2.child(
                                        Button::new(("pane-close", pid.as_u128() as u64))
                                            .ghost()
                                            .compact()
                                            .icon(IconName::X)
                                            .tooltip("Close Pane")
                                            .on_click(cx.listener(move |this, _, window, cx| {
                                                let _ = this.desktop_state.lock().unwrap().close_workspace_pane(ws_id, pid);
                                                this.pane_views.remove(&pid);
                                                (this.on_refresh)(window, cx);
                                            })),
                                    )
                                }),
                        )
                    })
                    .child(match tv_opt {
                        Some(tv) => div().flex_1().size_full().child(tv).into_any_element(),
                        None => div().flex_1().child("Pane unavailable").into_any_element(),
                    })
                    .into_any_element()
            }
            SplitNode::Split {
                axis,
                first,
                second,
                ..
            } => {
                let first_el = self.render_node(first, ws, can_close, window, cx);
                let second_el = self.render_node(second, ws, can_close, window, cx);
                match axis {
                    SplitAxis::Horizontal => h_flex()
                        .flex_1()
                        .size_full()
                        .gap_1()
                        .child(first_el)
                        .child(second_el)
                        .into_any_element(),
                    SplitAxis::Vertical => v_flex()
                        .flex_1()
                        .size_full()
                        .gap_1()
                        .child(first_el)
                        .child(second_el)
                        .into_any_element(),
                }
            }
        }
    }
}

impl Render for WorkspaceView {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let ws_opt = self
            .desktop_state
            .lock()
            .unwrap()
            .workspaces
            .get(&self.workspace_id)
            .cloned();
        let Some(ws) = ws_opt else {
            return div().size_full().p_4().child("Workspace closed").into_any_element();
        };

        let pane_count = ws.root.pane_count();
        let all_leaves = ws.root.leaf_ids();
        let ws_id = self.workspace_id;
        let focused_host_id = self
            .desktop_state
            .lock()
            .unwrap()
            .panes
            .get(&ws.focused_pane)
            .and_then(|p| p.host_id);

        let body = if ws.focus_mode && pane_count > 1 {
            let leaf = SplitNode::Leaf {
                pane_id: ws.focused_pane,
                host_id: focused_host_id,
                title: self
                    .desktop_state
                    .lock()
                    .unwrap()
                    .panes
                    .get(&ws.focused_pane)
                    .map(|p| p.title.clone())
                    .unwrap_or_else(|| "Focused Pane".into()),
            };
            self.render_node(&leaf, &ws, false, window, cx)
        } else {
            self.render_node(&ws.root, &ws, pane_count > 1, window, cx)
        };
        if self.last_focused_pane != Some(ws.focused_pane) {
            self.last_focused_pane = Some(ws.focused_pane);
            if let Some(tv) = self.pane_views.get(&ws.focused_pane) {
                tv.read(cx).focus_handle(cx).focus(window, cx);
            }
        }

        v_flex()
            .size_full()
            .bg(cx.theme().background)
            .child(
                h_flex()
                    .px_3()
                    .py_1()
                    .gap_2()
                    .justify_between()
                    .items_center()
                    .bg(cx.theme().sidebar)
                    .border_b_1()
                    .border_color(cx.theme().border)
                    .child(
                        h_flex()
                            .gap_1p5()
                            .items_center()
                            .child(
                                Button::new(("ws-split-right", ws_id.as_u128() as u64))
                                    .compact()
                                    .secondary()
                                    .icon(IconName::Columns2)
                                    .label("Split Right")
                                    .tooltip("Split Right (⌘D)")
                                    .on_click(cx.listener(move |this, _, window, cx| {
                                        let mut st = this.desktop_state.lock().unwrap();
                                        let host = st
                                            .workspaces
                                            .get(&ws_id)
                                            .and_then(|w| st.panes.get(&w.focused_pane))
                                            .and_then(|p| p.host_id);
                                        if let Err(e) = st.split_focused_pane(ws_id, SplitAxis::Horizontal, host) {
                                            st.last_error = Some(e.to_string());
                                        }
                                        drop(st);
                                        (this.on_refresh)(window, cx);
                                    })),
                            )
                            .child(
                                Button::new(("ws-split-down", ws_id.as_u128() as u64))
                                    .compact()
                                    .secondary()
                                    .icon(IconName::Rows2)
                                    .label("Split Down")
                                    .tooltip("Split Down (⌘⇧D)")
                                    .on_click(cx.listener(move |this, _, window, cx| {
                                        let mut st = this.desktop_state.lock().unwrap();
                                        let host = st
                                            .workspaces
                                            .get(&ws_id)
                                            .and_then(|w| st.panes.get(&w.focused_pane))
                                            .and_then(|p| p.host_id);
                                        if let Err(e) = st.split_focused_pane(ws_id, SplitAxis::Vertical, host) {
                                            st.last_error = Some(e.to_string());
                                        }
                                        drop(st);
                                        (this.on_refresh)(window, cx);
                                    })),
                            )
                            .child(
                                Button::new(("ws-multiexec", ws_id.as_u128() as u64))
                                    .compact()
                                    .icon(IconName::Zap)
                                    .when(ws.multiexec_enabled, |b| b.warning())
                                    .when(!ws.multiexec_enabled, |b| b.secondary())
                                    .label(if ws.multiexec_enabled {
                                        format!("Broadcast ON ({})", ws.multiexec_selected.len())
                                    } else {
                                        "Broadcast".into()
                                    })
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        if let Some(w) = this.desktop_state.lock().unwrap().workspaces.get_mut(&ws_id) {
                                            w.multiexec_enabled = !w.multiexec_enabled;
                                            if w.multiexec_enabled && w.multiexec_selected.is_empty() {
                                                for id in &all_leaves {
                                                    w.multiexec_selected.insert(*id);
                                                }
                                            }
                                        }
                                        cx.notify();
                                    })),
                            )
                            .when(pane_count > 1, |el| {
                                el.child(
                                    Button::new(("ws-focus-mode", ws_id.as_u128() as u64))
                                        .compact()
                                        .icon(IconName::Maximize2)
                                        .when(ws.focus_mode, |b| b.primary())
                                        .when(!ws.focus_mode, |b| b.secondary())
                                        .label(if ws.focus_mode { "Exit Focus" } else { "Focus Mode" })
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            if let Some(w) = this.desktop_state.lock().unwrap().workspaces.get_mut(&ws_id) {
                                                w.focus_mode = !w.focus_mode;
                                            }
                                            cx.notify();
                                        })),
                                )
                            })
                            .when_some(focused_host_id, |el, hid| {
                                el.child(
                                    Button::new(("ws-open-sftp", ws_id.as_u128() as u64))
                                        .compact()
                                        .secondary()
                                        .icon(IconName::Folder)
                                        .label("Open SFTP")
                                        .on_click(cx.listener(move |this, _, window, cx| {
                                            let mut st = this.desktop_state.lock().unwrap();
                                            if let Err(e) = st.open_sftp_for_host(hid) {
                                                st.last_error = Some(e.to_string());
                                            }
                                            drop(st);
                                            (this.on_refresh)(window, cx);
                                        })),
                                )
                            })
                            .child(
                                Button::new(("ws-snippets-drawer", ws_id.as_u128() as u64))
                                    .compact()
                                    .icon(IconName::Code)
                                    .when(ws.snippets_open, |b| b.primary())
                                    .when(!ws.snippets_open, |b| b.secondary())
                                    .label("Snippets (⌘⇧S)")
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        let mut ds = this.desktop_state.lock().unwrap();
                                        if let Some(w) = ds.workspaces.get_mut(&ws_id) {
                                            w.snippets_open = !w.snippets_open;
                                        }
                                        ds.bump_ui_epoch();
                                        cx.notify();
                                    })),
                            ),
                    )
                    .child(
                        h_flex()
                            .gap_2()
                            .items_center()
                            .child(div().text_xs().text_color(cx.theme().muted_foreground).child(format!("{pane_count}/16 panes")))
                            .child(
                                Button::new(("ws-live-share", ws_id.as_u128() as u64))
                                    .compact()
                                    .secondary()
                                    .icon(IconName::Share2)
                                    .label("Live Share")
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.live_share_popover = !this.live_share_popover;
                                        cx.notify();
                                    })),
                            ),
                    ),
            )
            .when(ws.multiexec_enabled, |el| {
                let leaves_all = ws.root.leaf_ids();
                el.child(
                    h_flex()
                        .px_3()
                        .py_1()
                        .bg(cx.theme().warning.opacity(0.18))
                        .border_b_1()
                        .border_color(cx.theme().warning)
                        .justify_between()
                        .items_center()
                        .child(
                            div()
                                .text_xs()
                                .font_semibold()
                                .text_color(cx.theme().warning)
                                .child(format!(
                                    "Broadcast Mode Active: keystrokes & snippets target {} of {} pane(s)",
                                    ws.multiexec_selected.len(),
                                    pane_count
                                )),
                        )
                        .child(
                            h_flex()
                                .gap_1()
                                .child(
                                    Button::new(("me-all", ws_id.as_u128() as u64))
                                        .compact()
                                        .ghost()
                                        .label("Select All")
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            let mut ds = this.desktop_state.lock().unwrap();
                                            if let Some(w) = ds.workspaces.get_mut(&ws_id) {
                                                w.multiexec_selected.extend(leaves_all.iter().copied());
                                            }
                                            ds.bump_ui_epoch();
                                            cx.notify();
                                        })),
                                )
                                .child(
                                    Button::new(("me-none", ws_id.as_u128() as u64))
                                        .compact()
                                        .ghost()
                                        .label("Select None")
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            let mut ds = this.desktop_state.lock().unwrap();
                                            if let Some(w) = ds.workspaces.get_mut(&ws_id) {
                                                w.multiexec_selected.clear();
                                            }
                                            ds.bump_ui_epoch();
                                            cx.notify();
                                        })),
                                ),
                        ),
                )
            })
            .when(self.live_share_popover, |el| {
                let share_url = ws.live_share_url.clone();
                let spec_only = ws.live_share_spectators_only;
                el.child(
                    h_flex()
                        .px_3()
                        .py_2()
                        .gap_3()
                        .items_center()
                        .bg(cx.theme().popover)
                        .border_b_1()
                        .border_color(cx.theme().border)
                        .child(div().text_xs().font_semibold().child("E2EE Live Session Sharing"))
                        .child(
                            Button::new(("ls-mode", ws_id.as_u128() as u64))
                                .compact()
                                .ghost()
                                .label(if spec_only {
                                    "Role: Spectator (Read-Only)"
                                } else {
                                    "Role: Collaborator (Read-Write)"
                                })
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    let mut ds = this.desktop_state.lock().unwrap();
                                    let next = !ds
                                        .workspaces
                                        .get(&ws_id)
                                        .map(|w| w.live_share_spectators_only)
                                        .unwrap_or(true);
                                    ds.set_workspace_live_share_spectators_only(ws_id, next);
                                    cx.notify();
                                })),
                        )
                        .when_none(&share_url, |el2| {
                            el2.child(
                                Button::new(("ls-start", ws_id.as_u128() as u64))
                                    .compact()
                                    .primary()
                                    .label("Start E2EE Live Share")
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        let res = {
                                            let mut ds = this.desktop_state.lock().unwrap();
                                            let spec = ds
                                                .workspaces
                                                .get(&ws_id)
                                                .map(|w| w.live_share_spectators_only)
                                                .unwrap_or(true);
                                            ds.start_workspace_live_share(ws_id, spec)
                                        };
                                        match res {
                                            Ok(token) => {
                                                cx.write_to_clipboard(ClipboardItem::new_string(token));
                                            }
                                            Err(e) => {
                                                this.desktop_state.lock().unwrap().last_error = Some(e.to_string());
                                            }
                                        }
                                        cx.notify();
                                    })),
                            )
                        })
                        .when_some(share_url, |el2, url| {
                            el2.child(div().text_xs().font_family("Menlo").child(url.clone()))
                                .child(
                                    Button::new(("ls-stop", ws_id.as_u128() as u64))
                                        .compact()
                                        .danger()
                                        .label("Stop Share")
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            this.desktop_state.lock().unwrap().stop_workspace_live_share(ws_id);
                                            cx.notify();
                                        })),
                                )
                        }),
                )
            })
            .child(
                h_flex()
                    .flex_1()
                    .size_full()
                    .gap_2()
                    .p_1()
                    .overflow_hidden()
                    .child(div().flex_1().size_full().child(body))
                    .when(ws.snippets_open, |el| {
                        let q = self.snippet_filter_input.read(cx).value().trim().to_lowercase();
                        let snippets = self
                            .desktop_state
                            .lock()
                            .unwrap()
                            .list_vault_snapshot()
                            .map(|(_, _, _, _, _, _, snips, ..)| {
                                snips
                                    .into_iter()
                                    .filter(|s| {
                                        q.is_empty()
                                            || s.name.to_lowercase().contains(&q)
                                            || s.script.to_lowercase().contains(&q)
                                    })
                                    .collect::<Vec<_>>()
                            })
                            .unwrap_or_default();
                        let focused_pid = ws.focused_pane;
                        el.child(
                            v_flex()
                                .w(px(290.))
                                .h_full()
                                .p_3()
                                .gap_2()
                                .rounded_md()
                                .border_1()
                                .border_color(cx.theme().border)
                                .bg(cx.theme().sidebar)
                                .child(
                                    h_flex()
                                        .justify_between()
                                        .items_center()
                                        .child(div().text_xs().font_bold().child(format!("SNIPPETS ({})", snippets.len())))
                                        .child(
                                            Button::new(("ws-snips-close", ws_id.as_u128() as u64))
                                                .ghost()
                                                .compact()
                                                .icon(IconName::X)
                                                .on_click(cx.listener(move |this, _, _, cx| {
                                                    let mut ds = this.desktop_state.lock().unwrap();
                                                    if let Some(w) = ds.workspaces.get_mut(&ws_id) {
                                                        w.snippets_open = false;
                                                    }
                                                    ds.bump_ui_epoch();
                                                    cx.notify();
                                                })),
                                        ),
                                )
                                .child(Input::new(&self.snippet_filter_input))
                                .child(
                                    v_flex()
                                        .id("ws-snips-list")
                                        .flex_1()
                                        .gap_2()
                                        .overflow_y_scroll()
                                        .children(snippets.into_iter().map(|s| {
                                            let sid = s.id;
                                            let script_run = s.script.clone();
                                            let script_ins = s.script.clone();
                                            v_flex()
                                                .p_3()
                                                .gap_2()
                                                .rounded_md()
                                                .border_1()
                                                .border_color(cx.theme().border)
                                                .bg(cx.theme().background)
                                                .child(div().text_xs().font_semibold().truncate().child(s.name))
                                                .child(
                                                    div()
                                                        .p_2()
                                                        .rounded_sm()
                                                        .bg(cx.theme().tab_bar)
                                                        .text_xs()
                                                        .font_family("Menlo")
                                                        .text_color(cx.theme().foreground)
                                                        .truncate()
                                                        .child(s.script),
                                                )
                                                .child(
                                                    h_flex()
                                                        .gap_1p5()
                                                        .child(
                                                            Button::new(("snip-run", sid.as_u128() as u64))
                                                                .primary()
                                                                .compact()
                                                                .flex_1()
                                                                .icon(IconName::Play)
                                                                .label("Run")
                                                                .on_click(cx.listener(move |this, _, _, _| {
                                                                    let rendered = nodus_core::render_snippet(&script_run, &std::collections::BTreeMap::new())
                                                                        .unwrap_or_else(|_| script_run.clone());
                                                                    let cmd = format!("{}\r", rendered.trim_end());
                                                                    this.desktop_state.lock().unwrap().record_broadcast_or_single(
                                                                        ws_id,
                                                                        focused_pid,
                                                                        cmd.as_bytes(),
                                                                    );
                                                                })),
                                                        )
                                                        .child(
                                                            Button::new(("snip-ins", sid.as_u128() as u64))
                                                                .secondary()
                                                                .compact()
                                                                .flex_1()
                                                                .label("Paste")
                                                                .on_click(cx.listener(move |this, _, _, _| {
                                                                    let rendered = nodus_core::render_snippet(&script_ins, &std::collections::BTreeMap::new())
                                                                        .unwrap_or_else(|_| script_ins.clone());
                                                                    this.desktop_state.lock().unwrap().record_broadcast_or_single(
                                                                        ws_id,
                                                                        focused_pid,
                                                                        rendered.as_bytes(),
                                                                    );
                                                                })),
                                                        ),
                                                )
                                        })),
                                ),
                        )
                    }),
            )
            .into_any_element()
    }
}
