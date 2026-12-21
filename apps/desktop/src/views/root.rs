use std::collections::HashMap;
use std::rc::Rc;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use gpui::{
    App, AppContext as _, Context, Entity, FocusHandle, Focusable, InteractiveElement as _,
    IntoElement, KeyDownEvent, ParentElement as _, Render, Styled, Window, div,
    prelude::FluentBuilder as _,
};
use gpui_component::ActiveTheme as _;
use gpui_component::button::{Button, ButtonVariants as _};
use gpui_component::{h_flex, v_flex};
use nodus_core::SplitAxis;
use uuid::Uuid;

use crate::state::{DesktopState, RefreshCallback, TabKind};
use crate::views::command_palette::CommandPaletteView;
use crate::views::lock_screen::LockScreenView;
use crate::views::remote_editor::RemoteEditorView;
use crate::views::sftp_view::SftpView;
use crate::views::top_tabs::render_top_tabs_bar;
use crate::views::vault::VaultView;
use crate::views::workspace_view::WorkspaceView;

pub struct NodusRootView {
    desktop_state: Arc<Mutex<DesktopState>>,
    focus_handle: FocusHandle,
    lock_view: Entity<LockScreenView>,
    vault_view: Entity<VaultView>,
    palette_view: Entity<CommandPaletteView>,
    workspace_views: HashMap<Uuid, Entity<WorkspaceView>>,
    sftp_views: HashMap<Uuid, Entity<SftpView>>,
    editor_views: HashMap<Uuid, Entity<RemoteEditorView>>,
    was_palette_open: bool,
}

impl Focusable for NodusRootView {
    fn focus_handle(&self, _cx: &App) -> FocusHandle {
        self.focus_handle.clone()
    }
}

impl NodusRootView {
    pub fn new(
        desktop_state: Arc<Mutex<DesktopState>>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let focus_handle = cx.focus_handle();
        let weak = cx.weak_entity();
        let on_refresh: RefreshCallback = Rc::new(move |_, cx| {
            let _ = weak.update(cx, |_, cx| cx.notify());
        });

        let lock_view = cx.new(|cx| {
            LockScreenView::new(
                Arc::clone(&desktop_state),
                Rc::clone(&on_refresh),
                window,
                cx,
            )
        });
        let vault_view = cx.new(|cx| {
            VaultView::new(
                Arc::clone(&desktop_state),
                Rc::clone(&on_refresh),
                window,
                cx,
            )
        });
        let palette_view = cx.new(|cx| {
            CommandPaletteView::new(
                Arc::clone(&desktop_state),
                Rc::clone(&on_refresh),
                window,
                cx,
            )
        });

        // Demand-driven 60fps wakeup loop: repaints only when ui_epoch changes, replay advances,
        // auto-lock triggers, or live port-forward byte counters tick (1 Hz).
        let mut last_ui_epoch = desktop_state.lock().unwrap().ui_epoch();
        let mut last_auto_lock_check = Instant::now();
        let mut last_tunnel_tick = Instant::now();
        cx.spawn(async move |weak_self, cx| loop {
            cx.background_executor()
                .timer(Duration::from_millis(16))
                .await;
            let keep_going = weak_self
                .update(cx, |this, cx| {
                    let now = Instant::now();
                    let check_auto = now.duration_since(last_auto_lock_check) >= Duration::from_secs(1);
                    let check_tunnels = now.duration_since(last_tunnel_tick) >= Duration::from_secs(1);

                    let (theme, cur_epoch, need_auto_lock, has_tunnels, in_tunnels_view) = {
                        let mut ds = this.desktop_state.lock().unwrap();
                        let locked = if check_auto {
                            last_auto_lock_check = now;
                            ds.check_auto_lock()
                        } else {
                            false
                        };
                        let active_tunnels = if check_tunnels {
                            last_tunnel_tick = now;
                            !ds.tunnel_stats().is_empty()
                        } else {
                            false
                        };
                        (
                            ds.current_theme(),
                            ds.ui_epoch(),
                            locked,
                            active_tunnels,
                            matches!(ds.vault_section, crate::state::VaultSection::PortForwarding),
                        )
                    };

                    let replay_ticked = this.vault_view.update(cx, |v, _| v.tick_replay(&theme));
                    if cur_epoch != last_ui_epoch
                        || need_auto_lock
                        || replay_ticked
                        || (has_tunnels && in_tunnels_view)
                    {
                        last_ui_epoch = cur_epoch;
                        cx.notify();
                    }
                })
                .is_ok();
            if !keep_going {
                break;
            }
        })
        .detach();

        Self {
            desktop_state,
            focus_handle,
            lock_view,
            vault_view,
            palette_view,
            workspace_views: HashMap::new(),
            sftp_views: HashMap::new(),
            editor_views: HashMap::new(),
            was_palette_open: false,
        }
    }

    fn make_refresh(&self, cx: &mut Context<Self>) -> RefreshCallback {
        let weak = cx.weak_entity();
        Rc::new(move |_, cx| {
            let _ = weak.update(cx, |_, cx| cx.notify());
        })
    }

    fn ensure_workspace_view(
        &mut self,
        workspace_id: Uuid,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Entity<WorkspaceView> {
        if let Some(v) = self.workspace_views.get(&workspace_id) {
            return v.clone();
        }
        let ds = Arc::clone(&self.desktop_state);
        let refresh = self.make_refresh(cx);
        let ent = cx.new(|cx| WorkspaceView::new(ds, workspace_id, refresh, window, cx));
        self.workspace_views.insert(workspace_id, ent.clone());
        ent
    }

    fn ensure_sftp_view(
        &mut self,
        sftp_id: Uuid,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Option<Entity<SftpView>> {
        if let Some(v) = self.sftp_views.get(&sftp_id) {
            return Some(v.clone());
        }
        let st = self
            .desktop_state
            .lock()
            .unwrap()
            .sftp_tabs
            .get(&sftp_id)
            .cloned()?;
        let ds = Arc::clone(&self.desktop_state);
        let refresh = self.make_refresh(cx);
        let ent = cx.new(|cx| SftpView::new(ds, st, refresh, window, cx));
        self.sftp_views.insert(sftp_id, ent.clone());
        Some(ent)
    }

    fn ensure_editor_view(
        &mut self,
        editor_id: Uuid,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Option<Entity<RemoteEditorView>> {
        if let Some(v) = self.editor_views.get(&editor_id) {
            return Some(v.clone());
        }
        let st = self
            .desktop_state
            .lock()
            .unwrap()
            .editor_tabs
            .get(&editor_id)
            .cloned()?;
        let ds = Arc::clone(&self.desktop_state);
        let ent = cx.new(|cx| RemoteEditorView::new(ds, st, window, cx));
        self.editor_views.insert(editor_id, ent.clone());
        Some(ent)
    }

    fn handle_global_keydown(&mut self, ev: &KeyDownEvent, window: &mut Window, cx: &mut Context<Self>) {
        let m = &ev.keystroke.modifiers;
        let app_mod = if cfg!(target_os = "macos") {
            m.platform && !m.control
        } else {
            m.platform || m.control
        };
        if !app_mod {
            return;
        }
        let key = ev.keystroke.key.as_str();
        let active_kind = {
            let ds = self.desktop_state.lock().unwrap();
            ds.tabs.iter().find(|t| t.id == ds.active_tab_id).map(|t| t.kind.clone())
        };
        if !cfg!(target_os = "macos")
            && matches!(active_kind, Some(TabKind::Workspace { .. }))
            && matches!(key, "k" | "t" | "w" | "l" | "d")
            && !m.shift
            && !m.platform
        {
            return;
        }

        match key {
            "k" => {
                let open = {
                    let mut ds = self.desktop_state.lock().unwrap();
                    ds.command_palette_open = !ds.command_palette_open;
                    ds.command_palette_open
                };
                if open {
                    self.was_palette_open = true;
                    let fh = self.palette_view.read(cx).input_focus_handle(cx);
                    fh.focus(window, cx);
                } else {
                    self.was_palette_open = false;
                }
                cx.notify();
            }
            "t" => {
                let mut ds = self.desktop_state.lock().unwrap();
                if let Err(e) = ds.open_workspace_for_host(None) {
                    ds.last_error = Some(e.to_string());
                }
                cx.notify();
            }
            "w" => {
                let mut ds = self.desktop_state.lock().unwrap();
                let id = ds.active_tab_id;
                ds.close_tab(id);
                cx.notify();
            }
            "l" => {
                self.desktop_state.lock().unwrap().lock();
                cx.notify();
            }
            "d" => {
                if let Some(TabKind::Workspace { workspace_id }) = active_kind {
                    let axis = if m.shift {
                        SplitAxis::Vertical
                    } else {
                        SplitAxis::Horizontal
                    };
                    let mut ds = self.desktop_state.lock().unwrap();
                    if let Err(e) = ds.split_focused_pane(workspace_id, axis, None) {
                        ds.last_error = Some(e.to_string());
                    }
                    cx.notify();
                }
            }
            "s" if !m.shift => {
                if let Some(TabKind::RemoteEditor { editor_id }) = active_kind
                    && let Some(ed) = self.editor_views.get(&editor_id).cloned()
                {
                    ed.update(cx, |e, cx| e.save(cx));
                }
            }
            "s" if m.shift => {
                if let Some(TabKind::Workspace { workspace_id }) = active_kind {
                    let mut ds = self.desktop_state.lock().unwrap();
                    if let Some(w) = ds.workspaces.get_mut(&workspace_id) {
                        w.snippets_open = !w.snippets_open;
                    }
                    ds.bump_ui_epoch();
                    cx.notify();
                }
            }
            "b" if m.shift => {
                if let Some(TabKind::Workspace { workspace_id }) = active_kind {
                    let mut ds = self.desktop_state.lock().unwrap();
                    if let Some(w) = ds.workspaces.get_mut(&workspace_id) {
                        let leaves = w.root.leaf_ids();
                        w.multiexec_enabled = !w.multiexec_enabled;
                        if w.multiexec_enabled && w.multiexec_selected.is_empty() {
                            w.multiexec_selected.extend(leaves);
                        }
                    }
                    ds.bump_ui_epoch();
                    cx.notify();
                }
            }
            "f" if m.shift => {
                if let Some(TabKind::Workspace { workspace_id }) = active_kind {
                    let mut ds = self.desktop_state.lock().unwrap();
                    if let Some(w) = ds.workspaces.get_mut(&workspace_id) {
                        w.focus_mode = !w.focus_mode;
                    }
                    ds.bump_ui_epoch();
                    cx.notify();
                }
            }
            "+" | "=" => {
                self.desktop_state.lock().unwrap().zoom_font(1.0);
                cx.notify();
            }
            "-" | "_" => {
                self.desktop_state.lock().unwrap().zoom_font(-1.0);
                cx.notify();
            }
            "0" => {
                self.desktop_state.lock().unwrap().reset_font();
                cx.notify();
            }
            k if matches!(k, "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9") => {
                if let Ok(n) = k.parse::<usize>() {
                    self.desktop_state.lock().unwrap().select_tab_index(n - 1);
                    cx.notify();
                }
            }
            _ => {}
        }
    }
}

impl Render for NodusRootView {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let show_lock = {
            let ds = self.desktop_state.lock().unwrap();
            !ds.is_unlocked() || ds.first_run_recovery_key.is_some()
        };
        if show_lock {
            return div().size_full().child(self.lock_view.clone()).into_any_element();
        }

        let (active_kind, palette_open, last_error, last_notice) = {
            let ds = self.desktop_state.lock().unwrap();
            self.workspace_views.retain(|id, _| ds.workspaces.contains_key(id));
            self.sftp_views.retain(|id, _| ds.sftp_tabs.contains_key(id));
            self.editor_views.retain(|id, _| ds.editor_tabs.contains_key(id));
            let active_kind = ds
                .tabs
                .iter()
                .find(|t| t.id == ds.active_tab_id)
                .map(|t| t.kind.clone())
                .unwrap_or(TabKind::Vaults);
            (
                active_kind,
                ds.command_palette_open,
                ds.last_error.clone(),
                ds.last_notice.clone(),
            )
        };
        if palette_open && !self.was_palette_open {
            let fh = self.palette_view.read(cx).input_focus_handle(cx);
            fh.focus(window, cx);
        }
        self.was_palette_open = palette_open;

        let content = match active_kind {
            TabKind::Vaults => self.vault_view.clone().into_any_element(),
            TabKind::Workspace { workspace_id } => {
                self.ensure_workspace_view(workspace_id, window, cx).into_any_element()
            }
            TabKind::Sftp { sftp_id } => self
                .ensure_sftp_view(sftp_id, window, cx)
                .map(|v| v.into_any_element())
                .unwrap_or_else(|| div().child("SFTP closed").into_any_element()),
            TabKind::RemoteEditor { editor_id } => self
                .ensure_editor_view(editor_id, window, cx)
                .map(|v| v.into_any_element())
                .unwrap_or_else(|| div().child("Editor closed").into_any_element()),
        };

        let on_refresh = self.make_refresh(cx);
        let top_bar = render_top_tabs_bar(&self.desktop_state, on_refresh, window, cx);

        v_flex()
            .id("nodus-root")
            .track_focus(&self.focus_handle)
            .size_full()
            .relative()
            .bg(cx.theme().background)
            .on_key_down(cx.listener(|this, ev: &KeyDownEvent, window, cx| {
                this.handle_global_keydown(ev, window, cx);
            }))
            .child(top_bar)
            .when_some(last_error, |el, err| {
                el.child(
                    h_flex()
                        .px_3()
                        .py_1()
                        .justify_between()
                        .bg(cx.theme().danger.opacity(0.18))
                        .border_b_1()
                        .border_color(cx.theme().danger)
                        .child(div().text_xs().text_color(cx.theme().danger).child(err))
                        .child(
                            Button::new("dismiss-err")
                                .ghost()
                                .compact()
                                .label("Dismiss")
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.desktop_state.lock().unwrap().last_error = None;
                                    cx.notify();
                                })),
                        ),
                )
            })
            .when_some(last_notice, |el, msg| {
                el.child(
                    h_flex()
                        .px_3()
                        .py_1()
                        .justify_between()
                        .bg(cx.theme().success.opacity(0.15))
                        .border_b_1()
                        .border_color(cx.theme().success)
                        .child(div().text_xs().text_color(cx.theme().success).child(msg))
                        .child(
                            Button::new("dismiss-notice")
                                .ghost()
                                .compact()
                                .label("OK")
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.desktop_state.lock().unwrap().last_notice = None;
                                    cx.notify();
                                })),
                        ),
                )
            })
            .child(div().flex_1().size_full().overflow_hidden().child(content))
            .when(palette_open, |el| el.child(self.palette_view.clone()))
            .into_any_element()
    }
}
