use std::collections::HashMap;
use std::rc::Rc;
use std::sync::{Arc, Mutex};
use std::time::Duration;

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

        // 30fps background tick waking live terminal output, tunnel counters, asciicast replay & auto-lock
        cx.spawn(async move |weak_self, cx| loop {
            cx.background_executor()
                .timer(Duration::from_millis(33))
                .await;
            let keep_going = weak_self
                .update(cx, |this, cx| {
                    let (theme, need_auto_lock) = {
                        let mut ds = this.desktop_state.lock().unwrap();
                        let locked = ds.check_auto_lock();
                        (ds.current_theme(), locked)
                    };
                    if need_auto_lock {
                        cx.notify();
                        return;
                    }
                    this.vault_view.update(cx, |v, _| {
                        v.tick_replay(&theme);
                    });
                    cx.notify();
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
        cx: &mut Context<Self>,
    ) -> Entity<WorkspaceView> {
        if let Some(v) = self.workspace_views.get(&workspace_id) {
            return v.clone();
        }
        let ds = Arc::clone(&self.desktop_state);
        let refresh = self.make_refresh(cx);
        let ent = cx.new(|_| WorkspaceView::new(ds, workspace_id, refresh));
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
        let cmd_or_ctrl = m.platform || m.control;
        if !cmd_or_ctrl {
            return;
        }
        let key = ev.keystroke.key.as_str();
        let active_kind = {
            let ds = self.desktop_state.lock().unwrap();
            ds.tabs.iter().find(|t| t.id == ds.active_tab_id).map(|t| t.kind.clone())
        };

        match key {
            "k" => {
                let open = {
                    let mut ds = self.desktop_state.lock().unwrap();
                    ds.command_palette_open = !ds.command_palette_open;
                    ds.command_palette_open
                };
                if open {
                    let fh = self.palette_view.read(cx).focus_handle(cx);
                    fh.focus(window, cx);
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
            "s" => {
                if let Some(TabKind::RemoteEditor { editor_id }) = active_kind
                    && let Some(ed) = self.editor_views.get(&editor_id).cloned()
                {
                    ed.update(cx, |e, cx| e.save(cx));
                }
            }
            _ => {}
        }
    }
}

impl Render for NodusRootView {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let unlocked = self.desktop_state.lock().unwrap().is_unlocked();
        if !unlocked {
            return div().size_full().child(self.lock_view.clone()).into_any_element();
        }

        let (active_kind, palette_open, last_error, last_notice) = {
            let ds = self.desktop_state.lock().unwrap();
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

        let content = match active_kind {
            TabKind::Vaults => self.vault_view.clone().into_any_element(),
            TabKind::Workspace { workspace_id } => {
                self.ensure_workspace_view(workspace_id, cx).into_any_element()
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

        let top_bar = render_top_tabs_bar(&self.desktop_state, window, cx);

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
