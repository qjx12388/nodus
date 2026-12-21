use std::sync::{Arc, Mutex};

use gpui::{
    App, AppContext as _, Context, Entity, FocusHandle, Focusable, InteractiveElement as _,
    IntoElement, KeyDownEvent, ParentElement as _, Render, StatefulInteractiveElement as _,
    Styled, Window, div, prelude::FluentBuilder as _, px,
};
use gpui_component::input::{Input, InputEvent, InputState};
use gpui_component::{ActiveTheme as _, StyledExt as _, h_flex, v_flex};
use gpui_kit_assets::IconName;
use uuid::Uuid;

use crate::state::{DesktopState, RefreshCallback, TabKind, VaultSection};
use crate::theme_bridge::apply_nodus_theme;

#[derive(Clone)]
pub enum PaletteAction {
    QuickConnect(String, bool),
    ConnectHost(Uuid),
    OpenSftp(Uuid),
    RunSnippet(String),
    OpenLocalShell,
    SwitchTab(Uuid),
    ApplyTheme(String),
    LockVault,
    SwitchVaultsSection(VaultSection),
}

#[derive(Clone)]
pub struct PaletteItem {
    pub title: String,
    pub subtitle: String,
    pub action: PaletteAction,
}

pub struct CommandPaletteView {
    state: Arc<Mutex<DesktopState>>,
    on_close_refresh: RefreshCallback,
    focus_handle: FocusHandle,
    query_input: Entity<InputState>,
    selected_idx: usize,
    _sub: gpui::Subscription,
}

impl Focusable for CommandPaletteView {
    fn focus_handle(&self, _cx: &App) -> FocusHandle {
        self.focus_handle.clone()
    }
}

impl CommandPaletteView {
    pub fn new(
        state: Arc<Mutex<DesktopState>>,
        on_close_refresh: RefreshCallback,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let focus_handle = cx.focus_handle();
        let query_input = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder("Type a host, SFTP target, tab, theme, or command...")
        });
        let sub = cx.subscribe_in(&query_input, window, |this, _, ev: &InputEvent, window, cx| {
            match ev {
                InputEvent::Change => {
                    this.selected_idx = 0;
                    cx.notify();
                }
                InputEvent::PressEnter { .. } => {
                    this.activate_selected(window, cx);
                }
                _ => {}
            }
        });
        Self {
            state,
            on_close_refresh,
            focus_handle,
            query_input,
            selected_idx: 0,
            _sub: sub,
        }
    }

    pub fn input_focus_handle(&self, cx: &App) -> FocusHandle {
        self.query_input.focus_handle(cx)
    }

    fn collect_items(&self, query: &str) -> Vec<PaletteItem> {
        let trimmed = query.trim();
        let q = trimmed.to_lowercase();
        let mut items = Vec::new();
        let st = self.state.lock().unwrap();

        if let Some((user, host, port, proto)) = DesktopState::parse_quick_connect(trimmed) {
            let disp = match &user {
                Some(u) => format!("{u}@{host}:{port}"),
                None => format!("{host}:{port}"),
            };
            items.push(PaletteItem {
                title: format!("Quick Connect: {disp} ({proto:?})"),
                subtitle: "Open direct session without saving to vault".into(),
                action: PaletteAction::QuickConnect(trimmed.to_string(), false),
            });
            items.push(PaletteItem {
                title: format!("Save & Connect: {disp} ({proto:?})"),
                subtitle: "Save host to Vault and open terminal".into(),
                action: PaletteAction::QuickConnect(trimmed.to_string(), true),
            });
        }

        items.push(PaletteItem {
            title: "Open Local Shell".into(),
            subtitle: "Workspace · Local PTY".into(),
            action: PaletteAction::OpenLocalShell,
        });
        items.push(PaletteItem {
            title: "Vaults: Hosts & Groups".into(),
            subtitle: "Navigation".into(),
            action: PaletteAction::SwitchVaultsSection(VaultSection::Hosts),
        });
        items.push(PaletteItem {
            title: "Vaults: Keychain".into(),
            subtitle: "Navigation · Keys, Identities, PPK, FIDO2".into(),
            action: PaletteAction::SwitchVaultsSection(VaultSection::Keychain),
        });
        items.push(PaletteItem {
            title: "Vaults: Port Forwarding".into(),
            subtitle: "Navigation · SSH Tunnels".into(),
            action: PaletteAction::SwitchVaultsSection(VaultSection::PortForwarding),
        });
        items.push(PaletteItem {
            title: "Vaults: Snippets".into(),
            subtitle: "Navigation · Templates & Multi-Host Run".into(),
            action: PaletteAction::SwitchVaultsSection(VaultSection::Snippets),
        });
        items.push(PaletteItem {
            title: "Vaults: Logs & Asciicast Replay".into(),
            subtitle: "Navigation".into(),
            action: PaletteAction::SwitchVaultsSection(VaultSection::Logs),
        });
        items.push(PaletteItem {
            title: "Vaults: Settings & Themes".into(),
            subtitle: "Navigation · Import/Export & Backups".into(),
            action: PaletteAction::SwitchVaultsSection(VaultSection::Settings),
        });
        items.push(PaletteItem {
            title: "Lock Encrypted Vault".into(),
            subtitle: "Security · Clear KEK & lock screen".into(),
            action: PaletteAction::LockVault,
        });

        for tab in &st.tabs {
            items.push(PaletteItem {
                title: format!("Switch to Tab: {}", tab.title),
                subtitle: "Open Tab".into(),
                action: PaletteAction::SwitchTab(tab.id),
            });
        }

        if let Some((_vid, hosts, _groups, _keys, _idents, _tunnels, snippets, _pkgs, _khs, _bms, _logs)) =
            st.list_vault_snapshot()
        {
            for h in hosts {
                items.push(PaletteItem {
                    title: format!("Connect: {}", h.label),
                    subtitle: format!("{:?} · {}", h.protocol, h.address),
                    action: PaletteAction::ConnectHost(h.id),
                });
                items.push(PaletteItem {
                    title: format!("SFTP: {}", h.label),
                    subtitle: format!("Dual-pane file browser · {}", h.address),
                    action: PaletteAction::OpenSftp(h.id),
                });
            }
            for s in snippets {
                items.push(PaletteItem {
                    title: format!("Run Snippet: {}", s.name),
                    subtitle: s.description.clone(),
                    action: PaletteAction::RunSnippet(s.script),
                });
            }
        }

        for t in &st.themes {
            items.push(PaletteItem {
                title: format!("Theme: {}", t.name),
                subtitle: if t.is_dark { "Dark theme" } else { "Light theme" }.into(),
                action: PaletteAction::ApplyTheme(t.id.clone()),
            });
        }

        if q.is_empty() {
            items.truncate(20);
            return items;
        }
        items
            .into_iter()
            .filter(|it| {
                fuzzy_contains(&it.title.to_lowercase(), &q)
                    || it.subtitle.to_lowercase().contains(&q)
            })
            .take(24)
            .collect()
    }

    fn activate_selected(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let q = self.query_input.read(cx).value().to_string();
        let items = self.collect_items(&q);
        if let Some(item) = items.get(self.selected_idx).cloned() {
            self.execute_action(item.action, window, cx);
        }
    }

    fn execute_action(&mut self, action: PaletteAction, window: &mut Window, cx: &mut Context<Self>) {
        let mut theme_to_apply = None;
        {
            let mut st = self.state.lock().unwrap();
            st.command_palette_open = false;
            match action {
                PaletteAction::QuickConnect(raw, save) => {
                    if let Err(e) = st.open_quick_connect(&raw, save) {
                        st.last_error = Some(e.to_string());
                    }
                }
                PaletteAction::ConnectHost(hid) => {
                    if let Err(e) = st.open_workspace_for_host(Some(hid)) {
                        st.last_error = Some(e.to_string());
                    }
                }
                PaletteAction::OpenSftp(hid) => {
                    if let Err(e) = st.open_sftp_for_host(hid) {
                        st.last_error = Some(e.to_string());
                    }
                }
                PaletteAction::RunSnippet(script) => {
                    let active_ws = st
                        .tabs
                        .iter()
                        .find(|t| t.id == st.active_tab_id)
                        .and_then(|t| match t.kind {
                            TabKind::Workspace { workspace_id } => Some(workspace_id),
                            _ => None,
                        });
                    if let Some(ws_id) = active_ws
                        && let Some(focused) = st.workspaces.get(&ws_id).map(|w| w.focused_pane)
                    {
                        let cmd = format!("{}\r", script.trim_end());
                        st.record_broadcast_or_single(ws_id, focused, cmd.as_bytes());
                        st.last_notice = Some("Executed snippet into active workspace".into());
                    } else {
                        st.last_error = Some("Open a terminal tab first to run a snippet".into());
                    }
                }
                PaletteAction::OpenLocalShell => {
                    if let Err(e) = st.open_workspace_for_host(None) {
                        st.last_error = Some(e.to_string());
                    }
                }
                PaletteAction::SwitchTab(tid) => st.select_tab(tid),
                PaletteAction::ApplyTheme(id) => {
                    st.set_theme(&id);
                    theme_to_apply = Some(st.current_theme());
                }
                PaletteAction::LockVault => st.lock(),
                PaletteAction::SwitchVaultsSection(sec) => {
                    let vtid = st.vaults_tab_id();
                    st.select_tab(vtid);
                    st.vault_section = sec;
                    st.bump_ui_epoch();
                }
            }
        }
        if let Some(th) = theme_to_apply {
            apply_nodus_theme(&th, cx);
        }
        self.query_input.update(cx, |s, cx| s.set_value("", window, cx));
        (self.on_close_refresh)(window, cx);
    }
}

impl Render for CommandPaletteView {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let query = self.query_input.read(cx).value().to_string();
        let items = self.collect_items(&query);
        if self.selected_idx >= items.len() && !items.is_empty() {
            self.selected_idx = items.len() - 1;
        }

        div()
            .id("command-palette-backdrop")
            .track_focus(&self.focus_handle)
            .size_full()
            .absolute()
            .top_0()
            .left_0()
            .flex()
            .justify_center()
            .pt(px(72.))
            .bg(cx.theme().background.opacity(0.65))
            .on_key_down(cx.listener(|this, ev: &KeyDownEvent, window, cx| {
                match ev.keystroke.key.as_str() {
                    "escape" => {
                        cx.stop_propagation();
                        this.state.lock().unwrap().command_palette_open = false;
                        (this.on_close_refresh)(window, cx);
                    }
                    "down" => {
                        cx.stop_propagation();
                        this.selected_idx = this.selected_idx.saturating_add(1);
                        cx.notify();
                    }
                    "up" => {
                        cx.stop_propagation();
                        this.selected_idx = this.selected_idx.saturating_sub(1);
                        cx.notify();
                    }
                    "enter"
                        if !this.query_input.focus_handle(cx).is_focused(window) =>
                    {
                        cx.stop_propagation();
                        this.activate_selected(window, cx);
                    }
                    _ => {}
                }
            }))
            .on_click(cx.listener(|this, _, window, cx| {
                this.state.lock().unwrap().command_palette_open = false;
                (this.on_close_refresh)(window, cx);
            }))
            .child(
                v_flex()
                    .id("command-palette-card")
                    .w(px(600.))
                    .max_h(px(460.))
                    .rounded_xl()
                    .border_1()
                    .border_color(cx.theme().border)
                    .bg(cx.theme().popover)
                    .shadow_2xl()
                    .on_click(|_, _, cx| cx.stop_propagation())
                    .child(
                        h_flex()
                            .p_3()
                            .gap_2()
                            .items_center()
                            .border_b_1()
                            .border_color(cx.theme().border)
                            .child(IconName::Search)
                            .child(div().flex_1().child(Input::new(&self.query_input)))
                            .child(
                                div()
                                    .px_1p5()
                                    .py_0p5()
                                    .rounded_sm()
                                    .border_1()
                                    .border_color(cx.theme().border)
                                    .bg(cx.theme().secondary)
                                    .text_xs()
                                    .text_color(cx.theme().muted_foreground)
                                    .child("ESC"),
                            ),
                    )
                    .child(
                        v_flex()
                            .id("palette-results")
                            .p_2()
                            .gap_1()
                            .max_h(px(390.))
                            .overflow_y_scroll()
                            .when(items.is_empty(), |el| {
                                el.child(
                                    div()
                                        .py_6()
                                        .flex()
                                        .justify_center()
                                        .text_sm()
                                        .text_color(cx.theme().muted_foreground)
                                        .child("No matching hosts or commands"),
                                )
                            })
                            .children(items.into_iter().enumerate().map(|(idx, item)| {
                                let selected = idx == self.selected_idx;
                                let action = item.action.clone();
                                h_flex()
                                    .id(("pal-item", idx))
                                    .px_3()
                                    .py_2()
                                    .rounded_md()
                                    .border_1()
                                    .justify_between()
                                    .items_center()
                                    .cursor_pointer()
                                    .when(selected, |el| {
                                        el.bg(cx.theme().primary.opacity(0.14))
                                            .border_color(cx.theme().primary.opacity(0.45))
                                            .text_color(cx.theme().foreground)
                                    })
                                    .when(!selected, |el| {
                                        el.border_color(gpui::transparent_black())
                                            .hover(|s| s.bg(cx.theme().list_hover))
                                    })
                                    .on_click(cx.listener(move |this, _, window, cx| {
                                        this.execute_action(action.clone(), window, cx);
                                    }))
                                    .child(
                                        div()
                                            .text_sm()
                                            .font_medium()
                                            .child(item.title),
                                    )
                                    .child(
                                        div()
                                            .text_xs()
                                            .opacity(0.75)
                                            .child(item.subtitle),
                                    )
                            })),
                    ),
            )
    }
}

fn fuzzy_contains(haystack: &str, needle: &str) -> bool {
    if haystack.contains(needle) {
        return true;
    }
    let mut chars = needle.chars();
    let Some(mut cur) = chars.next() else {
        return true;
    };
    for h in haystack.chars() {
        if h == cur {
            if let Some(next) = chars.next() {
                cur = next;
            } else {
                return true;
            }
        }
    }
    false
}
