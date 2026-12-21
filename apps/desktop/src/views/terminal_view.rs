use std::cell::{Cell, RefCell};
use std::rc::Rc;
use std::sync::{Arc, Mutex};

use gpui::{
    App, AppContext as _, Bounds, ClipboardEntry, ClipboardItem, Context, Entity, FocusHandle,
    FocusOutEvent, Focusable, ImageFormat, InteractiveElement as _, IntoElement, KeyDownEvent,
    MouseButton, MouseDownEvent, MouseMoveEvent, ParentElement as _, Pixels, Render, ScrollEvent,
    SharedString, StrikethroughStyle, Styled, TextAlign, TextRun, UnderlineStyle, Window, canvas,
    div, fill, point, prelude::FluentBuilder as _, px, size,
};
use gpui_component::button::{Button, ButtonVariants as _};
use gpui_component::input::{Input, InputEvent, InputState};
use gpui_component::{ActiveTheme as _, StyledExt as _, h_flex, v_flex};
use gpui_kit_assets::IconName;
use nodus_ai::{AiClient, SecretRedactor};
use nodus_terminal::{
    CellStyleFlags, CursorStyleKind, KeyModifiers, ScrollbackMatch, TerminalGridSnapshot,
    TerminalKey,
};
use uuid::Uuid;

use crate::state::{ConnectionStatus, DesktopState, LiveTerminalPane, gpui_key_to_terminal};
use crate::theme_bridge::u32_to_hsla;

#[derive(Clone, Copy, Default)]
struct GridLayoutMetrics {
    bounds: Bounds<Pixels>,
    cell_w: Pixels,
    cell_h: Pixels,
    cols: usize,
    rows: usize,
}

#[derive(Clone)]
struct CachedFontMetrics {
    font_family: String,
    font_size_bits: u32,
    cell_w: Pixels,
    line_h: Pixels,
    base_font: gpui::Font,
}

#[derive(Clone)]
struct CachedGridState {
    epoch: u64,
    theme_id: String,
    cols: usize,
    rows: usize,
    snapshot: Arc<TerminalGridSnapshot>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct RunStyleKey {
    fg: u32,
    bold: bool,
    italic: bool,
    dim: bool,
    underline: bool,
    strikethrough: bool,
}

pub struct TerminalView {
    desktop_state: Arc<Mutex<DesktopState>>,
    workspace_id: Uuid,
    pane: Arc<LiveTerminalPane>,
    focus_handle: FocusHandle,
    search_open: bool,
    search_input: Entity<InputState>,
    search_matches: Vec<ScrollbackMatch>,
    selected_match: usize,
    ai_open: bool,
    ai_loading: bool,
    ai_input: Entity<InputState>,
    ai_output: Option<String>,
    typed_line: String,
    ghost_hint: Option<String>,
    dragging: bool,
    sel_anchor: Option<(usize, usize)>,
    sel_head: Option<(usize, usize)>,
    metrics: Rc<Cell<GridLayoutMetrics>>,
    font_cache: Rc<RefCell<Option<CachedFontMetrics>>>,
    grid_cache: Rc<RefCell<Option<CachedGridState>>>,
    last_snapshot: Arc<Mutex<Option<Arc<TerminalGridSnapshot>>>>,
    notice: Option<String>,
    _subs: Vec<gpui::Subscription>,
}

impl Focusable for TerminalView {
    fn focus_handle(&self, _cx: &App) -> FocusHandle {
        self.focus_handle.clone()
    }
}

impl TerminalView {
    pub fn new(
        desktop_state: Arc<Mutex<DesktopState>>,
        workspace_id: Uuid,
        pane: Arc<LiveTerminalPane>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let focus_handle = cx.focus_handle();
        let search_input = cx.new(|cx| {
            InputState::new(window, cx).placeholder("Regex search scrollback...")
        });
        let ai_input = cx.new(|cx| {
            InputState::new(window, cx).placeholder("Ask AI for a shell command (secrets auto-redacted)...")
        });
        let sub_search = cx.subscribe_in(&search_input, window, |this, _, ev: &InputEvent, _, cx| {
            if matches!(ev, InputEvent::Change | InputEvent::PressEnter { .. }) {
                let q = this.search_input.read(cx).value().to_string();
                let res = this
                    .pane
                    .engine
                    .lock()
                    .unwrap()
                    .search_scrollback(&q, false)
                    .unwrap_or_default();
                this.search_matches = res;
                this.selected_match = 0;
                this.jump_to_selected_match();
                cx.notify();
            }
        });
        let sub_focus = cx.on_focus_out(&focus_handle, window, |this, _ev: FocusOutEvent, _, cx| {
            this.dragging = false;
            cx.notify();
        });

        Self {
            desktop_state,
            workspace_id,
            pane,
            focus_handle,
            search_open: false,
            search_input,
            search_matches: Vec::new(),
            selected_match: 0,
            ai_open: false,
            ai_loading: false,
            ai_input,
            ai_output: None,
            typed_line: String::new(),
            ghost_hint: None,
            dragging: false,
            sel_anchor: None,
            sel_head: None,
            metrics: Rc::new(Cell::new(GridLayoutMetrics::default())),
            font_cache: Rc::new(RefCell::new(None)),
            grid_cache: Rc::new(RefCell::new(None)),
            last_snapshot: Arc::new(Mutex::new(None)),
            notice: None,
            _subs: vec![sub_search, sub_focus],
        }
    }

    fn jump_to_selected_match(&self) {
        if let Some(m) = self.search_matches.get(self.selected_match) {
            self.pane.engine.lock().unwrap().scroll_to_line(m.line);
            self.pane.bump_dirty();
        }
    }

    pub fn toggle_search(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.search_open = !self.search_open;
        if self.search_open {
            self.search_input.focus_handle(cx).focus(window, cx);
        } else {
            self.focus_handle.focus(window, cx);
        }
        cx.notify();
    }

    pub fn toggle_ai_bar(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.ai_open = !self.ai_open;
        if self.ai_open {
            self.ai_input.focus_handle(cx).focus(window, cx);
        } else {
            self.focus_handle.focus(window, cx);
        }
        cx.notify();
    }

    fn run_ai_prompt(&mut self, cx: &mut Context<Self>) {
        let prompt = self.ai_input.read(cx).value().trim().to_string();
        if prompt.is_empty() || self.ai_loading {
            return;
        }
        let _ = SecretRedactor::redact(&prompt);
        let (rt, provider) = {
            let ds = self.desktop_state.lock().unwrap();
            match ds.resolve_ai_provider() {
                Ok(p) => (Arc::clone(&ds.runtime), p),
                Err(e) => {
                    self.notice = Some(format!("AI error: {e}"));
                    cx.notify();
                    return;
                }
            }
        };
        self.ai_loading = true;
        self.notice = Some("AI thinking (secrets redacted)...".into());
        cx.notify();

        let (tx, rx) = tokio::sync::oneshot::channel();
        rt.spawn(async move {
            let res = AiClient::command_from_prompt(&provider, "Linux/macOS POSIX shell", &prompt)
                .await
                .map_err(|e| e.to_string());
            let _ = tx.send(res);
        });
        cx.spawn(async move |weak, cx| {
            if let Ok(res) = rx.await {
                let _ = weak.update(cx, |this, cx| {
                    this.ai_loading = false;
                    match res {
                        Ok(comp) => {
                            this.ai_output = Some(comp.content.trim().to_string());
                            this.notice = Some(format!("AI ready ({} redactions)", comp.redactions_applied));
                        }
                        Err(e) => {
                            this.notice = Some(format!("AI error: {e}"));
                        }
                    }
                    cx.notify();
                });
            }
        })
        .detach();
    }

    fn explain_terminal_error(&mut self, cx: &mut Context<Self>) {
        if self.ai_loading {
            return;
        }
        let excerpt = self
            .last_snapshot
            .lock()
            .unwrap()
            .as_ref()
            .map(|s| {
                s.lines
                    .iter()
                    .rev()
                    .take(20)
                    .collect::<Vec<_>>()
                    .into_iter()
                    .rev()
                    .map(|r| {
                        r.cells
                            .iter()
                            .map(|c| c.ch)
                            .collect::<String>()
                            .trim_end()
                            .to_string()
                    })
                    .filter(|l| !l.is_empty())
                    .collect::<Vec<_>>()
                    .join("\n")
            })
            .unwrap_or_default();
        if excerpt.is_empty() {
            self.notice = Some("No terminal output to explain".into());
            cx.notify();
            return;
        }
        let (rt, provider) = {
            let ds = self.desktop_state.lock().unwrap();
            match ds.resolve_ai_provider() {
                Ok(p) => (Arc::clone(&ds.runtime), p),
                Err(e) => {
                    self.ai_open = true;
                    self.notice = Some(format!("AI error: {e}"));
                    cx.notify();
                    return;
                }
            }
        };
        self.ai_open = true;
        self.ai_loading = true;
        self.notice = Some("Analyzing terminal output...".into());
        cx.notify();

        let (tx, rx) = tokio::sync::oneshot::channel();
        rt.spawn(async move {
            let res = AiClient::explain_error(&provider, &excerpt)
                .await
                .map_err(|e| e.to_string());
            let _ = tx.send(res);
        });
        cx.spawn(async move |weak, cx| {
            if let Ok(res) = rx.await {
                let _ = weak.update(cx, |this, cx| {
                    this.ai_loading = false;
                    match res {
                        Ok(comp) => {
                            this.ai_output = Some(comp.content);
                            this.notice = Some(format!("Explained ({} redactions)", comp.redactions_applied));
                        }
                        Err(e) => {
                            this.notice = Some(format!("AI error: {e}"));
                        }
                    }
                    cx.notify();
                });
            }
        })
        .detach();
    }

    fn accept_ghost(&mut self, cx: &mut Context<Self>) {
        if let Some(hint) = self.ghost_hint.take() {
            self.typed_line.push_str(&hint);
            self.send_to_targets_or_self(hint.as_bytes());
            cx.notify();
        }
    }

    fn pixel_to_cell(&self, pos: gpui::Point<Pixels>) -> Option<(usize, usize)> {
        let m = self.metrics.get();
        if m.cell_w <= px(0.) || m.cell_h <= px(0.) || m.cols == 0 || m.rows == 0 {
            return None;
        }
        let rel_x = (pos.x - m.bounds.origin.x).max(px(0.));
        let rel_y = (pos.y - m.bounds.origin.y).max(px(0.));
        let col = ((rel_x / m.cell_w).floor() as usize).min(m.cols - 1);
        let row = ((rel_y / m.cell_h).floor() as usize).min(m.rows - 1);
        Some((row, col))
    }

    fn copy_selection(&mut self, cx: &mut Context<Self>) {
        if let (Some((r1, c1)), Some((r2, c2))) = (self.sel_anchor, self.sel_head) {
            let text = self
                .pane
                .engine
                .lock()
                .unwrap()
                .viewport_point_to_text_selection(r1, c1, r2, c2);
            if !text.is_empty() {
                cx.write_to_clipboard(ClipboardItem::new_string(text));
                self.notice = Some("Copied selection".into());
                cx.notify();
            }
        }
    }

    fn handle_paste(&mut self, cx: &mut Context<Self>) {
        let Some(item) = cx.read_from_clipboard() else {
            return;
        };
        for entry in item.entries() {
            if let ClipboardEntry::Image(img) = entry {
                let ext = match img.format {
                    ImageFormat::Png => "png",
                    ImageFormat::Jpeg => "jpg",
                    ImageFormat::Webp => "webp",
                    ImageFormat::Gif => "gif",
                    _ => "png",
                };
                let res = self.desktop_state.lock().unwrap().paste_image_to_pane(
                    &self.pane,
                    img.bytes.clone(),
                    ext,
                );
                self.notice = Some(match res {
                    Ok(remote_path) => format!("Uploaded image -> {remote_path}"),
                    Err(e) => format!("Image upload skipped: {e}"),
                });
                cx.notify();
                return;
            }
        }
        if let Some(txt) = item.text() {
            self.send_to_targets_or_self(&self.pane.engine.lock().unwrap().wrap_paste(&txt));
        }
    }

    /// Route bytes to all MultiExec-selected panes when MultiExec is active on this workspace,
    /// otherwise strictly to this pane.
    fn send_to_targets_or_self(&self, bytes: &[u8]) {
        if bytes.is_empty() {
            return;
        }
        let st = self.desktop_state.lock().unwrap();
        st.record_broadcast_or_single(self.workspace_id, self.pane.pane_id, bytes);
    }

    fn bookmark_last_line(&mut self, cx: &mut Context<Self>) {
        let Some(host_id) = self.pane.host_id else {
            self.notice = Some("Bookmarks require a Vault host session".into());
            cx.notify();
            return;
        };
        let excerpt = self
            .last_snapshot
            .lock()
            .unwrap()
            .as_ref()
            .and_then(|s| s.lines.get(s.cursor_row))
            .map(|r| {
                r.cells
                    .iter()
                    .map(|c| c.ch)
                    .collect::<String>()
                    .trim()
                    .to_string()
            })
            .unwrap_or_else(|| "Bookmarked output".into());
        let line_offset = self
            .last_snapshot
            .lock()
            .unwrap()
            .as_ref()
            .map(|s| s.cursor_row as u64)
            .unwrap_or(0);
        let res = self
            .desktop_state
            .lock()
            .unwrap()
            .add_log_bookmark(host_id, format!("{} bookmark", self.pane.title), excerpt, line_offset);
        self.notice = Some(match res {
            Ok(()) => "Added Log Bookmark".into(),
            Err(e) => format!("Bookmark error: {e}"),
        });
        cx.notify();
    }
}

impl DesktopState {
    pub fn record_broadcast_or_single(
        &self,
        workspace_id: Uuid,
        source_pane_id: Uuid,
        bytes: &[u8],
    ) {
        if let Some(ws) = self.workspaces.get(&workspace_id)
            && ws.multiexec_enabled
            && ws.multiexec_selected.contains(&source_pane_id)
        {
            for pid in &ws.multiexec_selected {
                if let Some(target_pane) = self.panes.get(pid) {
                    target_pane.send_input(bytes.to_vec());
                }
            }
            return;
        }
        if let Some(p) = self.panes.get(&source_pane_id) {
            p.send_input(bytes.to_vec());
        }
    }
}

impl Render for TerminalView {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let (theme, font_family, font_size) = {
            let st = self.desktop_state.lock().unwrap();
            let base_theme = st.current_theme();
            let chosen = self
                .pane
                .theme_override
                .as_deref()
                .and_then(|id| st.themes.iter().find(|t| t.id == id).cloned())
                .unwrap_or(base_theme);
            (
                chosen,
                st.prefs.font_family.clone(),
                st.prefs.font_size.max(10.0),
            )
        };

        let (conn_status, status_text, is_disconnected) = match &*self.pane.status.lock().unwrap() {
            ConnectionStatus::Connecting => (
                "Connecting",
                self.pane.title.clone(),
                false,
            ),
            ConnectionStatus::Connected => (
                "Connected",
                self.pane
                    .cwd
                    .lock()
                    .unwrap()
                    .clone()
                    .unwrap_or_else(|| format!("{:?}", self.pane.protocol)),
                false,
            ),
            ConnectionStatus::Disconnected(reason) => (
                "Disconnected",
                format!("Disconnected: {reason}"),
                true,
            ),
        };
        let status_color = match conn_status {
            "Connected" => cx.theme().success,
            "Connecting" => cx.theme().warning,
            _ => cx.theme().danger,
        };

        let bg_color = u32_to_hsla(theme.background);
        let sel_bg = u32_to_hsla(theme.selection_bg);
        let cursor_color = u32_to_hsla(theme.cursor);
        let accent_border = self
            .pane
            .group_accent
            .or(theme.accent_border_color)
            .map(u32_to_hsla);

        let pane_ref = Arc::clone(&self.pane);
        let theme_paint = theme.clone();
        let metrics_cell = Rc::clone(&self.metrics);
        let font_cache_ref = Rc::clone(&self.font_cache);
        let grid_cache_ref = Rc::clone(&self.grid_cache);
        let snap_store = Arc::clone(&self.last_snapshot);
        let sel_range = match (self.sel_anchor, self.sel_head) {
            (Some(a), Some(b)) if a != b => {
                if a <= b {
                    Some((a, b))
                } else {
                    Some((b, a))
                }
            }
            _ => None,
        };
        let ghost_for_canvas = self.ghost_hint.clone();
        let term_focus = self.focus_handle.clone();
        let active_matches = if self.search_open {
            self.search_matches.clone()
        } else {
            Vec::new()
        };
        let selected_match_idx = self.selected_match;
        let last_metrics = self.metrics.get();
        let (scroll_offset, grid_dims) = self
            .last_snapshot
            .lock()
            .unwrap()
            .as_ref()
            .map(|s| (s.display_offset, (s.cols, s.rows)))
            .unwrap_or((0, (last_metrics.cols.max(80), last_metrics.rows.max(24))));
        let pane_id_for_reconnect = self.pane.pane_id;
        let theme_name_footer = theme.name.clone();

        v_flex()
            .id(("term-wrap", self.pane.pane_id.as_u128() as u64))
            .size_full()
            .bg(bg_color)
            .when_some(accent_border, |el, col| el.border_2().border_color(col))
            .when(accent_border.is_none(), |el| {
                el.border_1().border_color(cx.theme().border)
            })
            .child(
                h_flex()
                    .px_3()
                    .py_1p5()
                    .gap_2()
                    .justify_between()
                    .items_center()
                    .bg(cx.theme().sidebar)
                    .border_b_1()
                    .border_color(cx.theme().border)
                    .child(
                        h_flex()
                            .gap_2()
                            .items_center()
                            .child(
                                div()
                                    .w(px(7.))
                                    .h(px(7.))
                                    .rounded_full()
                                    .bg(status_color),
                            )
                            .child(div().text_xs().font_bold().child(self.pane.title.clone()))
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(cx.theme().muted_foreground)
                                    .max_w(px(260.))
                                    .truncate()
                                    .child(status_text.clone()),
                            ),
                    )
                    .child(
                        h_flex()
                            .gap_1()
                            .items_center()
                            .when_some(self.notice.clone(), |el, n| {
                                el.child(div().text_xs().text_color(cx.theme().info).child(n))
                            })
                            .child(
                                Button::new(("term-bookmark", self.pane.pane_id.as_u128() as u64))
                                    .ghost()
                                    .compact()
                                    .icon(IconName::BookmarkPlus)
                                    .tooltip("Bookmark line")
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.bookmark_last_line(cx);
                                    })),
                            )
                            .child(
                                Button::new(("term-ai", self.pane.pane_id.as_u128() as u64))
                                    .ghost()
                                    .compact()
                                    .icon(IconName::Bot)
                                    .tooltip("AI Command Assistant (⌘I)")
                                    .on_click(cx.listener(|this, _, window, cx| {
                                        this.toggle_ai_bar(window, cx);
                                    })),
                            )
                            .child(
                                Button::new(("term-explain", self.pane.pane_id.as_u128() as u64))
                                    .ghost()
                                    .compact()
                                    .label("Explain Error")
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.explain_terminal_error(cx);
                                    })),
                            )
                            .child(
                                Button::new(("term-search", self.pane.pane_id.as_u128() as u64))
                                    .ghost()
                                    .compact()
                                    .icon(IconName::Search)
                                    .tooltip("Search scrollback (⌘F)")
                                    .on_click(cx.listener(|this, _, window, cx| {
                                        this.toggle_search(window, cx);
                                    })),
                            ),
                    ),
            )
            .when_some(self.ghost_hint.clone(), |el, hint| {
                let typed = self.typed_line.clone();
                el.child(
                    h_flex()
                        .px_2()
                        .py_0p5()
                        .gap_2()
                        .items_center()
                        .bg(cx.theme().sidebar)
                        .border_b_1()
                        .border_color(cx.theme().border)
                        .child(div().text_xs().font_family("Menlo").child(format!("Autocomplete: {typed}{hint}")))
                        .child(
                            Button::new(("term-ac-accept", self.pane.pane_id.as_u128() as u64))
                                .compact()
                                .secondary()
                                .label("Accept (⌥→)")
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.accept_ghost(cx);
                                })),
                        ),
                )
            })
            .when(self.ai_open, |el| {
                let ai_res = self.ai_output.clone();
                el.child(
                    v_flex()
                        .px_2()
                        .py_1p5()
                        .gap_1p5()
                        .bg(cx.theme().popover)
                        .border_b_1()
                        .border_color(cx.theme().border)
                        .child(
                            h_flex()
                                .gap_2()
                                .items_center()
                                .child(div().flex_1().child(Input::new(&self.ai_input)))
                                .child(
                                    Button::new(("term-ai-ask", self.pane.pane_id.as_u128() as u64))
                                        .primary()
                                        .compact()
                                        .label("Generate")
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            this.run_ai_prompt(cx);
                                        })),
                                )
                                .child(
                                    Button::new(("term-ai-close", self.pane.pane_id.as_u128() as u64))
                                        .ghost()
                                        .compact()
                                        .icon(IconName::X)
                                        .on_click(cx.listener(|this, _, window, cx| {
                                            this.toggle_ai_bar(window, cx);
                                        })),
                                ),
                        )
                        .when_some(ai_res, |el2, txt| {
                            let cmd_insert = txt.lines().next().unwrap_or(&txt).to_string();
                            el2.child(
                                h_flex()
                                    .gap_2()
                                    .items_center()
                                    .justify_between()
                                    .child(div().flex_1().text_xs().font_family("Menlo").child(txt))
                                    .child(
                                        Button::new(("term-ai-insert", self.pane.pane_id.as_u128() as u64))
                                            .compact()
                                            .secondary()
                                            .label("Insert into Terminal")
                                            .on_click(cx.listener(move |this, _, window, cx| {
                                                this.send_to_targets_or_self(cmd_insert.as_bytes());
                                                this.focus_handle.focus(window, cx);
                                                cx.notify();
                                            })),
                                    ),
                            )
                        }),
                )
            })
            .when(self.search_open, |el| {
                let count = self.search_matches.len();
                let cur = if count == 0 { 0 } else { self.selected_match + 1 };
                el.child(
                    h_flex()
                        .px_2()
                        .py_1()
                        .gap_2()
                        .items_center()
                        .bg(cx.theme().popover)
                        .border_b_1()
                        .border_color(cx.theme().border)
                        .child(div().w(px(240.)).child(Input::new(&self.search_input)))
                        .child(div().text_xs().text_color(cx.theme().muted_foreground).child(format!("{cur}/{count}")))
                        .child(
                            Button::new(("term-search-prev", self.pane.pane_id.as_u128() as u64))
                                .ghost()
                                .compact()
                                .label("Prev")
                                .on_click(cx.listener(|this, _, _, cx| {
                                    if !this.search_matches.is_empty() {
                                        this.selected_match = (this.selected_match + this.search_matches.len() - 1)
                                            % this.search_matches.len();
                                        this.jump_to_selected_match();
                                        cx.notify();
                                    }
                                })),
                        )
                        .child(
                            Button::new(("term-search-next", self.pane.pane_id.as_u128() as u64))
                                .ghost()
                                .compact()
                                .label("Next")
                                .on_click(cx.listener(|this, _, _, cx| {
                                    if !this.search_matches.is_empty() {
                                        this.selected_match =
                                            (this.selected_match + 1) % this.search_matches.len();
                                        this.jump_to_selected_match();
                                        cx.notify();
                                    }
                                })),
                        )
                        .child(
                            Button::new(("term-search-close", self.pane.pane_id.as_u128() as u64))
                                .ghost()
                                .compact()
                                .icon(IconName::X)
                                .on_click(cx.listener(|this, _, window, cx| {
                                    this.toggle_search(window, cx);
                                })),
                        ),
                )
            })
            .child(
                div()
                    .id(("term-surface", self.pane.pane_id.as_u128() as u64))
                    .flex_1()
                    .size_full()
                    .px_3()
                    .py_2()
                    .track_focus(&term_focus)
                    .cursor_text()
                    .on_key_down(cx.listener(|this, ev: &KeyDownEvent, window, cx| {
                        let m = &ev.keystroke.modifiers;
                        let term_shortcut_mod = if cfg!(target_os = "macos") {
                            m.platform && !m.control
                        } else {
                            m.control && m.shift
                        };
                        if (m.platform || (m.control && m.shift))
                            && ev.keystroke.key == "c"
                            && this.sel_anchor.is_some()
                        {
                            cx.stop_propagation();
                            this.copy_selection(cx);
                            return;
                        }
                        if (m.platform || (m.control && m.shift)) && ev.keystroke.key == "v" {
                            cx.stop_propagation();
                            this.handle_paste(cx);
                            return;
                        }
                        if term_shortcut_mod && ev.keystroke.key == "f" {
                            cx.stop_propagation();
                            this.toggle_search(window, cx);
                            return;
                        }
                        if term_shortcut_mod && ev.keystroke.key == "i" {
                            cx.stop_propagation();
                            this.toggle_ai_bar(window, cx);
                            return;
                        }
                        if m.alt && ev.keystroke.key == "right" && this.ghost_hint.is_some() {
                            cx.stop_propagation();
                            this.accept_ghost(cx);
                            return;
                        }
                        // Ignore standalone shortcut chords for app shell
                        if m.platform && !m.control {
                            return;
                        }
                        if let Some(tkey) = gpui_key_to_terminal(
                            ev.keystroke.key.as_str(),
                            ev.keystroke.key_char.as_deref(),
                        ) {
                            cx.stop_propagation();
                            match tkey {
                                TerminalKey::Enter => {
                                    let cmd = std::mem::take(&mut this.typed_line);
                                    this.desktop_state
                                        .lock()
                                        .unwrap()
                                        .record_terminal_command(this.pane.host_id, &cmd);
                                    this.ghost_hint = None;
                                }
                                TerminalKey::Backspace => {
                                    this.typed_line.pop();
                                    this.ghost_hint = this
                                        .desktop_state
                                        .lock()
                                        .unwrap()
                                        .autocomplete_ghost(this.pane.host_id, &this.typed_line);
                                }
                                TerminalKey::Char(ch) if !m.control && !m.alt => {
                                    this.typed_line.push(ch);
                                    this.ghost_hint = this
                                        .desktop_state
                                        .lock()
                                        .unwrap()
                                        .autocomplete_ghost(this.pane.host_id, &this.typed_line);
                                }
                                _ => {
                                    if m.control {
                                        this.typed_line.clear();
                                        this.ghost_hint = None;
                                    }
                                }
                            }
                            let mods = KeyModifiers {
                                shift: m.shift,
                                alt: m.alt,
                                ctrl: m.control,
                                super_key: m.platform,
                            };
                            let encoded = this.pane.engine.lock().unwrap().encode_key(tkey, mods);
                            this.send_to_targets_or_self(&encoded);
                            {
                                let mut eng = this.pane.engine.lock().unwrap();
                                eng.scroll_to_bottom();
                            }
                            this.pane.bump_dirty();
                            cx.notify();
                        }
                    }))
                    .on_mouse_down(MouseButton::Left, cx.listener(|this, ev: &MouseDownEvent, window, cx| {
                        this.focus_handle.focus(window, cx);
                        if let Some((row, col)) = this.pixel_to_cell(ev.position) {
                            // Open OSC 8 link on Cmd/Ctrl+Click
                            if (ev.modifiers.platform || ev.modifiers.control)
                                && let Some(snap) = this.last_snapshot.lock().unwrap().as_ref()
                                && let Some(link) = snap
                                    .lines
                                    .get(row)
                                    .and_then(|l| l.cells.get(col))
                                    .and_then(|c| c.hyperlink.as_deref())
                            {
                                cx.open_url(link);
                                return;
                            }
                            this.dragging = true;
                            this.sel_anchor = Some((row, col));
                            this.sel_head = Some((row, col));
                            cx.notify();
                        }
                    }))
                    .on_mouse_move(cx.listener(|this, ev: &MouseMoveEvent, _, cx| {
                        if this.dragging
                            && let Some(cell) = this.pixel_to_cell(ev.position)
                        {
                            this.sel_head = Some(cell);
                            cx.notify();
                        }
                    }))
                    .on_mouse_up(MouseButton::Left, cx.listener(|this, _, _, cx| {
                        if this.dragging {
                            this.dragging = false;
                            if this.sel_anchor == this.sel_head {
                                this.sel_anchor = None;
                                this.sel_head = None;
                            } else {
                                this.copy_selection(cx);
                            }
                            cx.notify();
                        }
                    }))
                    .on_scroll(cx.listener(|this, ev: &ScrollEvent, _, cx| {
                        let lines = match ev.delta {
                            gpui::ScrollDelta::Lines(p) => p.y.round() as i32,
                            gpui::ScrollDelta::Pixels(p) => (f32::from(p.y) / 14.0).round() as i32,
                        };
                        if lines != 0 {
                            this.pane.engine.lock().unwrap().scroll_display(lines);
                            this.pane.bump_dirty();
                            cx.notify();
                        }
                    }))
                    .child(
                        canvas(
                            move |bounds, window, _cx| {
                                let fs_bits = font_size.to_bits();
                                let fs = px(font_size);
                                let metrics = {
                                    let mut fc = font_cache_ref.borrow_mut();
                                    let needs_rebuild = fc.as_ref().is_none_or(|c| {
                                        c.font_family != font_family || c.font_size_bits != fs_bits
                                    });
                                    if needs_rebuild {
                                        let line_h = px(font_size * 1.38);
                                        let base_font = gpui::font(SharedString::from(font_family.clone()));
                                        let probe = window.text_system().shape_line(
                                            SharedString::from("M"),
                                            fs,
                                            &[TextRun {
                                                len: 1,
                                                font: base_font.clone(),
                                                color: u32_to_hsla(theme_paint.foreground),
                                                ..Default::default()
                                            }],
                                            None,
                                        );
                                        let cell_w = probe.width.max(px(6.));
                                        *fc = Some(CachedFontMetrics {
                                            font_family: font_family.clone(),
                                            font_size_bits: fs_bits,
                                            cell_w,
                                            line_h,
                                            base_font,
                                        });
                                    }
                                    fc.clone().unwrap()
                                };
                                let cell_w = metrics.cell_w;
                                let line_h = metrics.line_h;
                                let base_font = metrics.base_font;

                                let cols = ((f32::from(bounds.size.width) / f32::from(cell_w)).floor() as usize)
                                    .max(20);
                                let rows = ((f32::from(bounds.size.height) / f32::from(line_h)).floor() as usize)
                                    .max(6);

                                metrics_cell.set(GridLayoutMetrics {
                                    bounds,
                                    cell_w,
                                    cell_h: line_h,
                                    cols,
                                    rows,
                                });

                                let (cur_c, cur_r) = {
                                    let eng = pane_ref.engine.lock().unwrap();
                                    (eng.cols(), eng.rows())
                                };
                                if cur_c != cols || cur_r != rows {
                                    pane_ref.resize(cols, rows);
                                }

                                let epoch = pane_ref.render_epoch();
                                let snap = {
                                    let mut gc = grid_cache_ref.borrow_mut();
                                    let hit = gc.as_ref().filter(|c| {
                                        c.epoch == epoch
                                            && c.theme_id == theme_paint.id
                                            && c.cols == cols
                                            && c.rows == rows
                                    });
                                    if let Some(c) = hit {
                                        Arc::clone(&c.snapshot)
                                    } else {
                                        let fresh = Arc::new(pane_ref.snapshot(&theme_paint));
                                        *gc = Some(CachedGridState {
                                            epoch,
                                            theme_id: theme_paint.id.clone(),
                                            cols,
                                            rows,
                                            snapshot: Arc::clone(&fresh),
                                        });
                                        fresh
                                    }
                                };
                                *snap_store.lock().unwrap() = Some(Arc::clone(&snap));
                                (cell_w, line_h, fs, base_font, snap, theme_paint)
                            },
                            move |bounds, (cell_w, line_h, fs, base_font, snap, theme_p), window, cx| {
                                // Paint full terminal background
                                window.paint_quad(fill(bounds, u32_to_hsla(theme_p.background)));
                                let match_hl = u32_to_hsla(0xf59e0b).opacity(0.35);
                                let active_match_hl = u32_to_hsla(0x00cc7a).opacity(0.55);

                                for row in &snap.lines {
                                    let y = bounds.origin.y + line_h * row.row_index as f32;
                                    let grid_line = row.row_index as i32 - snap.display_offset as i32;

                                    // 1. Coalesced background runs & selection highlights
                                    let mut run_start_col = 0usize;
                                    let mut run_cols = 0usize;
                                    let mut run_color: Option<gpui::Hsla> = None;

                                    for (col_idx, cell) in row.cells.iter().enumerate() {
                                        if (cell.flags & CellStyleFlags::WIDE_SPACER.bits()) != 0 {
                                            continue;
                                        }
                                        let in_sel = sel_range.is_some_and(|(s, e)| {
                                            (row.row_index, col_idx) >= s && (row.row_index, col_idx) <= e
                                        });
                                        let mut match_col = None;
                                        if !active_matches.is_empty() {
                                            for (m_idx, m) in active_matches.iter().enumerate() {
                                                if m.line == grid_line
                                                    && col_idx >= m.start_col
                                                    && col_idx < m.end_col
                                                {
                                                    match_col = Some(if m_idx == selected_match_idx {
                                                        active_match_hl
                                                    } else {
                                                        match_hl
                                                    });
                                                    if m_idx == selected_match_idx {
                                                        break;
                                                    }
                                                }
                                            }
                                        }
                                        let bg = if in_sel {
                                            Some(sel_bg)
                                        } else if let Some(mc) = match_col {
                                            Some(mc)
                                        } else if cell.bg != theme_p.background {
                                            Some(u32_to_hsla(cell.bg))
                                        } else {
                                            None
                                        };
                                        let span = if (cell.flags & CellStyleFlags::WIDE_CHAR.bits()) != 0 {
                                            2
                                        } else {
                                            1
                                        };

                                        match (run_color, bg) {
                                            (Some(rc), Some(bc)) if rc == bc => {
                                                run_cols += span;
                                            }
                                            _ => {
                                                if let Some(rc) = run_color {
                                                    let x = bounds.origin.x + cell_w * run_start_col as f32;
                                                    window.paint_quad(fill(
                                                        Bounds::new(point(x, y), size(cell_w * run_cols as f32, line_h)),
                                                        rc,
                                                    ));
                                                }
                                                run_color = bg;
                                                run_start_col = col_idx;
                                                run_cols = span;
                                            }
                                        }
                                    }
                                    if let Some(rc) = run_color {
                                        let x = bounds.origin.x + cell_w * run_start_col as f32;
                                        window.paint_quad(fill(
                                            Bounds::new(point(x, y), size(cell_w * run_cols as f32, line_h)),
                                            rc,
                                        ));
                                    }

                                    // 2. Trim trailing plain spaces before text shaping
                                    let visible_len = row
                                        .cells
                                        .iter()
                                        .rposition(|c| {
                                            let flags = CellStyleFlags::from_bits_truncate(c.flags);
                                            (c.ch != ' ' && c.ch != '\0')
                                                || c.hyperlink.is_some()
                                                || flags.contains(CellStyleFlags::UNDERLINE)
                                                || flags.contains(CellStyleFlags::STRIKETHROUGH)
                                        })
                                        .map(|i| i + 1)
                                        .unwrap_or(0);
                                    if visible_len == 0 {
                                        continue;
                                    }

                                    // 3. Coalesced foreground runs using Copy style key
                                    let mut line_str = String::with_capacity(visible_len);
                                    let mut runs: Vec<TextRun> = Vec::with_capacity(8);
                                    let mut prev_key: Option<RunStyleKey> = None;
                                    let bold_font = base_font.clone().bold();
                                    let italic_font = base_font.clone().italic();
                                    let bold_italic_font = base_font.clone().bold().italic();

                                    for cell in &row.cells[..visible_len] {
                                        if (cell.flags & CellStyleFlags::WIDE_SPACER.bits()) != 0 {
                                            continue;
                                        }
                                        let ch = if cell.ch == '\0' { ' ' } else { cell.ch };
                                        let mut ch_buf = [0u8; 4];
                                        let ch_str = ch.encode_utf8(&mut ch_buf);
                                        line_str.push_str(ch_str);

                                        let flags = CellStyleFlags::from_bits_truncate(cell.flags);
                                        let key = RunStyleKey {
                                            fg: cell.fg,
                                            bold: flags.contains(CellStyleFlags::BOLD),
                                            italic: flags.contains(CellStyleFlags::ITALIC),
                                            dim: flags.contains(CellStyleFlags::DIM),
                                            underline: flags.contains(CellStyleFlags::UNDERLINE)
                                                || cell.hyperlink.is_some(),
                                            strikethrough: flags.contains(CellStyleFlags::STRIKETHROUGH),
                                        };

                                        if prev_key == Some(key)
                                            && let Some(last) = runs.last_mut()
                                        {
                                            last.len += ch_str.len();
                                        } else {
                                            prev_key = Some(key);
                                            let font = match (key.bold, key.italic) {
                                                (true, true) => bold_italic_font.clone(),
                                                (true, false) => bold_font.clone(),
                                                (false, true) => italic_font.clone(),
                                                (false, false) => base_font.clone(),
                                            };
                                            let mut color = u32_to_hsla(key.fg);
                                            if key.dim {
                                                color = color.opacity(0.6);
                                            }
                                            let underline = key.underline.then_some(UnderlineStyle {
                                                color: Some(color),
                                                thickness: px(1.),
                                                wavy: false,
                                            });
                                            let strikethrough =
                                                key.strikethrough.then_some(StrikethroughStyle {
                                                    color: Some(color),
                                                    thickness: px(1.),
                                                });
                                            runs.push(TextRun {
                                                len: ch_str.len(),
                                                font,
                                                color,
                                                background_color: None,
                                                underline,
                                                strikethrough,
                                            });
                                        }
                                    }
                                    if !line_str.is_empty() && !runs.is_empty() {
                                        let shaped = window.text_system().shape_line(
                                            SharedString::from(line_str),
                                            fs,
                                            &runs,
                                            None,
                                        );
                                        let _ = shaped.paint(
                                            point(bounds.origin.x, y),
                                            line_h,
                                            TextAlign::Left,
                                            None,
                                            window,
                                            cx,
                                        );
                                    }
                                }

                                // 4. Paint cursor
                                if snap.cursor_shape != CursorStyleKind::Hidden
                                    && snap.cursor_row < snap.rows
                                    && snap.cursor_col < snap.cols
                                {
                                    let cx_pos = bounds.origin.x + cell_w * snap.cursor_col as f32;
                                    let cy_pos = bounds.origin.y + line_h * snap.cursor_row as f32;
                                    let rect = match snap.cursor_shape {
                                        CursorStyleKind::Beam => Bounds::new(
                                            point(cx_pos, cy_pos),
                                            size(px(2.), line_h),
                                        ),
                                        CursorStyleKind::Underline => Bounds::new(
                                            point(cx_pos, cy_pos + line_h - px(2.)),
                                            size(cell_w, px(2.)),
                                        ),
                                        _ => Bounds::new(
                                            point(cx_pos, cy_pos),
                                            size(cell_w, line_h),
                                        ),
                                    };
                                    window.paint_quad(fill(rect, cursor_color.opacity(0.65)));

                                    // 5. Inline offline ghost-text completion after cursor
                                    if let Some(hint) = ghost_for_canvas.as_deref() {
                                        let ghost_run = vec![TextRun {
                                            len: hint.len(),
                                            font: base_font.clone(),
                                            color: u32_to_hsla(theme_p.foreground).opacity(0.38),
                                            background_color: None,
                                            underline: None,
                                            strikethrough: None,
                                        }];
                                        let shaped_hint = window.text_system().shape_line(
                                            SharedString::from(hint.to_string()),
                                            fs,
                                            &ghost_run,
                                            None,
                                        );
                                        let _ = shaped_hint.paint(
                                            point(cx_pos, cy_pos),
                                            line_h,
                                            TextAlign::Left,
                                            None,
                                            window,
                                            cx,
                                        );
                                    }
                                }
                            },
                        )
                        .size_full(),
                    ),
            )
            // Termius-style bottom session status & controls footer
            .child(
                h_flex()
                    .px_3()
                    .py_1()
                    .gap_2()
                    .justify_between()
                    .items_center()
                    .bg(cx.theme().tab_bar)
                    .border_t_1()
                    .border_color(cx.theme().border)
                    .child(
                        h_flex()
                            .gap_2()
                            .items_center()
                            .child(
                                div()
                                    .w(px(7.))
                                    .h(px(7.))
                                    .rounded_full()
                                    .bg(status_color),
                            )
                            .child(div().text_xs().font_semibold().text_color(status_color).child(conn_status))
                            .when(is_disconnected, |el| {
                                el.child(
                                    Button::new(("term-reconn", pane_id_for_reconnect.as_u128() as u64))
                                        .primary()
                                        .compact()
                                        .label("Reconnect")
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            let res = this
                                                .desktop_state
                                                .lock()
                                                .unwrap()
                                                .reconnect_pane(pane_id_for_reconnect);
                                            if let Err(e) = res {
                                                this.notice = Some(format!("Reconnect failed: {e}"));
                                            } else if let Some(p) = this
                                                .desktop_state
                                                .lock()
                                                .unwrap()
                                                .panes
                                                .get(&pane_id_for_reconnect)
                                                .cloned()
                                            {
                                                this.pane = p;
                                                this.grid_cache.borrow_mut().take();
                                                this.sel_anchor = None;
                                                this.sel_head = None;
                                                this.typed_line.clear();
                                                this.ghost_hint = None;
                                            }
                                            cx.notify();
                                        })),
                                )
                            })
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(cx.theme().muted_foreground)
                                    .max_w(px(260.))
                                    .truncate()
                                    .child(status_text.clone()),
                            ),
                    )
                    .child(
                        h_flex()
                            .gap_1p5()
                            .items_center()
                            .when(scroll_offset > 0, |el| {
                                el.child(
                                    Button::new(("term-scroll-bot", pane_id_for_reconnect.as_u128() as u64))
                                        .warning()
                                        .compact()
                                        .label(format!("↓ Bottom ({scroll_offset}↑)"))
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            this.pane.engine.lock().unwrap().scroll_to_bottom();
                                            this.pane.bump_dirty();
                                            cx.notify();
                                        })),
                                )
                            })
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(cx.theme().muted_foreground)
                                    .child(format!("{}×{} · {} · {:.0}pt", grid_dims.0, grid_dims.1, theme_name_footer, font_size)),
                            )
                            .child(
                                Button::new(("term-zoom-out", pane_id_for_reconnect.as_u128() as u64))
                                    .ghost()
                                    .compact()
                                    .icon(IconName::Minus)
                                    .tooltip("Decrease Font Size")
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.desktop_state.lock().unwrap().zoom_font(-1.0);
                                        cx.notify();
                                    })),
                            )
                            .child(
                                Button::new(("term-zoom-in", pane_id_for_reconnect.as_u128() as u64))
                                    .ghost()
                                    .compact()
                                    .icon(IconName::Plus)
                                    .tooltip("Increase Font Size")
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.desktop_state.lock().unwrap().zoom_font(1.0);
                                        cx.notify();
                                    })),
                            )
                            .child(
                                Button::new(("term-clear", pane_id_for_reconnect.as_u128() as u64))
                                    .ghost()
                                    .compact()
                                    .label("Clear")
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.pane.engine.lock().unwrap().clear_scrollback();
                                        this.pane.bump_dirty();
                                        cx.notify();
                                    })),
                            ),
                    ),
            )
    }
}
