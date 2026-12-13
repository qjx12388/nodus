use std::cell::Cell;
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
use nodus_terminal::{CellStyleFlags, CursorStyleKind, KeyModifiers, ScrollbackMatch, TerminalGridSnapshot};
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

pub struct TerminalView {
    desktop_state: Arc<Mutex<DesktopState>>,
    workspace_id: Uuid,
    pane: Arc<LiveTerminalPane>,
    focus_handle: FocusHandle,
    search_open: bool,
    search_input: Entity<InputState>,
    search_matches: Vec<ScrollbackMatch>,
    selected_match: usize,
    dragging: bool,
    sel_anchor: Option<(usize, usize)>,
    sel_head: Option<(usize, usize)>,
    metrics: Rc<Cell<GridLayoutMetrics>>,
    last_snapshot: Arc<Mutex<Option<TerminalGridSnapshot>>>,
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
            dragging: false,
            sel_anchor: None,
            sel_head: None,
            metrics: Rc::new(Cell::new(GridLayoutMetrics::default())),
            last_snapshot: Arc::new(Mutex::new(None)),
            notice: None,
            _subs: vec![sub_search, sub_focus],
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

        let status_text = match &*self.pane.status.lock().unwrap() {
            ConnectionStatus::Connecting => "Connecting...".to_string(),
            ConnectionStatus::Connected => self
                .pane
                .cwd
                .lock()
                .unwrap()
                .clone()
                .unwrap_or_else(|| format!("{:?}", self.pane.protocol)),
            ConnectionStatus::Disconnected(reason) => format!("Disconnected: {reason}"),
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
        let term_focus = self.focus_handle.clone();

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
                    .px_2()
                    .py_1()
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
                            .child(div().text_xs().font_semibold().child(self.pane.title.clone()))
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(cx.theme().muted_foreground)
                                    .max_w(px(260.))
                                    .truncate()
                                    .child(status_text),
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
                    .p_1()
                    .track_focus(&term_focus)
                    .cursor_text()
                    .on_key_down(cx.listener(|this, ev: &KeyDownEvent, window, cx| {
                        let m = &ev.keystroke.modifiers;
                        if (m.platform || (m.control && m.shift))
                            && ev.keystroke.key == "c"
                            && this.sel_anchor.is_some()
                        {
                            this.copy_selection(cx);
                            return;
                        }
                        if (m.platform || (m.control && m.shift)) && ev.keystroke.key == "v" {
                            this.handle_paste(cx);
                            return;
                        }
                        if (m.platform || m.control) && ev.keystroke.key == "f" {
                            this.toggle_search(window, cx);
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
                            let mods = KeyModifiers {
                                shift: m.shift,
                                alt: m.alt,
                                ctrl: m.control,
                                super_key: m.platform,
                            };
                            let encoded = this.pane.engine.lock().unwrap().encode_key(tkey, mods);
                            this.send_to_targets_or_self(&encoded);
                            this.pane.engine.lock().unwrap().scroll_to_bottom();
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
                            cx.notify();
                        }
                    }))
                    .child(
                        canvas(
                            move |bounds, window, _cx| {
                                let fs = px(font_size);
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
                                let snap = pane_ref.snapshot(&theme_paint);
                                *snap_store.lock().unwrap() = Some(snap.clone());
                                (cell_w, line_h, fs, base_font, snap, theme_paint)
                            },
                            move |bounds, (cell_w, line_h, fs, base_font, snap, theme_p), window, cx| {
                                // Paint full terminal background
                                window.paint_quad(fill(bounds, u32_to_hsla(theme_p.background)));

                                for row in &snap.lines {
                                    let y = bounds.origin.y + line_h * row.row_index as f32;
                                    // 1. Background runs & selection highlights
                                    for (col_idx, cell) in row.cells.iter().enumerate() {
                                        let in_sel = sel_range.is_some_and(|(s, e)| {
                                            (row.row_index, col_idx) >= s && (row.row_index, col_idx) <= e
                                        });
                                        let bg = if in_sel {
                                            Some(sel_bg)
                                        } else if cell.bg != theme_p.background {
                                            Some(u32_to_hsla(cell.bg))
                                        } else {
                                            None
                                        };
                                        if let Some(bg_col) = bg {
                                            let x = bounds.origin.x + cell_w * col_idx as f32;
                                            let w = if (cell.flags & CellStyleFlags::WIDE_CHAR.bits()) != 0 {
                                                cell_w * 2.0
                                            } else {
                                                cell_w
                                            };
                                            window.paint_quad(fill(
                                                Bounds::new(point(x, y), size(w, line_h)),
                                                bg_col,
                                            ));
                                        }
                                    }

                                    // 2. Foreground shaped line runs
                                    let mut line_str = String::with_capacity(row.cells.len());
                                    let mut runs: Vec<TextRun> = Vec::new();
                                    for cell in &row.cells {
                                        if (cell.flags & CellStyleFlags::WIDE_SPACER.bits()) != 0 {
                                            continue;
                                        }
                                        let ch = if cell.ch == '\0' { ' ' } else { cell.ch };
                                        let mut ch_buf = [0u8; 4];
                                        let ch_str = ch.encode_utf8(&mut ch_buf);
                                        line_str.push_str(ch_str);

                                        let flags = CellStyleFlags::from_bits_truncate(cell.flags);
                                        let mut font = base_font.clone();
                                        if flags.contains(CellStyleFlags::BOLD) {
                                            font = font.bold();
                                        }
                                        if flags.contains(CellStyleFlags::ITALIC) {
                                            font = font.italic();
                                        }
                                        let mut color = u32_to_hsla(cell.fg);
                                        if flags.contains(CellStyleFlags::DIM) {
                                            color = color.opacity(0.6);
                                        }
                                        let underline = if flags.contains(CellStyleFlags::UNDERLINE)
                                            || cell.hyperlink.is_some()
                                        {
                                            Some(UnderlineStyle {
                                                color: Some(color),
                                                thickness: px(1.),
                                                wavy: false,
                                            })
                                        } else {
                                            None
                                        };
                                        let strikethrough = flags
                                            .contains(CellStyleFlags::STRIKETHROUGH)
                                            .then_some(StrikethroughStyle {
                                                color: Some(color),
                                                thickness: px(1.),
                                            });

                                        if let Some(last) = runs.last_mut()
                                            && last.font == font
                                            && last.color == color
                                            && last.underline == underline
                                            && last.strikethrough == strikethrough
                                        {
                                            last.len += ch_str.len();
                                        } else {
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

                                // 3. Paint cursor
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
                                }
                            },
                        )
                        .size_full(),
                    ),
            )
    }
}
