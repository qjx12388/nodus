use alacritty_terminal::event::{Event, EventListener};
use alacritty_terminal::grid::{Dimensions, Scroll};
use alacritty_terminal::index::{Column, Line, Point};
use alacritty_terminal::term::cell::Flags;
use alacritty_terminal::term::color::Colors;
use alacritty_terminal::term::{Config, TermDamage, TermMode};
use alacritty_terminal::vte::ansi::{Color, CursorShape, NamedColor, Processor, Rgb, StdSyncHandler};
use alacritty_terminal::Term;
use bitflags::bitflags;
use nodus_core::TerminalTheme;
use regex::RegexBuilder;
use serde::{Deserialize, Serialize};
use std::sync::{Arc, Mutex};

use crate::error::Result;
use crate::osc::{OscEvent, OscScanner, ProgramStatus};

bitflags! {
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
    pub struct CellStyleFlags: u16 {
        const BOLD          = 1 << 0;
        const ITALIC        = 1 << 1;
        const UNDERLINE     = 1 << 2;
        const STRIKETHROUGH = 1 << 3;
        const DIM           = 1 << 4;
        const INVERSE       = 1 << 5;
        const WIDE_CHAR     = 1 << 6;
        const WIDE_SPACER   = 1 << 7;
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CursorStyleKind {
    Block,
    Underline,
    Beam,
    HollowBlock,
    Hidden,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotCell {
    pub ch: char,
    pub fg: u32,
    pub bg: u32,
    pub flags: u16,
    pub hyperlink: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotRow {
    pub row_index: usize,
    pub cells: Vec<SnapshotCell>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TerminalGridSnapshot {
    pub cols: usize,
    pub rows: usize,
    pub cursor_col: usize,
    pub cursor_row: usize,
    pub cursor_shape: CursorStyleKind,
    pub alt_screen: bool,
    pub display_offset: usize,
    pub title: Option<String>,
    pub cwd: Option<String>,
    pub program_status: ProgramStatus,
    pub lines: Vec<SnapshotRow>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TerminalDiffSnapshot {
    pub cols: usize,
    pub rows: usize,
    pub full_redraw: bool,
    pub cursor_col: usize,
    pub cursor_row: usize,
    pub cursor_shape: CursorStyleKind,
    pub title: Option<String>,
    pub cwd: Option<String>,
    pub program_status: ProgramStatus,
    pub dirty_rows: Vec<SnapshotRow>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScrollbackMatch {
    pub line: i32,
    pub start_col: usize,
    pub end_col: usize,
    pub text: String,
}

#[derive(Debug, Default)]
pub struct FeedOutcome {
    pub title: Option<String>,
    pub cwd: Option<String>,
    pub program_status: Option<ProgramStatus>,
    pub clipboard_set: Option<String>,
    pub bell: bool,
    pub pty_replies: Vec<Vec<u8>>,
}

#[derive(Clone, Copy)]
struct TermDimensions {
    cols: usize,
    lines: usize,
}

impl Dimensions for TermDimensions {
    fn total_lines(&self) -> usize {
        self.lines
    }

    fn screen_lines(&self) -> usize {
        self.lines
    }

    fn columns(&self) -> usize {
        self.cols
    }
}

#[derive(Clone, Default)]
struct ProxyQueue {
    events: Arc<Mutex<Vec<Event>>>,
}

impl EventListener for ProxyQueue {
    fn send_event(&self, event: Event) {
        if let Ok(mut guard) = self.events.lock() {
            guard.push(event);
        }
    }
}

pub struct TerminalEngine {
    term: Term<ProxyQueue>,
    processor: Processor<StdSyncHandler>,
    proxy: ProxyQueue,
    osc: OscScanner,
    cols: usize,
    rows: usize,
    title: Option<String>,
    cwd: Option<String>,
    program_status: ProgramStatus,
    generation: u64,
}

impl TerminalEngine {
    pub fn new(cols: usize, rows: usize, scrollback_lines: usize) -> Self {
        let cols = cols.max(2);
        let rows = rows.max(1);
        let config = Config {
            scrolling_history: scrollback_lines.min(100_000),
            kitty_keyboard: true,
            ..Config::default()
        };
        let proxy = ProxyQueue::default();
        let dims = TermDimensions { cols, lines: rows };
        let term = Term::new(config, &dims, proxy.clone());

        Self {
            term,
            processor: Processor::new(),
            proxy,
            osc: OscScanner::new(),
            cols,
            rows,
            title: None,
            cwd: None,
            program_status: ProgramStatus::Idle,
            generation: 1,
        }
    }

    pub fn generation(&self) -> u64 {
        self.generation
    }

    pub fn cols(&self) -> usize {
        self.cols
    }

    pub fn rows(&self) -> usize {
        self.rows
    }

    pub fn title(&self) -> Option<&str> {
        self.title.as_deref()
    }

    pub fn cwd(&self) -> Option<&str> {
        self.cwd.as_deref()
    }

    pub fn program_status(&self) -> &ProgramStatus {
        &self.program_status
    }

    pub fn mode(&self) -> TermMode {
        *self.term.mode()
    }

    pub fn feed_bytes(&mut self, bytes: &[u8]) -> FeedOutcome {
        let mut outcome = FeedOutcome::default();
        if bytes.is_empty() {
            return outcome;
        }
        self.generation = self.generation.wrapping_add(1);

        for ev in self.osc.feed(bytes) {
            match ev {
                OscEvent::CurrentWorkingDir(dir) => {
                    self.cwd = Some(dir.clone());
                    outcome.cwd = Some(dir);
                }
                OscEvent::ProgramStatus(st) => {
                    self.program_status = st.clone();
                    outcome.program_status = Some(st);
                }
                OscEvent::ClipboardSet(txt) => {
                    outcome.clipboard_set = Some(txt);
                }
                OscEvent::Hyperlink { .. } => {}
            }
        }

        self.processor.advance(&mut self.term, bytes);

        if let Ok(mut queue) = self.proxy.events.lock() {
            for ev in queue.drain(..) {
                match ev {
                    Event::Title(t) => {
                        self.title = Some(t.clone());
                        outcome.title = Some(t);
                    }
                    Event::ResetTitle => {
                        self.title = None;
                    }
                    Event::Bell => {
                        outcome.bell = true;
                    }
                    Event::ClipboardStore(_, txt) => {
                        outcome.clipboard_set = Some(txt);
                    }
                    Event::PtyWrite(reply) => {
                        outcome.pty_replies.push(reply.into_bytes());
                    }
                    _ => {}
                }
            }
        }
        outcome
    }

    pub fn resize(&mut self, cols: usize, rows: usize) {
        let cols = cols.max(2);
        let rows = rows.max(1);
        if self.cols == cols && self.rows == rows {
            return;
        }
        self.cols = cols;
        self.rows = rows;
        self.term.resize(TermDimensions { cols, lines: rows });
        self.generation = self.generation.wrapping_add(1);
    }

    pub fn scroll_display(&mut self, delta_lines: i32) {
        if delta_lines != 0 {
            self.term.scroll_display(Scroll::Delta(delta_lines));
            self.generation = self.generation.wrapping_add(1);
        }
    }

    pub fn scroll_to_bottom(&mut self) {
        if self.term.grid().display_offset() != 0 {
            self.term.scroll_display(Scroll::Bottom);
            self.generation = self.generation.wrapping_add(1);
        }
    }

    /// Scroll viewport so `line` (grid coordinates, negative for scrollback history) sits near center.
    pub fn scroll_to_line(&mut self, line: i32) {
        let grid = self.term.grid();
        let history = grid.history_size() as i32;
        let current = grid.display_offset() as i32;
        let target_offset = ((self.rows as i32 / 2) - line).clamp(0, history);
        let delta = target_offset - current;
        if delta != 0 {
            self.term.scroll_display(Scroll::Delta(delta));
            self.generation = self.generation.wrapping_add(1);
        }
    }

    /// Clear visible viewport and scrollback buffer.
    pub fn clear_scrollback(&mut self) {
        let _ = self.feed_bytes(b"\x1b[2J\x1b[3J\x1b[H");
        self.scroll_to_bottom();
        self.generation = self.generation.wrapping_add(1);
    }

    pub fn snapshot(&mut self, theme: &TerminalTheme) -> TerminalGridSnapshot {
        let display_offset = self.term.grid().display_offset() as i32;
        let colors = *self.term.renderable_content().colors;
        let rows = self.build_rows(0..self.rows, &colors, display_offset, theme);
        self.term.reset_damage();
        let content = self.term.renderable_content();
        let cursor_col = content.cursor.point.column.0;
        let cursor_row = (content.cursor.point.line.0 + content.display_offset as i32)
            .max(0) as usize;
        TerminalGridSnapshot {
            cols: self.cols,
            rows: self.rows,
            cursor_col,
            cursor_row,
            cursor_shape: map_cursor_shape(content.cursor.shape),
            alt_screen: content.mode.contains(TermMode::ALT_SCREEN),
            display_offset: content.display_offset,
            title: self.title.clone(),
            cwd: self.cwd.clone(),
            program_status: self.program_status.clone(),
            lines: rows,
        }
    }

    pub fn take_dirty_diff(&mut self, theme: &TerminalTheme) -> TerminalDiffSnapshot {
        let display_offset = self.term.grid().display_offset() as i32;
        let colors = *self.term.renderable_content().colors;
        let (full_redraw, dirty_indices): (bool, Vec<usize>) = match self.term.damage() {
            TermDamage::Full => (true, (0..self.rows).collect()),
            TermDamage::Partial(iter) => {
                let mut rows: Vec<usize> = iter
                    .filter(|b| b.line < self.rows)
                    .map(|b| b.line)
                    .collect();
                rows.sort_unstable();
                rows.dedup();
                (false, rows)
            }
        };

        let dirty_rows: Vec<SnapshotRow> = dirty_indices
            .into_iter()
            .map(|r| self.build_single_row(r, &colors, display_offset, theme))
            .collect();
        self.term.reset_damage();

        let content = self.term.renderable_content();
        let cursor_col = content.cursor.point.column.0;
        let cursor_row = (content.cursor.point.line.0 + content.display_offset as i32)
            .max(0) as usize;

        TerminalDiffSnapshot {
            cols: self.cols,
            rows: self.rows,
            full_redraw,
            cursor_col,
            cursor_row,
            cursor_shape: map_cursor_shape(content.cursor.shape),
            title: self.title.clone(),
            cwd: self.cwd.clone(),
            program_status: self.program_status.clone(),
            dirty_rows,
        }
    }

    pub fn search_scrollback(&self, pattern: &str, case_sensitive: bool) -> Result<Vec<ScrollbackMatch>> {
        if pattern.is_empty() {
            return Ok(Vec::new());
        }
        let re = RegexBuilder::new(pattern)
            .case_insensitive(!case_sensitive)
            .build()?;

        let grid = self.term.grid();
        let history = grid.history_size() as i32;
        let screen = grid.screen_lines() as i32;
        let mut matches = Vec::new();

        for line_idx in -history..screen {
            let line = Line(line_idx);
            let row = &grid[line];
            let mut text = String::with_capacity(self.cols);
            for col_idx in 0..self.cols {
                let c = row[Column(col_idx)].c;
                text.push(c);
            }
            let trimmed = text.trim_end();
            for m in re.find_iter(trimmed) {
                let start_col = trimmed[..m.start()].chars().count();
                let end_col = trimmed[..m.end()].chars().count();
                matches.push(ScrollbackMatch {
                    line: line_idx,
                    start_col,
                    end_col,
                    text: m.as_str().to_string(),
                });
            }
        }
        Ok(matches)
    }

    fn build_rows(
        &self,
        range: std::ops::Range<usize>,
        colors: &Colors,
        display_offset: i32,
        theme: &TerminalTheme,
    ) -> Vec<SnapshotRow> {
        range
            .map(|r| self.build_single_row(r, colors, display_offset, theme))
            .collect()
    }

    fn build_single_row(
        &self,
        viewport_row: usize,
        colors: &Colors,
        display_offset: i32,
        theme: &TerminalTheme,
    ) -> SnapshotRow {
        let grid = self.term.grid();
        let line = Line(viewport_row as i32 - display_offset);
        let row = &grid[line];

        let mut cells = Vec::with_capacity(self.cols);
        for col in 0..self.cols {
            let cell = &row[Column(col)];
            let mut fg = resolve_color(cell.fg, colors, theme, true);
            let mut bg = resolve_color(cell.bg, colors, theme, false);
            if cell.flags.contains(Flags::INVERSE) {
                std::mem::swap(&mut fg, &mut bg);
            }
            let mut sflags = CellStyleFlags::empty();
            if cell.flags.contains(Flags::BOLD) {
                sflags |= CellStyleFlags::BOLD;
            }
            if cell.flags.contains(Flags::ITALIC) {
                sflags |= CellStyleFlags::ITALIC;
            }
            if cell.flags.intersects(Flags::ALL_UNDERLINES) {
                sflags |= CellStyleFlags::UNDERLINE;
            }
            if cell.flags.contains(Flags::STRIKEOUT) {
                sflags |= CellStyleFlags::STRIKETHROUGH;
            }
            if cell.flags.contains(Flags::DIM) {
                sflags |= CellStyleFlags::DIM;
            }
            if cell.flags.contains(Flags::INVERSE) {
                sflags |= CellStyleFlags::INVERSE;
            }
            if cell.flags.contains(Flags::WIDE_CHAR) {
                sflags |= CellStyleFlags::WIDE_CHAR;
            }
            if cell.flags.contains(Flags::WIDE_CHAR_SPACER) {
                sflags |= CellStyleFlags::WIDE_SPACER;
            }
            let hyperlink = cell.hyperlink().map(|h| h.uri().to_string());
            cells.push(SnapshotCell {
                ch: cell.c,
                fg,
                bg,
                flags: sflags.bits(),
                hyperlink,
            });
        }
        SnapshotRow {
            row_index: viewport_row,
            cells,
        }
    }

    /// Encode special keys / modifiers respecting Application Cursor (`DECCKM`) and Kitty keyboard mode.
    pub fn encode_key(&self, key: TerminalKey, mods: KeyModifiers) -> Vec<u8> {
        let mode = *self.term.mode();
        let app_cursor = mode.contains(TermMode::APP_CURSOR);
        let kitty = mode.contains(TermMode::DISAMBIGUATE_ESC_CODES);
        let mod_param = mods.xterm_param();

        match key {
            TerminalKey::Char(ch) => {
                if mods.ctrl {
                    let ctrl_byte = if ch.is_ascii_alphabetic() {
                        Some((ch.to_ascii_lowercase() as u8) - b'a' + 1)
                    } else {
                        match ch {
                            '@' | ' ' => Some(0x00),
                            '[' => Some(0x1b),
                            '\\' => Some(0x1c),
                            ']' => Some(0x1d),
                            '^' => Some(0x1e),
                            '_' => Some(0x1f),
                            _ => None,
                        }
                    };
                    if let Some(b) = ctrl_byte {
                        return if mods.alt { vec![0x1b, b] } else { vec![b] };
                    }
                }
                if kitty && (mods.ctrl || mods.alt || mods.super_key) {
                    return format!("\x1b[{};{}u", ch as u32, mod_param).into_bytes();
                }
                let mut buf = [0u8; 4];
                let s = ch.encode_utf8(&mut buf);
                if mods.alt {
                    let mut out = vec![0x1b];
                    out.extend_from_slice(s.as_bytes());
                    out
                } else {
                    s.as_bytes().to_vec()
                }
            }
            TerminalKey::Enter => {
                if mods.shift && kitty {
                    b"\x1b[13;2u".to_vec()
                } else {
                    b"\r".to_vec()
                }
            }
            TerminalKey::Tab => {
                if mods.shift {
                    b"\x1b[Z".to_vec()
                } else {
                    b"\t".to_vec()
                }
            }
            TerminalKey::Backspace => {
                if mods.alt {
                    vec![0x1b, 0x7f]
                } else {
                    vec![0x7f]
                }
            }
            TerminalKey::Escape => vec![0x1b],
            TerminalKey::Up => csi_or_ss3(b'A', app_cursor, mod_param),
            TerminalKey::Down => csi_or_ss3(b'B', app_cursor, mod_param),
            TerminalKey::Right => csi_or_ss3(b'C', app_cursor, mod_param),
            TerminalKey::Left => csi_or_ss3(b'D', app_cursor, mod_param),
            TerminalKey::Home => csi_or_ss3(b'H', app_cursor, mod_param),
            TerminalKey::End => csi_or_ss3(b'F', app_cursor, mod_param),
            TerminalKey::Insert => csi_tilde(2, mod_param),
            TerminalKey::Delete => csi_tilde(3, mod_param),
            TerminalKey::PageUp => csi_tilde(5, mod_param),
            TerminalKey::PageDown => csi_tilde(6, mod_param),
            TerminalKey::F(n) => encode_fn_key(n, mod_param),
        }
    }

    pub fn wrap_paste(&self, text: &str) -> Vec<u8> {
        if self.term.mode().contains(TermMode::BRACKETED_PASTE) {
            let mut out = Vec::with_capacity(text.len() + 12);
            out.extend_from_slice(b"\x1b[200~");
            out.extend_from_slice(text.as_bytes());
            out.extend_from_slice(b"\x1b[201~");
            out
        } else {
            text.as_bytes().to_vec()
        }
    }

    pub fn viewport_point_to_text_selection(&self, start_row: usize, start_col: usize, end_row: usize, end_col: usize) -> String {
        let grid = self.term.grid();
        let display_offset = grid.display_offset() as i32;
        let p1 = Point::new(Line(start_row as i32 - display_offset), Column(start_col));
        let p2 = Point::new(Line(end_row as i32 - display_offset), Column(end_col));
        self.term.bounds_to_string(p1.min(p2), p1.max(p2))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TerminalKey {
    Char(char),
    Enter,
    Tab,
    Backspace,
    Escape,
    Up,
    Down,
    Left,
    Right,
    Home,
    End,
    Insert,
    Delete,
    PageUp,
    PageDown,
    F(u8),
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct KeyModifiers {
    pub shift: bool,
    pub alt: bool,
    pub ctrl: bool,
    pub super_key: bool,
}

impl KeyModifiers {
    pub fn xterm_param(self) -> u8 {
        let mut mask = 0u8;
        if self.shift {
            mask |= 1;
        }
        if self.alt {
            mask |= 2;
        }
        if self.ctrl {
            mask |= 4;
        }
        if self.super_key {
            mask |= 8;
        }
        mask + 1
    }
}

fn csi_or_ss3(code: u8, app_cursor: bool, mod_param: u8) -> Vec<u8> {
    if mod_param > 1 {
        format!("\x1b[1;{mod_param}{}", code as char).into_bytes()
    } else if app_cursor {
        vec![0x1b, b'O', code]
    } else {
        vec![0x1b, b'[', code]
    }
}

fn csi_tilde(num: u8, mod_param: u8) -> Vec<u8> {
    if mod_param > 1 {
        format!("\x1b[{num};{mod_param}~").into_bytes()
    } else {
        format!("\x1b[{num}~").into_bytes()
    }
}

fn encode_fn_key(n: u8, mod_param: u8) -> Vec<u8> {
    match n {
        1 => csi_or_ss3(b'P', true, mod_param),
        2 => csi_or_ss3(b'Q', true, mod_param),
        3 => csi_or_ss3(b'R', true, mod_param),
        4 => csi_or_ss3(b'S', true, mod_param),
        5 => csi_tilde(15, mod_param),
        6 => csi_tilde(17, mod_param),
        7 => csi_tilde(18, mod_param),
        8 => csi_tilde(19, mod_param),
        9 => csi_tilde(20, mod_param),
        10 => csi_tilde(21, mod_param),
        11 => csi_tilde(23, mod_param),
        12 => csi_tilde(24, mod_param),
        _ => Vec::new(),
    }
}

fn map_cursor_shape(shape: CursorShape) -> CursorStyleKind {
    match shape {
        CursorShape::Block => CursorStyleKind::Block,
        CursorShape::Underline => CursorStyleKind::Underline,
        CursorShape::Beam => CursorStyleKind::Beam,
        CursorShape::HollowBlock => CursorStyleKind::HollowBlock,
        CursorShape::Hidden => CursorStyleKind::Hidden,
    }
}

fn rgb_to_u32(c: Rgb) -> u32 {
    ((c.r as u32) << 16) | ((c.g as u32) << 8) | (c.b as u32)
}

fn resolve_color(color: Color, term_colors: &Colors, theme: &TerminalTheme, is_fg: bool) -> u32 {
    match color {
        Color::Spec(rgb) => rgb_to_u32(rgb),
        Color::Indexed(idx) => {
            if let Some(rgb) = term_colors[idx as usize] {
                return rgb_to_u32(rgb);
            }
            indexed_color_u32(idx, theme)
        }
        Color::Named(named) => {
            if let Some(rgb) = term_colors[named] {
                return rgb_to_u32(rgb);
            }
            match named {
                NamedColor::Foreground | NamedColor::BrightForeground => theme.foreground,
                NamedColor::Background => theme.background,
                NamedColor::Cursor => theme.cursor,
                _ => {
                    let idx = named as usize;
                    if idx < 16 {
                        theme.ansi_16[idx]
                    } else if is_fg {
                        theme.foreground
                    } else {
                        theme.background
                    }
                }
            }
        }
    }
}

fn indexed_color_u32(idx: u8, theme: &TerminalTheme) -> u32 {
    match idx {
        0..=15 => theme.ansi_16[idx as usize],
        16..=231 => {
            let n = idx - 16;
            let r = n / 36;
            let g = (n % 36) / 6;
            let b = n % 6;
            let scale = |v: u8| -> u32 {
                if v == 0 {
                    0
                } else {
                    (55 + v as u32 * 40) & 0xff
                }
            };
            (scale(r) << 16) | (scale(g) << 8) | scale(b)
        }
        232..=255 => {
            let gray = (8 + (idx - 232) as u32 * 10) & 0xff;
            (gray << 16) | (gray << 8) | gray
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nodus_core::find_theme;

    #[test]
    fn generation_scroll_to_line_and_clear_scrollback_work() {
        let mut eng = TerminalEngine::new(40, 4, 200);
        let g0 = eng.generation();
        eng.feed_bytes(&[]);
        assert_eq!(eng.generation(), g0);

        for i in 0..20 {
            eng.feed_bytes(format!("line-{i}\r\n").as_bytes());
        }
        assert!(eng.generation() > g0);

        let matches = eng.search_scrollback("line-2", false).unwrap();
        assert_eq!(matches.len(), 1);
        eng.scroll_to_line(matches[0].line);
        let theme = find_theme("termius-dark").unwrap();
        let snap = eng.snapshot(&theme);
        let rendered: Vec<String> = snap
            .lines
            .iter()
            .map(|r| r.cells.iter().map(|c| c.ch).collect::<String>())
            .collect();
        assert!(rendered.iter().any(|l| l.contains("line-2")));

        eng.clear_scrollback();
        let cleared = eng.snapshot(&theme);
        assert!(cleared
            .lines
            .iter()
            .all(|r| !r.cells.iter().map(|c| c.ch).collect::<String>().contains("line-2")));
    }

    #[test]
    fn encode_key_handles_posix_ctrl_keys() {
        let eng = TerminalEngine::new(40, 4, 100);
        let ctrl = KeyModifiers {
            ctrl: true,
            ..Default::default()
        };
        assert_eq!(eng.encode_key(TerminalKey::Char('l'), ctrl), vec![0x0c]);
        assert_eq!(eng.encode_key(TerminalKey::Char(']'), ctrl), vec![0x1d]);
        assert_eq!(eng.encode_key(TerminalKey::Char(' '), ctrl), vec![0x00]);
        assert_eq!(eng.encode_key(TerminalKey::Char('\\'), ctrl), vec![0x1c]);
    }
}
