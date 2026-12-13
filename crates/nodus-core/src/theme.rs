use serde::{Deserialize, Serialize};

use crate::error::{CoreError, Result};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TerminalTheme {
    pub id: String,
    pub name: String,
    pub is_dark: bool,
    pub background: u32,
    pub foreground: u32,
    pub cursor: u32,
    pub selection_bg: u32,
    pub accent_border_color: Option<u32>,
    /// ANSI colors 0..15 (`0xRRGGBB`).
    pub ansi_16: [u32; 16],
}

impl TerminalTheme {
    pub fn from_json(raw: &str) -> Result<Self> {
        serde_json::from_str(raw).map_err(|e| CoreError::InvalidTheme(e.to_string()))
    }

    pub fn to_json(&self) -> Result<String> {
        serde_json::to_string_pretty(self).map_err(|e| CoreError::InvalidTheme(e.to_string()))
    }
}

#[allow(clippy::too_many_arguments)]
fn theme(
    id: &str,
    name: &str,
    is_dark: bool,
    background: u32,
    foreground: u32,
    cursor: u32,
    selection_bg: u32,
    accent_border_color: Option<u32>,
    ansi_16: [u32; 16],
) -> TerminalTheme {
    TerminalTheme {
        id: id.to_string(),
        name: name.to_string(),
        is_dark,
        background,
        foreground,
        cursor,
        selection_bg,
        accent_border_color,
        ansi_16,
    }
}

const STANDARD_DARK_ANSI: [u32; 16] = [
    0x1e222a, 0xe06c75, 0x98c379, 0xe5c07b, 0x61afef, 0xc678dd, 0x56b6c2, 0xabb2bf,
    0x5c6370, 0xf28b93, 0xb5e890, 0xf0d59b, 0x8bc7ff, 0xdf9cf2, 0x7ad6e3, 0xffffff,
];

const STANDARD_LIGHT_ANSI: [u32; 16] = [
    0x24292e, 0xd73a49, 0x22863a, 0xb08800, 0x0366d6, 0x6f42c1, 0x1b7c83, 0x6a737d,
    0x959da5, 0xcb2431, 0x28a745, 0xdbab09, 0x2188ff, 0x8a63d2, 0x3192aa, 0x24292e,
];

/// Returns 26 built-in themes covering dark, light, and environment-coded palettes.
pub fn builtin_themes() -> Vec<TerminalTheme> {
    vec![
        theme("nodus-dark", "Nodus Dark", true, 0x0f141b, 0xe6edf3, 0x38bdf8, 0x264f78, None, STANDARD_DARK_ANSI),
        theme("nodus-light", "Nodus Light", false, 0xf8fafc, 0x0f172a, 0x0284c7, 0xbae6fd, None, STANDARD_LIGHT_ANSI),
        theme("termius-dark", "Termius Dark", true, 0x141724, 0xd7dae0, 0x00cc7a, 0x2b3245, None, [
            0x1c2033, 0xff5572, 0x00cc7a, 0xffcb6b, 0x5294ff, 0xc792ea, 0x56d8e0, 0xc3c8d4,
            0x4b5263, 0xff758e, 0x42e09d, 0xffdc96, 0x7ab0ff, 0xd9b3ff, 0x82e8ef, 0xffffff,
        ]),
        theme("termius-light", "Termius Light", false, 0xffffff, 0x1e2433, 0x00995c, 0xc7e0ff, None, STANDARD_LIGHT_ANSI),
        theme("dracula", "Dracula", true, 0x282a36, 0xf8f8f2, 0xf8f8f2, 0x44475a, None, [
            0x21222c, 0xff5555, 0x50fa7b, 0xf1fa8c, 0xbd93f9, 0xff79c6, 0x8be9fd, 0xf8f8f2,
            0x6272a4, 0xff6e6e, 0x69ff94, 0xffffa5, 0xd6acff, 0xff92df, 0xa4ffff, 0xffffff,
        ]),
        theme("tokyo-night", "Tokyo Night", true, 0x1a1b26, 0xc0caf5, 0xc0caf5, 0x33467c, None, [
            0x15161e, 0xf7768e, 0x9ece6a, 0xe0af68, 0x7aa2f7, 0xbb9af7, 0x7dcfff, 0xa9b1d6,
            0x414868, 0xf7768e, 0x9ece6a, 0xe0af68, 0x7aa2f7, 0xbb9af7, 0x7dcfff, 0xc0caf5,
        ]),
        theme("catppuccin-mocha", "Catppuccin Mocha", true, 0x1e1e2e, 0xcdd6f4, 0xf5e0dc, 0x45475a, None, [
            0x45475a, 0xf38ba8, 0xa6e3a1, 0xf9e2af, 0x89b4fa, 0xf5c2e7, 0x94e2d5, 0xbac2de,
            0x585b70, 0xf38ba8, 0xa6e3a1, 0xf9e2af, 0x89b4fa, 0xf5c2e7, 0x94e2d5, 0xa6adc8,
        ]),
        theme("catppuccin-latte", "Catppuccin Latte", false, 0xeff1f5, 0x4c4f69, 0xdc8a78, 0xbcc0cc, None, STANDARD_LIGHT_ANSI),
        theme("solarized-dark", "Solarized Dark", true, 0x002b36, 0x839496, 0x93a1a1, 0x073642, None, [
            0x073642, 0xdc322f, 0x859900, 0xb58900, 0x268bd2, 0xd33682, 0x2aa198, 0xeee8d5,
            0x002b36, 0xcb4b16, 0x586e75, 0x657b83, 0x839496, 0x6c71c4, 0x93a1a1, 0xfdf6e3,
        ]),
        theme("solarized-light", "Solarized Light", false, 0xfdf6e3, 0x657b83, 0x586e75, 0xeee8d5, None, [
            0x073642, 0xdc322f, 0x859900, 0xb58900, 0x268bd2, 0xd33682, 0x2aa198, 0xeee8d5,
            0x002b36, 0xcb4b16, 0x586e75, 0x657b83, 0x839496, 0x6c71c4, 0x93a1a1, 0xfdf6e3,
        ]),
        theme("one-dark", "One Dark", true, 0x282c34, 0xabb2bf, 0x528bff, 0x3e4451, None, STANDARD_DARK_ANSI),
        theme("gruvbox-dark", "Gruvbox Dark", true, 0x282828, 0xebdbb2, 0xebdbb2, 0x504945, None, [
            0x282828, 0xcc241d, 0x98971a, 0xd79921, 0x458588, 0xb16286, 0x689d6a, 0xa89984,
            0x928374, 0xfb4934, 0xb8bb26, 0xfabd2f, 0x83a598, 0xd3869b, 0x8ec07c, 0xebdbb2,
        ]),
        theme("gruvbox-light", "Gruvbox Light", false, 0xfbf1c7, 0x3c3836, 0x3c3836, 0xd5c4a1, None, STANDARD_LIGHT_ANSI),
        theme("nord", "Nord", true, 0x2e3440, 0xd8dee9, 0xd8dee9, 0x434c5e, None, [
            0x3b4252, 0xbf616a, 0xa3be8c, 0xebcb8b, 0x81a1c1, 0xb48ead, 0x88c0d0, 0xe5e9f0,
            0x4c566a, 0xbf616a, 0xa3be8c, 0xebcb8b, 0x81a1c1, 0xb48ead, 0x8fbcbb, 0xeceff4,
        ]),
        theme("monokai-pro", "Monokai Pro", true, 0x2d2a2e, 0xfcfcfa, 0xfcfcfa, 0x5b595c, None, [
            0x403e41, 0xff6188, 0xa9dc76, 0xffd866, 0xfc9867, 0xab9df2, 0x78dce8, 0xfcfcfa,
            0x727072, 0xff6188, 0xa9dc76, 0xffd866, 0xfc9867, 0xab9df2, 0x78dce8, 0xfcfcfa,
        ]),
        theme("rose-pine", "Rose Pine", true, 0x191724, 0xe0def4, 0x524f67, 0x2a283e, None, STANDARD_DARK_ANSI),
        theme("ayu-dark", "Ayu Dark", true, 0x0b0e14, 0xbfbdb6, 0xe6b450, 0x1b2733, None, STANDARD_DARK_ANSI),
        theme("ayu-mirage", "Ayu Mirage", true, 0x1f2430, 0xcbccc6, 0xffcc66, 0x33415e, None, STANDARD_DARK_ANSI),
        theme("kanagawa", "Kanagawa", true, 0x1f1f28, 0xdcd7ba, 0xc8c093, 0x2d4f67, None, STANDARD_DARK_ANSI),
        theme("everforest-dark", "Everforest Dark", true, 0x2d353b, 0xd3c6aa, 0xd3c6aa, 0x475258, None, STANDARD_DARK_ANSI),
        theme("night-owl", "Night Owl", true, 0x011627, 0xd6deeb, 0x80a4c2, 0x1d3b53, None, STANDARD_DARK_ANSI),
        theme("github-dark", "GitHub Dark", true, 0x0d1117, 0xe6edf3, 0x58a6ff, 0x264f78, None, STANDARD_DARK_ANSI),
        theme("github-light", "GitHub Light", false, 0xffffff, 0x24292f, 0x0969da, 0xb6e3ff, None, STANDARD_LIGHT_ANSI),
        theme("material-ocean", "Material Ocean", true, 0x0f111a, 0x8f93a2, 0xffcc00, 0x1f2233, None, STANDARD_DARK_ANSI),
        theme("horizon", "Horizon", true, 0x1c1e26, 0xd5d8da, 0xe95678, 0x2e303e, None, STANDARD_DARK_ANSI),
        theme("production-red-alert", "Production Red Alert", true, 0x1b0e12, 0xf8e5e8, 0xff4d6d, 0x5c1926, Some(0xef4444), STANDARD_DARK_ANSI),
    ]
}

pub fn find_theme(id: &str) -> Option<TerminalTheme> {
    builtin_themes().into_iter().find(|t| t.id == id)
}
