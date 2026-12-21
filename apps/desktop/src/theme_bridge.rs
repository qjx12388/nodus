use gpui::{App, Hsla, rgb};
use gpui_component::theme::{Theme, ThemeConfig, ThemeMode};
use nodus_core::TerminalTheme;
use std::rc::Rc;

/// Convert a 24-bit `0xRRGGBB` color to a GPUI `Hsla`.
#[inline]
pub fn u32_to_hsla(c: u32) -> Hsla {
    rgb(c).into()
}

/// Format a 24-bit `0xRRGGBB` color as `#rrggbb`.
#[inline]
pub fn u32_to_hex(c: u32) -> String {
    format!("#{:06x}", c & 0x00ff_ffff)
}

/// Slightly lighten or darken a `0xRRGGBB` color by `delta` (-255..=255) for surface layering.
pub fn shift_rgb(c: u32, delta: i16) -> u32 {
    let clamp = |ch: i16| ch.clamp(0, 255) as u32;
    let r = clamp(((c >> 16) & 0xff) as i16 + delta);
    let g = clamp(((c >> 8) & 0xff) as i16 + delta);
    let b = clamp((c & 0xff) as i16 + delta);
    (r << 16) | (g << 8) | b
}

/// Relative luminance (`0.0..=1.0`) for WCAG foreground ink contrast selection.
fn relative_luminance(c: u32) -> f32 {
    let ch = |shift: u32| -> f32 {
        let s = ((c >> shift) & 0xff) as f32 / 255.0;
        if s <= 0.03928 {
            s / 12.92
        } else {
            ((s + 0.055) / 1.055).powf(2.4)
        }
    };
    0.2126 * ch(16) + 0.7152 * ch(8) + 0.0722 * ch(0)
}

/// Apply any `nodus_core::TerminalTheme` to the entire GPUI Component theme system.
pub fn apply_nodus_theme(term_theme: &TerminalTheme, cx: &mut App) {
    let delta: i16 = if term_theme.is_dark { 10 } else { -8 };
    let surface = shift_rgb(term_theme.background, delta);
    let surface_2 = shift_rgb(term_theme.background, delta * 2);
    let surface_hover = shift_rgb(term_theme.background, if term_theme.is_dark { 24 } else { -18 });
    let muted_fg = shift_rgb(term_theme.foreground, if term_theme.is_dark { -78 } else { 78 });
    let border = shift_rgb(term_theme.background, if term_theme.is_dark { 28 } else { -24 });
    let primary = if term_theme.id == "termius-dark" {
        0x00cc7a
    } else if term_theme.id == "termius-light" {
        0x00995c
    } else {
        term_theme.accent_border_color.unwrap_or(term_theme.ansi_16[4])
    };
    let primary_fg = if relative_luminance(primary) > 0.42 {
        0x0b1219
    } else {
        0xffffff
    };
    let mode = if term_theme.is_dark {
        ThemeMode::Dark
    } else {
        ThemeMode::Light
    };

    let cfg_json = serde_json::json!({
        "name": term_theme.name,
        "mode": if term_theme.is_dark { "dark" } else { "light" },
        "colors": {
            "background": u32_to_hex(term_theme.background),
            "foreground": u32_to_hex(term_theme.foreground),
            "primary.background": u32_to_hex(primary),
            "primary.foreground": u32_to_hex(primary_fg),
            "primary.hover.background": u32_to_hex(shift_rgb(primary, 14)),
            "secondary.background": u32_to_hex(surface_2),
            "secondary.foreground": u32_to_hex(term_theme.foreground),
            "secondary.hover.background": u32_to_hex(surface_hover),
            "muted.background": u32_to_hex(surface_2),
            "muted.foreground": u32_to_hex(muted_fg),
            "accent.background": u32_to_hex(surface_2),
            "accent.foreground": u32_to_hex(term_theme.foreground),
            "ring": u32_to_hex(primary),
            "border": u32_to_hex(border),
            "input.border": u32_to_hex(border),
            "sidebar.background": u32_to_hex(surface),
            "sidebar.foreground": u32_to_hex(term_theme.foreground),
            "sidebar.border": u32_to_hex(border),
            "sidebar.accent.background": u32_to_hex(surface_2),
            "sidebar.accent.foreground": u32_to_hex(term_theme.foreground),
            "tab_bar.background": u32_to_hex(surface),
            "tab.background": u32_to_hex(surface),
            "tab.active.background": u32_to_hex(term_theme.background),
            "tab.foreground": u32_to_hex(shift_rgb(term_theme.foreground, if term_theme.is_dark { -40 } else { 40 })),
            "tab.active.foreground": u32_to_hex(term_theme.foreground),
            "list.background": u32_to_hex(term_theme.background),
            "list.active.background": u32_to_hex(surface_2),
            "list.hover.background": u32_to_hex(surface),
            "popover.background": u32_to_hex(surface),
            "popover.foreground": u32_to_hex(term_theme.foreground),
            "danger.background": u32_to_hex(term_theme.ansi_16[1]),
            "success.background": u32_to_hex(term_theme.ansi_16[2]),
            "warning.background": u32_to_hex(term_theme.ansi_16[3]),
            "info.background": u32_to_hex(term_theme.ansi_16[6]),
        }
    });

    Theme::global_mut(cx).mode = mode;
    if let Ok(cfg) = serde_json::from_value::<ThemeConfig>(cfg_json) {
        Theme::global_mut(cx).apply_config(&Rc::new(cfg));
    }
    cx.refresh_windows();
}
