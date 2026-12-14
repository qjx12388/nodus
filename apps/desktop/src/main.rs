mod state;
mod theme_bridge;
mod views;

use std::sync::{Arc, Mutex};

use gpui::{AppContext as _, Bounds, WindowBounds, WindowOptions, px, size};
use nodus_platform::AppPaths;
use tracing_subscriber::EnvFilter;

use crate::state::DesktopState;
use crate::theme_bridge::apply_nodus_theme;
use crate::views::root::NodusRootView;

fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let paths = AppPaths::default_paths();
    let desktop_state =
        Arc::new(Mutex::new(DesktopState::new(paths, false).expect("init desktop state")));
    let initial_theme = desktop_state.lock().unwrap().current_theme();

    let app = gpui_platform::application().with_assets(gpui_kit_assets::AllAssets);
    app.run(move |cx| {
        gpui_component::init(cx);
        apply_nodus_theme(&initial_theme, cx);

        let bounds = Bounds::centered(None, size(px(1280.), px(820.)), cx);
        let ds = Arc::clone(&desktop_state);
        cx.open_window(
            WindowOptions {
                window_bounds: Some(WindowBounds::Windowed(bounds)),
                ..Default::default()
            },
            move |window, cx| {
                window.set_window_title("Nodus");
                let root_view = cx.new(|cx| NodusRootView::new(ds, window, cx));
                cx.new(|cx| gpui_component::Root::new(root_view, window, cx))
            },
        )
        .detach();
    });
}

#[cfg(test)]
mod tests {
    use super::state::{DesktopState, detect_language_from_path, gpui_key_to_terminal};
    use super::theme_bridge::{u32_to_hex, u32_to_hsla};
    use nodus_core::{SplitAxis, builtin_themes};
    use nodus_platform::AppPaths;
    use nodus_terminal::TerminalKey;
    use tempfile::tempdir;

    #[test]
    fn desktop_state_vault_lifecycle_themes_and_workspace_split_limit() {
        let dir = tempdir().unwrap();
        let mut ds = DesktopState::new(AppPaths::from_root(dir.path()), true).unwrap();
        assert!(!ds.is_initialized());
        assert!(!ds.is_unlocked());

        let rk = ds.create_vault("SuperSecretPass123!", true).unwrap();
        assert!(ds.is_initialized());
        assert!(ds.is_unlocked());

        ds.lock();
        assert!(!ds.is_unlocked());
        ds.unlock_with_password("SuperSecretPass123!", false).unwrap();
        assert!(ds.is_unlocked());

        ds.lock();
        ds.recover_vault(&rk.to_formatted_string(), "NewSecretPass456!")
            .unwrap();
        assert!(ds.is_unlocked());

        // Themes & custom theme import
        assert!(ds.themes.len() >= 26);
        let first = builtin_themes().into_iter().next().unwrap();
        assert_eq!(u32_to_hex(first.background).len(), 7);
        let _ = u32_to_hsla(first.foreground);

        // Open Local workspace and test splits up to 16 panes
        let tab_id = ds.open_workspace_for_host(None).unwrap();
        let ws_id = match &ds.tabs.iter().find(|t| t.id == tab_id).unwrap().kind {
            crate::state::TabKind::Workspace { workspace_id } => *workspace_id,
            _ => unreachable!(),
        };
        for i in 1..16 {
            let new_pid = ds
                .split_focused_pane(ws_id, SplitAxis::Horizontal, None)
                .unwrap();
            assert_eq!(ds.panes.get(&new_pid).unwrap().pane_id, new_pid, "split pane {i} ID must match map key");
        }
        assert!(ds.split_focused_pane(ws_id, SplitAxis::Vertical, None).is_err());

        // Quick Connect parsing & font zoom
        assert_eq!(
            DesktopState::parse_quick_connect("ubuntu@10.0.1.24:2222"),
            Some((Some("ubuntu".into()), "10.0.1.24".into(), 2222, nodus_core::ProtocolKind::Ssh))
        );
        assert_eq!(
            DesktopState::parse_quick_connect("mosh admin@edge.internal -p 2202"),
            Some((Some("admin".into()), "edge.internal".into(), 2202, nodus_core::ProtocolKind::Mosh))
        );
        assert_eq!(DesktopState::parse_quick_connect("prod-filter"), None);
        ds.zoom_font(2.0);
        assert!((ds.prefs.font_size - 15.5).abs() < 0.01);
        ds.reset_font();
        assert!((ds.prefs.font_size - 13.5).abs() < 0.01);

        // Language & key helpers
        assert_eq!(detect_language_from_path("/etc/nginx/nginx.conf"), "ini");
        assert_eq!(detect_language_from_path("/app/main.rs"), "rust");
        assert_eq!(gpui_key_to_terminal("enter", None), Some(TerminalKey::Enter));
        assert_eq!(gpui_key_to_terminal("a", Some("a")), Some(TerminalKey::Char('a')));
    }
}
