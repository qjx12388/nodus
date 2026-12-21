use std::path::PathBuf;

use gpui::{
    AnyElement, ClipboardItem, Context, InteractiveElement as _, IntoElement, ParentElement as _,
    StatefulInteractiveElement as _, Styled, Window, div, prelude::FluentBuilder as _, px,
};
use gpui_component::button::{Button, ButtonVariants as _};
use gpui_component::input::{Input, Textarea};
use gpui_component::{ActiveTheme as _, StyledExt as _, h_flex, v_flex};
use gpui_kit_assets::IconName;

use super::VaultView;
use crate::state::save_preferences;
use crate::theme_bridge::{apply_nodus_theme, u32_to_hsla};

pub fn render_settings_panel(
    view: &mut VaultView,
    _window: &mut Window,
    cx: &mut Context<VaultView>,
) -> AnyElement {
    let (themes, cur_theme_id, font_size, auto_lock) = {
        let ds = view.desktop_state.lock().unwrap();
        (
            ds.themes.clone(),
            ds.prefs.theme_id.clone(),
            ds.prefs.font_size,
            ds.prefs.auto_lock_secs,
        )
    };

    v_flex()
        .id("settings-scroll")
        .size_full()
        .gap_4()
        .overflow_y_scroll()
        .child(
            v_flex()
                .gap_0p5()
                .child(div().text_xl().font_bold().child("Settings"))
                .child(
                    div()
                        .text_xs()
                        .text_color(cx.theme().muted_foreground)
                        .child("Appearance, font sizing, SSH config import/export, backups & AI endpoints"),
                ),
        )
        // 26+ Themes Picker
        .child(
            v_flex()
                .p_4()
                .gap_3()
                .rounded_lg()
                .border_1()
                .border_color(cx.theme().border)
                .bg(cx.theme().sidebar)
                .child(
                    h_flex()
                        .justify_between()
                        .items_center()
                        .child(div().text_xs().font_bold().child(format!("TERMINAL & UI THEMES ({} available)", themes.len())))
                        .child(
                            Button::new("toggle-theme-json")
                                .ghost()
                                .compact()
                                .icon(if view.show_theme_json {
                                    IconName::ChevronDown
                                } else {
                                    IconName::ChevronRight
                                })
                                .label("Import / Export Theme JSON")
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.show_theme_json = !this.show_theme_json;
                                    cx.notify();
                                })),
                        ),
                )
                .child(
                    h_flex()
                        .gap_1p5()
                        .flex_wrap()
                        .children(themes.into_iter().enumerate().map(|(idx, t)| {
                            let tid = t.id.clone();
                            let active = tid == cur_theme_id;
                            h_flex()
                                .gap_1()
                                .items_center()
                                .child(
                                    div()
                                        .w(px(10.))
                                        .h(px(10.))
                                        .rounded_sm()
                                        .border_1()
                                        .border_color(cx.theme().border)
                                        .bg(u32_to_hsla(t.background)),
                                )
                                .child(
                                    Button::new(("theme-pick", idx))
                                        .compact()
                                        .when(active, |b| b.primary())
                                        .when(!active, |b| b.secondary())
                                        .label(t.name)
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            let applied = {
                                                let mut ds = this.desktop_state.lock().unwrap();
                                                ds.set_theme(&tid);
                                                ds.current_theme()
                                            };
                                            apply_nodus_theme(&applied, cx);
                                        })),
                                )
                        })),
                )
                .when(view.show_theme_json, |el| {
                    el.child(
                        h_flex()
                            .gap_2()
                            .items_center()
                            .child(div().flex_1().h(px(64.)).child(Textarea::new(&view.custom_theme_json)))
                            .child(
                                v_flex()
                                    .gap_1()
                                    .child(
                                        Button::new("import-theme-json")
                                            .secondary()
                                            .compact()
                                            .label("Import JSON")
                                            .on_click(cx.listener(|this, _, window, cx| {
                                                let raw = this.custom_theme_json.read(cx).value().to_string();
                                                let theme_opt = {
                                                    let mut ds = this.desktop_state.lock().unwrap();
                                                    match ds.import_custom_theme_json(&raw) {
                                                        Ok(t) => {
                                                            ds.last_notice = Some(format!("Imported theme '{}'", t.name));
                                                            Some(t)
                                                        }
                                                        Err(e) => {
                                                            ds.last_error = Some(e.to_string());
                                                            None
                                                        }
                                                    }
                                                };
                                                if let Some(t) = theme_opt {
                                                    apply_nodus_theme(&t, cx);
                                                    this.custom_theme_json.update(cx, |i, cx| i.set_value("", window, cx));
                                                }
                                                (this.on_refresh)(window, cx);
                                            })),
                                    )
                                    .child(
                                        Button::new("export-theme-json")
                                            .ghost()
                                            .compact()
                                            .label("Copy Current JSON")
                                            .on_click(cx.listener(|this, _, window, cx| {
                                                let json = this
                                                    .desktop_state
                                                    .lock()
                                                    .unwrap()
                                                    .current_theme()
                                                    .to_json()
                                                    .unwrap_or_default();
                                                cx.write_to_clipboard(ClipboardItem::new_string(json));
                                                this.desktop_state.lock().unwrap().last_notice = Some("Copied current theme JSON".into());
                                                (this.on_refresh)(window, cx);
                                            })),
                                    ),
                            ),
                    )
                }),
        )
        // Font & Auto-lock Preferences
        .child(
            h_flex()
                .p_4()
                .gap_3()
                .items_center()
                .rounded_lg()
                .border_1()
                .border_color(cx.theme().border)
                .bg(cx.theme().sidebar)
                .child(div().text_xs().font_bold().child(format!("Font Size: {font_size:.1}pt")))
                .child(
                    Button::new("font-minus")
                        .secondary()
                        .compact()
                        .label("-")
                        .on_click(cx.listener(|this, _, _, cx| {
                            let mut ds = this.desktop_state.lock().unwrap();
                            ds.prefs.font_size = (ds.prefs.font_size - 1.0).max(10.0);
                            let _ = save_preferences(&ds.paths, &ds.prefs);
                            cx.notify();
                        })),
                )
                .child(
                    Button::new("font-plus")
                        .secondary()
                        .compact()
                        .label("+")
                        .on_click(cx.listener(|this, _, _, cx| {
                            let mut ds = this.desktop_state.lock().unwrap();
                            ds.prefs.font_size = (ds.prefs.font_size + 1.0).min(28.0);
                            let _ = save_preferences(&ds.paths, &ds.prefs);
                            cx.notify();
                        })),
                )
                .child(div().text_xs().font_bold().child(format!("Auto-Lock: {}s", auto_lock)))
                .child(
                    Button::new("autolock-cycle")
                        .secondary()
                        .compact()
                        .label("Cycle Timeout")
                        .on_click(cx.listener(|this, _, _, cx| {
                            let mut ds = this.desktop_state.lock().unwrap();
                            ds.prefs.auto_lock_secs = match ds.prefs.auto_lock_secs {
                                0 => 300,
                                300 => 900,
                                900 => 1800,
                                _ => 0,
                            };
                            let _ = save_preferences(&ds.paths, &ds.prefs);
                            cx.notify();
                        })),
                ),
        )
        // Bidirectional ~/.ssh/config import/export
        .child(
            v_flex()
                .p_4()
                .gap_2()
                .rounded_lg()
                .border_1()
                .border_color(cx.theme().border)
                .bg(cx.theme().sidebar)
                .child(div().text_xs().font_bold().child("OPENSSH CONFIG (~/.ssh/config)"))
                .child(
                    h_flex()
                        .gap_2()
                        .child(div().flex_1().child(Input::new(&view.ssh_config_path_input)))
                        .child(
                            Button::new("import-ssh-cfg")
                                .primary()
                                .compact()
                                .label("Import ~/.ssh/config")
                                .on_click(cx.listener(|this, _, window, cx| {
                                    let custom = this.ssh_config_path_input.read(cx).value().trim().to_string();
                                    let p = (!custom.is_empty()).then(|| PathBuf::from(custom));
                                    let mut ds = this.desktop_state.lock().unwrap();
                                    match ds.import_ssh_config(p) {
                                        Ok(msg) => ds.last_notice = Some(msg),
                                        Err(e) => ds.last_error = Some(e.to_string()),
                                    }
                                    drop(ds);
                                    (this.on_refresh)(window, cx);
                                })),
                        )
                        .child(
                            Button::new("export-ssh-cfg")
                                .secondary()
                                .compact()
                                .label("Export ~/.ssh/config")
                                .on_click(cx.listener(|this, _, _, cx| {
                                    let res = this.desktop_state.lock().unwrap().export_ssh_config_text();
                                    match res {
                                        Ok(txt) => {
                                            cx.write_to_clipboard(ClipboardItem::new_string(txt.clone()));
                                            this.ssh_export_preview = Some(txt);
                                        }
                                        Err(e) => {
                                            this.desktop_state.lock().unwrap().last_error = Some(e.to_string());
                                        }
                                    }
                                    cx.notify();
                                })),
                        ),
                )
                .when_some(view.ssh_export_preview.clone(), |el, txt| {
                    el.child(
                        div()
                            .p_2()
                            .max_h(px(150.))
                            .rounded_sm()
                            .bg(cx.theme().background)
                            .text_xs()
                            .font_family("Menlo")
                            .child(txt),
                    )
                }),
        )
        // Encrypted .nodusvault Backup Export/Import
        .child(
            v_flex()
                .p_4()
                .gap_2()
                .rounded_lg()
                .border_1()
                .border_color(cx.theme().border)
                .bg(cx.theme().sidebar)
                .child(div().text_xs().font_bold().child("ENCRYPTED .NODUSVAULT BACKUP"))
                .child(
                    h_flex()
                        .gap_2()
                        .items_end()
                        .child(
                            v_flex()
                                .flex_1()
                                .gap_1()
                                .child(div().text_xs().font_medium().text_color(cx.theme().muted_foreground).child("Backup Path"))
                                .child(Input::new(&view.backup_path_input)),
                        )
                        .child(
                            v_flex()
                                .w(px(190.))
                                .gap_1()
                                .child(div().text_xs().font_medium().text_color(cx.theme().muted_foreground).child("Password"))
                                .child(Input::new(&view.backup_pass_input)),
                        )
                        .child(
                            Button::new("export-backup-btn")
                                .primary()
                                .compact()
                                .icon(IconName::Download)
                                .label("Export")
                                .on_click(cx.listener(|this, _, window, cx| {
                                    let p = PathBuf::from(this.backup_path_input.read(cx).value().trim());
                                    let pw = this.backup_pass_input.read(cx).value().to_string();
                                    if pw.is_empty() {
                                        this.desktop_state.lock().unwrap().last_error = Some("Enter backup password".into());
                                        (this.on_refresh)(window, cx);
                                        return;
                                    }
                                    let mut ds = this.desktop_state.lock().unwrap();
                                    match ds.export_backup_to_file(&p, &pw) {
                                        Ok(()) => ds.last_notice = Some(format!("Exported encrypted backup to {}", p.display())),
                                        Err(e) => ds.last_error = Some(e.to_string()),
                                    }
                                    drop(ds);
                                    (this.on_refresh)(window, cx);
                                })),
                        )
                        .child(
                            Button::new("import-backup-btn")
                                .secondary()
                                .compact()
                                .icon(IconName::Upload)
                                .label("Import")
                                .on_click(cx.listener(|this, _, window, cx| {
                                    let p = PathBuf::from(this.backup_path_input.read(cx).value().trim());
                                    let pw = this.backup_pass_input.read(cx).value().to_string();
                                    let mut ds = this.desktop_state.lock().unwrap();
                                    match ds.import_backup_from_file(&p, &pw) {
                                        Ok(n) => ds.last_notice = Some(format!("Imported {n} encrypted entities")),
                                        Err(e) => ds.last_error = Some(e.to_string()),
                                    }
                                    drop(ds);
                                    (this.on_refresh)(window, cx);
                                })),
                        ),
                ),
        )
        // Sync Server & BYOK AI Endpoint Config
        .child(
            v_flex()
                .p_4()
                .gap_2()
                .rounded_lg()
                .border_1()
                .border_color(cx.theme().border)
                .bg(cx.theme().sidebar)
                .child(div().text_xs().font_bold().child("SELF-HOSTED SYNC (nodusd) & HYBRID AI ENDPOINTS"))
                .child(
                    h_flex()
                        .gap_2()
                        .items_end()
                        .child(
                            v_flex()
                                .flex_1()
                                .gap_1()
                                .child(div().text_xs().font_medium().text_color(cx.theme().muted_foreground).child("Sync Server URL"))
                                .child(Input::new(&view.sync_url_input)),
                        )
                        .child(
                            v_flex()
                                .flex_1()
                                .gap_1()
                                .child(div().text_xs().font_medium().text_color(cx.theme().muted_foreground).child("AI Endpoint"))
                                .child(Input::new(&view.ai_endpoint_input)),
                        )
                        .child(
                            v_flex()
                                .w(px(160.))
                                .gap_1()
                                .child(div().text_xs().font_medium().text_color(cx.theme().muted_foreground).child("Model"))
                                .child(Input::new(&view.ai_model_input)),
                        )
                        .child(
                            v_flex()
                                .w(px(190.))
                                .gap_1()
                                .child(div().text_xs().font_medium().text_color(cx.theme().muted_foreground).child("API Key"))
                                .child(Input::new(&view.ai_api_key_input)),
                        )
                        .child(
                            Button::new("save-endpoints-btn")
                                .primary()
                                .compact()
                                .label("Save")
                                .on_click(cx.listener(|this, _, window, cx| {
                                    let su = this.sync_url_input.read(cx).value().trim().to_string();
                                    let ai_ep = this.ai_endpoint_input.read(cx).value().trim().to_string();
                                    let ai_m = this.ai_model_input.read(cx).value().trim().to_string();
                                    let ai_key = this.ai_api_key_input.read(cx).value().trim().to_string();
                                    {
                                        let mut ds = this.desktop_state.lock().unwrap();
                                        ds.prefs.sync_server_url = su;
                                        ds.prefs.ai_endpoint = ai_ep;
                                        ds.prefs.ai_model = ai_m;
                                        if !ai_key.is_empty() {
                                            let _ = ds.secret_store.set_secret("nodus.ai.api_key", ai_key.as_bytes());
                                        }
                                        let _ = save_preferences(&ds.paths, &ds.prefs);
                                        ds.last_notice = Some("Saved Sync & AI settings".into());
                                    }
                                    if !ai_key.is_empty() {
                                        this.ai_api_key_input.update(cx, |i, cx| i.set_value("", window, cx));
                                    }
                                    (this.on_refresh)(window, cx);
                                })),
                        ),
                ),
        )
        .into_any_element()
}
