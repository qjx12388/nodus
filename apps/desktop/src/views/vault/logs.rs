use std::path::Path;

use gpui::{
    AnyElement, Context, InteractiveElement as _, IntoElement, ParentElement as _,
    StatefulInteractiveElement as _, Styled, Window, div, prelude::FluentBuilder as _, px,
};
use gpui_component::button::{Button, ButtonVariants as _};
use gpui_component::{ActiveTheme as _, StyledExt as _, h_flex, v_flex};
use gpui_kit_assets::IconName;
use nodus_terminal::{TerminalEngine, parse_asciicast_v2};

use super::VaultView;
use crate::state::format_bytes;

pub fn render_logs_panel(
    view: &mut VaultView,
    _window: &mut Window,
    cx: &mut Context<VaultView>,
) -> AnyElement {
    let snap = view.desktop_state.lock().unwrap().list_vault_snapshot();
    let Some((vid, _hosts, _groups, _keys, _idents, _tunnels, _snips, _pkgs, _khs, bookmarks, logs)) =
        snap
    else {
        return div().child("Vault locked").into_any_element();
    };
    let theme = view.desktop_state.lock().unwrap().current_theme();

    v_flex()
        .id("logs-scroll")
        .size_full()
        .gap_4()
        .overflow_y_scroll()
        .child(
            v_flex()
                .gap_0p5()
                .child(div().text_xl().font_bold().child("Logs & Replay"))
                .child(
                    div()
                        .text_xs()
                        .text_color(cx.theme().muted_foreground)
                        .child("Review recorded session transcripts, asciicast v2 replays & line bookmarks"),
                ),
        )
        .child(
            h_flex()
                .flex_1()
                .gap_3()
                // Left column: recorded sessions & bookmarks
                .child(
                    v_flex()
                        .w(px(340.))
                        .gap_3()
                        .child(
                            v_flex()
                                .p_4()
                                .gap_2()
                                .rounded_lg()
                                .border_1()
                                .border_color(cx.theme().border)
                                .bg(cx.theme().sidebar)
                                .child(div().text_xs().font_bold().child(format!("RECORDED SESSIONS ({})", logs.len())))
                                .children(logs.into_iter().map(|l| {
                                    let log_id = l.id;
                                    let tp = l.text_log_path.clone();
                                    let cp = l.cast_log_path.clone();
                                    h_flex()
                                        .p_2()
                                        .justify_between()
                                        .items_center()
                                        .rounded_sm()
                                        .bg(cx.theme().background)
                                        .child(
                                            v_flex()
                                                .child(div().text_xs().font_semibold().child(l.host_label))
                                                .child(div().text_xs().text_color(cx.theme().muted_foreground).child(format!(
                                                    "{} · {}",
                                                    l.started_at.format("%Y-%m-%d %H:%M"),
                                                    format_bytes(l.byte_count)
                                                ))),
                                        )
                                        .child(
                                            h_flex()
                                                .gap_1()
                                                .child(
                                                    Button::new(("view-log", log_id.as_u128() as u64))
                                                        .compact()
                                                        .ghost()
                                                        .label("Text")
                                                        .on_click(cx.listener(move |this, _, _, cx| {
                                                            this.selected_log_path = Some(tp.clone());
                                                            this.selected_log_text = std::fs::read_to_string(&tp).ok();
                                                            cx.notify();
                                                        })),
                                                )
                                                .when_some(cp, |el, cast_path| {
                                                    el.child(
                                                        Button::new(("play-cast", log_id.as_u128() as u64))
                                                            .compact()
                                                            .primary()
                                                            .icon(IconName::Play)
                                                            .label("Replay")
                                                            .on_click(cx.listener(move |this, _, _, cx| {
                                                                if let Ok(rec) = parse_asciicast_v2(Path::new(&cast_path)) {
                                                                    let w = rec.header.width.max(40);
                                                                    let h = rec.header.height.max(12);
                                                                    *this.cast_engine.lock().unwrap() =
                                                                        TerminalEngine::new(w, h, 2000);
                                                                    this.cast_recording = Some(rec);
                                                                    this.cast_frame_cursor = 0;
                                                                    this.cast_playing = true;
                                                                    cx.notify();
                                                                }
                                                            })),
                                                    )
                                                }),
                                        )
                                })),
                        )
                        .child(
                            v_flex()
                                .p_4()
                                .gap_2()
                                .rounded_lg()
                                .border_1()
                                .border_color(cx.theme().border)
                                .bg(cx.theme().sidebar)
                                .child(div().text_xs().font_bold().child(format!("LOG BOOKMARKS ({})", bookmarks.len())))
                                .children(bookmarks.into_iter().map(|b| {
                                    let bid = b.id;
                                    h_flex()
                                        .p_2()
                                        .justify_between()
                                        .items_center()
                                        .rounded_sm()
                                        .bg(cx.theme().background)
                                        .child(
                                            v_flex()
                                                .child(div().text_xs().font_semibold().child(b.title))
                                                .child(div().text_xs().font_family("Menlo").text_color(cx.theme().muted_foreground).child(format!(
                                                    "line {} · {}",
                                                    b.line_offset, b.excerpt
                                                ))),
                                        )
                                        .child(
                                            Button::new(("del-bm", bid.as_u128() as u64))
                                                .ghost()
                                                .compact()
                                                .icon(IconName::Trash)
                                                .on_click(cx.listener(move |this, _, _, cx| {
                                                    let ds = this.desktop_state.lock().unwrap();
                                                    if let Some(store) = ds.store.lock().unwrap().as_mut() {
                                                        let _ = store.delete_entity(vid, bid);
                                                    }
                                                    cx.notify();
                                                })),
                                        )
                                })),
                        ),
                )
                // Right column: Asciicast Replay Player & Text Inspector
                .child(
                    v_flex()
                        .flex_1()
                        .gap_3()
                        .when_some(view.cast_recording.clone(), |el, rec| {
                            let total = rec.frames.len();
                            let cursor = view.cast_frame_cursor.min(total);
                            let playing = view.cast_playing;
                            let speed = view.cast_speed;
                            let snap_text = {
                                let mut eng = view.cast_engine.lock().unwrap();
                                let s = eng.snapshot(&theme);
                                s.lines
                                    .iter()
                                    .map(|r| r.cells.iter().map(|c| c.ch).collect::<String>().trim_end().to_string())
                                    .collect::<Vec<_>>()
                                    .join("\n")
                            };

                            el.child(
                                v_flex()
                                    .p_4()
                                    .gap_2()
                                    .rounded_lg()
                                    .border_1()
                                    .border_color(cx.theme().primary)
                                    .bg(cx.theme().sidebar)
                                    .child(
                                        h_flex()
                                            .justify_between()
                                            .items_center()
                                            .child(div().text_sm().font_bold().child(format!(
                                                "Asciicast Replay ({cursor}/{total} frames · {speed}x)"
                                            )))
                                            .child(
                                                h_flex()
                                                    .gap_1()
                                                    .child(
                                                        Button::new("cast-play-pause")
                                                            .primary()
                                                            .compact()
                                                            .icon(if playing { IconName::Pause } else { IconName::Play })
                                                            .label(if playing { "Pause" } else { "Play" })
                                                            .on_click(cx.listener(|this, _, _, cx| {
                                                                this.cast_playing = !this.cast_playing;
                                                                cx.notify();
                                                            })),
                                                    )
                                                    .child(
                                                        Button::new("cast-speed")
                                                            .secondary()
                                                            .compact()
                                                            .label(format!("{speed}x"))
                                                            .on_click(cx.listener(|this, _, _, cx| {
                                                                this.cast_speed = if this.cast_speed < 2.0 {
                                                                    2.0
                                                                } else if this.cast_speed < 4.0 {
                                                                    4.0
                                                                } else {
                                                                    1.0
                                                                };
                                                                cx.notify();
                                                            })),
                                                    )
                                                    .child({
                                                        let theme_step = theme.clone();
                                                        Button::new("cast-step")
                                                            .secondary()
                                                            .compact()
                                                            .label("+10 Frames")
                                                            .on_click(cx.listener(move |this, _, _, cx| {
                                                                let was = this.cast_playing;
                                                                this.cast_playing = true;
                                                                for _ in 0..10 {
                                                                    this.tick_replay(&theme_step);
                                                                }
                                                                this.cast_playing = was;
                                                                cx.notify();
                                                            }))
                                                    })
                                                    .child(
                                                        Button::new("cast-restart")
                                                            .ghost()
                                                            .compact()
                                                            .label("Restart")
                                                            .on_click(cx.listener(|this, _, _, cx| {
                                                                *this.cast_engine.lock().unwrap() =
                                                                    TerminalEngine::new(96, 26, 2000);
                                                                this.cast_frame_cursor = 0;
                                                                this.cast_playing = true;
                                                                cx.notify();
                                                            })),
                                                    ),
                                            ),
                                    )
                                    .child(
                                        div()
                                            .p_3()
                                            .rounded_sm()
                                            .bg(crate::theme_bridge::u32_to_hsla(theme.background))
                                            .text_color(crate::theme_bridge::u32_to_hsla(theme.foreground))
                                            .text_xs()
                                            .font_family("Menlo")
                                            .child(snap_text),
                                    ),
                            )
                        })
                        .when_some(view.selected_log_text.clone(), |el, txt| {
                            el.child(
                                v_flex()
                                    .p_4()
                                    .gap_2()
                                    .rounded_lg()
                                    .border_1()
                                    .border_color(cx.theme().border)
                                    .bg(cx.theme().sidebar)
                                    .child(div().text_xs().font_bold().child(format!(
                                        "RAW TEXT LOG: {}",
                                        view.selected_log_path.as_deref().unwrap_or("")
                                    )))
                                    .child(
                                        div()
                                            .p_2()
                                            .max_h(px(300.))
                                            .rounded_sm()
                                            .bg(cx.theme().background)
                                            .text_xs()
                                            .font_family("Menlo")
                                            .child(txt),
                                    ),
                            )
                        }),
                ),
        )
        .into_any_element()
}
