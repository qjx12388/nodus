use std::sync::{Arc, Mutex};

use gpui::{
    AppContext as _, Context, Entity, IntoElement, ParentElement as _, Render, Styled, Window,
    div, prelude::FluentBuilder as _,
};
use gpui_component::button::{Button, ButtonVariants as _};
use gpui_component::input::{Editor, EditorState, InputEvent};
use gpui_component::{ActiveTheme as _, StyledExt as _, h_flex, v_flex};
use gpui_kit_assets::IconName;

use crate::state::{DesktopState, RemoteEditorTabState};

pub struct RemoteEditorView {
    desktop_state: Arc<Mutex<DesktopState>>,
    editor_state: Arc<Mutex<RemoteEditorTabState>>,
    editor: Entity<EditorState>,
    _sub: gpui::Subscription,
}

impl RemoteEditorView {
    pub fn new(
        desktop_state: Arc<Mutex<DesktopState>>,
        editor_state: Arc<Mutex<RemoteEditorTabState>>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let (content, lang) = {
            let guard = editor_state.lock().unwrap();
            (guard.initial_content.clone(), guard.language.clone())
        };
        let editor = cx.new(|cx| {
            let mut ed = EditorState::new(window, cx).language(&lang);
            ed.set_value(&content, window, cx);
            ed
        });
        let es_for_sub = Arc::clone(&editor_state);
        let sub = cx.subscribe(&editor, move |_, _, ev: &InputEvent, cx| {
            if matches!(ev, InputEvent::Change) {
                es_for_sub.lock().unwrap().dirty = true;
                cx.notify();
            }
        });
        Self {
            desktop_state,
            editor_state,
            editor,
            _sub: sub,
        }
    }

    pub fn save(&mut self, cx: &mut Context<Self>) {
        let content = self.editor.read(cx).value().to_string();
        let (sftp, path) = {
            let es = self.editor_state.lock().unwrap();
            (Arc::clone(&es.sftp), es.remote_path.clone())
        };
        let rt = Arc::clone(&self.desktop_state.lock().unwrap().runtime);
        let res = rt.block_on(async move { sftp.write_file_atomic(&path, content.as_bytes()).await });
        let mut es = self.editor_state.lock().unwrap();
        match res {
            Ok(()) => {
                es.dirty = false;
                es.status_message = Some("Saved atomically to remote host".into());
            }
            Err(e) => {
                es.status_message = Some(format!("Save error: {e}"));
            }
        }
        cx.notify();
    }
}

impl Render for RemoteEditorView {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let (title, path, lang, dirty, msg) = {
            let es = self.editor_state.lock().unwrap();
            (
                es.title.clone(),
                es.remote_path.clone(),
                es.language.clone(),
                es.dirty,
                es.status_message.clone(),
            )
        };

        v_flex()
            .size_full()
            .bg(cx.theme().background)
            .child(
                h_flex()
                    .px_3()
                    .py_2()
                    .justify_between()
                    .items_center()
                    .bg(cx.theme().sidebar)
                    .border_b_1()
                    .border_color(cx.theme().border)
                    .child(
                        h_flex()
                            .gap_2()
                            .items_center()
                            .child(IconName::FileCode)
                            .child(div().text_sm().font_semibold().child(if dirty {
                                format!("{title} •")
                            } else {
                                title
                            }))
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(cx.theme().muted_foreground)
                                    .child(format!("{path} [{lang}]")),
                            ),
                    )
                    .child(
                        h_flex()
                            .gap_2()
                            .items_center()
                            .when_some(msg, |el, m| {
                                el.child(div().text_xs().text_color(cx.theme().muted_foreground).child(m))
                            })
                            .child(
                                Button::new("save-remote-file")
                                    .primary()
                                    .compact()
                                    .icon(IconName::Save)
                                    .label("Save (⌘S)")
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.save(cx);
                                    })),
                            ),
                    ),
            )
            .child(div().flex_1().p_2().child(Editor::new(&self.editor)))
    }
}
