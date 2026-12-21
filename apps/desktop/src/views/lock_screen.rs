use std::sync::{Arc, Mutex};

use gpui::{
    App, AppContext as _, ClipboardItem, Context, Entity, FocusHandle, Focusable,
    InteractiveElement as _, IntoElement, ParentElement as _, Render, StatefulInteractiveElement as _,
    Styled, Window, div, prelude::FluentBuilder as _, px,
};
use gpui_component::button::{Button, ButtonVariants as _};
use gpui_component::input::{Input, InputEvent, InputState};
use gpui_component::{ActiveTheme as _, StyledExt as _, h_flex, v_flex};
use gpui_kit_assets::IconName;
use nodus_platform::BiometricAuth;

use crate::state::{DesktopState, RefreshCallback};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LockTab {
    Unlock,
    Recover,
}

pub struct LockScreenView {
    state: Arc<Mutex<DesktopState>>,
    on_unlocked: RefreshCallback,
    focus_handle: FocusHandle,
    mode: LockTab,
    enable_biometrics: bool,
    bio_available: bool,
    has_bio: bool,
    show_recovery_banner: Option<String>,
    copied_recovery_key: bool,
    error_msg: Option<String>,
    password_input: Entity<InputState>,
    confirm_input: Entity<InputState>,
    recovery_key_input: Entity<InputState>,
    recovery_new_pw_input: Entity<InputState>,
    _sub: Vec<gpui::Subscription>,
}

impl Focusable for LockScreenView {
    fn focus_handle(&self, _cx: &App) -> FocusHandle {
        self.focus_handle.clone()
    }
}

impl LockScreenView {
    pub fn new(
        state: Arc<Mutex<DesktopState>>,
        on_unlocked: RefreshCallback,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let focus_handle = cx.focus_handle();
        let password_input = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder("Master Password (min 8 chars)")
                .masked(true)
        });
        let confirm_input = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder("Confirm Master Password")
                .masked(true)
        });
        let recovery_key_input = cx.new(|cx| {
            InputState::new(window, cx).placeholder("NODUS-XXXX-XXXX-...")
        });
        let recovery_new_pw_input = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder("New Master Password")
                .masked(true)
        });

        let sub_pw = cx.subscribe_in(&password_input, window, |this, _, ev: &InputEvent, window, cx| {
            if matches!(ev, InputEvent::PressEnter { .. }) {
                this.submit_primary(window, cx);
            }
        });
        let sub_confirm = cx.subscribe_in(&confirm_input, window, |this, _, ev: &InputEvent, window, cx| {
            if matches!(ev, InputEvent::PressEnter { .. }) {
                this.submit_primary(window, cx);
            }
        });
        let sub_rec_pw = cx.subscribe_in(&recovery_new_pw_input, window, |this, _, ev: &InputEvent, window, cx| {
            if matches!(ev, InputEvent::PressEnter { .. }) {
                this.submit_recovery(window, cx);
            }
        });

        let bio_available = BiometricAuth::is_available();
        let has_bio = state.lock().unwrap().has_biometric_enrollment();

        Self {
            state,
            on_unlocked,
            focus_handle,
            mode: LockTab::Unlock,
            enable_biometrics: bio_available,
            bio_available,
            has_bio,
            show_recovery_banner: None,
            copied_recovery_key: false,
            error_msg: None,
            password_input,
            confirm_input,
            recovery_key_input,
            recovery_new_pw_input,
            _sub: vec![sub_pw, sub_confirm, sub_rec_pw],
        }
    }

    fn refresh_biometric_state(&mut self) {
        self.has_bio = self.state.lock().unwrap().has_biometric_enrollment();
    }

    fn submit_primary(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let initialized = self.state.lock().unwrap().is_initialized();
        let pw = self.password_input.read(cx).value().to_string();
        if pw.trim().is_empty() {
            self.error_msg = Some("Master password cannot be empty.".into());
            cx.notify();
            return;
        }
        if !initialized {
            if pw.len() < 8 {
                self.error_msg = Some("Use at least 8 characters for strong Argon2id protection.".into());
                cx.notify();
                return;
            }
            let confirm = self.confirm_input.read(cx).value().to_string();
            if pw != confirm {
                self.error_msg = Some("Passwords do not match.".into());
                cx.notify();
                return;
            }
            let res = self
                .state
                .lock()
                .unwrap()
                .create_vault(&pw, self.enable_biometrics);
            match res {
                Ok(rk) => {
                    self.error_msg = None;
                    self.refresh_biometric_state();
                    self.show_recovery_banner = Some(rk.to_formatted_string());
                    self.copied_recovery_key = false;
                    self.password_input.update(cx, |s, cx| s.set_value("", window, cx));
                    self.confirm_input.update(cx, |s, cx| s.set_value("", window, cx));
                    cx.notify();
                }
                Err(e) => {
                    self.error_msg = Some(e.to_string());
                    cx.notify();
                }
            }
        } else {
            let res = self
                .state
                .lock()
                .unwrap()
                .unlock_with_password(&pw, self.enable_biometrics);
            match res {
                Ok(()) => {
                    self.error_msg = None;
                    self.refresh_biometric_state();
                    self.password_input.update(cx, |s, cx| s.set_value("", window, cx));
                    (self.on_unlocked)(window, cx);
                }
                Err(e) => {
                    self.error_msg = Some(format!("Unlock failed: {e}"));
                    cx.notify();
                }
            }
        }
    }

    fn submit_biometric(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let res = self.state.lock().unwrap().unlock_with_biometrics();
        match res {
            Ok(()) => {
                self.error_msg = None;
                (self.on_unlocked)(window, cx);
            }
            Err(e) => {
                self.error_msg = Some(format!("Biometric unlock failed: {e}"));
                cx.notify();
            }
        }
    }

    fn submit_recovery(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let rk = self.recovery_key_input.read(cx).value().to_string();
        let new_pw = self.recovery_new_pw_input.read(cx).value().to_string();
        if new_pw.len() < 8 {
            self.error_msg = Some("New password must be at least 8 characters.".into());
            cx.notify();
            return;
        }
        let res = self.state.lock().unwrap().recover_vault(&rk, &new_pw);
        match res {
            Ok(()) => {
                self.error_msg = None;
                self.refresh_biometric_state();
                self.mode = LockTab::Unlock;
                self.recovery_key_input.update(cx, |s, cx| s.set_value("", window, cx));
                self.recovery_new_pw_input.update(cx, |s, cx| s.set_value("", window, cx));
                (self.on_unlocked)(window, cx);
            }
            Err(e) => {
                self.error_msg = Some(format!("Recovery failed: {e}"));
                cx.notify();
            }
        }
    }
}

impl Render for LockScreenView {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let (initialized, first_run_rk) = {
            let st = self.state.lock().unwrap();
            (st.is_initialized(), st.first_run_recovery_key.clone())
        };
        let has_bio = self.has_bio;
        let bio_available = self.bio_available;

        if let Some(rk) = self.show_recovery_banner.clone().or(first_run_rk) {
            let rk_copy = rk.clone();
            return div()
                .size_full()
                .flex()
                .items_center()
                .justify_center()
                .bg(cx.theme().background)
                .child(
                    v_flex()
                        .w(px(500.))
                        .p_6()
                        .gap_4()
                        .rounded_xl()
                        .border_1()
                        .border_color(cx.theme().border)
                        .bg(cx.theme().sidebar)
                        .shadow_lg()
                        .child(
                            h_flex()
                                .gap_2()
                                .items_center()
                                .child(IconName::ShieldCheck)
                                .child(
                                    div()
                                        .text_lg()
                                        .font_bold()
                                        .text_color(cx.theme().foreground)
                                        .child("Save Your Recovery Key"),
                                ),
                        )
                        .child(
                            div()
                                .text_sm()
                                .text_color(cx.theme().muted_foreground)
                                .child("This recovery key is the ONLY offline way to recover your zero-knowledge encrypted Nodus vault if you forget your Master Password."),
                        )
                        .child(
                            div()
                                .p_3()
                                .rounded_md()
                                .border_1()
                                .border_color(cx.theme().border)
                                .bg(cx.theme().background)
                                .text_xs()
                                .font_family("Menlo")
                                .text_color(cx.theme().foreground)
                                .child(rk),
                        )
                        .child(
                            h_flex()
                                .gap_2()
                                .justify_end()
                                .child(
                                    Button::new("copy-rk")
                                        .secondary()
                                        .icon(if self.copied_recovery_key {
                                            IconName::Check
                                        } else {
                                            IconName::Copy
                                        })
                                        .label(if self.copied_recovery_key {
                                            "Copied!"
                                        } else {
                                            "Copy Recovery Key"
                                        })
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            cx.write_to_clipboard(ClipboardItem::new_string(
                                                rk_copy.clone(),
                                            ));
                                            this.copied_recovery_key = true;
                                            cx.notify();
                                        })),
                                )
                                .child(
                                    Button::new("continue-rk")
                                        .primary()
                                        .label("Enter Nodus Vault")
                                        .on_click(cx.listener(|this, _, window, cx| {
                                            this.show_recovery_banner = None;
                                            this.copied_recovery_key = false;
                                            {
                                                let mut st = this.state.lock().unwrap();
                                                st.first_run_recovery_key = None;
                                                st.bump_ui_epoch();
                                            }
                                            (this.on_unlocked)(window, cx);
                                        })),
                                ),
                        ),
                )
                .into_any_element();
        }

        div()
            .track_focus(&self.focus_handle)
            .size_full()
            .flex()
            .items_center()
            .justify_center()
            .bg(cx.theme().background)
            .child(
                v_flex()
                    .w(px(440.))
                    .p_6()
                    .gap_4()
                    .rounded_xl()
                    .border_1()
                    .border_color(cx.theme().border)
                    .bg(cx.theme().sidebar)
                    .shadow_lg()
                    .child(
                        h_flex()
                            .gap_3()
                            .items_center()
                            .child(
                                div()
                                    .p_2()
                                    .rounded_md()
                                    .bg(cx.theme().primary.opacity(0.15))
                                    .text_color(cx.theme().primary)
                                    .child(IconName::LockKeyhole),
                            )
                            .child(
                                v_flex()
                                    .child(
                                        div()
                                            .text_xl()
                                            .font_bold()
                                            .text_color(cx.theme().foreground)
                                            .child(if initialized {
                                                "Unlock Nodus"
                                            } else {
                                                "Create Nodus Vault"
                                            }),
                                    )
                                    .child(
                                        div()
                                            .text_xs()
                                            .text_color(cx.theme().muted_foreground)
                                            .child("Zero-knowledge E2EE SSH, SFTP, Mosh & Terminal Vault"),
                                    ),
                            ),
                    )
                    .when(initialized, |el| {
                        el.child(
                            h_flex()
                                .gap_2()
                                .child(
                                    Button::new("mode-unlock")
                                        .compact()
                                        .label("Password")
                                        .when(self.mode == LockTab::Unlock, |b| b.primary())
                                        .when(self.mode != LockTab::Unlock, |b| b.ghost())
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            this.mode = LockTab::Unlock;
                                            this.error_msg = None;
                                            cx.notify();
                                        })),
                                )
                                .child(
                                    Button::new("mode-recover")
                                        .compact()
                                        .label("Recovery Key")
                                        .when(self.mode == LockTab::Recover, |b| b.primary())
                                        .when(self.mode != LockTab::Recover, |b| b.ghost())
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            this.mode = LockTab::Recover;
                                            this.error_msg = None;
                                            cx.notify();
                                        })),
                                ),
                        )
                    })
                    .when(self.mode == LockTab::Unlock, |el| {
                        el.child(
                            v_flex()
                                .gap_3()
                                .child(
                                    v_flex()
                                        .gap_1()
                                        .child(
                                            div()
                                                .text_xs()
                                                .font_medium()
                                                .text_color(cx.theme().muted_foreground)
                                                .child("Master Password"),
                                        )
                                        .child(Input::new(&self.password_input)),
                                )
                                .when(!initialized, |el2| {
                                    el2.child(
                                        v_flex()
                                            .gap_1()
                                            .child(
                                                div()
                                                    .text_xs()
                                                    .font_medium()
                                                    .text_color(cx.theme().muted_foreground)
                                                    .child("Confirm Password"),
                                            )
                                            .child(Input::new(&self.confirm_input)),
                                    )
                                })
                                .when(bio_available, |el2| {
                                    let checked = self.enable_biometrics;
                                    el2.child(
                                        h_flex()
                                            .id("bio-toggle")
                                            .px_2()
                                            .py_1p5()
                                            .gap_2()
                                            .items_center()
                                            .rounded_md()
                                            .cursor_pointer()
                                            .hover(|s| s.bg(cx.theme().list_hover))
                                            .on_click(cx.listener(|this, _, _, cx| {
                                                this.enable_biometrics = !this.enable_biometrics;
                                                cx.notify();
                                            }))
                                            .child(
                                                div()
                                                    .text_color(if checked {
                                                        cx.theme().primary
                                                    } else {
                                                        cx.theme().muted_foreground
                                                    })
                                                    .child(if checked {
                                                        IconName::Check
                                                    } else {
                                                        IconName::Circle
                                                    }),
                                            )
                                            .child(
                                                div()
                                                    .text_xs()
                                                    .text_color(cx.theme().foreground)
                                                    .child("Enable Touch ID / Biometric unlock"),
                                            ),
                                    )
                                })
                                .child(
                                    h_flex()
                                        .gap_2()
                                        .child(
                                            Button::new("unlock-submit")
                                                .primary()
                                                .w_full()
                                                .label(if initialized {
                                                    "Unlock Vault"
                                                } else {
                                                    "Initialize Encrypted Vault"
                                                })
                                                .on_click(cx.listener(|this, _, window, cx| {
                                                    this.submit_primary(window, cx);
                                                })),
                                        )
                                        .when(initialized && has_bio, |el2| {
                                            el2.child(
                                                Button::new("unlock-bio")
                                                    .secondary()
                                                    .icon(IconName::ShieldCheck)
                                                    .label("Biometric")
                                                    .on_click(cx.listener(|this, _, window, cx| {
                                                        this.submit_biometric(window, cx);
                                                    })),
                                            )
                                        }),
                                ),
                        )
                    })
                    .when(self.mode == LockTab::Recover, |el| {
                        el.child(
                            v_flex()
                                .gap_3()
                                .child(
                                    v_flex()
                                        .gap_1()
                                        .child(
                                            div()
                                                .text_xs()
                                                .font_medium()
                                                .text_color(cx.theme().muted_foreground)
                                                .child("Recovery Key"),
                                        )
                                        .child(Input::new(&self.recovery_key_input)),
                                )
                                .child(
                                    v_flex()
                                        .gap_1()
                                        .child(
                                            div()
                                                .text_xs()
                                                .font_medium()
                                                .text_color(cx.theme().muted_foreground)
                                                .child("New Password"),
                                        )
                                        .child(Input::new(&self.recovery_new_pw_input)),
                                )
                                .child(
                                    Button::new("recover-submit")
                                        .primary()
                                        .w_full()
                                        .label("Recover & Reset Password")
                                        .on_click(cx.listener(|this, _, window, cx| {
                                            this.submit_recovery(window, cx);
                                        })),
                                ),
                        )
                    })
                    .when_some(self.error_msg.clone(), |el, err| {
                        el.child(
                            div()
                                .p_2()
                                .rounded_md()
                                .bg(cx.theme().danger.opacity(0.15))
                                .text_xs()
                                .text_color(cx.theme().danger)
                                .child(err),
                        )
                    }),
            )
            .into_any_element()
    }
}
