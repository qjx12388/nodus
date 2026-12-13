use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use gpui::{
    App, AppContext as _, Context, Entity, InteractiveElement as _, IntoElement, ParentElement as _,
    Render, StatefulInteractiveElement as _, Styled, Window, div, prelude::FluentBuilder as _, px,
};
use gpui_component::button::{Button, ButtonVariants as _};
use gpui_component::input::{Input, InputEvent, InputState};
use gpui_component::{ActiveTheme as _, StyledExt as _, h_flex, v_flex};
use gpui_kit_assets::IconName;
use nodus_sftp::{ConflictPolicy, TransferProgress, TransferStatus};
use uuid::Uuid;

use crate::state::{
    DesktopState, RefreshCallback, SftpEntryRow, SftpPaneTarget, SftpTabState, format_bytes,
    list_local_dir, remote_entries_to_rows,
};

#[derive(Clone, Copy, PartialEq, Eq)]
enum PaneSide {
    Left,
    Right,
}

pub struct SftpView {
    desktop_state: Arc<Mutex<DesktopState>>,
    sftp_state: Arc<Mutex<SftpTabState>>,
    on_refresh: RefreshCallback,
    left_path_input: Entity<InputState>,
    right_path_input: Entity<InputState>,
    mkdir_input: Entity<InputState>,
    chmod_input: Entity<InputState>,
    selected_left: Option<String>,
    selected_right: Option<String>,
    show_bookmarks: bool,
    _subs: Vec<gpui::Subscription>,
}

impl SftpView {
    pub fn new(
        desktop_state: Arc<Mutex<DesktopState>>,
        sftp_state: Arc<Mutex<SftpTabState>>,
        on_refresh: RefreshCallback,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let (lp, rp) = {
            let st = sftp_state.lock().unwrap();
            (target_path_string(&st.left_target), target_path_string(&st.right_target))
        };
        let left_path_input = cx.new(|cx| {
            let mut inp = InputState::new(window, cx).placeholder("Local or Remote Path");
            inp.set_value(&lp, window, cx);
            inp
        });
        let right_path_input = cx.new(|cx| {
            let mut inp = InputState::new(window, cx).placeholder("Remote Path");
            inp.set_value(&rp, window, cx);
            inp
        });
        let mkdir_input = cx.new(|cx| InputState::new(window, cx).placeholder("new-dir-name"));
        let chmod_input = cx.new(|cx| {
            let mut inp = InputState::new(window, cx).placeholder("0755");
            inp.set_value("0644", window, cx);
            inp
        });

        let sub_l = cx.subscribe_in(&left_path_input, window, |this, _, ev: &InputEvent, window, cx| {
            if matches!(ev, InputEvent::PressEnter { .. }) {
                let path = this.left_path_input.read(cx).value().to_string();
                this.navigate(PaneSide::Left, path, window, cx);
            }
        });
        let sub_r = cx.subscribe_in(&right_path_input, window, |this, _, ev: &InputEvent, window, cx| {
            if matches!(ev, InputEvent::PressEnter { .. }) {
                let path = this.right_path_input.read(cx).value().to_string();
                this.navigate(PaneSide::Right, path, window, cx);
            }
        });

        Self {
            desktop_state,
            sftp_state,
            on_refresh,
            left_path_input,
            right_path_input,
            mkdir_input,
            chmod_input,
            selected_left: None,
            selected_right: None,
            show_bookmarks: false,
            _subs: vec![sub_l, sub_r],
        }
    }

    fn navigate(&mut self, side: PaneSide, path: String, window: &mut Window, cx: &mut Context<Self>) {
        let rt = Arc::clone(&self.desktop_state.lock().unwrap().runtime);
        let mut st = self.sftp_state.lock().unwrap();
        let target = match side {
            PaneSide::Left => &mut st.left_target,
            PaneSide::Right => &mut st.right_target,
        };
        let entries_res = match target {
            SftpPaneTarget::Local(p) => {
                let new_p = PathBuf::from(&path);
                match list_local_dir(&new_p) {
                    Ok(rows) => {
                        *p = new_p;
                        Ok(rows)
                    }
                    Err(e) => Err(e),
                }
            }
            SftpPaneTarget::Remote { path: cur, client, .. } => {
                let c = Arc::clone(client);
                let p_req = path.clone();
                match rt.block_on(async move { c.read_dir(&p_req).await }) {
                    Ok(raw) => {
                        *cur = path.clone();
                        Ok(remote_entries_to_rows(&raw, &path))
                    }
                    Err(e) => Err(anyhow::Error::from(e)),
                }
            }
        };
        match entries_res {
            Ok(rows) => {
                match side {
                    PaneSide::Left => {
                        st.left_entries = rows;
                        self.left_path_input.update(cx, |i, cx| i.set_value(&path, window, cx));
                    }
                    PaneSide::Right => {
                        st.right_entries = rows;
                        self.right_path_input.update(cx, |i, cx| i.set_value(&path, window, cx));
                    }
                }
                st.status_message = None;
            }
            Err(e) => {
                st.status_message = Some(format!("Navigate error: {e}"));
            }
        }
        cx.notify();
    }

    fn refresh_both(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let (lp, rp) = {
            let st = self.sftp_state.lock().unwrap();
            (target_path_string(&st.left_target), target_path_string(&st.right_target))
        };
        self.navigate(PaneSide::Left, lp, window, cx);
        self.navigate(PaneSide::Right, rp, window, cx);
    }

    fn transfer_selected(&mut self, from: PaneSide, window: &mut Window, cx: &mut Context<Self>) {
        let selected_opt = match from {
            PaneSide::Left => self.selected_left.clone(),
            PaneSide::Right => self.selected_right.clone(),
        };
        let Some(src_path) = selected_opt else {
            return;
        };
        let file_name = src_path
            .rsplit('/')
            .next()
            .unwrap_or(&src_path)
            .to_string();

        let (src_target, dst_target, policy) = {
            let st = self.sftp_state.lock().unwrap();
            match from {
                PaneSide::Left => (st.left_target.clone(), st.right_target.clone(), st.conflict_policy),
                PaneSide::Right => (st.right_target.clone(), st.left_target.clone(), st.conflict_policy),
            }
        };

        let (rt, queue) = {
            let ds = self.desktop_state.lock().unwrap();
            (Arc::clone(&ds.runtime), Arc::clone(&ds.transfer_queue))
        };

        let dst_path = join_target_path(&dst_target, &file_name);
        let res = rt.block_on(async move {
            match (src_target, dst_target) {
                (SftpPaneTarget::Local(_), SftpPaneTarget::Remote { client, .. }) => queue
                    .upload_file(&client, PathBuf::from(src_path).as_path(), &dst_path, false, policy, None)
                    .await
                    .map(|_| ()),
                (SftpPaneTarget::Remote { client, .. }, SftpPaneTarget::Local(_)) => queue
                    .download_file(&client, &src_path, PathBuf::from(dst_path).as_path(), false, policy, None)
                    .await
                    .map(|_| ()),
                (
                    SftpPaneTarget::Remote { client: c1, .. },
                    SftpPaneTarget::Remote { client: c2, .. },
                ) => queue
                    .transfer_remote_to_remote(&c1, &src_path, &c2, &dst_path, None)
                    .await
                    .map(|_| ()),
                _ => Ok(()),
            }
        });

        {
            let mut st = self.sftp_state.lock().unwrap();
            st.status_message = Some(match res {
                Ok(()) => format!("Transferred {file_name}"),
                Err(e) => format!("Transfer failed: {e}"),
            });
        }
        self.refresh_both(window, cx);
    }

    fn mkdir_side(&mut self, side: PaneSide, window: &mut Window, cx: &mut Context<Self>) {
        let name = self.mkdir_input.read(cx).value().trim().to_string();
        if name.is_empty() {
            return;
        }
        let rt = Arc::clone(&self.desktop_state.lock().unwrap().runtime);
        let target = {
            let st = self.sftp_state.lock().unwrap();
            match side {
                PaneSide::Left => st.left_target.clone(),
                PaneSide::Right => st.right_target.clone(),
            }
        };
        let new_path = join_target_path(&target, &name);
        let res = match target {
            SftpPaneTarget::Local(_) => std::fs::create_dir_all(&new_path).map_err(anyhow::Error::from),
            SftpPaneTarget::Remote { client, .. } => {
                rt.block_on(async move { client.mkdir_all(&new_path).await.map_err(anyhow::Error::from) })
            }
        };
        if let Err(e) = res {
            self.sftp_state.lock().unwrap().status_message = Some(e.to_string());
        } else {
            self.mkdir_input.update(cx, |i, cx| i.set_value("", window, cx));
            self.refresh_both(window, cx);
        }
        cx.notify();
    }

    fn delete_selected(&mut self, side: PaneSide, window: &mut Window, cx: &mut Context<Self>) {
        let path_opt = match side {
            PaneSide::Left => self.selected_left.take(),
            PaneSide::Right => self.selected_right.take(),
        };
        let Some(p) = path_opt else {
            return;
        };
        let rt = Arc::clone(&self.desktop_state.lock().unwrap().runtime);
        let target = {
            let st = self.sftp_state.lock().unwrap();
            match side {
                PaneSide::Left => st.left_target.clone(),
                PaneSide::Right => st.right_target.clone(),
            }
        };
        let res = match target {
            SftpPaneTarget::Local(_) => {
                let pb = PathBuf::from(&p);
                if pb.is_dir() {
                    std::fs::remove_dir_all(pb).map_err(anyhow::Error::from)
                } else {
                    std::fs::remove_file(pb).map_err(anyhow::Error::from)
                }
            }
            SftpPaneTarget::Remote { client, .. } => {
                rt.block_on(async move { client.remove_recursive(&p).await.map_err(anyhow::Error::from) })
            }
        };
        if let Err(e) = res {
            self.sftp_state.lock().unwrap().status_message = Some(e.to_string());
        }
        self.refresh_both(window, cx);
    }

    fn chmod_selected(&mut self, side: PaneSide, window: &mut Window, cx: &mut Context<Self>) {
        let mode_str = self.chmod_input.read(cx).value().trim().to_string();
        let Ok(mode) = u32::from_str_radix(mode_str.trim_start_matches("0o"), 8) else {
            self.sftp_state.lock().unwrap().status_message = Some("Invalid octal mode (e.g. 0755)".into());
            cx.notify();
            return;
        };
        let path_opt = match side {
            PaneSide::Left => self.selected_left.clone(),
            PaneSide::Right => self.selected_right.clone(),
        };
        let Some(p) = path_opt else {
            return;
        };
        let rt = Arc::clone(&self.desktop_state.lock().unwrap().runtime);
        let target = {
            let st = self.sftp_state.lock().unwrap();
            match side {
                PaneSide::Left => st.left_target.clone(),
                PaneSide::Right => st.right_target.clone(),
            }
        };
        if let SftpPaneTarget::Remote { client, .. } = target {
            let res = rt.block_on(async move { client.chmod(&p, mode).await });
            if let Err(e) = res {
                self.sftp_state.lock().unwrap().status_message = Some(e.to_string());
            } else {
                self.sftp_state.lock().unwrap().status_message = Some(format!("chmod {mode:o} applied"));
                self.refresh_both(window, cx);
            }
        }
        cx.notify();
    }

    fn switch_left_to_host(&mut self, host_id: Option<Uuid>, window: &mut Window, cx: &mut Context<Self>) {
        match host_id {
            None => {
                let home = dirs::home_dir().unwrap_or_else(|| PathBuf::from("/"));
                self.sftp_state.lock().unwrap().left_target = SftpPaneTarget::Local(home.clone());
                self.navigate(PaneSide::Left, home.to_string_lossy().to_string(), window, cx);
            }
            Some(hid) => {
                let new_tab = self.desktop_state.lock().unwrap().open_sftp_for_host(hid);
                // Extract the SftpClient from the temporary connection tab or connect directly
                if let Ok(temp_tab_id) = new_tab {
                    let mut ds = self.desktop_state.lock().unwrap();
                    let sftp_target = ds.tabs.iter().find(|t| t.id == temp_tab_id).and_then(|t| {
                        if let crate::state::TabKind::Sftp { sftp_id } = t.kind {
                            ds.sftp_tabs
                                .get(&sftp_id)
                                .map(|s| s.lock().unwrap().right_target.clone())
                        } else {
                            None
                        }
                    });
                    ds.close_tab(temp_tab_id);
                    if let Some(target) = sftp_target {
                        let p = target_path_string(&target);
                        self.sftp_state.lock().unwrap().left_target = target;
                        drop(ds);
                        self.navigate(PaneSide::Left, p, window, cx);
                    }
                }
            }
        }
        cx.notify();
    }
}

impl Render for SftpView {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let _ = window;
        let (title, left_target, right_target, left_rows, right_rows, bookmarks, policy, status_msg) = {
            let st = self.sftp_state.lock().unwrap();
            (
                st.title.clone(),
                st.left_target.clone(),
                st.right_target.clone(),
                clone_rows(&st.left_entries),
                clone_rows(&st.right_entries),
                st.bookmarks.clone(),
                st.conflict_policy,
                st.status_message.clone(),
            )
        };

        let (transfers, ssh_hosts) = {
            let ds = self.desktop_state.lock().unwrap();
            let tq = Arc::clone(&ds.transfer_queue);
            let transfers = ds.runtime.block_on(async move { tq.list_transfers().await });
            let hosts = ds
                .active_vault_id
                .and_then(|vid| ds.store.lock().unwrap().as_ref().and_then(|s| s.list_hosts(vid).ok()))
                .unwrap_or_default()
                .into_iter()
                .filter(|h| h.protocol == nodus_core::ProtocolKind::Ssh)
                .collect::<Vec<_>>();
            (transfers, hosts)
        };

        let left_title = target_label(&left_target);
        let right_title = target_label(&right_target);

        v_flex()
            .size_full()
            .bg(cx.theme().background)
            .child(
                h_flex()
                    .px_3()
                    .py_2()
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
                            .child(IconName::Folder)
                            .child(div().text_sm().font_semibold().child(title))
                            .child(
                                Button::new("sftp-bookmarks-btn")
                                    .compact()
                                    .ghost()
                                    .icon(IconName::Bookmark)
                                    .label("Bookmarks")
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.show_bookmarks = !this.show_bookmarks;
                                        cx.notify();
                                    })),
                            )
                            .child(
                                Button::new("sftp-conflict-btn")
                                    .compact()
                                    .secondary()
                                    .label(format!("Conflict: {:?}", policy))
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        let mut st = this.sftp_state.lock().unwrap();
                                        st.conflict_policy = match st.conflict_policy {
                                            ConflictPolicy::Overwrite => ConflictPolicy::Skip,
                                            ConflictPolicy::Skip => ConflictPolicy::Rename,
                                            ConflictPolicy::Rename => ConflictPolicy::Overwrite,
                                        };
                                        cx.notify();
                                    })),
                            ),
                    )
                    .child(
                        h_flex()
                            .gap_2()
                            .items_center()
                            .when_some(status_msg, |el, msg| {
                                el.child(div().text_xs().text_color(cx.theme().info).child(msg))
                            })
                            .child(div().w(px(140.)).child(Input::new(&self.mkdir_input)))
                            .child(
                                Button::new("sftp-mkdir-right")
                                    .compact()
                                    .secondary()
                                    .label("+ Dir")
                                    .on_click(cx.listener(|this, _, window, cx| {
                                        this.mkdir_side(PaneSide::Right, window, cx);
                                    })),
                            )
                            .child(div().w(px(72.)).child(Input::new(&self.chmod_input)))
                            .child(
                                Button::new("sftp-chmod-btn")
                                    .compact()
                                    .secondary()
                                    .label("chmod")
                                    .on_click(cx.listener(|this, _, window, cx| {
                                        this.chmod_selected(PaneSide::Right, window, cx);
                                    })),
                            )
                            .child(
                                Button::new("sftp-refresh")
                                    .compact()
                                    .ghost()
                                    .icon(IconName::RefreshCw)
                                    .on_click(cx.listener(|this, _, window, cx| {
                                        this.refresh_both(window, cx);
                                    })),
                            ),
                    ),
            )
            .when(self.show_bookmarks, |el| {
                el.child(
                    h_flex()
                        .px_3()
                        .py_1()
                        .gap_2()
                        .bg(cx.theme().popover)
                        .border_b_1()
                        .border_color(cx.theme().border)
                        .child(div().text_xs().font_semibold().child("Remote Bookmarks:"))
                        .children(bookmarks.into_iter().enumerate().map(|(i, bm)| {
                            let b = bm.clone();
                            Button::new(("bm-jump", i))
                                .compact()
                                .ghost()
                                .label(bm)
                                .on_click(cx.listener(move |this, _, window, cx| {
                                    this.navigate(PaneSide::Right, b.clone(), window, cx);
                                }))
                        })),
                )
            })
            .child(
                h_flex()
                    .flex_1()
                    .size_full()
                    .p_2()
                    .gap_2()
                    // Left Pane
                    .child(
                        v_flex()
                            .flex_1()
                            .h_full()
                            .rounded_md()
                            .border_1()
                            .border_color(cx.theme().border)
                            .child(
                                h_flex()
                                    .p_2()
                                    .gap_2()
                                    .items_center()
                                    .bg(cx.theme().sidebar)
                                    .border_b_1()
                                    .border_color(cx.theme().border)
                                    .child(div().text_xs().font_bold().child(left_title))
                                    .child(
                                        Button::new("left-local-btn")
                                            .compact()
                                            .ghost()
                                            .label("Local")
                                            .on_click(cx.listener(|this, _, window, cx| {
                                                this.switch_left_to_host(None, window, cx);
                                            })),
                                    )
                                    .children(ssh_hosts.iter().take(2).map(|h| {
                                        let hid = h.id;
                                        Button::new(("left-remote-switch", hid.as_u128() as u64))
                                            .compact()
                                            .ghost()
                                            .label(format!("R2R: {}", h.label))
                                            .on_click(cx.listener(move |this, _, window, cx| {
                                                this.switch_left_to_host(Some(hid), window, cx);
                                            }))
                                    }))
                                    .child(div().flex_1().child(Input::new(&self.left_path_input)))
                                    .child(
                                        Button::new("left-up")
                                            .compact()
                                            .ghost()
                                            .label("Up")
                                            .on_click(cx.listener(|this, _, window, cx| {
                                                let cur = target_path_string(&this.sftp_state.lock().unwrap().left_target);
                                                this.navigate(PaneSide::Left, parent_path(&cur), window, cx);
                                            })),
                                    ),
                            )
                            .child(
                                v_flex()
                                    .id("left-sftp-list")
                                    .flex_1()
                                    .overflow_y_scroll()
                                    .children(left_rows.into_iter().enumerate().map(|(i, row)| {
                                        let is_sel = self.selected_left.as_deref() == Some(&row.full_path);
                                        let fp = row.full_path.clone();
                                        let is_dir = row.is_dir;
                                        let is_remote = matches!(left_target, SftpPaneTarget::Remote { .. });
                                        h_flex()
                                            .id(("left-row", i))
                                            .px_2()
                                            .py_1()
                                            .justify_between()
                                            .cursor_pointer()
                                            .when(is_sel, |el| el.bg(cx.theme().list_active))
                                            .when(!is_sel, |el| el.hover(|s| s.bg(cx.theme().list_hover)))
                                            .on_click(cx.listener(move |this, ev: &gpui::ClickEvent, window, cx| {
                                                this.selected_left = Some(fp.clone());
                                                if ev.click_count() == 2 {
                                                    if is_dir {
                                                        this.navigate(PaneSide::Left, fp.clone(), window, cx);
                                                    } else if is_remote
                                                        && let SftpPaneTarget::Remote { client, host_label, .. } =
                                                            &this.sftp_state.lock().unwrap().left_target.clone()
                                                    {
                                                        let _ = this.desktop_state.lock().unwrap().open_remote_editor(
                                                            Arc::clone(client),
                                                            &fp,
                                                            host_label,
                                                        );
                                                        (this.on_refresh)(window, cx);
                                                    }
                                                }
                                                cx.notify();
                                            }))
                                            .child(
                                                h_flex()
                                                    .gap_1p5()
                                                    .child(if row.is_dir { IconName::Folder } else { IconName::File })
                                                    .child(div().text_xs().child(row.name)),
                                            )
                                            .child(
                                                div()
                                                    .text_xs()
                                                    .text_color(cx.theme().muted_foreground)
                                                    .child(format!("{:03o} · {}", row.permissions, format_bytes(row.size))),
                                            )
                                    })),
                            ),
                    )
                    // Center Action Rail
                    .child(
                        v_flex()
                            .justify_center()
                            .gap_2()
                            .child(
                                Button::new("transfer-l-to-r")
                                    .primary()
                                    .compact()
                                    .icon(IconName::ArrowRight)
                                    .tooltip("Send Left -> Right")
                                    .on_click(cx.listener(|this, _, window, cx| {
                                        this.transfer_selected(PaneSide::Left, window, cx);
                                    })),
                            )
                            .child(
                                Button::new("transfer-r-to-l")
                                    .primary()
                                    .compact()
                                    .icon(IconName::ArrowLeft)
                                    .tooltip("Send Right -> Left")
                                    .on_click(cx.listener(|this, _, window, cx| {
                                        this.transfer_selected(PaneSide::Right, window, cx);
                                    })),
                            )
                            .child(
                                Button::new("edit-remote-selected")
                                    .secondary()
                                    .compact()
                                    .icon(IconName::FilePenLine)
                                    .tooltip("Edit Selected Remote File")
                                    .on_click(cx.listener(|this, _, window, cx| {
                                        if let Some(fp) = this.selected_right.clone()
                                            && let SftpPaneTarget::Remote { client, host_label, .. } =
                                                this.sftp_state.lock().unwrap().right_target.clone()
                                        {
                                            let mut ds = this.desktop_state.lock().unwrap();
                                            if let Err(e) = ds.open_remote_editor(client, &fp, &host_label) {
                                                ds.last_error = Some(e.to_string());
                                            }
                                            drop(ds);
                                            (this.on_refresh)(window, cx);
                                        }
                                    })),
                            )
                            .child(
                                Button::new("delete-remote-selected")
                                    .danger()
                                    .compact()
                                    .icon(IconName::Trash)
                                    .tooltip("Delete Selected")
                                    .on_click(cx.listener(|this, _, window, cx| {
                                        this.delete_selected(PaneSide::Right, window, cx);
                                    })),
                            ),
                    )
                    // Right Pane
                    .child(
                        v_flex()
                            .flex_1()
                            .h_full()
                            .rounded_md()
                            .border_1()
                            .border_color(cx.theme().border)
                            .child(
                                h_flex()
                                    .p_2()
                                    .gap_2()
                                    .items_center()
                                    .bg(cx.theme().sidebar)
                                    .border_b_1()
                                    .border_color(cx.theme().border)
                                    .child(div().text_xs().font_bold().child(right_title))
                                    .child(div().flex_1().child(Input::new(&self.right_path_input)))
                                    .child(
                                        Button::new("right-up")
                                            .compact()
                                            .ghost()
                                            .label("Up")
                                            .on_click(cx.listener(|this, _, window, cx| {
                                                let cur = target_path_string(&this.sftp_state.lock().unwrap().right_target);
                                                this.navigate(PaneSide::Right, parent_path(&cur), window, cx);
                                            })),
                                    ),
                            )
                            .child(
                                v_flex()
                                    .id("right-sftp-list")
                                    .flex_1()
                                    .overflow_y_scroll()
                                    .children(right_rows.into_iter().enumerate().map(|(i, row)| {
                                        let is_sel = self.selected_right.as_deref() == Some(&row.full_path);
                                        let fp = row.full_path.clone();
                                        let is_dir = row.is_dir;
                                        h_flex()
                                            .id(("right-row", i))
                                            .px_2()
                                            .py_1()
                                            .justify_between()
                                            .cursor_pointer()
                                            .when(is_sel, |el| el.bg(cx.theme().list_active))
                                            .when(!is_sel, |el| el.hover(|s| s.bg(cx.theme().list_hover)))
                                            .on_click(cx.listener(move |this, ev: &gpui::ClickEvent, window, cx| {
                                                this.selected_right = Some(fp.clone());
                                                if ev.click_count() == 2 {
                                                    if is_dir {
                                                        this.navigate(PaneSide::Right, fp.clone(), window, cx);
                                                    } else if let SftpPaneTarget::Remote { client, host_label, .. } =
                                                        this.sftp_state.lock().unwrap().right_target.clone()
                                                    {
                                                        let _ = this.desktop_state.lock().unwrap().open_remote_editor(
                                                            client,
                                                            &fp,
                                                            &host_label,
                                                        );
                                                        (this.on_refresh)(window, cx);
                                                    }
                                                }
                                                cx.notify();
                                            }))
                                            .child(
                                                h_flex()
                                                    .gap_1p5()
                                                    .child(if row.is_dir { IconName::Folder } else { IconName::File })
                                                    .child(div().text_xs().child(row.name)),
                                            )
                                            .child(
                                                div()
                                                    .text_xs()
                                                    .text_color(cx.theme().muted_foreground)
                                                    .child(format!("{:03o} · {}", row.permissions, format_bytes(row.size))),
                                            )
                                    })),
                            ),
                    ),
            )
            // Transfer Manager Drawer
            .when(!transfers.is_empty(), |el| {
                el.child(
                    v_flex()
                        .max_h(px(150.))
                        .p_2()
                        .gap_1()
                        .bg(cx.theme().sidebar)
                        .border_t_1()
                        .border_color(cx.theme().border)
                        .child(div().text_xs().font_bold().child("Transfer Manager"))
                        .child(
                            v_flex()
                                .id("transfer-list")
                                .overflow_y_scroll()
                                .gap_1()
                                .children(transfers.into_iter().map(|t| render_transfer_row(&self.desktop_state, t, cx))),
                        ),
                )
            })
    }
}

fn render_transfer_row(
    ds: &Arc<Mutex<DesktopState>>,
    t: TransferProgress,
    cx: &App,
) -> impl IntoElement {
    let pct = (t.bytes_done * 100)
        .checked_div(t.bytes_total)
        .unwrap_or(100)
        .min(100);
    let id = t.id;
    let ds1 = Arc::clone(ds);
    let ds2 = Arc::clone(ds);
    let ds3 = Arc::clone(ds);

    h_flex()
        .px_2()
        .py_1()
        .justify_between()
        .items_center()
        .rounded_sm()
        .bg(cx.theme().background)
        .child(
            div().text_xs().child(format!(
                "{:?} {} -> {} · {}% ({}/s) [{:?}]",
                t.direction,
                t.source,
                t.destination,
                pct,
                format_bytes(t.bytes_per_sec),
                t.status
            )),
        )
        .child(
            h_flex()
                .gap_1()
                .when(matches!(t.status, TransferStatus::Running | TransferStatus::Queued), |el| {
                    el.child(
                        Button::new(("tx-pause", id.as_u128() as u64))
                            .compact()
                            .ghost()
                            .icon(IconName::Pause)
                            .on_click(move |_, _, _| {
                                let d = ds1.lock().unwrap();
                                let q = Arc::clone(&d.transfer_queue);
                                d.runtime.block_on(q.pause(id));
                            }),
                    )
                })
                .when(t.status == TransferStatus::Paused, |el| {
                    el.child(
                        Button::new(("tx-resume", id.as_u128() as u64))
                            .compact()
                            .ghost()
                            .icon(IconName::Play)
                            .on_click(move |_, _, _| {
                                let d = ds2.lock().unwrap();
                                let q = Arc::clone(&d.transfer_queue);
                                d.runtime.block_on(q.resume(id));
                            }),
                    )
                })
                .when(
                    matches!(
                        t.status,
                        TransferStatus::Running | TransferStatus::Paused | TransferStatus::Queued
                    ),
                    |el| {
                        el.child(
                            Button::new(("tx-cancel", id.as_u128() as u64))
                                .compact()
                                .ghost()
                                .icon(IconName::X)
                                .on_click(move |_, _, _| {
                                    let d = ds3.lock().unwrap();
                                    let q = Arc::clone(&d.transfer_queue);
                                    d.runtime.block_on(q.cancel(id));
                                }),
                        )
                    },
                ),
        )
}

fn target_path_string(t: &SftpPaneTarget) -> String {
    match t {
        SftpPaneTarget::Local(p) => p.to_string_lossy().to_string(),
        SftpPaneTarget::Remote { path, .. } => path.clone(),
    }
}

fn target_label(t: &SftpPaneTarget) -> String {
    match t {
        SftpPaneTarget::Local(_) => "Local".into(),
        SftpPaneTarget::Remote { host_label, .. } => format!("Remote: {host_label}"),
    }
}

fn join_target_path(t: &SftpPaneTarget, name: &str) -> String {
    match t {
        SftpPaneTarget::Local(p) => p.join(name).to_string_lossy().to_string(),
        SftpPaneTarget::Remote { path, .. } => {
            let clean = path.trim_end_matches('/');
            if clean.is_empty() || clean == "." {
                name.to_string()
            } else {
                format!("{clean}/{name}")
            }
        }
    }
}

fn parent_path(path: &str) -> String {
    if path == "/" || path == "." {
        return path.to_string();
    }
    PathBuf::from(path)
        .parent()
        .map(|p| p.to_string_lossy().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| ".".to_string())
}

fn clone_rows(rows: &[SftpEntryRow]) -> Vec<SftpEntryRow> {
    rows.iter()
        .map(|r| SftpEntryRow {
            name: r.name.clone(),
            full_path: r.full_path.clone(),
            is_dir: r.is_dir,
            size: r.size,
            permissions: r.permissions,
            modified_epoch: r.modified_epoch,
        })
        .collect()
}
