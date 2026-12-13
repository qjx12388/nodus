use gpui::{
    AnyElement, Context, InteractiveElement as _, IntoElement, ParentElement as _,
    StatefulInteractiveElement as _, Styled, Window, div, prelude::FluentBuilder as _,
};
use gpui_component::button::{Button, ButtonVariants as _};
use gpui_component::input::Input;
use gpui_component::{ActiveTheme as _, Sizable as _, StyledExt as _, h_flex, v_flex};
use gpui_kit_assets::IconName;
use nodus_core::CloudCredentials;

use super::VaultView;

pub fn render_cloud_panel(
    view: &mut VaultView,
    _window: &mut Window,
    cx: &mut Context<VaultView>,
) -> AnyElement {
    let integrations = view.desktop_state.lock().unwrap().list_cloud_integrations();
    let ls = view.cloud_aws_lightsail;

    v_flex()
        .id("cloud-sync-scroll")
        .size_full()
        .gap_4()
        .overflow_y_scroll()
        .child(div().text_lg().font_bold().child("Cloud Inventory Sync (AWS EC2, Lightsail & DigitalOcean)"))
        // Add AWS
        .child(
            v_flex()
                .p_3()
                .gap_2()
                .rounded_md()
                .border_1()
                .border_color(cx.theme().border)
                .bg(cx.theme().sidebar)
                .child(div().text_xs().font_bold().child("ADD AWS EC2 / LIGHTSAIL ACCOUNT (PURE-RUST SIGV4)"))
                .child(
                    h_flex()
                        .gap_2()
                        .child(div().flex_1().child(Input::new(&view.cloud_aws_name_input).small()))
                        .child(div().flex_1().child(Input::new(&view.cloud_aws_ak_input).small()))
                        .child(div().flex_1().child(Input::new(&view.cloud_aws_sk_input).small()))
                        .child(div().w_40().child(Input::new(&view.cloud_aws_regions_input).small())),
                )
                .child(
                    h_flex()
                        .gap_2()
                        .items_center()
                        .child(
                            Button::new("cloud-aws-ls-toggle")
                                .compact()
                                .ghost()
                                .label(if ls { "Lightsail: Included" } else { "Lightsail: Off" })
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.cloud_aws_lightsail = !this.cloud_aws_lightsail;
                                    cx.notify();
                                })),
                        )
                        .child(
                            Button::new("cloud-aws-add")
                                .compact()
                                .primary()
                                .icon(IconName::Cloud)
                                .label("Add AWS Integration")
                                .on_click(cx.listener(|this, _, window, cx| {
                                    let name = this.cloud_aws_name_input.read(cx).value().trim().to_string();
                                    let ak = this.cloud_aws_ak_input.read(cx).value().trim().to_string();
                                    let sk = this.cloud_aws_sk_input.read(cx).value().trim().to_string();
                                    let regs: Vec<String> = this
                                        .cloud_aws_regions_input
                                        .read(cx)
                                        .value()
                                        .split(',')
                                        .map(str::trim)
                                        .filter(|s| !s.is_empty())
                                        .map(str::to_string)
                                        .collect();
                                    if name.is_empty() || ak.is_empty() || sk.is_empty() {
                                        this.desktop_state.lock().unwrap().last_error =
                                            Some("Enter integration name, Access Key, and Secret Key".into());
                                    } else {
                                        let ls = this.cloud_aws_lightsail;
                                        let mut ds = this.desktop_state.lock().unwrap();
                                        if let Err(e) = ds.add_aws_cloud_integration(name, ak, sk, regs, ls) {
                                            ds.last_error = Some(e.to_string());
                                        }
                                    }
                                    (this.on_refresh)(window, cx);
                                })),
                        ),
                ),
        )
        // Add DigitalOcean
        .child(
            v_flex()
                .p_3()
                .gap_2()
                .rounded_md()
                .border_1()
                .border_color(cx.theme().border)
                .bg(cx.theme().sidebar)
                .child(div().text_xs().font_bold().child("ADD DIGITALOCEAN ACCOUNT"))
                .child(
                    h_flex()
                        .gap_2()
                        .child(div().flex_1().child(Input::new(&view.cloud_do_name_input).small()))
                        .child(div().flex_1().child(Input::new(&view.cloud_do_token_input).small()))
                        .child(
                            Button::new("cloud-do-add")
                                .compact()
                                .primary()
                                .icon(IconName::Cloud)
                                .label("Add DigitalOcean")
                                .on_click(cx.listener(|this, _, window, cx| {
                                    let name = this.cloud_do_name_input.read(cx).value().trim().to_string();
                                    let tok = this.cloud_do_token_input.read(cx).value().trim().to_string();
                                    if name.is_empty() || tok.is_empty() {
                                        this.desktop_state.lock().unwrap().last_error =
                                            Some("Enter DigitalOcean name and API token".into());
                                    } else {
                                        let mut ds = this.desktop_state.lock().unwrap();
                                        if let Err(e) = ds.add_do_cloud_integration(name, tok) {
                                            ds.last_error = Some(e.to_string());
                                        }
                                    }
                                    (this.on_refresh)(window, cx);
                                })),
                        ),
                ),
        )
        // Configured integrations list + override-preserving sync trigger
        .child(
            v_flex()
                .p_3()
                .gap_2()
                .rounded_md()
                .border_1()
                .border_color(cx.theme().border)
                .bg(cx.theme().sidebar)
                .child(div().text_xs().font_bold().child(format!(
                    "CONFIGURED CLOUD INTEGRATIONS ({}) — OVERRIDE-PRESERVING",
                    integrations.len()
                )))
                .when(integrations.is_empty(), |el| {
                    el.child(
                        div()
                            .text_xs()
                            .text_color(cx.theme().muted_foreground)
                            .child("No cloud integrations configured yet. Synced hosts preserve custom labels, groups, SSH options, and tags."),
                    )
                })
                .children(integrations.into_iter().map(|ci| {
                    let id = ci.id;
                    let summary = match &ci.credentials {
                        CloudCredentials::Aws { regions, include_lightsail, .. } => {
                            format!("AWS ({}) | regions: {} | lightsail: {}", ci.name, regions.join(","), include_lightsail)
                        }
                        CloudCredentials::DigitalOcean { .. } => {
                            format!("DigitalOcean ({})", ci.name)
                        }
                    };
                    let last = ci
                        .last_sync_at
                        .map(|t| format!("Last sync: {}", t.format("%Y-%m-%d %H:%M UTC")))
                        .unwrap_or_else(|| "Never synced".into());
                    h_flex()
                        .px_2()
                        .py_1p5()
                        .justify_between()
                        .items_center()
                        .rounded_sm()
                        .bg(cx.theme().background)
                        .child(
                            v_flex()
                                .child(div().text_xs().font_semibold().child(summary))
                                .child(div().text_xs().text_color(cx.theme().muted_foreground).child(last)),
                        )
                        .child(
                            Button::new(("cloud-sync-btn", id.as_u128() as u64))
                                .compact()
                                .primary()
                                .label("Sync Inventory Now")
                                .on_click(cx.listener(move |this, _, window, cx| {
                                    let mut ds = this.desktop_state.lock().unwrap();
                                    if let Err(e) = ds.sync_cloud_integration(id) {
                                        ds.last_error = Some(e.to_string());
                                    }
                                    drop(ds);
                                    (this.on_refresh)(window, cx);
                                })),
                        )
                })),
        )
        .into_any_element()
}
