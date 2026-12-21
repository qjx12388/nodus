use std::collections::BTreeMap;

use gpui::{
    AnyElement, Context, InteractiveElement as _, IntoElement, ParentElement as _,
    StatefulInteractiveElement as _, Styled, Window, div, prelude::FluentBuilder as _, px,
};
use gpui_component::button::{Button, ButtonVariants as _};
use gpui_component::input::{Input, Textarea};
use gpui_component::{ActiveTheme as _, StyledExt as _, h_flex, v_flex};
use gpui_kit_assets::IconName;
use nodus_core::{ProtocolKind, Snippet, VaultEntity, extract_variables, render_snippet};
use uuid::Uuid;

use super::VaultView;

pub fn render_snippets_panel(
    view: &mut VaultView,
    _window: &mut Window,
    cx: &mut Context<VaultView>,
) -> AnyElement {
    let snap = view.desktop_state.lock().unwrap().list_vault_snapshot();
    let Some((vid, hosts, _groups, _keys, _idents, _tunnels, snippets, _pkgs, ..)) = snap else {
        return div().child("Vault locked").into_any_element();
    };

    let selected_snip = view
        .selected_snippet_id
        .and_then(|sid| snippets.iter().find(|s| s.id == sid).cloned())
        .or_else(|| snippets.first().cloned());

    let ssh_hosts: Vec<_> = hosts
        .into_iter()
        .filter(|h| h.protocol == ProtocolKind::Ssh)
        .collect();

    v_flex()
        .id("snippets-scroll")
        .size_full()
        .gap_4()
        .overflow_y_scroll()
        .child(
            h_flex()
                .justify_between()
                .items_center()
                .gap_3()
                .child(
                    v_flex()
                        .gap_0p5()
                        .child(div().text_xl().font_bold().child("Snippets"))
                        .child(
                            div()
                                .text_xs()
                                .text_color(cx.theme().muted_foreground)
                                .child("Reusable command templates with variables and multi-host execution"),
                        ),
                )
                .child(
                    Button::new("toggle-snippet-form")
                        .compact()
                        .primary()
                        .icon(IconName::Plus)
                        .label("New Snippet")
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.show_snippet_form = !this.show_snippet_form;
                            cx.notify();
                        })),
                ),
        )
        // Collapsible create snippet box
        .when(view.show_snippet_form, |el| {
            el.child(
                v_flex()
                    .p_4()
                    .gap_2()
                    .rounded_lg()
                    .border_1()
                    .border_color(cx.theme().primary.opacity(0.45))
                    .bg(cx.theme().sidebar)
                    .child(
                        h_flex()
                            .justify_between()
                            .items_center()
                            .child(div().text_xs().font_bold().child("NEW SNIPPET (SUPPORTS {{var:default}} TEMPLATES)"))
                            .child(
                                Button::new("close-snippet-form")
                                    .ghost()
                                    .compact()
                                    .icon(IconName::X)
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.show_snippet_form = false;
                                        cx.notify();
                                    })),
                            ),
                    )
                    .child(
                        h_flex()
                            .gap_2()
                            .child(div().w(px(200.)).child(Input::new(&view.new_snip_name)))
                            .child(div().flex_1().child(Input::new(&view.new_snip_desc)))
                            .child(
                                Button::new("add-snip-btn")
                                    .primary()
                                    .compact()
                                    .icon(IconName::Plus)
                                    .label("Save Snippet")
                                    .on_click(cx.listener(move |this, _, window, cx| {
                                        let name = this.new_snip_name.read(cx).value().trim().to_string();
                                        let desc = this.new_snip_desc.read(cx).value().trim().to_string();
                                        let script = this.new_snip_script.read(cx).value().to_string();
                                        if name.is_empty() || script.trim().is_empty() {
                                            return;
                                        }
                                        {
                                            let ds = this.desktop_state.lock().unwrap();
                                            if let Some(store) = ds.store.lock().unwrap().as_mut()
                                                && let Ok(hlc) = store.next_hlc()
                                            {
                                                let snip = Snippet {
                                                    id: Uuid::now_v7(),
                                                    vault_id: vid,
                                                    package_id: None,
                                                    name,
                                                    description: desc,
                                                    script,
                                                    tags: vec![],
                                                    updated_hlc: hlc,
                                                    deleted: false,
                                                };
                                                let sid = snip.id;
                                                let _ = store.put_entity(VaultEntity::Snippet(snip));
                                                this.selected_snippet_id = Some(sid);
                                            }
                                        }
                                        this.new_snip_name.update(cx, |i, cx| i.set_value("", window, cx));
                                        this.new_snip_desc.update(cx, |i, cx| i.set_value("", window, cx));
                                        this.new_snip_script.update(cx, |i, cx| i.set_value("", window, cx));
                                        this.show_snippet_form = false;
                                        cx.notify();
                                    })),
                            ),
                    )
                    .child(div().h(px(72.)).child(Textarea::new(&view.new_snip_script))),
            )
        })
        .when(snippets.is_empty() && !view.show_snippet_form, |el| {
            el.child(
                v_flex()
                    .p_8()
                    .gap_2()
                    .items_center()
                    .rounded_xl()
                    .border_1()
                    .border_color(cx.theme().border)
                    .bg(cx.theme().sidebar)
                    .child(div().text_sm().font_semibold().child("No snippets yet"))
                    .child(
                        div()
                            .text_xs()
                            .text_color(cx.theme().muted_foreground)
                            .child("Save reusable shell commands with {{var:default}} templates to run across hosts."),
                    )
                    .child(
                        Button::new("empty-new-snippet")
                            .primary()
                            .compact()
                            .icon(IconName::Plus)
                            .label("New Snippet")
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.show_snippet_form = true;
                                cx.notify();
                            })),
                    ),
            )
        })
        .when(!snippets.is_empty(), |el| {
            el.child(
            h_flex()
                .flex_1()
                .gap_3()
                // Snippet List
                .child(
                    v_flex()
                        .w(px(260.))
                        .p_2()
                        .gap_1()
                        .rounded_md()
                        .border_1()
                        .border_color(cx.theme().border)
                        .bg(cx.theme().sidebar)
                        .child(div().text_xs().font_bold().child("SAVED SNIPPETS"))
                        .children(snippets.into_iter().map(|s| {
                            let sid = s.id;
                            let sel = selected_snip.as_ref().is_some_and(|x| x.id == sid);
                            Button::new(("snip-item", sid.as_u128() as u64))
                                .w_full()
                                .justify_start()
                                .compact()
                                .when(sel, |b| b.secondary())
                                .when(!sel, |b| b.ghost())
                                .label(s.name)
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    this.selected_snippet_id = Some(sid);
                                    cx.notify();
                                }))
                        })),
                )
                // Runner & Results
                .when_some(selected_snip, |el, snip| {
                    let vars = extract_variables(&snip.script);
                    let mut filled = BTreeMap::new();
                    for v in &vars {
                        let val = view
                            .snip_var_inputs
                            .get(&v.name)
                            .cloned()
                            .or_else(|| v.default_value.clone())
                            .unwrap_or_default();
                        filled.insert(v.name.clone(), val);
                    }
                    let rendered = render_snippet(&snip.script, &filled).unwrap_or_else(|_| snip.script.clone());

                    el.child(
                        v_flex()
                            .flex_1()
                            .p_3()
                            .gap_3()
                            .rounded_md()
                            .border_1()
                            .border_color(cx.theme().border)
                            .bg(cx.theme().sidebar)
                            .child(div().text_sm().font_bold().child(snip.name))
                            .when(!vars.is_empty(), |el2| {
                                el2.child(
                                    v_flex()
                                        .gap_1()
                                        .child(div().text_xs().font_bold().child(format!(
                                            "Variables detected: {}",
                                            vars.iter()
                                                .map(|v| format!("{}={}", v.name, filled.get(&v.name).cloned().unwrap_or_default()))
                                                .collect::<Vec<_>>()
                                                .join(", ")
                                        )))
                                        .child(
                                            h_flex()
                                                .gap_2()
                                                .child(div().w(px(140.)).child(Input::new(&view.snip_var_key)))
                                                .child(div().w(px(180.)).child(Input::new(&view.snip_var_val)))
                                                .child(
                                                    Button::new("set-snip-var")
                                                        .secondary()
                                                        .compact()
                                                        .label("Set Variable")
                                                        .on_click(cx.listener(|this, _, _, cx| {
                                                            let k = this.snip_var_key.read(cx).value().trim().to_string();
                                                            let v = this.snip_var_val.read(cx).value().to_string();
                                                            if !k.is_empty() {
                                                                this.snip_var_inputs.insert(k, v);
                                                                cx.notify();
                                                            }
                                                        })),
                                                ),
                                        ),
                                )
                            })
                            .child(
                                div()
                                    .p_2()
                                    .rounded_sm()
                                    .bg(cx.theme().background)
                                    .text_xs()
                                    .font_family("Menlo")
                                    .child(rendered.clone()),
                            )
                            // Target SSH hosts selection
                            .child(
                                h_flex()
                                    .gap_1()
                                    .flex_wrap()
                                    .child(div().text_xs().font_bold().child("Target Hosts:"))
                                    .children(ssh_hosts.into_iter().map(|h| {
                                        let hid = h.id;
                                        let picked = view.snip_target_hosts.contains(&hid);
                                        Button::new(("snip-host-chk", hid.as_u128() as u64))
                                            .compact()
                                            .when(picked, |b| b.primary())
                                            .when(!picked, |b| b.ghost())
                                            .label(if picked {
                                                format!("[✓] {}", h.label)
                                            } else {
                                                format!("[ ] {}", h.label)
                                            })
                                            .on_click(cx.listener(move |this, _, _, cx| {
                                                if this.snip_target_hosts.contains(&hid) {
                                                    this.snip_target_hosts.remove(&hid);
                                                } else {
                                                    this.snip_target_hosts.insert(hid);
                                                }
                                                cx.notify();
                                            }))
                                    })),
                            )
                            .child(
                                Button::new("run-snip-multi")
                                    .primary()
                                    .compact()
                                    .icon(IconName::Play)
                                    .label("Run Simultaneously on Selected Hosts")
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        let targets: Vec<Uuid> = this.snip_target_hosts.iter().copied().collect();
                                        if targets.is_empty() {
                                            return;
                                        }
                                        let res = this
                                            .desktop_state
                                            .lock()
                                            .unwrap()
                                            .run_snippet_multi_host(vid, &targets, &rendered);
                                        match res {
                                            Ok(outcomes) => this.snip_outcomes = outcomes,
                                            Err(e) => {
                                                this.desktop_state.lock().unwrap().last_error = Some(e.to_string());
                                            }
                                        }
                                        cx.notify();
                                    })),
                            )
                            .when(!view.snip_outcomes.is_empty(), |el2| {
                                el2.child(
                                    v_flex()
                                        .gap_2()
                                        .children(view.snip_outcomes.iter().map(|o| {
                                            v_flex()
                                                .p_2()
                                                .gap_1()
                                                .rounded_sm()
                                                .bg(cx.theme().background)
                                                .child(
                                                    div()
                                                        .text_xs()
                                                        .font_bold()
                                                        .child(format!("{} (exit={:?})", o.host_label, o.exit_code)),
                                                )
                                                .when(!o.stdout.is_empty(), |e| {
                                                    e.child(div().text_xs().font_family("Menlo").child(o.stdout.clone()))
                                                })
                                                .when(!o.stderr.is_empty(), |e| {
                                                    e.child(div().text_xs().text_color(cx.theme().danger).font_family("Menlo").child(o.stderr.clone()))
                                                })
                                                .when_some(o.error.clone(), |e, err| {
                                                    e.child(div().text_xs().text_color(cx.theme().danger).child(err))
                                                })
                                        })),
                                )
                            }),
                    )
                }),
            )
        })
        .into_any_element()
}
