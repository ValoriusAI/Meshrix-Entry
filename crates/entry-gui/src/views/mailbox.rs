//! View 1 (`Mailbox` / `信箱`): Durable Cloud→Client Mailbox master–detail
//! surface for verified `meshrix.policy.v2` policies, `meshrix.dispatch.v2`
//! dispatches, `workflow.step.ready` notifications, `<= 64 KiB` verdicts,
//! `<= 128 KiB` unified git text patches, and signed approval conclusions.

use gpui::{div, prelude::*, px, AnyElement, ClipboardItem, Context, CursorStyle, FontWeight};
use meshrix_entry_core::managed::mailbox::{MailboxItemKind, MailboxItemState, MailboxSummary};

use crate::app::{EntryWorkspace, MailboxFilterState};
use crate::assets::icons;
use crate::theme::{
    action_button, divider, kv_row, mono_font_family, section_title, segmented_option,
    status_capsule, ButtonVariant, CapsuleTone, ThemeTokens,
};
use crate::worker::WorkerCommand;

pub fn render_mailbox_view(
    ws: &mut EntryWorkspace,
    t: &ThemeTokens,
    cx: &mut Context<EntryWorkspace>,
) -> AnyElement {
    let left = render_mailbox_master(ws, t, cx);
    let right = render_mailbox_detail(ws, t, cx);

    div()
        .flex()
        .flex_row()
        .size_full()
        .min_h_0()
        .min_w_0()
        .overflow_hidden()
        .child(left)
        .child(right)
        .into_any_element()
}

fn kind_badge(kind: MailboxItemKind) -> (CapsuleTone, &'static str) {
    match kind {
        MailboxItemKind::Policy => (CapsuleTone::Accent, "策略 v2"),
        MailboxItemKind::Dispatch => (CapsuleTone::Accent, "派发 v2"),
        MailboxItemKind::StepReady => (CapsuleTone::Neutral, "就绪通知"),
        MailboxItemKind::Verdict => (CapsuleTone::Active, "审查结论"),
        MailboxItemKind::Patch => (CapsuleTone::Warn, "文本补丁"),
        MailboxItemKind::Approval => (CapsuleTone::Active, "外部批复"),
    }
}

fn state_badge(state: MailboxItemState) -> (CapsuleTone, &'static str) {
    match state {
        MailboxItemState::Pending => (CapsuleTone::Warn, "待处理"),
        MailboxItemState::Claimed => (CapsuleTone::Accent, "已认领"),
        MailboxItemState::Acked => (CapsuleTone::Active, "已确认"),
    }
}

fn render_mailbox_master(
    ws: &mut EntryWorkspace,
    t: &ThemeTokens,
    cx: &mut Context<EntryWorkspace>,
) -> AnyElement {
    let filter = ws.mailbox_filter;
    let items: Vec<MailboxSummary> = ws
        .snapshot
        .mailbox_items
        .iter()
        .filter(|m| filter.matches(m.state))
        .cloned()
        .collect();
    let selected_id = ws.selected_mailbox_id.clone().or_else(|| {
        ws.snapshot
            .selected_mailbox_record
            .as_ref()
            .map(|r| r.item_id.clone())
    });

    let filter_chips: Vec<AnyElement> = MailboxFilterState::all()
        .into_iter()
        .enumerate()
        .map(|(idx, f)| {
            segmented_option(("mailbox-filter", idx), t, f.label(), f == filter)
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.mailbox_filter = f;
                    cx.notify();
                }))
                .into_any_element()
        })
        .collect();

    let mut rows: Vec<AnyElement> = Vec::with_capacity(items.len().max(1));
    if items.is_empty() {
        rows.push(
            div()
                .p(px(16.0))
                .text_size(px(12.0))
                .text_color(t.fg_subtle)
                .child("当前筛选条件下暂无持久化信箱条目。本地定时 Agent 可通过 `meshrix-entry mailbox list --json` 或 `mailbox mcp` 主动扫描。")
                .into_any_element(),
        );
    } else {
        let hover_bg = t.hover_bg;
        for (idx, item) in items.iter().enumerate() {
            let id = item.item_id.clone();
            let is_selected = selected_id.as_deref() == Some(id.as_str());
            let (k_tone, k_lbl) = kind_badge(item.kind);
            let (s_tone, s_lbl) = state_badge(item.state);
            let subtitle = item
                .metadata
                .repository
                .clone()
                .or_else(|| item.metadata.task_id.clone())
                .or_else(|| item.metadata.workflow_id.clone())
                .or_else(|| item.metadata.policy_id.clone())
                .unwrap_or_else(|| item.content_digest.chars().take(20).collect());
            let id_click = id.clone();

            rows.push(
                div()
                    .id(("mailbox-row", idx))
                    .w_full()
                    .p(px(12.0))
                    .bg(if is_selected {
                        t.selected_bg
                    } else {
                        t.pane_bg
                    })
                    .border_b_1()
                    .border_color(t.hairline)
                    .flex()
                    .flex_col()
                    .gap(px(6.0))
                    .cursor(CursorStyle::PointingHand)
                    .hover(move |s| if is_selected { s } else { s.bg(hover_bg) })
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.select_mailbox_item(id_click.clone(), cx);
                    }))
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .items_center()
                            .justify_between()
                            .gap(px(6.0))
                            .child(
                                div()
                                    .text_size(px(12.0))
                                    .font_family(mono_font_family())
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(t.fg)
                                    .min_w_0()
                                    .overflow_hidden()
                                    .child(item.item_id.clone()),
                            )
                            .child(status_capsule(t, s_tone, s_lbl)),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .items_center()
                            .justify_between()
                            .gap(px(6.0))
                            .child(status_capsule(t, k_tone, k_lbl))
                            .child(
                                div()
                                    .text_size(px(11.0))
                                    .font_family(mono_font_family())
                                    .text_color(t.fg_muted)
                                    .min_w_0()
                                    .overflow_hidden()
                                    .child(subtitle),
                            ),
                    )
                    .into_any_element(),
            );
        }
    }

    div()
        .w(px(272.0))
        .flex_shrink_0()
        .h_full()
        .min_h_0()
        .bg(t.pane_bg)
        .border_r_1()
        .border_color(t.hairline)
        .flex()
        .flex_col()
        .child(
            div()
                .h(px(44.0))
                .px(px(12.0))
                .flex_shrink_0()
                .border_b_1()
                .border_color(t.hairline)
                .flex()
                .flex_row()
                .items_center()
                .justify_between()
                .child(section_title(t, "端点信箱"))
                .child(
                    action_button(
                        "mailbox-sync-btn",
                        t,
                        "拉取同步",
                        Some(icons::REFRESH),
                        ButtonVariant::Secondary,
                        false,
                    )
                    .on_click(cx.listener(|this, _, _, _cx| {
                        this.send_cmd(WorkerCommand::SyncMailbox);
                    })),
                ),
        )
        .child(
            div()
                .px(px(10.0))
                .py(px(8.0))
                .border_b_1()
                .border_color(t.hairline)
                .flex()
                .flex_row()
                .flex_wrap()
                .gap(px(5.0))
                .children(filter_chips),
        )
        .child(
            div()
                .id("mailbox-master-scroll")
                .flex_1()
                .min_h_0()
                .overflow_y_scroll()
                .flex()
                .flex_col()
                .children(rows),
        )
        .into_any_element()
}

fn render_mailbox_detail(
    ws: &mut EntryWorkspace,
    t: &ThemeTokens,
    cx: &mut Context<EntryWorkspace>,
) -> AnyElement {
    let Some(record) = ws.snapshot.selected_mailbox_record.clone() else {
        return div()
            .flex_1()
            .min_w_0()
            .h_full()
            .bg(t.app_bg)
            .p(px(20.0))
            .flex()
            .flex_col()
            .items_center()
            .justify_center()
            .gap(px(8.0))
            .child(
                div()
                    .text_size(px(13.0))
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(t.fg_muted)
                    .child("选择左侧信箱条目以检视策略签名、审查结论或统一文本补丁"),
            )
            .child(
                div()
                    .text_size(px(11.5))
                    .font_family(mono_font_family())
                    .text_color(t.fg_subtle)
                    .child("CLI / MCP 主动扫描入口: meshrix-entry mailbox list --json | meshrix-entry mailbox mcp"),
            )
            .into_any_element();
    };

    let (k_tone, k_lbl) = kind_badge(record.kind);
    let (s_tone, s_lbl) = state_badge(record.state);
    let item_id = record.item_id.clone();
    let can_claim = record.state == MailboxItemState::Pending;
    let can_ack = record.state != MailboxItemState::Acked;

    let mut meta_rows: Vec<AnyElement> = vec![
        kv_row(t, "条目 ID", record.item_id.clone(), true),
        kv_row(t, "内容摘要 (JCS)", record.content_digest.clone(), true),
    ];
    if let Some(pid) = &record.metadata.policy_id {
        meta_rows.push(kv_row(t, "策略 ID", pid.clone(), true));
    }
    if let Some(pdig) = &record.metadata.policy_digest {
        meta_rows.push(kv_row(t, "策略摘要绑定", pdig.clone(), true));
    }
    if let Some(pipe) = &record.metadata.pipeline_id {
        meta_rows.push(kv_row(t, "流水线 ID", pipe.clone(), true));
    }
    if let Some(tid) = &record.metadata.task_id {
        meta_rows.push(kv_row(t, "任务 ID", tid.clone(), true));
    }
    if let Some(repo) = &record.metadata.repository {
        meta_rows.push(kv_row(t, "仓库范围", repo.clone(), true));
    }
    if let Some(cref) = &record.metadata.candidate_ref {
        meta_rows.push(kv_row(t, "候选隔离分支", cref.clone(), true));
    }
    if let Some(base) = &record.metadata.base_sha {
        meta_rows.push(kv_row(t, "基线提交 (baseSha)", base.clone(), true));
    }
    if let Some(head) = &record.metadata.head_sha {
        meta_rows.push(kv_row(t, "目标提交 (headSha)", head.clone(), true));
    }
    if let Some(verdict) = &record.metadata.verdict {
        meta_rows.push(kv_row(t, "结论状态", verdict.clone(), true));
    }
    if !record.metadata.verified_key_ids.is_empty() {
        meta_rows.push(kv_row(
            t,
            "已验签 ML-DSA-87 密钥",
            record.metadata.verified_key_ids.join(", "),
            true,
        ));
    }
    if !record.metadata.touched_paths.is_empty() {
        meta_rows.push(kv_row(
            t,
            "补丁涉及路径",
            record.metadata.touched_paths.join(", "),
            true,
        ));
    }
    if let Some(bytes) = record.metadata.uncompressed_patch_bytes {
        meta_rows.push(kv_row(
            t,
            "解压后文本补丁体积",
            format!("{bytes} B (上限 131072 B)"),
            true,
        ));
    }
    if let Some(claim) = &record.claim {
        meta_rows.push(kv_row(
            t,
            "当前认领持有者",
            format!("{} ({})", claim.claimed_by, claim.claim_token),
            true,
        ));
    }
    if let Some(ack) = &record.ack {
        meta_rows.push(kv_row(
            t,
            "确认完成记录",
            ack.acked_by
                .clone()
                .unwrap_or_else(|| "confirmed".to_string()),
            true,
        ));
    }

    let body_title = if record.decoded_patch_text.is_some() {
        "已校验统一 Git 文本补丁 (Unified Diff)"
    } else {
        "结构化载荷 (Canonical JSON)"
    };
    let body_text = record.decoded_patch_text.clone().unwrap_or_else(|| {
        serde_json::to_string_pretty(&record.payload).unwrap_or_else(|_| "{}".to_string())
    });
    let copy_body = body_text.clone();
    let claim_id = item_id.clone();
    let ack_id = item_id;

    div()
        .flex_1()
        .min_w_0()
        .h_full()
        .min_h_0()
        .bg(t.app_bg)
        .flex()
        .flex_col()
        .child(
            div()
                .h(px(44.0))
                .px(px(16.0))
                .flex_shrink_0()
                .border_b_1()
                .border_color(t.hairline)
                .flex()
                .flex_row()
                .items_center()
                .justify_between()
                .gap(px(10.0))
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .items_center()
                        .gap(px(8.0))
                        .child(status_capsule(t, k_tone, k_lbl))
                        .child(status_capsule(t, s_tone, s_lbl)),
                )
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .items_center()
                        .gap(px(8.0))
                        .child(
                            action_button(
                                "mailbox-claim-btn",
                                t,
                                "认领租约",
                                Some(icons::KEY),
                                ButtonVariant::Secondary,
                                !can_claim,
                            )
                            .when(can_claim, |b| {
                                b.on_click(cx.listener(move |this, _, _, _cx| {
                                    this.send_cmd(WorkerCommand::ClaimMailboxItem {
                                        item_id: claim_id.clone(),
                                    });
                                }))
                            }),
                        )
                        .child(
                            action_button(
                                "mailbox-ack-btn",
                                t,
                                "确认完成",
                                Some(icons::CHECK),
                                ButtonVariant::Primary,
                                !can_ack,
                            )
                            .when(can_ack, |b| {
                                b.on_click(cx.listener(move |this, _, _, _cx| {
                                    this.send_cmd(WorkerCommand::AckMailboxItem {
                                        item_id: ack_id.clone(),
                                    });
                                }))
                            }),
                        )
                        .child(
                            action_button(
                                "mailbox-copy-btn",
                                t,
                                "复制内容",
                                None,
                                ButtonVariant::Secondary,
                                false,
                            )
                            .on_click(cx.listener(
                                move |_, _, _, cx| {
                                    cx.write_to_clipboard(ClipboardItem::new_string(
                                        copy_body.clone(),
                                    ));
                                },
                            )),
                        ),
                ),
        )
        .child(
            div()
                .id("mailbox-detail-scroll")
                .flex_1()
                .min_h_0()
                .overflow_y_scroll()
                .p(px(16.0))
                .flex()
                .flex_col()
                .gap(px(12.0))
                .child(section_title(t, "信箱元数据与密码学绑定"))
                .child(
                    div()
                        .p(px(12.0))
                        .rounded(px(8.0))
                        .bg(t.surface_bg)
                        .border_1()
                        .border_color(t.hairline)
                        .flex()
                        .flex_col()
                        .children(meta_rows),
                )
                .child(divider(t))
                .child(section_title(t, body_title))
                .child(
                    div()
                        .p(px(12.0))
                        .rounded(px(8.0))
                        .bg(t.terminal_bg)
                        .border_1()
                        .border_color(t.hairline)
                        .font_family(mono_font_family())
                        .text_size(px(11.5))
                        .line_height(px(17.0))
                        .text_color(t.terminal_fg)
                        .child(body_text),
                ),
        )
        .into_any_element()
}
