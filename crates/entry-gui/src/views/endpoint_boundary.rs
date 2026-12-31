//! View 3 (`Endpoint & Boundary` / `接入与边界`): Unified security boundary view
//! covering endpoint enrollment & `/wake` connection status, pinned `ML-DSA-87`
//! trust keys, OS sandbox posture & workspace/capability bindings, and
//! strictly **read-only** `Virtual-Agent` custody & `registry.seal.json`
//! tamper-evident seal health.

use gpui::{div, prelude::*, px, AnyElement, Context, CursorStyle, FontWeight};
use meshrix_entry_core::agent::SealHealthState;
use meshrix_entry_core::managed::config::{ApprovalMode, ExecutionSecurityPolicy};
use meshrix_entry_core::managed::signature::TrustedSigningKey;
use meshrix_entry_core::sandbox::{SandboxBackend, SandboxMode};

use crate::app::{EndpointBoundarySection, EntryWorkspace};
use crate::assets::icons;
use crate::theme::{
    action_button, chrome_icon_button, divider, field_label, kv_row, mono_font_family,
    section_title, segmented_option, status_capsule, toggle_switch, ButtonVariant, CapsuleTone,
    ThemeTokens,
};
use crate::worker::{NoticeTone, WorkerCommand};

pub fn backend_short_label(backend: SandboxBackend) -> &'static str {
    match backend {
        SandboxBackend::MacosSeatbelt => "macOS Seatbelt",
        SandboxBackend::LinuxBubblewrap => "Linux bwrap",
        SandboxBackend::WindowsJobRestricted => "Win Restricted",
        SandboxBackend::Unavailable => "沙盒不可用",
    }
}

pub fn render_endpoint_boundary_view(
    ws: &mut EntryWorkspace,
    t: &ThemeTokens,
    cx: &mut Context<EntryWorkspace>,
) -> AnyElement {
    let left = render_master_nav(ws, t, cx);
    let right = render_section_detail(ws, t, cx);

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

fn render_master_nav(
    ws: &mut EntryWorkspace,
    t: &ThemeTokens,
    cx: &mut Context<EntryWorkspace>,
) -> AnyElement {
    let sel = ws.boundary_section.clone();
    let status = &ws.snapshot.status;
    let posture = &ws.snapshot.sandbox_posture;
    let va = &ws.snapshot.virtual_agent_custody;
    use meshrix_entry_core::managed::signature::PolicyCacheState;
    let policy_label = match &ws.snapshot.policy_cache {
        PolicyCacheState::Missing => "组织策略未同步",
        PolicyCacheState::Present(None) => "组织未配置策略",
        PolicyCacheState::Present(Some(_)) => "组织策略已缓存",
    };
    let key_count = ws.snapshot.config.security.trusted_keys.len();
    let ws_count = ws.snapshot.config.workspaces.len();

    let (enroll_tone, enroll_lbl) = match status.state.as_str() {
        "enrolled" => (CapsuleTone::Active, "已注册"),
        "configured" => (CapsuleTone::Warn, "待注册"),
        _ => (CapsuleTone::Neutral, "未配置"),
    };
    let (va_tone, va_lbl) = match va.seal_state {
        SealHealthState::Verified => (CapsuleTone::Active, "Seal Verified"),
        SealHealthState::Mismatch | SealHealthState::Corrupt => {
            (CapsuleTone::Danger, "Seal Mismatch")
        }
        SealHealthState::Unsealed => (CapsuleTone::Warn, "Unsealed"),
        SealHealthState::NotInitialized => (CapsuleTone::Neutral, "未初始化"),
    };
    let (sb_tone, sb_lbl) = if posture.available {
        (CapsuleTone::Active, backend_short_label(posture.backend))
    } else {
        (CapsuleTone::Danger, "闭锁拒执")
    };

    let nav_card = |id: &'static str,
                    title: &'static str,
                    subtitle: String,
                    badge: (CapsuleTone, &'static str),
                    selected: bool,
                    target: EndpointBoundarySection,
                    cx: &mut Context<EntryWorkspace>| {
        let hover_bg = t.hover_bg;
        div()
            .id(id)
            .mx(px(10.0))
            .mt(px(8.0))
            .p(px(10.0))
            .rounded(px(8.0))
            .bg(if selected {
                t.selected_bg
            } else {
                t.surface_bg
            })
            .border_1()
            .border_color(if selected { t.accent } else { t.hairline })
            .flex()
            .flex_col()
            .gap(px(5.0))
            .cursor(CursorStyle::PointingHand)
            .hover(move |s| if selected { s } else { s.bg(hover_bg) })
            .on_click(cx.listener(move |this, _, _, cx| {
                this.boundary_section = target.clone();
                cx.notify();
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
                            .text_size(px(12.5))
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(t.fg)
                            .child(title),
                    )
                    .child(status_capsule(t, badge.0, badge.1)),
            )
            .child(
                div()
                    .text_size(px(11.0))
                    .text_color(t.fg_muted)
                    .child(subtitle),
            )
            .into_any_element()
    };

    let cards = vec![
        nav_card(
            "eb-nav-origin",
            "端点接入与唤醒",
            if status.server_origin.is_empty() {
                "尚未绑定服务端地址".to_string()
            } else {
                status.server_origin.clone()
            },
            (enroll_tone, enroll_lbl),
            matches!(sel, EndpointBoundarySection::OriginAndEnroll),
            EndpointBoundarySection::OriginAndEnroll,
            cx,
        ),
        nav_card(
            "eb-nav-keys",
            "ML-DSA-87 信任密钥",
            format!("本地密钥 {key_count} 把 · {policy_label}"),
            (
                if ws.snapshot.config.security.require_signature {
                    CapsuleTone::Active
                } else {
                    CapsuleTone::Warn
                },
                if ws.snapshot.config.security.require_signature {
                    "强制验签"
                } else {
                    "按策略验签"
                },
            ),
            matches!(sel, EndpointBoundarySection::TrustKeys(_)),
            EndpointBoundarySection::TrustKeys(None),
            cx,
        ),
        nav_card(
            "eb-nav-sandbox",
            "沙盒与工作区边界",
            format!(
                "{ws_count} 个工作区 · {} 项已发布能力",
                status.published_capabilities.len()
            ),
            (sb_tone, sb_lbl),
            matches!(sel, EndpointBoundarySection::SandboxAndWorkspaces(_)),
            EndpointBoundarySection::SandboxAndWorkspaces(None),
            cx,
        ),
        nav_card(
            "eb-nav-va",
            "Virtual-Agent 托管态",
            format!(
                "只读检视 · {} 个角色绑定 · {} 个配置",
                va.binding_count, va.profile_count
            ),
            (va_tone, va_lbl),
            matches!(sel, EndpointBoundarySection::VirtualAgentCustody),
            EndpointBoundarySection::VirtualAgentCustody,
            cx,
        ),
    ];

    div()
        .w(px(256.0))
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
                .child(section_title(t, "接入与边界")),
        )
        .child(
            div()
                .id("eb-master-scroll")
                .flex_1()
                .min_h_0()
                .overflow_y_scroll()
                .pb(px(12.0))
                .flex()
                .flex_col()
                .children(cards),
        )
        .into_any_element()
}

fn render_section_detail(
    ws: &mut EntryWorkspace,
    t: &ThemeTokens,
    cx: &mut Context<EntryWorkspace>,
) -> AnyElement {
    match ws.boundary_section.clone() {
        EndpointBoundarySection::OriginAndEnroll => render_origin_and_enroll(ws, t, cx),
        EndpointBoundarySection::TrustKeys(_) => render_trust_keys(ws, t, cx),
        EndpointBoundarySection::SandboxAndWorkspaces(_) => {
            render_sandbox_and_workspaces(ws, t, cx)
        }
        EndpointBoundarySection::VirtualAgentCustody => render_virtual_agent_readonly(ws, t),
    }
}

fn login_origin_confirmed(bound: &str, input: &str) -> bool {
    !bound.is_empty() && input.trim() == bound
}

#[test]
fn login_rejects_unbound_or_unsaved_addresses() {
    let origin = "https://self.example.test";
    assert!(!login_origin_confirmed("", ""));
    assert!(!login_origin_confirmed("", origin));
    assert!(!login_origin_confirmed(
        origin,
        "https://other.example.test"
    ));
    assert!(login_origin_confirmed(origin, origin));
}

fn render_origin_and_enroll(
    ws: &mut EntryWorkspace,
    t: &ThemeTokens,
    cx: &mut Context<EntryWorkspace>,
) -> AnyElement {
    let status = ws.snapshot.status.clone();
    let allow_loop = ws.allow_loopback_http;
    let origin_locked = !ws.snapshot.config.server_origin.is_empty();

    let mut identity_rows = vec![
        kv_row(t, "接入状态", status.state.clone(), true),
        kv_row(
            t,
            "唤醒与长轮询通道 (/wake)",
            if status.running {
                "active (/api/endpoints/worker/wake + fallback poll)".to_string()
            } else {
                "idle (启动服务后自动挂载)".to_string()
            },
            true,
        ),
        kv_row(
            t,
            "服务端源地址",
            if status.server_origin.is_empty() {
                "未配置".to_string()
            } else {
                status.server_origin.clone()
            },
            true,
        ),
    ];
    if let Some(ep) = &status.endpoint_id {
        identity_rows.push(kv_row(t, "端点 ID (endpointId)", ep.clone(), true));
    }
    if let Some(org) = &status.organization_id {
        identity_rows.push(kv_row(t, "组织 ID (organizationId)", org.clone(), true));
    }

    div()
        .id("eb-origin-scroll")
        .flex_1()
        .min_w_0()
        .h_full()
        .min_h_0()
        .bg(t.app_bg)
        .overflow_y_scroll()
        .p(px(16.0))
        .flex()
        .flex_col()
        .gap(px(12.0))
        .child(section_title(t, "端点身份与唤醒通道"))
        .child(
            div()
                .p(px(12.0))
                .rounded(px(8.0))
                .bg(t.surface_bg)
                .border_1()
                .border_color(t.hairline)
                .flex()
                .flex_col()
                .children(identity_rows),
        )
        .child(divider(t))
        .child(section_title(t, "服务端源绑定 (不可原地篡改)"))
        .child(
            div()
                .p(px(12.0))
                .rounded(px(8.0))
                .bg(t.surface_bg)
                .border_1()
                .border_color(t.hairline)
                .flex()
                .flex_col()
                .gap(px(8.0))
                .child(field_label(t, "Meshrix 服务端 Origin (HTTPS)"))
                .child(ws.inputs.origin_url.clone())
                .child(field_label(t, "私有根证书 PEM 文件路径 (可选)"))
                .child(ws.inputs.private_ca_path.clone())
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .items_center()
                        .justify_between()
                        .child(field_label(t, "允许本机字面量回环 HTTP (仅开发调试)"))
                        .child(
                            toggle_switch("toggle-loopback-http", t, allow_loop).on_click(
                                cx.listener(|this, _, _, cx| {
                                    this.allow_loopback_http = !this.allow_loopback_http;
                                    cx.notify();
                                }),
                            ),
                        ),
                )
                .child(
                    action_button(
                        "save-origin-btn",
                        t,
                        if origin_locked {
                            "更新 TLS 选项"
                        } else {
                            "绑定服务端地址"
                        },
                        Some(icons::CHECK),
                        ButtonVariant::Primary,
                        false,
                    )
                    .on_click(cx.listener(|this, _, _, cx| {
                        let origin = this.inputs.origin_url.read(cx).text().to_string();
                        let ca = this.inputs.private_ca_path.read(cx).text().to_string();
                        this.send_cmd(WorkerCommand::InitOrigin {
                            origin,
                            allow_loopback: this.allow_loopback_http,
                            private_ca_pem_path: (!ca.trim().is_empty()).then_some(ca),
                        });
                    })),
                ),
        )
        .child(divider(t))
        .child(section_title(t, "组织门户登录或令牌注册"))
        .child(
            div()
                .p(px(12.0))
                .rounded(px(8.0))
                .bg(t.surface_bg)
                .border_1()
                .border_color(t.hairline)
                .flex()
                .flex_col()
                .gap(px(8.0))
                .child(field_label(t, "组织注册令牌 (met_...)"))
                .child(ws.inputs.enroll_token.clone())
                .child(
                    action_button(
                        "enroll-token-btn",
                        t,
                        "提交注册令牌",
                        Some(icons::KEY),
                        ButtonVariant::Primary,
                        false,
                    )
                    .on_click(cx.listener(|this, _, _, cx| {
                        let token = this.inputs.enroll_token.read(cx).text().to_string();
                        this.inputs
                            .enroll_token
                            .update(cx, |i, cx| i.set_text("", cx));
                        this.send_cmd(WorkerCommand::Enroll { token });
                    })),
                )
                .child(divider(t))
                .child(field_label(
                    t,
                    "浏览器设备码登录 — 组织 ID / 能力 ID / 设备显示名",
                ))
                .child(ws.inputs.login_org.clone())
                .child(ws.inputs.login_cap.clone())
                .child(ws.inputs.login_label.clone())
                .child(
                    action_button(
                        "portal-login-btn",
                        t,
                        "打开浏览器配对登录",
                        Some(icons::ENDPOINT),
                        ButtonVariant::Secondary,
                        false,
                    )
                    .on_click(cx.listener(|this, _, _, cx| {
                        let bound = &this.snapshot.config.server_origin;
                        if !login_origin_confirmed(bound, &this.inputs.origin_url.read(cx).text()) {
                            this.notice = Some((
                                NoticeTone::Warn,
                                "请先绑定服务端地址，并确认输入的地址与已绑定地址一致。".into(),
                            ));
                            cx.notify();
                            return;
                        }
                        let organization = this.inputs.login_org.read(cx).text().to_string();
                        let capability = this.inputs.login_cap.read(cx).text().to_string();
                        let label = this.inputs.login_label.read(cx).text().to_string();
                        this.send_cmd(WorkerCommand::PortalLogin {
                            organization,
                            capability,
                            label,
                        });
                    })),
                )
                .child(field_label(t, "一次性完成码恢复 (XXXX-XXXX)"))
                .child(ws.inputs.completion_code.clone())
                .child(
                    action_button(
                        "finish-code-btn",
                        t,
                        "兑换完成码",
                        Some(icons::CHECK),
                        ButtonVariant::Secondary,
                        false,
                    )
                    .on_click(cx.listener(|this, _, _, cx| {
                        let code = this.inputs.completion_code.read(cx).text().to_string();
                        this.inputs
                            .completion_code
                            .update(cx, |i, cx| i.set_text("", cx));
                        this.send_cmd(WorkerCommand::FinishLogin { code });
                    })),
                ),
        )
        .into_any_element()
}

fn render_trust_keys(
    ws: &mut EntryWorkspace,
    t: &ThemeTokens,
    cx: &mut Context<EntryWorkspace>,
) -> AnyElement {
    let req_sig = ws.snapshot.config.security.require_signature;
    let keys = ws.snapshot.config.security.trusted_keys.clone();

    let mut key_rows: Vec<AnyElement> = Vec::with_capacity(keys.len().max(1));
    if keys.is_empty() {
        key_rows.push(
            div()
                .text_size(px(12.0))
                .text_color(t.fg_subtle)
                .child("尚未固定本地 ML-DSA-87 信任密钥 (pq-mldsa87-v1)")
                .into_any_element(),
        );
    } else {
        for (idx, k) in keys.iter().enumerate() {
            let kid = k.key_id.clone();
            let kid_edit = kid.clone();
            let pk_preview = if k.public_key.len() > 28 {
                format!(
                    "{}…{} ({} chars)",
                    &k.public_key[..14],
                    &k.public_key[k.public_key.len() - 10..],
                    k.public_key.len()
                )
            } else {
                k.public_key.clone()
            };
            key_rows.push(
                div()
                    .py(px(6.0))
                    .border_b_1()
                    .border_color(t.hairline)
                    .flex()
                    .flex_row()
                    .items_center()
                    .justify_between()
                    .gap(px(8.0))
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap(px(2.0))
                            .min_w_0()
                            .child(
                                div()
                                    .flex()
                                    .flex_row()
                                    .items_center()
                                    .gap(px(6.0))
                                    .child(
                                        div()
                                            .text_size(px(12.0))
                                            .font_family(mono_font_family())
                                            .font_weight(FontWeight::SEMIBOLD)
                                            .text_color(t.fg)
                                            .child(k.key_id.clone()),
                                    )
                                    .child(status_capsule(t, CapsuleTone::Accent, k.alg.clone())),
                            )
                            .child(
                                div()
                                    .text_size(px(11.0))
                                    .font_family(mono_font_family())
                                    .text_color(t.fg_muted)
                                    .child(pk_preview),
                            ),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .items_center()
                            .gap(px(4.0))
                            .child(
                                action_button(
                                    ("edit-key-btn", idx),
                                    t,
                                    "编辑",
                                    None,
                                    ButtonVariant::Secondary,
                                    false,
                                )
                                .on_click(cx.listener(
                                    move |this, _, _, cx| {
                                        this.select_trusted_key_editor(Some(&kid_edit), cx);
                                    },
                                )),
                            )
                            .child(
                                chrome_icon_button(
                                    ("del-key-btn", idx),
                                    t,
                                    icons::TRASH,
                                    false,
                                    true,
                                )
                                .on_click(cx.listener(
                                    move |this, _, _, _cx| {
                                        this.send_cmd(WorkerCommand::RemoveTrustedKey {
                                            key_id: kid.clone(),
                                        });
                                    },
                                )),
                            ),
                    )
                    .into_any_element(),
            );
        }
    }

    div()
        .id("eb-keys-scroll")
        .flex_1()
        .min_w_0()
        .h_full()
        .min_h_0()
        .bg(t.app_bg)
        .overflow_y_scroll()
        .p(px(16.0))
        .flex()
        .flex_col()
        .gap(px(12.0))
        .child(section_title(t, "抗量子多签信封与强制验签 (pq-mldsa87-v1)"))
        .child(
            div()
                .p(px(12.0))
                .rounded(px(8.0))
                .bg(t.surface_bg)
                .border_1()
                .border_color(t.hairline)
                .flex()
                .flex_row()
                .items_center()
                .justify_between()
                .gap(px(12.0))
                .child(
                    div()
                        .flex()
                        .flex_col()
                        .gap(px(3.0))
                        .child(
                            div()
                                .text_size(px(12.5))
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(t.fg)
                                .child("全局强制要求 FIPS 204 ML-DSA-87 签名"),
                        )
                        .child(div().text_size(px(11.0)).text_color(t.fg_muted).child(
                            "仅信任调用方本地固定的 2,592 字节公钥 (拒绝自证公钥与任何降级算法)",
                        )),
                )
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .items_center()
                        .gap(px(8.0))
                        .child(
                            action_button(
                                "sync-sig-policy-btn",
                                t,
                                "同步组织策略表",
                                Some(icons::REFRESH),
                                ButtonVariant::Secondary,
                                false,
                            )
                            .on_click(cx.listener(
                                |this, _, _, _cx| {
                                    this.send_cmd(WorkerCommand::SyncSignaturePolicy);
                                },
                            )),
                        )
                        .child(toggle_switch("toggle-global-req-sig", t, req_sig).on_click(
                            cx.listener(move |this, _, _, _cx| {
                                this.send_cmd(WorkerCommand::SetGlobalRequireSignature {
                                    required: !req_sig,
                                });
                            }),
                        )),
                ),
        )
        .child(section_title(t, "已固定的 ML-DSA-87 信任公钥"))
        .child(
            div()
                .p(px(12.0))
                .rounded(px(8.0))
                .bg(t.surface_bg)
                .border_1()
                .border_color(t.hairline)
                .flex()
                .flex_col()
                .children(key_rows),
        )
        .child(divider(t))
        .child(section_title(t, "添加或更新固定公钥"))
        .child(
            div()
                .p(px(12.0))
                .rounded(px(8.0))
                .bg(t.surface_bg)
                .border_1()
                .border_color(t.hairline)
                .flex()
                .flex_col()
                .gap(px(8.0))
                .child(field_label(t, "密钥标识符 (keyId)"))
                .child(ws.inputs.key_id.clone())
                .child(field_label(
                    t,
                    "ML-DSA-87 原始公钥 (3,456 字符标准 Base64 / 2,592 B)",
                ))
                .child(ws.inputs.key_pub.clone())
                .child(field_label(t, "备注名称 (可选)"))
                .child(ws.inputs.key_label.clone())
                .child(
                    action_button(
                        "save-trusted-key-btn",
                        t,
                        "固定信任密钥",
                        Some(icons::PLUS),
                        ButtonVariant::Primary,
                        false,
                    )
                    .on_click(cx.listener(|this, _, _, cx| {
                        let key_id = this.inputs.key_id.read(cx).text().to_string();
                        let public_key = this.inputs.key_pub.read(cx).text().to_string();
                        let label_txt = this.inputs.key_label.read(cx).text().to_string();
                        this.send_cmd(WorkerCommand::AddTrustedKey {
                            key: TrustedSigningKey {
                                key_id,
                                alg: "ml-dsa-87".to_string(),
                                public_key,
                                label: (!label_txt.trim().is_empty()).then_some(label_txt),
                            },
                        });
                    })),
                ),
        )
        .into_any_element()
}

fn render_sandbox_and_workspaces(
    ws: &mut EntryWorkspace,
    t: &ThemeTokens,
    cx: &mut Context<EntryWorkspace>,
) -> AnyElement {
    let posture = ws.snapshot.sandbox_posture.clone();
    let workspaces = ws.snapshot.config.workspaces.clone();
    let agent_caps = ws.snapshot.config.agent_profiles.clone();

    let posture_rows: Vec<AnyElement> = vec![
        kv_row(
            t,
            "宿主隔离后端",
            backend_short_label(posture.backend).to_string(),
            true,
        ),
        kv_row(
            t,
            "后端可执行路径",
            posture
                .tool_path
                .clone()
                .unwrap_or_else(|| "内置内核机制 / 未检出".to_string()),
            true,
        ),
        kv_row(
            t,
            "环境凭据剥离",
            "stripCredentials=true (强制阻断宿主 Token 与密钥透传)".to_string(),
            true,
        ),
        kv_row(
            t,
            "防自提权只读锁路径数",
            format!(
                "{} 项受保护工作区与宿主路径",
                posture.protected_workspace_relpaths.len() + posture.shielded_host_relpaths.len()
            ),
            true,
        ),
    ];

    let mut ws_rows: Vec<AnyElement> = Vec::with_capacity(workspaces.len().max(1));
    if workspaces.is_empty() {
        ws_rows.push(
            div()
                .text_size(px(12.0))
                .text_color(t.fg_subtle)
                .child("尚未声明逻辑工作区目录映射")
                .into_any_element(),
        );
    } else {
        for (idx, w) in workspaces.iter().enumerate() {
            let wid = w.workspace_id.clone();
            let wid_edit = wid.clone();
            ws_rows.push(
                div()
                    .py(px(6.0))
                    .border_b_1()
                    .border_color(t.hairline)
                    .flex()
                    .flex_row()
                    .items_center()
                    .justify_between()
                    .gap(px(8.0))
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap(px(2.0))
                            .min_w_0()
                            .child(
                                div()
                                    .text_size(px(12.0))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(t.fg)
                                    .child(format!("{} ({})", w.label, w.workspace_id)),
                            )
                            .child(
                                div()
                                    .text_size(px(11.0))
                                    .font_family(mono_font_family())
                                    .text_color(t.fg_muted)
                                    .child(w.path.clone()),
                            ),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .items_center()
                            .gap(px(4.0))
                            .child(
                                action_button(
                                    ("edit-ws-btn", idx),
                                    t,
                                    "编辑",
                                    None,
                                    ButtonVariant::Secondary,
                                    false,
                                )
                                .on_click(cx.listener(
                                    move |this, _, _, cx| {
                                        this.select_workspace_editor(Some(&wid_edit), cx);
                                    },
                                )),
                            )
                            .child(
                                chrome_icon_button(
                                    ("del-ws-btn", idx),
                                    t,
                                    icons::TRASH,
                                    false,
                                    true,
                                )
                                .on_click(cx.listener(
                                    move |this, _, _, _cx| {
                                        this.send_cmd(WorkerCommand::RemoveWorkspace {
                                            workspace_id: wid.clone(),
                                        });
                                    },
                                )),
                            ),
                    )
                    .into_any_element(),
            );
        }
    }

    let mut cap_rows: Vec<AnyElement> = Vec::with_capacity(agent_caps.len().max(1));
    if agent_caps.is_empty() {
        cap_rows.push(
            div()
                .text_size(px(12.0))
                .text_color(t.fg_subtle)
                .child("尚未绑定已发布的 Virtual-Agent 能力入口")
                .into_any_element(),
        );
    } else {
        for (idx, cap) in agent_caps.iter().enumerate() {
            let cid = cap.capability_id.clone();
            let cid_toggle = cid.clone();
            let enabled = cap.enabled;
            cap_rows.push(
                div()
                    .py(px(6.0))
                    .border_b_1()
                    .border_color(t.hairline)
                    .flex()
                    .flex_row()
                    .items_center()
                    .justify_between()
                    .gap(px(8.0))
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap(px(2.0))
                            .min_w_0()
                            .child(
                                div()
                                    .text_size(px(12.0))
                                    .font_family(mono_font_family())
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(t.fg)
                                    .child(format!("{} → {}", cap.capability_id, cap.profile_id)),
                            )
                            .child(
                                div()
                                    .text_size(px(11.0))
                                    .text_color(t.fg_muted)
                                    .child(cap.label.clone()),
                            ),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .items_center()
                            .gap(px(6.0))
                            .child(
                                toggle_switch(("toggle-agent-cap", idx), t, enabled).on_click(
                                    cx.listener(move |this, _, _, _cx| {
                                        this.send_cmd(WorkerCommand::SetAgentCapabilityEnabled {
                                            capability_id: cid_toggle.clone(),
                                            enabled: !enabled,
                                        });
                                    }),
                                ),
                            )
                            .child(
                                chrome_icon_button(
                                    ("del-agent-cap", idx),
                                    t,
                                    icons::TRASH,
                                    false,
                                    true,
                                )
                                .on_click(cx.listener(
                                    move |this, _, _, _cx| {
                                        this.send_cmd(WorkerCommand::RemoveAgentCapability {
                                            capability_id: cid.clone(),
                                        });
                                    },
                                )),
                            ),
                    )
                    .into_any_element(),
            );
        }
    }

    let sb_mode = ws.cap_sandbox_mode;
    let ap_mode = ws.cap_approval_mode;

    div()
        .id("eb-sandbox-scroll")
        .flex_1()
        .min_w_0()
        .h_full()
        .min_h_0()
        .bg(t.app_bg)
        .overflow_y_scroll()
        .p(px(16.0))
        .flex()
        .flex_col()
        .gap(px(12.0))
        .child(section_title(t, "操作系统执行沙盒边界"))
        .child(
            div()
                .p(px(12.0))
                .rounded(px(8.0))
                .bg(t.surface_bg)
                .border_1()
                .border_color(t.hairline)
                .flex()
                .flex_col()
                .children(posture_rows),
        )
        .child(divider(t))
        .child(section_title(t, "逻辑工作区目录映射 (路径仅保留在本机)"))
        .child(
            div()
                .p(px(12.0))
                .rounded(px(8.0))
                .bg(t.surface_bg)
                .border_1()
                .border_color(t.hairline)
                .flex()
                .flex_col()
                .gap(px(8.0))
                .children(ws_rows)
                .child(field_label(t, "工作区 ID / 显示名称 / 本机绝对目录"))
                .child(ws.inputs.ws_id.clone())
                .child(ws.inputs.ws_label.clone())
                .child(ws.inputs.ws_path.clone())
                .child(
                    action_button(
                        "save-ws-btn",
                        t,
                        "保存工作区映射",
                        Some(icons::PLUS),
                        ButtonVariant::Primary,
                        false,
                    )
                    .on_click(cx.listener(|this, _, _, cx| {
                        let workspace_id = this.inputs.ws_id.read(cx).text().to_string();
                        let label = this.inputs.ws_label.read(cx).text().to_string();
                        let path = this.inputs.ws_path.read(cx).text().to_string();
                        this.send_cmd(WorkerCommand::SaveWorkspace {
                            workspace_id,
                            label,
                            path,
                        });
                    })),
                ),
        )
        .child(divider(t))
        .child(section_title(t, "Virtual-Agent 角色选择器 → 端点能力绑定"))
        .child(
            div()
                .p(px(12.0))
                .rounded(px(8.0))
                .bg(t.surface_bg)
                .border_1()
                .border_color(t.hairline)
                .flex()
                .flex_col()
                .gap(px(8.0))
                .children(cap_rows)
                .child(field_label(
                    t,
                    "发布能力 ID / Virtual-Agent 角色或配置选择器 / 显示标签",
                ))
                .child(ws.inputs.cap_id.clone())
                .child(ws.inputs.cap_profile_selector.clone())
                .child(ws.inputs.cap_label.clone())
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .flex_wrap()
                        .gap(px(6.0))
                        .child(
                            segmented_option(
                                "sb-mode-ws",
                                t,
                                "工作区可写沙盒",
                                sb_mode == SandboxMode::WorkspaceWrite,
                            )
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.cap_sandbox_mode = SandboxMode::WorkspaceWrite;
                                cx.notify();
                            })),
                        )
                        .child(
                            segmented_option(
                                "sb-mode-ro",
                                t,
                                "只读验证沙盒",
                                sb_mode == SandboxMode::ReadOnly,
                            )
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.cap_sandbox_mode = SandboxMode::ReadOnly;
                                cx.notify();
                            })),
                        )
                        .child(
                            segmented_option(
                                "ap-mode-guarded",
                                t,
                                "越界拦截",
                                ap_mode == ApprovalMode::SandboxGuarded,
                            )
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.cap_approval_mode = ApprovalMode::SandboxGuarded;
                                cx.notify();
                            })),
                        )
                        .child(
                            segmented_option(
                                "ap-mode-auto",
                                t,
                                "沙盒内无人值守",
                                ap_mode == ApprovalMode::SandboxAuto,
                            )
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.cap_approval_mode = ApprovalMode::SandboxAuto;
                                cx.notify();
                            })),
                        ),
                )
                .child(
                    action_button(
                        "save-agent-cap-btn",
                        t,
                        "绑定能力入口",
                        Some(icons::CHECK),
                        ButtonVariant::Primary,
                        false,
                    )
                    .on_click(cx.listener(|this, _, _, cx| {
                        let capability_id = this.inputs.cap_id.read(cx).text().to_string();
                        let profile_id =
                            this.inputs.cap_profile_selector.read(cx).text().to_string();
                        let label = this.inputs.cap_label.read(cx).text().to_string();
                        let policy = ExecutionSecurityPolicy {
                            sandbox_mode: this.cap_sandbox_mode,
                            approval_mode: this.cap_approval_mode,
                            require_signature: this.cap_require_signature,
                            prompt_envelope: this.cap_prompt_envelope,
                        };
                        this.send_cmd(WorkerCommand::SaveAgentCapability {
                            capability_id,
                            profile_id,
                            label,
                            enabled: true,
                            policy,
                        });
                    })),
                ),
        )
        .into_any_element()
}

fn render_virtual_agent_readonly(ws: &EntryWorkspace, t: &ThemeTokens) -> AnyElement {
    let va = &ws.snapshot.virtual_agent_custody;
    let (seal_tone, seal_label) = match va.seal_state {
        SealHealthState::Verified => (CapsuleTone::Active, "registry.seal.json 校验通过"),
        SealHealthState::Mismatch => (
            CapsuleTone::Danger,
            "封印失配 (integrity-violation · 执行闭锁拒执)",
        ),
        SealHealthState::Corrupt => (CapsuleTone::Danger, "封印元数据损坏 · 闭锁拒执"),
        SealHealthState::Unsealed => (CapsuleTone::Warn, "未生成封印 · 拒绝执行"),
        SealHealthState::NotInitialized => (CapsuleTone::Neutral, "未初始化 Virtual-Agent 仓库"),
    };

    let summary_rows: Vec<AnyElement> = vec![
        kv_row(
            t,
            "托管目录 (VIRTUAL_AGENT_HOME)",
            va.va_home.display().to_string(),
            true,
        ),
        kv_row(
            t,
            "防篡改封印哈希 (FNV-1a)",
            va.seal_hash
                .clone()
                .unwrap_or_else(|| "unavailable".to_string()),
            true,
        ),
        kv_row(
            t,
            "最近授权变更操作",
            va.last_op.clone().unwrap_or_else(|| "none".to_string()),
            true,
        ),
        kv_row(
            t,
            "已登记底层适配器 / 画像 / 角色绑定",
            format!(
                "{} agents · {} profiles · {} role bindings",
                va.agent_count, va.profile_count, va.binding_count
            ),
            true,
        ),
    ];

    let binding_rows: Vec<AnyElement> = if va.bindings.is_empty() {
        vec![div()
            .text_size(px(12.0))
            .text_color(t.fg_subtle)
            .child("当前 Virtual-Agent 托管库中暂无角色绑定 (Role Bindings)")
            .into_any_element()]
    } else {
        va.bindings
            .iter()
            .map(|b| {
                let chain = if b.fallbacks.is_empty() {
                    b.primary_profile.clone()
                } else {
                    format!("{} → [{}]", b.primary_profile, b.fallbacks.join(", "))
                };
                kv_row(t, format!("binding/{}", b.name), chain, true)
            })
            .collect()
    };

    let profile_rows: Vec<AnyElement> = if va.profiles.is_empty() {
        vec![div()
            .text_size(px(12.0))
            .text_color(t.fg_subtle)
            .child("当前 Virtual-Agent 托管库中暂无画像配置 (Profiles)")
            .into_any_element()]
    } else {
        va.profiles
            .iter()
            .map(|p| {
                let detail = format!(
                    "agent={} · model={} · effort={}",
                    p.agent,
                    p.model.as_deref().unwrap_or("default"),
                    p.effort.as_deref().unwrap_or("default")
                );
                kv_row(t, p.id.clone(), detail, true)
            })
            .collect()
    };

    div()
        .id("eb-va-readonly-scroll")
        .flex_1()
        .min_w_0()
        .h_full()
        .min_h_0()
        .bg(t.app_bg)
        .overflow_y_scroll()
        .p(px(16.0))
        .flex()
        .flex_col()
        .gap(px(12.0))
        .child(
            div()
                .flex()
                .flex_row()
                .items_center()
                .justify_between()
                .gap(px(8.0))
                .child(section_title(t, "Virtual-Agent 只读托管与封印健康度"))
                .child(status_capsule(t, seal_tone, seal_label)),
        )
        .child(
            div()
                .p(px(10.0))
                .rounded(px(8.0))
                .bg(t.accent_soft)
                .border_1()
                .border_color(t.accent.opacity(0.4))
                .text_size(px(11.5))
                .text_color(t.fg)
                .child(if ws.snapshot.restart_required {
                    "virtualAgentHome 已变更。请重启运行时以应用新配置。下方显示当前运行目录。"
                } else {
                    "更改 virtualAgentHome 后需重启运行时。此页只读检查 Virtual-Agent 托管目录和封印状态。"
                }),
        )
        .child(
            div()
                .p(px(12.0))
                .rounded(px(8.0))
                .bg(t.surface_bg)
                .border_1()
                .border_color(t.hairline)
                .flex()
                .flex_col()
                .children(summary_rows),
        )
        .child(divider(t))
        .child(section_title(t, "角色绑定与降级链 (只读)"))
        .child(
            div()
                .p(px(12.0))
                .rounded(px(8.0))
                .bg(t.surface_bg)
                .border_1()
                .border_color(t.hairline)
                .flex()
                .flex_col()
                .children(binding_rows),
        )
        .child(divider(t))
        .child(section_title(t, "已封印画像列表 (只读)"))
        .child(
            div()
                .p(px(12.0))
                .rounded(px(8.0))
                .bg(t.surface_bg)
                .border_1()
                .border_color(t.hairline)
                .flex()
                .flex_col()
                .children(profile_rows),
        )
        .into_any_element()
}
