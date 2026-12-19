//! Pure-data `licoup.ui.page-resource.v1` and `CollaborationRunSnapshot`
//! projections for the `io.meshrix.entry` thin-shell plugin.

use std::collections::BTreeMap;
use std::path::Path;

use meshrix_entry_core::managed::config::load_managed_config;
use meshrix_entry_core::managed::coordination::{load_coordination, PeerDescribeResult};
use meshrix_entry_core::managed::mailbox::{
    now_epoch_ms, MailboxItemState, MailboxListFilter, MailboxStore,
};
use meshrix_entry_core::managed::pipeline::list_pipeline_ledgers;
use meshrix_entry_core::managed::policy_v2::{
    EndpointExecutionPolicyCoreV2, EndpointStageExecutionState, EndpointStageKind,
};
use serde_json::{json, Value};

use crate::pack::{PLUGIN_DISPLAY_NAME, PLUGIN_ID};

pub const PAGE_RESOURCE_SCHEMA: &str = "licoup.ui.page-resource.v1";

pub struct PageBuildContext<'a> {
    pub data_dir: &'a Path,
    pub generation: u64,
    pub carrier_active: bool,
    pub standby: bool,
    pub standalone_peer: Option<&'a PeerDescribeResult>,
}

pub fn build_page_resource(ctx: &PageBuildContext<'_>) -> Value {
    let config = load_managed_config(ctx.data_dir).ok().flatten();
    let coord = load_coordination(ctx.data_dir).unwrap_or_default();
    let mailbox_items = MailboxStore::open(ctx.data_dir)
        .and_then(|store| {
            store.list(&MailboxListFilter {
                limit: Some(50),
                ..Default::default()
            })
        })
        .unwrap_or_default();
    let ledgers = list_pipeline_ledgers(ctx.data_dir).unwrap_or_default();

    let unread_count = mailbox_items
        .iter()
        .filter(|item| item.state != MailboxItemState::Acked)
        .count();

    let endpoint_id = config
        .as_ref()
        .and_then(|c| c.endpoint_id.clone())
        .unwrap_or_else(|| "未绑定".to_string());
    let key_fingerprint = config
        .as_ref()
        .and_then(|c| c.security.trusted_keys.first())
        .map(|k| format!("{} ({})", k.key_id, k.alg))
        .unwrap_or_else(|| "未配置 ML-DSA-87 信任公钥".to_string());

    let carrier_label = if ctx.carrier_active {
        "LicoUp 插件活跃持有 /wake"
    } else if ctx.standalone_peer.is_some_and(|p| p.carrier_active) {
        "独立版 Meshrix Entry 持有 /wake"
    } else if ctx.standby {
        "待命模式 (standby)"
    } else {
        "未连接"
    };

    let peer_label = match ctx.standalone_peer {
        Some(peer) if peer.carrier_active => format!("独立版在线 (PID {}, 持有连接)", peer.pid),
        Some(peer) => format!("独立版在线 (PID {}, 空闲)", peer.pid),
        None => "独立版未运行".to_string(),
    };

    let banner = if ctx.standalone_peer.is_some_and(|p| p.carrier_active) {
        json!({
            "tone": "warning",
            "title": "检测到独立版 Meshrix Entry 正在持有云端连接",
            "detail": "点击「平滑接管云端连接」将在当前执行步安全存档后接管 /wake。",
            "actions": [
                {
                    "id": "handoff.takeover",
                    "label": "平滑接管云端连接",
                    "style": "primary"
                }
            ]
        })
    } else if ctx.carrier_active && ctx.standalone_peer.is_some() {
        json!({
            "tone": "success",
            "title": "LicoUp 插件当前持有云端 /wake 连接",
            "detail": "所有受管执行阶段均统一由 LicoUp 内核调度，也可随时平滑移交回独立端。",
            "actions": [
                {
                    "id": "handoff.yield",
                    "label": "移交回独立端",
                    "style": "secondary"
                }
            ]
        })
    } else if ctx.carrier_active {
        json!({
            "tone": "success",
            "title": "LicoUp 插件当前持有云端 /wake 连接",
            "detail": "已直连统一执行内核与策略信箱。",
            "actions": [
                {
                    "id": "handoff.yield",
                    "label": "切换为待命模式",
                    "style": "secondary"
                }
            ]
        })
    } else {
        json!({
            "tone": "neutral",
            "title": "Meshrix Entry 插件待命中",
            "detail": "当前无活跃 /wake 连接，可按需激活或等待独立端移交。",
            "actions": [
                {
                    "id": "handoff.takeover",
                    "label": "激活云端连接",
                    "style": "primary"
                }
            ]
        })
    };

    let summary_section = json!({
        "id": "endpoint-summary",
        "kind": "summary",
        "title": "端点与协同状态",
        "items": [
            { "label": "端点 ID", "value": endpoint_id },
            { "label": "连接持有方", "value": carrier_label },
            { "label": "对端发现", "value": peer_label },
            { "label": "协同配置版本", "value": format!("rev {}", coord.revision) },
            { "label": "ML-DSA-87 验签密钥", "value": key_fingerprint }
        ]
    });

    let mailbox_rows: Vec<Value> = mailbox_items
        .iter()
        .map(|item| {
            let mut row_actions = Vec::new();
            if item.kind == meshrix_entry_core::managed::mailbox::MailboxItemKind::Dispatch
                && item.state != MailboxItemState::Acked
            {
                row_actions.push(json!({
                    "id": "mailbox.claim_execute",
                    "label": "认领并委托 LicoUp 执行",
                    "targetId": item.item_id
                }));
            }
            if item.kind == meshrix_entry_core::managed::mailbox::MailboxItemKind::Patch
                && item.state != MailboxItemState::Acked
            {
                row_actions.push(json!({
                    "id": "mailbox.apply_patch",
                    "label": "校验并应用补丁",
                    "targetId": item.item_id
                }));
            }
            if item.state != MailboxItemState::Acked {
                row_actions.push(json!({
                    "id": "mailbox.ack",
                    "label": "确认已读",
                    "targetId": item.item_id
                }));
            }
            json!({
                "id": item.item_id,
                "cells": {
                    "itemId": item.item_id,
                    "kind": item.kind.as_str(),
                    "state": item.state.as_str(),
                    "taskId": item.metadata.task_id.as_deref().unwrap_or("-"),
                    "summary": item.metadata.summary.as_deref().unwrap_or("-")
                },
                "actions": row_actions
            })
        })
        .collect();

    let mailbox_section = json!({
        "id": "mailbox-items",
        "kind": "table",
        "title": "本地策略信箱",
        "columns": [
            { "key": "itemId", "label": "条目 ID" },
            { "key": "kind", "label": "类型" },
            { "key": "state", "label": "状态" },
            { "key": "taskId", "label": "任务 ID" },
            { "key": "summary", "label": "摘要" }
        ],
        "rows": mailbox_rows
    });

    let active_ledger = ledgers.first();
    let stage_defs = [
        ("worker", "Worker 执行", EndpointStageKind::Worker),
        ("verifier", "Verifier 复核", EndpointStageKind::Verifier),
        (
            "privacy-gate",
            "Privacy Gate 审计",
            EndpointStageKind::PrivacyGate,
        ),
        (
            "approval-publish",
            "Approval Publish 推送",
            EndpointStageKind::ApprovalPublish,
        ),
    ];
    let stage_steps: Vec<Value> = stage_defs
        .iter()
        .map(|(id, label, _kind)| {
            let status = active_ledger
                .and_then(|l| {
                    l.stage_history
                        .iter()
                        .rev()
                        .find(|cp| cp.stage_id == *id || cp.stage_id.starts_with(id))
                        .map(|cp| match cp.state {
                            EndpointStageExecutionState::Running => "running",
                            EndpointStageExecutionState::Succeeded => "succeeded",
                            EndpointStageExecutionState::Failed => "failed",
                            EndpointStageExecutionState::Blocked => "pending",
                            EndpointStageExecutionState::Cancelled => "skipped",
                        })
                })
                .unwrap_or("pending");
            let detail = active_ledger
                .and_then(|l| l.current_head_sha.as_deref())
                .map(|sha| format!("HEAD {}", &sha[..sha.len().min(8)]))
                .unwrap_or_else(|| "等待派发".to_string());
            json!({
                "id": id,
                "label": label,
                "status": status,
                "detail": detail
            })
        })
        .collect();

    let progress_title = match active_ledger {
        Some(l) => format!("受管四阶段流水线 · {}", l.task_id),
        None => "受管四阶段流水线 · 无活跃任务".to_string(),
    };
    let progress_section = json!({
        "id": "pipeline-progress",
        "kind": "progress",
        "title": progress_title,
        "steps": stage_steps
    });

    let settings_section = json!({
        "id": "plugin-settings",
        "kind": "settings",
        "title": "Meshrix Entry 插件协同设置",
        "submitActionId": "settings.update",
        "fields": [
            {
                "id": "autoTakeoverByLicoup",
                "label": "允许从独立版 Meshrix Entry 自动平滑接管连接",
                "type": "boolean",
                "value": coord.auto_takeover_by_licoup
            },
            {
                "id": "autoForwardToLicoup",
                "label": "独立版运行时自动转发任务至 LicoUp 内核",
                "type": "boolean",
                "value": coord.auto_forward_to_licoup
            }
        ]
    });

    json!({
        "schema": PAGE_RESOURCE_SCHEMA,
        "pluginId": PLUGIN_ID,
        "generation": ctx.generation,
        "title": PLUGIN_DISPLAY_NAME,
        "badgeCount": unread_count,
        "banner": banner,
        "sections": [
            summary_section,
            mailbox_section,
            progress_section,
            settings_section
        ]
    })
}

pub fn project_collaboration_snapshot(
    run_id: &str,
    conversation_id: &str,
    policy: &EndpointExecutionPolicyCoreV2,
    policy_digest: &str,
    stage_statuses: &BTreeMap<String, &'static str>,
    overall_status: &str,
    started_at_ms: i64,
) -> Value {
    let nodes: Vec<Value> = policy
        .stages
        .iter()
        .map(|s| {
            let kind = match s.kind {
                EndpointStageKind::Worker | EndpointStageKind::Verifier => "actor",
                EndpointStageKind::PrivacyGate => "script",
                EndpointStageKind::ApprovalPublish => "authorization",
            };
            json!({
                "id": s.stage_id,
                "kind": kind,
                "label": s.stage_id,
                "group": format!("Stage {}", s.stage_seq),
                "roleLabel": s.kind.as_str()
            })
        })
        .collect();

    let edges: Vec<Value> = policy
        .stages
        .windows(2)
        .map(|pair| {
            json!({
                "from": pair[0].stage_id,
                "to": pair[1].stage_id,
                "event": "success",
                "mode": "flow"
            })
        })
        .collect();

    let initial = policy
        .stages
        .first()
        .map(|s| s.stage_id.as_str())
        .unwrap_or("worker");

    let mut node_states = serde_json::Map::new();
    for s in &policy.stages {
        let status = stage_statuses
            .get(&s.stage_id)
            .copied()
            .unwrap_or("pending");
        node_states.insert(
            s.stage_id.clone(),
            json!({
                "status": status,
                "visit": if status == "pending" { 0 } else { 1 },
                "attempt": 1,
                "maxAttempts": 1,
                "startedRevision": 1,
                "artifactCount": 0
            }),
        );
    }

    let now_ms = now_epoch_ms();
    json!({
        "runId": run_id,
        "conversationId": conversation_id,
        "status": overall_status,
        "startedAt": started_at_ms,
        "updatedAt": now_ms,
        "policy": {
            "planChange": "auto",
            "gateReview": "user"
        },
        "head": 1,
        "revisions": [
            {
                "number": 1,
                "digest": policy_digest,
                "parent": Value::Null,
                "author": "assistant",
                "authoredAt": started_at_ms,
                "reason": "Projected meshrix.policy.v2 pipeline stages",
                "stats": {
                    "added": nodes.len(),
                    "removed": 0,
                    "changed": 0
                },
                "approval": "auto_applied"
            }
        ],
        "graph": {
            "initial": initial,
            "nodes": nodes,
            "edges": edges
        },
        "nodeStates": Value::Object(node_states)
    })
}
