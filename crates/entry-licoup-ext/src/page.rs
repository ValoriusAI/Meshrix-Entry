//! Local bindings and C13 inbox. Only local settings can authorize a workspace.
use crate::{
    cloud::{Node, Status},
    pack::{PLUGIN_DISPLAY_NAME, PLUGIN_ID},
};
use anyhow::{ensure, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
};

#[derive(Default, Serialize, Deserialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Policy {
    NotifyOnly,
    #[default]
    ProjectAndConfirm,
    AutoDispatch,
}

#[derive(Default, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Settings {
    pub wakeup_policy: Policy,
    pub project_id: Option<String>,
    pub role_profile: Option<String>,
    pub agent_id: Option<String>,
    pub workspaces: BTreeMap<String, PathBuf>,
}

// Only display fields belong on disk. Confirmation always uses a fresh cloud node.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Card {
    pub repo_slug: String,
    pub title: String,
    pub status: Status,
}

fn sanitize(id: &str) -> String {
    id.chars()
        .map(|ch| match ch.to_ascii_lowercase() {
            safe @ ('a'..='z' | '0'..='9' | '.' | '_' | '-') => safe,
            _ => '-',
        })
        .collect()
}

impl Settings {
    pub fn validate(&mut self) -> Result<()> {
        self.project_id = self.project_id.take().filter(|p| !p.trim().is_empty());
        for (repo, path) in &mut self.workspaces {
            ensure!(
                !repo.trim().is_empty() && path.is_absolute() && path.is_dir(),
                "invalid workspace"
            );
            *path = path.canonicalize()?;
        }
        Ok(())
    }
    pub fn workspace(&self, repo_slug: &str) -> Option<&Path> {
        self.workspaces
            .get(repo_slug)
            .map(PathBuf::as_path)
            .filter(|p| {
                p.is_absolute() && p.is_dir() && p.canonicalize().is_ok_and(|real| real == *p)
            })
    }
    pub fn policy(&self, repo_slug: &str) -> Policy {
        if self.wakeup_policy == Policy::AutoDispatch && self.workspace(repo_slug).is_none() {
            Policy::ProjectAndConfirm
        } else {
            self.wakeup_policy
        }
    }

    pub fn projection(&self, n: &Node) -> Value {
        let project = self
            .project_id
            .as_ref()
            .filter(|p| !p.trim().is_empty())
            .cloned()
            .unwrap_or_else(|| {
                format!(
                    "meshrix-{}-{}-{}",
                    sanitize(&n.organization_id),
                    sanitize(&n.repo_slug),
                    sanitize(&n.plan_id)
                )
            });
        let mut plan = sanitize(&n.plan_id);
        if !plan.starts_with("plan-") {
            plan.insert_str(0, "plan-")
        }
        let acceptance = if n.acceptance_criteria.is_empty() {
            json!(["Pass repository verification"])
        } else {
            json!(n.acceptance_criteria)
        };
        json!({
            "projectId":project, "planId":plan,"workspacePath":self.workspace(&n.repo_slug),
            "authorityRef":format!("plugin:{PLUGIN_ID}:org:{}",sanitize(&n.organization_id)),
            "source":{"sourceId":format!("meshrix-{}-{}",n.organization_id,n.plan_id),
                "sourceKind":"organizational-virtual-node","locator":n.source_locator},
            "virtualNode":{"workItemId":n.node_id,"title":n.title,
                "outcome":if n.outcome.trim().is_empty(){&n.title}else{&n.outcome},
                "acceptance":acceptance,"roles":[{"roleId":"developer","scope":"work-item"}],
                "sourceAnchor":format!("node:{}",n.node_id)},
            "wakeupPolicy":self.policy(&n.repo_slug)
        })
    }
}

pub fn page(
    settings: &Settings,
    inbox: &BTreeMap<String, Card>,
    generation: u64,
    authenticated: bool,
) -> Value {
    let rows:Vec<_>=inbox.iter().map(|(id,node)|{
        let bound=settings.workspace(&node.repo_slug).is_some();
        let can_start=settings.policy(&node.repo_slug)==Policy::ProjectAndConfirm && node.status==Status::Ready && bound;
        let actions=if can_start {json!([{"id":"node.confirm","label":"确认启动","targetId":id,"style":"primary"}])}else{json!([])};
        let status=if node.status==Status::InProgress{"进行中"}else if !bound && settings.wakeup_policy!=Policy::NotifyOnly{"请绑定工作区"}else{"待处理"};
        json!({"id":id,"cells":{"repo":node.repo_slug,"title":node.title,"status":status},"actions":actions})
    }).collect();
    json!({
        "schema":"licoup.ui.page-resource.v1","pluginId":PLUGIN_ID,"generation":generation,
        "title":PLUGIN_DISPLAY_NAME,"badgeCount":rows.len(),
        "banner":{"tone":if authenticated {"info"}else{"neutral"},"title":if authenticated {"Meshrix Cloud"}else{"请使用 Lico 登录 Meshrix Cloud"},
        "actions":[{"id":"auth.reload","label":"重新读取登录凭据","style":"secondary"}]},
        "sections":[
            {"id":"inbox","kind":"table","title":"组织任务收件箱",
            "columns":[{"key":"repo","label":"仓库"},{"key":"title","label":"任务"},{"key":"status","label":"状态"}],"rows":rows},
            {"id":"plugin-settings","kind":"settings","title":"唤醒与本地工作区","submitActionId":"settings.update",
            "fields":[
                {"id":"wakeupPolicy","label":"唤醒策略 (notify_only / project_and_confirm / auto_dispatch)","type":"text","value":settings.wakeup_policy},
                {"id":"projectId","label":"自定义项目 ID（可选）","type":"text","value":settings.project_id.as_deref().unwrap_or("")},
                {"id":"agentId","label":"本地 Agent ID（可选）","type":"text","value":settings.agent_id.as_deref().unwrap_or("")},
                {"id":"roleProfile","label":"Agent Profile（可选）","type":"text","value":settings.role_profile.as_deref().unwrap_or("")},
                {"id":"workspaces","label":"仓库与本地绝对路径绑定（JSON 对象）","type":"text","value":json!(settings.workspaces).to_string()}
            ]}
        ]
    })
}
