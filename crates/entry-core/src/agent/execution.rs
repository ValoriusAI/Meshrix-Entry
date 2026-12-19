//! Neutral managed-execution contract shared by the `Virtual-Agent` / `AwP`
//! execution bridge, the `meshrix.policy.v2` multi-stage scheduler, and the
//! managed endpoint runtime.

use std::path::PathBuf;
use std::rc::Rc;

use futures_util::future::LocalBoxFuture;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::sync::oneshot;

use crate::Result;

use super::virtual_bridge::VirtualCustodyReceipt;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AgentExecutionSummary {
    pub id: String,
    pub display_name: String,
    pub description: Option<String>,
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detected: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transport: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExecutionPermissionOption {
    pub option_id: String,
    pub name: String,
    pub kind: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExecutionPermissionToolCall {
    pub tool_call_id: String,
    pub title: String,
    pub name: Option<String>,
    pub kind: Option<String>,
    pub status: Option<String>,
    pub content: Vec<ExecutionPermissionContent>,
    pub raw_input: Option<Value>,
    pub locations: Vec<ExecutionPermissionLocation>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExecutionPermissionContent {
    #[serde(rename = "type")]
    pub kind: String,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub text: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExecutionPermissionLocation {
    pub path: String,
    pub line: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExecutionPermissionPrompt {
    pub session_id: String,
    pub tool_call: ExecutionPermissionToolCall,
    pub options: Vec<ExecutionPermissionOption>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    tag = "outcome",
    rename_all = "camelCase",
    rename_all_fields = "camelCase"
)]
pub enum ExecutionPermissionResolution {
    Cancelled,
    Selected { option_id: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExecutionProgressKind {
    State,
    Message,
    Tool,
    Plan,
    Session,
}

/// Controlled execution, anti-pollution, and stage hook policy passed into an Agent turn.
#[derive(Debug, Clone)]
pub struct AgentExecutionSecurity {
    pub sandbox_plan: Option<crate::sandbox::SandboxPlan>,
    pub prompt_envelope: bool,
    pub strip_credentials: bool,
    pub verify_registry_seal: bool,
    pub git_environment_scrub: bool,
    pub allow_git_push: bool,
    pub hook_rule_pack_id: Option<String>,
}

impl Default for AgentExecutionSecurity {
    fn default() -> Self {
        Self {
            sandbox_plan: None,
            prompt_envelope: false,
            strip_credentials: true,
            verify_registry_seal: true,
            git_environment_scrub: true,
            allow_git_push: false,
            hook_rule_pack_id: None,
        }
    }
}

/// Callback surface the managed runtime and pipeline scheduler hand to every execution.
pub struct ExecutionHandlers {
    pub before_prompt: Box<dyn Fn() -> LocalBoxFuture<'static, Result<()>>>,
    pub on_progress:
        Box<dyn Fn(ExecutionProgressKind, String) -> LocalBoxFuture<'static, Result<()>>>,
    pub request_permission: Box<
        dyn Fn(
            ExecutionPermissionPrompt,
        ) -> LocalBoxFuture<'static, Result<ExecutionPermissionResolution>>,
    >,
    pub security: AgentExecutionSecurity,
}

#[derive(Debug, Default)]
pub struct ExecutionResult {
    pub stop_reason: String,
    pub text: String,
    pub cleanup_complete: bool,
    pub session_id: Option<String>,
    pub custody_receipt: Option<VirtualCustodyReceipt>,
}

pub struct Execution {
    pub cancel: Rc<dyn Fn() -> LocalBoxFuture<'static, ()>>,
    pub result: oneshot::Receiver<Result<ExecutionResult>>,
}

pub trait AgentExecutor {
    fn summary(&self) -> AgentExecutionSummary;
    #[allow(clippy::too_many_arguments)]
    fn start(
        &self,
        operation_id: &str,
        prompt: &str,
        model: Option<String>,
        effort: Option<String>,
        cwd: Option<PathBuf>,
        resume: Option<String>,
        handlers: ExecutionHandlers,
    ) -> Execution;
}

pub trait AgentDirectory {
    fn list(&self) -> LocalBoxFuture<'_, Result<Vec<AgentExecutionSummary>>>;
    fn get(&self, agent_id: &str) -> Option<Rc<dyn AgentExecutor>>;
}
