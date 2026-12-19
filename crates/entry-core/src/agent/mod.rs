//! Managed Agent execution bridge over `Virtual-Agent` (`0.2.0`),
//! `Agents-With-Profiles` (`0.3.0`), and `Agent-Hook-Engine` (`0.2.0`).
//!
//! Profile custody, tamper-evident `registry.seal.json` verification,
//! availability windows, and role-binding fallback chains belong to
//! `Virtual-Agent`; session adaptation belongs to `AwP` / `A4AA`; lifecycle
//! hook boundary rules belong to `AHE`; OS sandbox and credential stripping
//! belong to Meshrix Entry.

pub mod execution;
#[cfg(feature = "local-agent-runtime")]
pub mod secrets;
#[cfg(feature = "local-agent-runtime")]
pub mod virtual_bridge;

pub use execution::{prompt_envelope_text, select_sandbox_auto_option, VirtualCustodyReceipt};
#[cfg(feature = "local-agent-runtime")]
pub use virtual_bridge::{
    build_stage_hook_program, evaluate_tool_hook, inspect_virtual_agent_custody,
    verify_virtual_agent_seal, SealHealthState, VirtualAgentCustodySummary, VirtualAgentDirectory,
    VirtualAgentSealHealth, VirtualBindingSummary, VirtualProfileSummary,
};
