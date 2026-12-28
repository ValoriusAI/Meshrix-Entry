//! Managed Endpoint runtime — `meshrix.managed-endpoint/1`.
//!
//! One canonical local runtime owns credential custody, the durable journal
//! and execution. GUI/CLI controls attach over the authenticated local
//! service boundary; an unconfigured client stays startable and reports
//! unconfigured.

pub mod config;
pub mod coordination;
pub mod defense;
pub mod drain;
pub mod gc;
pub mod journal;
pub mod mailbox;
pub mod mailbox_rpc;
pub mod pipeline;
pub mod policy_v2;
pub mod prestage;
pub mod publication;
#[cfg(feature = "local-agent-runtime")]
pub mod runtime;
pub mod schema;
pub mod service;
pub mod signature;
pub mod transport;
pub mod wake;
pub mod wire;

#[cfg(all(test, feature = "local-agent-runtime"))]
#[cfg(test)]
mod tests;

#[cfg(test)]
#[cfg_attr(not(feature = "local-agent-runtime"), allow(dead_code))]
mod test_hooks;
