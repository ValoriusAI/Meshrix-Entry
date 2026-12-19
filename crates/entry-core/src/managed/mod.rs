//! Managed Endpoint runtime — `meshrix.managed-endpoint/1`.
//!
//! One canonical local runtime owns credential custody, the durable journal
//! and execution. GUI/CLI controls attach over the authenticated local
//! service boundary; an unconfigured client stays startable and reports
//! unconfigured.

pub mod config;
pub mod defense;
pub mod journal;
pub mod mailbox;
pub mod mailbox_rpc;
pub mod pipeline;
pub mod policy_v2;
pub mod publication;
pub mod runtime;
pub mod schema;
pub mod service;
pub mod signature;
pub mod transport;
pub mod wake;
pub mod wire;

#[cfg(test)]
mod tests;

#[cfg(test)]
mod test_hooks;
