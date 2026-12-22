//! Meshrix Entry native core — shared domain for the managed-device CLI
//! and GPUI desktop shell.
//!
//! Module map:
//! - `error`        typed entry errors used by the managed and agent layers
//! - `b64`          strict base64url and standard Base64 helpers
//! - `keys`         post-quantum ML-DSA-87 / ML-KEM-1024 primitives, HKDF, fingerprints
//! - `envelope`     RFC 8785 JCS safe-integer canonicalizer & pq-mldsa87-v1 multi-signature envelopes
//! - `custody`      OS custody adapters: macOS Keychain, Windows DPAPI, encrypted file
//! - `private_fs`   private filesystem boundary: owned dirs, no-follow reads,
//!   atomic durable writes
//! - `sandbox`      cross-platform OS execution sandbox and self-escalation lock
//! - `terminal`     ANSI/VT terminal stream sanitizer neutralizing escape injection
//! - `managed`      managed-device product: configuration, durable journal,
//!   durable mailbox, meshrix.policy.v2 stage scheduler & reconcile, transport, and runtime
//! - `agent`        Virtual-Agent + AwP + AHE execution bridge

pub mod agent;
pub mod b64;
pub mod bootstrap;
pub mod custody;
pub mod envelope;
pub mod error;
pub mod keys;
pub mod managed;
pub mod private_fs;
pub mod sandbox;
pub mod terminal;

pub use error::{effect_outcome, EntryError, Result};
