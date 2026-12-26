//! Local stdio JSON-RPC 2.0 & Model Context Protocol (MCP) active scanner
//! server for the durable Endpoint Mailbox (`meshrix-entry mailbox mcp`).
//!
//! Scheduled local Agents connect over stdio (supporting both newline-delimited
//! JSON and `Content-Length` framing) to list, read, claim, apply validated
//! text patches, inspect pipeline checkpoint state, and acknowledge Mailbox
//! items without requiring cloud push inside MCP.

use std::io::{BufRead, Write};
use std::path::{Path, PathBuf};

use serde_json::{json, Value};

use crate::error::{entry_error, EntryError, Result};

use super::mailbox::{
    MailboxItemKind, MailboxItemState, MailboxListFilter, MailboxStore,
    DEFAULT_MAILBOX_CLAIM_LEASE_MS,
};
use super::pipeline::{
    apply_mailbox_patch_in_worktree, list_pipeline_ledgers, load_pipeline_ledger,
};

const DEFAULT_MCP_PROTOCOL_VERSION: &str = "2024-11-05";
const MAX_RPC_MESSAGE_BYTES: usize = 512 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FramingMode {
    Ndjson,
    ContentLength,
}

/// Run the synchronous stdio JSON-RPC 2.0 / MCP loop until EOF.
pub fn serve_mailbox_stdio<R: BufRead, W: Write>(
    data_dir: &Path,
    mut reader: R,
    mut writer: W,
) -> Result<()> {
    let mailbox = MailboxStore::open(data_dir)?;
    while let Some((framing, raw_msg)) = read_next_message(&mut reader)? {
        let parsed: Value = match serde_json::from_slice(&raw_msg) {
            Ok(v) => v,
            Err(err) => {
                let resp = jsonrpc_error(Value::Null, -32700, &format!("Parse error: {err}"), None);
                write_message(&mut writer, framing, &resp)?;
                continue;
            }
        };

        if let Some(resp) = handle_rpc_request(data_dir, &mailbox, &parsed) {
            write_message(&mut writer, framing, &resp)?;
        }
    }
    Ok(())
}

/// Evaluate a single JSON-RPC 2.0 / MCP request object and return `Some(reply)`
/// for requests carrying an `id`, or `None` for notifications.
pub fn handle_rpc_request(
    data_dir: &Path,
    mailbox: &MailboxStore,
    request: &Value,
) -> Option<Value> {
    let Some(obj) = request.as_object() else {
        return Some(jsonrpc_error(
            Value::Null,
            -32600,
            "Invalid Request: expected JSON object.",
            None,
        ));
    };

    let has_id = obj.contains_key("id");
    let id = obj.get("id").cloned().unwrap_or(Value::Null);
    if obj.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
        return Some(jsonrpc_error(
            id,
            -32600,
            "Invalid Request: jsonrpc must equal '2.0'.",
            None,
        ));
    }
    let Some(method) = obj.get("method").and_then(Value::as_str) else {
        return Some(jsonrpc_error(
            id,
            -32600,
            "Invalid Request: missing string method.",
            None,
        ));
    };
    let params = obj.get("params").cloned().unwrap_or_else(|| json!({}));

    if !has_id && method.starts_with("notifications/") {
        return None;
    }

    let response = match method {
        "initialize" => {
            let requested_version = params
                .get("protocolVersion")
                .and_then(Value::as_str)
                .unwrap_or(DEFAULT_MCP_PROTOCOL_VERSION);
            jsonrpc_ok(
                id,
                json!({
                    "protocolVersion": requested_version,
                    "capabilities": {
                        "tools": {
                            "listChanged": false
                        }
                    },
                    "serverInfo": {
                        "name": "meshrix-entry-mailbox",
                        "version": env!("CARGO_PKG_VERSION")
                    }
                }),
            )
        }
        "ping" => jsonrpc_ok(id, json!({})),
        "tools/list" => jsonrpc_ok(id, json!({ "tools": mcp_tool_definitions() })),
        "tools/call" => {
            let Some(tool_name) = params.get("name").and_then(Value::as_str) else {
                return Some(jsonrpc_error(
                    id,
                    -32602,
                    "Missing string 'name' in tools/call params.",
                    None,
                ));
            };
            let args = params
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));
            match dispatch_scanner_operation(data_dir, mailbox, tool_name, &args) {
                Ok(result) => {
                    let rendered = serde_json::to_string_pretty(&result)
                        .unwrap_or_else(|_| result.to_string());
                    jsonrpc_ok(
                        id,
                        json!({
                            "content": [{ "type": "text", "text": rendered }],
                            "structuredContent": result,
                            "isError": false
                        }),
                    )
                }
                Err(err) => {
                    let err_obj = json!({
                        "code": err.code,
                        "message": err.message,
                    });
                    let rendered = serde_json::to_string_pretty(&err_obj)
                        .unwrap_or_else(|_| err_obj.to_string());
                    jsonrpc_ok(
                        id,
                        json!({
                            "content": [{ "type": "text", "text": rendered }],
                            "structuredContent": err_obj,
                            "isError": true
                        }),
                    )
                }
            }
        }
        "mailbox.list" | "mailbox.read" | "mailbox.claim" | "mailbox.ack"
        | "mailbox.applyPatch" | "pipeline.status" => {
            match dispatch_scanner_operation(data_dir, mailbox, method, &params) {
                Ok(result) => jsonrpc_ok(id, result),
                Err(err) => {
                    jsonrpc_error(id, -32000, &err.message, Some(json!({ "code": err.code })))
                }
            }
        }
        _ => {
            if !has_id {
                return None;
            }
            jsonrpc_error(id, -32601, &format!("Method not found: {method}"), None)
        }
    };

    if has_id {
        Some(response)
    } else {
        None
    }
}

fn dispatch_scanner_operation(
    data_dir: &Path,
    mailbox: &MailboxStore,
    op: &str,
    args: &Value,
) -> std::result::Result<Value, EntryError> {
    match op {
        "mailbox_list" | "mailbox.list" => {
            let kind = match args.get("kind").and_then(Value::as_str) {
                Some(raw) if !raw.is_empty() => {
                    Some(MailboxItemKind::parse(raw).ok_or_else(|| {
                        entry_error(
                            "mailbox_filter_invalid",
                            format!("Unknown mailbox kind '{raw}'."),
                        )
                    })?)
                }
                _ => None,
            };
            let state = match args.get("state").and_then(Value::as_str) {
                Some(raw) if !raw.is_empty() => {
                    Some(MailboxItemState::parse(raw).ok_or_else(|| {
                        entry_error(
                            "mailbox_filter_invalid",
                            format!("Unknown mailbox state '{raw}'."),
                        )
                    })?)
                }
                _ => None,
            };
            let limit = args
                .get("limit")
                .and_then(Value::as_u64)
                .map(|n| (n as usize).clamp(1, 512));
            let items = mailbox.list(&MailboxListFilter {
                kind,
                state,
                task_id: arg_str_opt(args, &["taskId", "task_id"]).map(str::to_string),
                workflow_id: arg_str_opt(args, &["workflowId", "workflow_id"]).map(str::to_string),
                limit,
            })?;
            Ok(json!({ "items": items }))
        }
        "mailbox_read" | "mailbox.read" => {
            let item_id = required_str_alias(args, &["itemId", "item_id"])?;
            let record = mailbox.read(item_id)?.ok_or_else(|| {
                entry_error("mailbox_item_not_found", "Mailbox item does not exist.")
            })?;
            Ok(json!({ "item": record }))
        }
        "mailbox_claim" | "mailbox.claim" => {
            let item_id = required_str_alias(args, &["itemId", "item_id"])?;
            let claimant = arg_str_opt(args, &["claimant"]).unwrap_or("local-agent");
            let lease_ms = arg_u64_opt(args, &["leaseMs", "lease_ms"])
                .unwrap_or(DEFAULT_MAILBOX_CLAIM_LEASE_MS);
            let record = mailbox.claim(item_id, claimant, lease_ms)?;
            Ok(json!({ "item": record }))
        }
        "mailbox_ack" | "mailbox.ack" => {
            let item_id = required_str_alias(args, &["itemId", "item_id"])?;
            let claimant = arg_str_opt(args, &["claimant"]);
            let claim_token = arg_str_opt(args, &["claimToken", "claim_token"]);
            let note = arg_str_opt(args, &["note"]);
            let applied_sha = arg_str_opt(args, &["appliedCommitSha", "applied_commit_sha"]);
            let record = mailbox.ack(item_id, claimant, claim_token, note, applied_sha)?;
            Ok(json!({ "item": record }))
        }
        "mailbox_apply_patch" | "mailbox.applyPatch" => {
            let item_id = required_str_alias(args, &["itemId", "item_id"])?;
            let worktree_raw =
                required_str_alias(args, &["worktreeDir", "worktree_dir", "worktree"])?;
            let worktree_path = PathBuf::from(worktree_raw);
            if !worktree_path.is_absolute() {
                return Err(entry_error(
                    "mailbox_worktree_invalid",
                    "worktreeDir must be an absolute local directory path.",
                ));
            }
            let task_id = arg_str_opt(args, &["taskId", "task_id"]);
            let snap = apply_mailbox_patch_in_worktree(
                data_dir,
                mailbox,
                item_id,
                &worktree_path,
                task_id,
            )?;
            Ok(json!({
                "itemId": item_id,
                "headSha": snap.head_sha,
                "treeSha": snap.tree_sha,
                "clean": snap.clean,
                "requiresPrivacyGateReaudit": true
            }))
        }
        "pipeline_status" | "pipeline.status" => {
            if let Some(task_id) = arg_str_opt(args, &["taskId", "task_id"]) {
                let ledger = load_pipeline_ledger(data_dir, task_id)?.ok_or_else(|| {
                    entry_error("pipeline_not_found", "Pipeline ledger does not exist.")
                })?;
                let reconcile = ledger.to_reconcile_request().ok();
                Ok(json!({
                    "pipeline": ledger,
                    "reconcile": reconcile,
                }))
            } else {
                let pipelines = list_pipeline_ledgers(data_dir)?;
                Ok(json!({ "pipelines": pipelines }))
            }
        }
        _ => Err(entry_error(
            "mailbox_tool_unknown",
            format!("Unsupported mailbox scanner tool '{op}'."),
        )),
    }
}

fn arg_str_opt<'a>(args: &'a Value, keys: &[&str]) -> Option<&'a str> {
    keys.iter().find_map(|key| {
        args.get(*key)
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
    })
}

fn arg_u64_opt(args: &Value, keys: &[&str]) -> Option<u64> {
    keys.iter()
        .find_map(|key| args.get(*key).and_then(Value::as_u64))
}

fn required_str_alias<'a>(
    args: &'a Value,
    keys: &[&str],
) -> std::result::Result<&'a str, EntryError> {
    arg_str_opt(args, keys).ok_or_else(|| {
        let primary = keys.first().copied().unwrap_or("value");
        entry_error(
            "mailbox_argument_missing",
            format!("Required string parameter '{primary}' is missing."),
        )
    })
}

fn mcp_tool_definitions() -> Value {
    json!([
        {
            "name": "mailbox_list",
            "description": "List inbound durable Endpoint Mailbox items (policies, dispatches, step-ready events, verdicts, unified text patches, and approval conclusions).",
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "kind": { "type": "string", "enum": ["policy", "dispatch", "step-ready", "verdict", "patch", "approval"] },
                    "state": { "type": "string", "enum": ["pending", "claimed", "acked"] },
                    "taskId": { "type": "string" },
                    "workflowId": { "type": "string" },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 512 }
                }
            }
        },
        {
            "name": "mailbox_read",
            "description": "Read a durable Endpoint Mailbox item by itemId, including decoded UTF-8 text for unified git patches.",
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "required": ["itemId"],
                "properties": {
                    "itemId": { "type": "string" }
                }
            }
        },
        {
            "name": "mailbox_claim",
            "description": "Claim an unacknowledged Mailbox item under a bounded lease token for active processing.",
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "required": ["itemId"],
                "properties": {
                    "itemId": { "type": "string" },
                    "claimant": { "type": "string" },
                    "leaseMs": { "type": "integer", "minimum": 1000, "maximum": 3600000 }
                }
            }
        },
        {
            "name": "mailbox_ack",
            "description": "Acknowledge completion of a Mailbox item.",
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "required": ["itemId"],
                "properties": {
                    "itemId": { "type": "string" },
                    "claimant": { "type": "string" },
                    "claimToken": { "type": "string" },
                    "note": { "type": "string" },
                    "appliedCommitSha": { "type": "string" }
                }
            }
        },
        {
            "name": "mailbox_apply_patch",
            "description": "Apply a validated <=128 KiB unified git text patch from the Mailbox in an isolated worktree and mark the pipeline for mandatory privacy-gate re-audit.",
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "required": ["itemId", "worktreeDir"],
                "properties": {
                    "itemId": { "type": "string" },
                    "worktreeDir": { "type": "string" },
                    "taskId": { "type": "string" }
                }
            }
        },
        {
            "name": "pipeline_status",
            "description": "Inspect ordered meshrix.policy.v2 pipeline stage checkpoints and offline reconcile state.",
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "taskId": { "type": "string" }
                }
            }
        }
    ])
}

fn jsonrpc_ok(id: Value, result: Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result,
    })
}

fn jsonrpc_error(id: Value, code: i32, message: &str, data: Option<Value>) -> Value {
    let mut err = json!({
        "code": code,
        "message": message,
    });
    if let Some(d) = data {
        err["data"] = d;
    }
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": err,
    })
}

fn read_next_message<R: BufRead>(reader: &mut R) -> Result<Option<(FramingMode, Vec<u8>)>> {
    loop {
        let mut line = String::new();
        let n = reader.read_line(&mut line).map_err(|e| {
            entry_error("mailbox_rpc_read_failed", "Failed reading stdio JSON-RPC.").caused_by(e)
        })?;
        if n == 0 {
            return Ok(None);
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.starts_with('{') {
            if line.len() > MAX_RPC_MESSAGE_BYTES {
                return Err(entry_error(
                    "mailbox_rpc_message_too_large",
                    "JSON-RPC line exceeds 512 KiB budget.",
                ));
            }
            return Ok(Some((FramingMode::Ndjson, trimmed.as_bytes().to_vec())));
        }

        // Parse LSP-style `Content-Length: <bytes>` header block.
        let mut content_length: Option<usize> = None;
        let mut current = trimmed.to_string();
        loop {
            if let Some((k, v)) = current.split_once(':') {
                if k.trim().eq_ignore_ascii_case("content-length") {
                    content_length = v.trim().parse::<usize>().ok();
                }
            }
            let mut next_header = String::new();
            let read_h = reader.read_line(&mut next_header).map_err(|e| {
                entry_error("mailbox_rpc_read_failed", "Failed reading stdio header.").caused_by(e)
            })?;
            if read_h == 0 || next_header == "\r\n" || next_header == "\n" {
                break;
            }
            current = next_header.trim().to_string();
        }
        let len = content_length.ok_or_else(|| {
            entry_error(
                "mailbox_rpc_framing_invalid",
                "Missing valid Content-Length header on stdio stream.",
            )
        })?;
        if len == 0 || len > MAX_RPC_MESSAGE_BYTES {
            return Err(entry_error(
                "mailbox_rpc_message_too_large",
                "Content-Length exceeds 512 KiB budget.",
            ));
        }
        let mut body = vec![0u8; len];
        reader.read_exact(&mut body).map_err(|e| {
            entry_error(
                "mailbox_rpc_read_failed",
                "Unexpected EOF reading frame body.",
            )
            .caused_by(e)
        })?;
        return Ok(Some((FramingMode::ContentLength, body)));
    }
}

fn write_message<W: Write>(writer: &mut W, framing: FramingMode, payload: &Value) -> Result<()> {
    let bytes = serde_json::to_vec(payload).map_err(|e| {
        entry_error(
            "mailbox_rpc_write_failed",
            "Failed serializing JSON-RPC reply.",
        )
        .caused_by(e)
    })?;
    match framing {
        FramingMode::Ndjson => {
            writer.write_all(&bytes).map_err(|e| {
                entry_error("mailbox_rpc_write_failed", "Failed writing stdio reply.").caused_by(e)
            })?;
            writer.write_all(b"\n").map_err(|e| {
                entry_error("mailbox_rpc_write_failed", "Failed writing newline.").caused_by(e)
            })?;
        }
        FramingMode::ContentLength => {
            let header = format!("Content-Length: {}\r\n\r\n", bytes.len());
            writer.write_all(header.as_bytes()).map_err(|e| {
                entry_error("mailbox_rpc_write_failed", "Failed writing frame header.").caused_by(e)
            })?;
            writer.write_all(&bytes).map_err(|e| {
                entry_error("mailbox_rpc_write_failed", "Failed writing frame body.").caused_by(e)
            })?;
        }
    }
    writer.flush().map_err(|e| {
        entry_error("mailbox_rpc_write_failed", "Failed flushing stdio reply.").caused_by(e)
    })
}
