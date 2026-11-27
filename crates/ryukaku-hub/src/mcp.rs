use std::collections::BTreeMap;

use ryukaku_proto::{AccessTier, Action, ApprovalResolution, ExecuteOutcome};
use serde_json::{Value, json};

use crate::HubState;

const MCP_PROTOCOL_VERSION: &str = "2025-06-18";

/// Handles standard MCP JSON-RPC 2.0 requests (`POST /mcp`).
pub async fn handle_mcp_jsonrpc(state: &HubState, raw_body: &[u8]) -> Value {
    handle_mcp_jsonrpc_with_session(state, None, raw_body).await
}

pub async fn handle_mcp_jsonrpc_with_session(
    state: &HubState,
    session_id: Option<&str>,
    raw_body: &[u8],
) -> Value {
    let req: Value = match serde_json::from_slice(raw_body) {
        Ok(v) => v,
        Err(e) => {
            return json!({
                "jsonrpc": "2.0",
                "id": null,
                "error": { "code": -32700, "message": format!("parse error: {e}") }
            });
        }
    };

    let id = req.get("id").cloned().unwrap_or(Value::Null);
    let method = req.get("method").and_then(Value::as_str).unwrap_or("");
    let params = req.get("params").cloned().unwrap_or_else(|| json!({}));

    match method {
        "initialize" => json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "capabilities": { "tools": {} },
                "serverInfo": { "name": "ryukaku-hub", "version": env!("CARGO_PKG_VERSION") }
            }
        }),

        "notifications/initialized" => json!({ "jsonrpc": "2.0", "id": id, "result": {} }),

        "tools/list" => json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": { "tools": tool_definitions() }
        }),

        "tools/call" => {
            let name = params.get("name").and_then(Value::as_str).unwrap_or("");
            let args = params
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));
            let (text, is_error) = dispatch_tool(state, session_id, name, args).await;
            json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "content": [{ "type": "text", "text": text }],
                    "isError": is_error
                }
            })
        }

        _ => json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": { "code": -32601, "message": format!("unknown method `{method}`") }
        }),
    }
}

fn tool_definitions() -> Value {
    json!([
        {
            "name": "ryukaku_list_devices",
            "description": "List online devices, their trust zones, hardware resources, and capabilities.",
            "inputSchema": { "type": "object", "properties": {} }
        },
        {
            "name": "ryukaku_approval_wait",
            "description": "Wait up to 45 seconds for a pending user-signed approval to resolve (call again if state is still `pending`).",
            "inputSchema": {
                "type": "object",
                "required": ["approval_id"],
                "properties": {
                    "approval_id": { "type": "string" },
                    "timeout_secs": { "type": "integer" }
                }
            }
        },
        {
            "name": "ryukaku_fs_read",
            "description": "Read a file inside an allowed workspace on a target device (output secrets are auto-redacted).",
            "inputSchema": {
                "type": "object",
                "required": ["device_id", "path"],
                "properties": {
                    "device_id": { "type": "string" },
                    "path": { "type": "string" },
                    "max_bytes": { "type": "integer" }
                }
            }
        },
        {
            "name": "ryukaku_fs_list",
            "description": "List directory entries inside an allowed workspace on a target device.",
            "inputSchema": {
                "type": "object",
                "required": ["device_id", "path"],
                "properties": {
                    "device_id": { "type": "string" },
                    "path": { "type": "string" }
                }
            }
        },
        {
            "name": "ryukaku_fs_write",
            "description": "Atomically write a file on a target device (may require user Ed25519 approval if sensitive or tainted).",
            "inputSchema": {
                "type": "object",
                "required": ["device_id", "path", "content"],
                "properties": {
                    "device_id": { "type": "string" },
                    "path": { "type": "string" },
                    "content": { "type": "string" },
                    "expected_sha256": { "type": "string" },
                    "create_dirs": { "type": "boolean" }
                }
            }
        },
        {
            "name": "ryukaku_exec",
            "description": "Execute a binary with explicit argv[] arguments on a target device (non-allowlisted commands require user signature).",
            "inputSchema": {
                "type": "object",
                "required": ["device_id", "bin"],
                "properties": {
                    "device_id": { "type": "string" },
                    "bin": { "type": "string" },
                    "args": { "type": "array", "items": { "type": "string" } },
                    "cwd": { "type": "string" },
                    "timeout_secs": { "type": "integer" },
                    "async_job": { "type": "boolean" }
                }
            }
        },
        {
            "name": "ryukaku_job_poll",
            "description": "Poll incremental output, structured delegated-agent events, and exit status of an async job.",
            "inputSchema": {
                "type": "object",
                "required": ["device_id", "job_id"],
                "properties": {
                    "device_id": { "type": "string" },
                    "job_id": { "type": "string" },
                    "offset": { "type": "integer" }
                }
            }
        },
        {
            "name": "ryukaku_job_kill",
            "description": "Terminate a running async job or delegated task on a target device.",
            "inputSchema": {
                "type": "object",
                "required": ["device_id", "job_id"],
                "properties": {
                    "device_id": { "type": "string" },
                    "job_id": { "type": "string" }
                }
            }
        },
        {
            "name": "ryukaku_transfer_file",
            "description": "Constant-memory E2E encrypted (X25519 + ChaCha20-Poly1305) cross-device file transfer. Hub relays only opaque ciphertext and file contents never enter LLM context.",
            "inputSchema": {
                "type": "object",
                "required": ["src_device", "src_path", "dst_device", "dst_path"],
                "properties": {
                    "src_device": { "type": "string" },
                    "src_path": { "type": "string" },
                    "dst_device": { "type": "string" },
                    "dst_path": { "type": "string" },
                    "create_dirs": { "type": "boolean" }
                }
            }
        },
        {
            "name": "ryukaku_wake_device",
            "description": "Ask a LAN relay device (e.g. Raspberry Pi/NAS with wol.enabled=true) to send a Wake-on-LAN magic packet to a pre-registered sleeping machine.",
            "inputSchema": {
                "type": "object",
                "required": ["device_id", "target_name"],
                "properties": {
                    "device_id": { "type": "string" },
                    "target_name": { "type": "string" }
                }
            }
        },
        {
            "name": "ryukaku_delegate_task",
            "description": "Delegate a complex task to a local coding agent (claude/codex) inside an isolated git worktree with structured NDJSON output.",
            "inputSchema": {
                "type": "object",
                "required": ["device_id", "workspace", "agent", "goal"],
                "properties": {
                    "device_id": { "type": "string" },
                    "workspace": { "type": "string" },
                    "agent": { "type": "string" },
                    "goal": { "type": "string" },
                    "mode_ceiling": { "type": "string", "enum": ["read_only", "workspace_write", "privileged"] },
                    "timeout_secs": { "type": "integer" },
                    "use_worktree": { "type": "boolean" }
                }
            }
        },
        {
            "name": "ryukaku_worktree_merge",
            "description": "Merge changes from a completed delegated Git worktree (`.ryukaku-worktrees/task-*`) back into the main workspace repository (optionally auto-committing edits and cleaning up the worktree).",
            "inputSchema": {
                "type": "object",
                "required": ["device_id", "workspace", "worktree_path"],
                "properties": {
                    "device_id": { "type": "string" },
                    "workspace": { "type": "string" },
                    "worktree_path": { "type": "string" },
                    "target_branch": { "type": "string" },
                    "auto_commit": { "type": "boolean" },
                    "cleanup": { "type": "boolean" }
                }
            }
        },
        {
            "name": "ryukaku_worktree_cleanup",
            "description": "Explicitly remove a delegated Git worktree (or prune all inactive `.ryukaku-worktrees/task-*` worktrees in the workspace when `worktree_path` is omitted) and delete temporary `ryukaku-task-*` branches.",
            "inputSchema": {
                "type": "object",
                "required": ["device_id", "workspace"],
                "properties": {
                    "device_id": { "type": "string" },
                    "workspace": { "type": "string" },
                    "worktree_path": { "type": "string" },
                    "force": { "type": "boolean" }
                }
            }
        }
    ])
}

async fn dispatch_tool(
    state: &HubState,
    session_id: Option<&str>,
    name: &str,
    args: Value,
) -> (String, bool) {
    if name == "ryukaku_list_devices" {
        let manifests = state.connected_manifests();
        let text = serde_json::to_string_pretty(&manifests).unwrap_or_else(|_| "[]".to_owned());
        return (text, false);
    }

    if name == "ryukaku_approval_wait" {
        let Some(approval_id) = args.get("approval_id").and_then(Value::as_str) else {
            return (
                "missing required string argument `approval_id`".to_owned(),
                true,
            );
        };
        let timeout_secs = args
            .get("timeout_secs")
            .and_then(Value::as_u64)
            .unwrap_or(30);
        return match state.wait_for_approval(approval_id, timeout_secs).await {
            Ok(resolution) => {
                let is_err = matches!(
                    resolution,
                    ApprovalResolution::Rejected { .. } | ApprovalResolution::Expired { .. }
                );
                let text = serde_json::to_string_pretty(&resolution)
                    .unwrap_or_else(|_| "{\"state\":\"error\"}".to_owned());
                (text, is_err)
            }
            Err(msg) => (msg, true),
        };
    }

    if name == "ryukaku_transfer_file" {
        let req_str = |k: &str| -> Result<&str, String> {
            args.get(k)
                .and_then(Value::as_str)
                .ok_or_else(|| format!("missing required string argument `{k}`"))
        };
        let (Ok(src_dev), Ok(src_path), Ok(dst_dev), Ok(dst_path)) = (
            req_str("src_device"),
            req_str("src_path"),
            req_str("dst_device"),
            req_str("dst_path"),
        ) else {
            return (
                "ryukaku_transfer_file requires `src_device`, `src_path`, `dst_device`, `dst_path`"
                    .to_owned(),
                true,
            );
        };
        let create_dirs = args
            .get("create_dirs")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        return match state
            .orchestrate_e2e_transfer(
                session_id,
                src_dev,
                src_path,
                dst_dev,
                dst_path,
                create_dirs,
            )
            .await
        {
            Ok(outcome) => {
                let is_err = matches!(
                    outcome,
                    ExecuteOutcome::Denied { .. } | ExecuteOutcome::Error { .. }
                );
                let text = serde_json::to_string_pretty(&outcome)
                    .unwrap_or_else(|_| "{\"status\":\"error\"}".to_owned());
                (text, is_err)
            }
            Err(msg) => (msg, true),
        };
    }

    let Some(device_id) = args.get("device_id").and_then(Value::as_str) else {
        return (
            "missing required string argument `device_id`".to_owned(),
            true,
        );
    };

    let action = match parse_action(name, &args) {
        Ok(a) => a,
        Err(msg) => return (msg, true),
    };

    let envelope = match state.sign_mcp_envelope_for(session_id, device_id, action) {
        Ok(e) => e,
        Err(msg) => return (msg, true),
    };

    match state.dispatch_envelope(envelope).await {
        Ok(outcome) => {
            let is_err = matches!(
                outcome,
                ExecuteOutcome::Denied { .. } | ExecuteOutcome::Error { .. }
            );
            let text = serde_json::to_string_pretty(&outcome)
                .unwrap_or_else(|_| "{\"status\":\"error\"}".to_owned());
            (text, is_err)
        }
        Err(msg) => (msg, true),
    }
}

fn parse_action(name: &str, args: &Value) -> Result<Action, String> {
    let req_str = |k: &str| -> Result<String, String> {
        args.get(k)
            .and_then(Value::as_str)
            .map(str::to_owned)
            .ok_or_else(|| format!("missing required string argument `{k}`"))
    };

    match name {
        "ryukaku_fs_read" => Ok(Action::FsRead {
            path: req_str("path")?,
            max_bytes: args.get("max_bytes").and_then(Value::as_u64),
        }),
        "ryukaku_fs_list" => Ok(Action::FsList {
            path: req_str("path")?,
            max_entries: args
                .get("max_entries")
                .and_then(Value::as_u64)
                .and_then(|v| u32::try_from(v).ok()),
        }),
        "ryukaku_fs_write" => Ok(Action::FsWrite {
            path: req_str("path")?,
            content: req_str("content")?,
            expected_sha256: args
                .get("expected_sha256")
                .and_then(Value::as_str)
                .map(str::to_owned),
            create_dirs: args
                .get("create_dirs")
                .and_then(Value::as_bool)
                .unwrap_or(false),
        }),
        "ryukaku_exec" => {
            let bin = req_str("bin")?;
            let argv = args
                .get("args")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .map(str::to_owned)
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default();
            Ok(Action::Exec {
                bin,
                args: argv,
                cwd: args.get("cwd").and_then(Value::as_str).map(str::to_owned),
                timeout_secs: args.get("timeout_secs").and_then(Value::as_u64),
                env: BTreeMap::new(),
                async_job: args
                    .get("async_job")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
            })
        }
        "ryukaku_job_poll" => Ok(Action::JobPoll {
            job_id: req_str("job_id")?,
            offset: args.get("offset").and_then(Value::as_u64).unwrap_or(0),
        }),
        "ryukaku_job_kill" => Ok(Action::JobKill {
            job_id: req_str("job_id")?,
        }),
        "ryukaku_wake_device" => Ok(Action::WakeOnLan {
            target_name: req_str("target_name")?,
        }),
        "ryukaku_delegate_task" => {
            let ceiling = args
                .get("mode_ceiling")
                .and_then(Value::as_str)
                .and_then(AccessTier::parse)
                .unwrap_or(AccessTier::WorkspaceWrite);
            Ok(Action::DelegateTask {
                workspace: req_str("workspace")?,
                agent: req_str("agent")?,
                goal: req_str("goal")?,
                mode_ceiling: ceiling,
                timeout_secs: args.get("timeout_secs").and_then(Value::as_u64),
                use_worktree: args
                    .get("use_worktree")
                    .and_then(Value::as_bool)
                    .unwrap_or(true),
            })
        }
        "ryukaku_worktree_merge" => Ok(Action::WorktreeMerge {
            workspace: req_str("workspace")?,
            worktree_path: req_str("worktree_path")?,
            target_branch: args
                .get("target_branch")
                .and_then(Value::as_str)
                .map(str::to_owned),
            auto_commit: args
                .get("auto_commit")
                .and_then(Value::as_bool)
                .unwrap_or(true),
            cleanup: args.get("cleanup").and_then(Value::as_bool).unwrap_or(true),
        }),
        "ryukaku_worktree_cleanup" => Ok(Action::WorktreeCleanup {
            workspace: req_str("workspace")?,
            worktree_path: args
                .get("worktree_path")
                .and_then(Value::as_str)
                .map(str::to_owned),
            force: args.get("force").and_then(Value::as_bool).unwrap_or(false),
        }),
        other => Err(format!("unknown MCP tool `{other}`")),
    }
}
