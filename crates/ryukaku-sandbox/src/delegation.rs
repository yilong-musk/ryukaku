//! Structured local-agent invocation builder and NDJSON stream parser for `claude` and `codex`.
//! All extracted text is passed through `ryukaku_policy::redact_secrets` before leaving the device.

use ryukaku_policy::{RedactionPolicy, redact_secrets};
use ryukaku_proto::{AccessTier, DelegatedEvent};
use serde_json::Value;

use crate::SandboxError;

/// Builds structured, permission-capped CLI arguments for supported local coding agents.
pub fn build_delegated_invocation(
    agent: &str,
    goal: &str,
    effective_tier: AccessTier,
) -> Result<(String, Vec<String>), SandboxError> {
    match agent {
        "claude" => {
            let perm_mode = match effective_tier {
                AccessTier::Deny | AccessTier::ReadOnly => "plan",
                AccessTier::WorkspaceWrite | AccessTier::Privileged => "acceptEdits",
            };
            Ok((
                "claude".to_owned(),
                vec![
                    "-p".to_owned(),
                    goal.to_owned(),
                    "--output-format".to_owned(),
                    "stream-json".to_owned(),
                    "--verbose".to_owned(),
                    "--permission-mode".to_owned(),
                    perm_mode.to_owned(),
                ],
            ))
        }
        "codex" => {
            let sandbox_mode = match effective_tier {
                AccessTier::Deny | AccessTier::ReadOnly => "read-only",
                AccessTier::WorkspaceWrite => "workspace-write",
                AccessTier::Privileged => "danger-full-access",
            };
            Ok((
                "codex".to_owned(),
                vec![
                    "exec".to_owned(),
                    "--json".to_owned(),
                    "--sandbox".to_owned(),
                    sandbox_mode.to_owned(),
                    goal.to_owned(),
                ],
            ))
        }
        other => Err(SandboxError::PolicyViolation(format!(
            "unsupported delegated agent `{other}` (only `claude` and `codex` have verified tier-confinement flags)"
        ))),
    }
}

/// Parses Claude Code (`--output-format stream-json`) and Codex (`exec --json`) NDJSON output
/// into clean `DelegatedEvent`s, redacting secrets from every string.
/// Returns `(events, final_summary, did_redact)`.
pub fn parse_delegated_ndjson(
    stdout_text: &str,
    redaction: &RedactionPolicy,
) -> (Vec<DelegatedEvent>, Option<String>, bool) {
    let mut events = Vec::new();
    let mut final_summary = None;
    let mut any_redacted = false;

    for line in stdout_text.lines() {
        let trimmed = line.trim();
        if !trimmed.starts_with('{') {
            continue;
        }
        let Ok(val) = serde_json::from_str::<Value>(trimmed) else {
            continue;
        };
        let Some(kind) = val.get("type").and_then(Value::as_str) else {
            continue;
        };

        match kind {
            // Claude Code `stream-json` assistant messages & tool calls
            "assistant" => {
                if let Some(blocks) = val.pointer("/message/content").and_then(Value::as_array) {
                    for block in blocks {
                        let btype = block.get("type").and_then(Value::as_str).unwrap_or("");
                        if btype == "text"
                            && let Some(raw) = block.get("text").and_then(Value::as_str)
                            && !raw.trim().is_empty()
                        {
                            let (clean, r) = redact_secrets(redaction, raw);
                            any_redacted |= r;
                            events.push(DelegatedEvent::AssistantText { text: clean });
                        } else if btype == "tool_use"
                            && let Some(tool) = block.get("name").and_then(Value::as_str)
                        {
                            let input_preview = block
                                .get("input")
                                .map(|v| {
                                    let s = v.to_string();
                                    s.chars().take(160).collect::<String>()
                                })
                                .unwrap_or_default();
                            let (clean, r) = redact_secrets(redaction, &input_preview);
                            any_redacted |= r;
                            events.push(DelegatedEvent::ToolUse {
                                tool: tool.to_owned(),
                                summary: clean,
                            });
                        }
                    }
                }
            }

            // Claude Code `stream-json` terminal result
            "result" => {
                let raw_text = val.get("result").and_then(Value::as_str);
                let final_text = raw_text.map(|t| {
                    let (clean, r) = redact_secrets(redaction, t);
                    any_redacted |= r;
                    clean
                });
                if final_text.is_some() {
                    final_summary = final_text.clone();
                }
                events.push(DelegatedEvent::Completed {
                    final_text,
                    cost_usd: val.get("total_cost_usd").and_then(Value::as_f64),
                    duration_ms: val.get("duration_ms").and_then(Value::as_u64),
                    is_error: val
                        .get("is_error")
                        .and_then(Value::as_bool)
                        .unwrap_or(false),
                });
            }

            // Codex `exec --json` item events
            "item.completed" => {
                if let Some(item) = val.get("item") {
                    let itype = item.get("type").and_then(Value::as_str).unwrap_or("");
                    match itype {
                        "agent_message" => {
                            if let Some(raw) = item.get("text").and_then(Value::as_str) {
                                let (clean, r) = redact_secrets(redaction, raw);
                                any_redacted |= r;
                                final_summary = Some(clean.clone());
                                events.push(DelegatedEvent::AssistantText { text: clean });
                            }
                        }
                        "command_execution" => {
                            let cmd = item.get("command").and_then(Value::as_str).unwrap_or("");
                            let (clean, r) = redact_secrets(redaction, cmd);
                            any_redacted |= r;
                            events.push(DelegatedEvent::ToolUse {
                                tool: "command_execution".to_owned(),
                                summary: clean,
                            });
                        }
                        "file_change" => {
                            let preview = item.to_string().chars().take(160).collect::<String>();
                            let (clean, r) = redact_secrets(redaction, &preview);
                            any_redacted |= r;
                            events.push(DelegatedEvent::ToolUse {
                                tool: "file_change".to_owned(),
                                summary: clean,
                            });
                        }
                        _ => {}
                    }
                }
            }

            // Codex `exec --json` turn completion / error
            "turn.completed" => {
                events.push(DelegatedEvent::Completed {
                    final_text: final_summary.clone(),
                    cost_usd: None,
                    duration_ms: None,
                    is_error: false,
                });
            }

            "error" | "turn.failed" => {
                let raw_msg = val
                    .get("message")
                    .or_else(|| val.pointer("/error/message"))
                    .and_then(Value::as_str)
                    .unwrap_or("delegated agent error");
                let (clean, r) = redact_secrets(redaction, raw_msg);
                any_redacted |= r;
                final_summary = Some(clean.clone());
                events.push(DelegatedEvent::Completed {
                    final_text: Some(clean),
                    cost_usd: None,
                    duration_ms: None,
                    is_error: true,
                });
            }

            _ => {}
        }
    }

    (events, final_summary, any_redacted)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn redaction() -> RedactionPolicy {
        RedactionPolicy {
            enabled: true,
            redact_private_keys: true,
            redact_known_tokens: true,
            redact_env_assignments: true,
        }
    }

    #[test]
    fn parses_claude_and_codex_ndjson_with_secret_redaction() {
        let fake_key = format!("sk-proj-{}", "secret1234567890abcdef");
        let stream = format!(
            "{{\"type\":\"assistant\",\"message\":{{\"content\":[{{\"type\":\"text\",\"text\":\"Checking logs with {fake_key}\"}},{{\"type\":\"tool_use\",\"name\":\"Read\",\"input\":{{\"file_path\":\"/work/app.rs\"}}}}]}}}}\n\
             {{\"type\":\"result\",\"result\":\"Fixed bug cleanly\",\"total_cost_usd\":0.04,\"duration_ms\":3200,\"is_error\":false}}\n\
             {{\"type\":\"item.completed\",\"item\":{{\"type\":\"command_execution\",\"command\":\"cargo test\"}}}}\n\
             {{\"type\":\"item.completed\",\"item\":{{\"type\":\"agent_message\",\"text\":\"All tests green\"}}}}\n\
             {{\"type\":\"turn.completed\"}}\n"
        );
        let (events, summary, redacted) = parse_delegated_ndjson(&stream, &redaction());
        assert!(redacted);
        assert_eq!(events.len(), 6);
        assert_eq!(summary.as_deref(), Some("All tests green"));
        assert!(matches!(
            &events[0],
            DelegatedEvent::AssistantText { text } if !text.contains(&fake_key) && text.contains("[REDACTED:")
        ));
        assert!(matches!(
            &events[1],
            DelegatedEvent::ToolUse { tool, .. } if tool == "Read"
        ));
        assert!(matches!(
            &events[2],
            DelegatedEvent::Completed {
                duration_ms: Some(3200),
                is_error: false,
                ..
            }
        ));
    }

    #[test]
    fn caps_claude_and_codex_flags_by_effective_tier() -> Result<(), String> {
        let (_, claude_ro) = build_delegated_invocation("claude", "audit", AccessTier::ReadOnly)
            .map_err(|e| e.to_string())?;
        assert!(claude_ro.contains(&"plan".to_owned()));
        let (_, codex_ro) = build_delegated_invocation("codex", "audit", AccessTier::ReadOnly)
            .map_err(|e| e.to_string())?;
        assert!(codex_ro.contains(&"read-only".to_owned()));
        let (_, codex_rw) = build_delegated_invocation("codex", "fix", AccessTier::WorkspaceWrite)
            .map_err(|e| e.to_string())?;
        assert!(codex_rw.contains(&"workspace-write".to_owned()));
        assert!(build_delegated_invocation("unknown-cli", "fix", AccessTier::ReadOnly).is_err());
        Ok(())
    }
}
