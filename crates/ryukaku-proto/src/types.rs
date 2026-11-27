use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

/// Monotonic permission tier: intersections always pick the minimum.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccessTier {
    Deny = 0,
    ReadOnly = 1,
    WorkspaceWrite = 2,
    Privileged = 3,
}

impl AccessTier {
    pub fn intersect(self, other: Self) -> Self {
        self.min(other)
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Deny => "deny",
            Self::ReadOnly => "read_only",
            Self::WorkspaceWrite => "workspace_write",
            Self::Privileged => "privileged",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "deny" => Some(Self::Deny),
            "read_only" | "read-only" => Some(Self::ReadOnly),
            "workspace_write" | "workspace-write" => Some(Self::WorkspaceWrite),
            "privileged" | "full-access" | "full_access" => Some(Self::Privileged),
            _ => None,
        }
    }
}

/// Trust classification of a device.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrustZone {
    Untrusted = 0,
    Dev = 1,
    Sensitive = 2,
}

/// Monotonic session taint level: once contaminated by untrusted data, it never downgrades.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TaintLevel {
    Clean = 0,
    ExternalData = 1,
}

impl TaintLevel {
    pub fn escalate(self, other: Self) -> Self {
        self.max(other)
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HostResources {
    pub cpu_count: u32,
    pub load_avg_1m: f64,
    pub mem_total_bytes: u64,
    pub mem_available_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gpu_summary: Option<String>,
    pub sampled_at: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DeviceManifest {
    pub device_id: String,
    pub hostname: String,
    pub os: String,
    pub arch: String,
    pub trust_zone: TrustZone,
    pub max_tier: AccessTier,
    pub capabilities: Vec<String>,
    pub tags: Vec<String>,
    pub resources: HostResources,
    pub delegation_enabled: bool,
    pub allowed_agents: Vec<String>,
}

/// Typed action primitives (no raw shell interpolation).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Action {
    SysInfo,
    FsRead {
        path: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        max_bytes: Option<u64>,
    },
    FsList {
        path: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        max_entries: Option<u32>,
    },
    FsWrite {
        path: String,
        content: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expected_sha256: Option<String>,
        #[serde(default)]
        create_dirs: bool,
    },
    Exec {
        bin: String,
        #[serde(default)]
        args: Vec<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cwd: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        timeout_secs: Option<u64>,
        #[serde(default)]
        env: BTreeMap<String, String>,
        #[serde(default)]
        async_job: bool,
    },
    JobPoll {
        job_id: String,
        #[serde(default)]
        offset: u64,
    },
    JobKill {
        job_id: String,
    },
    TransferSendInit {
        path: String,
        transfer_id: String,
        dst_device: String,
    },
    TransferRecvInit {
        path: String,
        transfer_id: String,
        src_device: String,
        peer_x25519_pub_hex: String,
        peer_kex_sig_hex: String,
        expected_sha256: String,
        total_bytes: u64,
        #[serde(default)]
        create_dirs: bool,
    },
    WakeOnLan {
        target_name: String,
    },
    DelegateTask {
        workspace: String,
        agent: String,
        goal: String,
        mode_ceiling: AccessTier,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        timeout_secs: Option<u64>,
        #[serde(default = "default_true")]
        use_worktree: bool,
    },
    WorktreeMerge {
        workspace: String,
        worktree_path: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        target_branch: Option<String>,
        #[serde(default = "default_true")]
        auto_commit: bool,
        #[serde(default = "default_true")]
        cleanup: bool,
    },
    WorktreeCleanup {
        workspace: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        worktree_path: Option<String>,
        #[serde(default)]
        force: bool,
    },
}

fn default_true() -> bool {
    true
}

impl Action {
    /// Human-readable summary shown on the user's approval device.
    pub fn human_summary(&self) -> String {
        match self {
            Self::SysInfo => "Read host resource telemetry".to_owned(),
            Self::FsRead { path, .. } => format!("Read file: {path}"),
            Self::FsList { path, .. } => format!("List directory: {path}"),
            Self::FsWrite { path, content, .. } => {
                format!("Write file: {path} ({} bytes)", content.len())
            }
            Self::Exec { bin, args, cwd, .. } => {
                let joined = if args.is_empty() {
                    bin.clone()
                } else {
                    format!("{bin} {}", args.join(" "))
                };
                match cwd {
                    Some(dir) => format!("Exec `{joined}` in `{dir}`"),
                    None => format!("Exec `{joined}`"),
                }
            }
            Self::JobPoll { job_id, offset } => format!("Poll job {job_id} from offset {offset}"),
            Self::JobKill { job_id } => format!("Kill job {job_id}"),
            Self::TransferSendInit {
                path,
                transfer_id,
                dst_device,
            } => format!("Send file `{path}` to `{dst_device}` (transfer {transfer_id})"),
            Self::TransferRecvInit {
                path,
                transfer_id,
                src_device,
                total_bytes,
                ..
            } => format!(
                "Receive file `{path}` from `{src_device}` ({total_bytes} bytes, transfer {transfer_id})"
            ),
            Self::WakeOnLan { target_name } => {
                format!("Send Wake-on-LAN magic packet to `{target_name}`")
            }
            Self::DelegateTask {
                workspace,
                agent,
                mode_ceiling,
                goal,
                ..
            } => {
                let preview: String = goal.chars().take(80).collect();
                format!(
                    "Delegate `{agent}` ({}) in `{workspace}`: {preview}",
                    mode_ceiling.as_str()
                )
            }
            Self::WorktreeMerge {
                workspace,
                worktree_path,
                target_branch,
                cleanup,
                ..
            } => {
                let target = target_branch.as_deref().unwrap_or("HEAD");
                format!(
                    "Merge worktree `{worktree_path}` into `{workspace}` ({target}, cleanup={cleanup})"
                )
            }
            Self::WorktreeCleanup {
                workspace,
                worktree_path,
                force,
            } => match worktree_path {
                Some(wt) => format!("Clean up worktree `{wt}` in `{workspace}` (force={force})"),
                None => format!("Prune all inactive worktrees in `{workspace}` (force={force})"),
            },
        }
    }
}

/// Short-lived capability grant signed by the user's root Ed25519 key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionGrant {
    pub version: u32,
    pub grant_id: String,
    pub session_pubkey: String,
    pub devices: BTreeMap<String, AccessTier>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub device_pubkeys: BTreeMap<String, String>,
    pub issued_at: u64,
    pub expires_at: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedSessionGrant {
    pub grant: SessionGrant,
    pub signer_pubkey: String,
    pub signature_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RpcRequestBody {
    pub request_id: String,
    pub device_id: String,
    pub action: Action,
    pub taint: TaintLevel,
    pub issued_at: u64,
    pub nonce_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedRpcEnvelope {
    pub grant: SignedSessionGrant,
    pub body: RpcRequestBody,
    pub session_sig_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PendingApprovalNotice {
    pub approval_id: String,
    pub device_id: String,
    pub action: Action,
    pub challenge_nonce_hex: String,
    pub action_digest_hex: String,
    pub expires_at: u64,
    pub taint: TaintLevel,
    pub summary: String,
    pub reason: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub device_pubkey: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub device_sig_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovalUnlock {
    pub approval_id: String,
    pub device_id: String,
    pub signer_pubkey: String,
    pub signature_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FsEntry {
    pub name: String,
    pub is_dir: bool,
    pub size_bytes: u64,
}

/// Structured event parsed from a delegated local coding agent's NDJSON stream (`claude`/`codex`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum DelegatedEvent {
    AssistantText {
        text: String,
    },
    ToolUse {
        tool: String,
        summary: String,
    },
    Completed {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        final_text: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cost_usd: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        duration_ms: Option<u64>,
        #[serde(default)]
        is_error: bool,
    },
}

/// Status of a pending or resolved user approval request (returned by `ryukaku_approval_wait` & HTTP API).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum ApprovalResolution {
    Pending {
        notice: PendingApprovalNotice,
    },
    Completed {
        approval_id: String,
        outcome: ExecuteOutcome,
    },
    Rejected {
        approval_id: String,
        reason: String,
    },
    Expired {
        approval_id: String,
    },
}

/// Non-secret metadata for an active Hub session grant.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionInfo {
    pub session_id: String,
    pub grant_id: String,
    pub signer_pubkey: String,
    pub devices: BTreeMap<String, AccessTier>,
    pub issued_at: u64,
    pub expires_at: u64,
    pub taint: TaintLevel,
    #[serde(default)]
    pub is_default: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ActionResult {
    SysInfo(HostResources),
    FsRead {
        content: String,
        sha256_hex: String,
        truncated: bool,
        redacted: bool,
    },
    FsList {
        entries: Vec<FsEntry>,
    },
    FsWrite {
        bytes_written: u64,
        sha256_hex: String,
    },
    ExecCompleted {
        exit_code: i32,
        stdout: String,
        stderr: String,
        duration_ms: u64,
        redacted: bool,
    },
    JobStarted {
        job_id: String,
    },
    JobStatus {
        job_id: String,
        running: bool,
        exit_code: Option<i32>,
        stdout_chunk: String,
        stderr_chunk: String,
        next_offset: u64,
        redacted: bool,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        structured_events: Vec<DelegatedEvent>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        final_summary: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        worktree_path: Option<String>,
    },
    JobKilled {
        job_id: String,
        killed: bool,
    },
    TransferReady {
        transfer_id: String,
        x25519_pub_hex: String,
        kex_sig_hex: String,
        total_bytes: u64,
        sha256_hex: String,
    },
    TransferCompleted {
        transfer_id: String,
        bytes_transferred: u64,
        sha256_hex: String,
    },
    WakeOnLanSent {
        target_name: String,
        broadcast_addr: String,
    },
    DelegatedTaskStarted {
        job_id: String,
        worktree_path: Option<String>,
        effective_tier: AccessTier,
    },
    WorktreeMerged {
        worktree_path: String,
        branch: String,
        target_branch: String,
        commit_sha: String,
        cleaned_up: bool,
    },
    WorktreeCleaned {
        removed_worktrees: Vec<String>,
        removed_branches: Vec<String>,
    },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum ExecuteOutcome {
    Success { result: ActionResult },
    ApprovalRequired { notice: PendingApprovalNotice },
    Denied { code: String, message: String },
    Error { message: String },
}

/// Wire protocol messages over the TLS 1.3 + Ed25519 authenticated channel.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "msg", rename_all = "snake_case")]
pub enum WireMessage {
    HelloChallenge {
        server_nonce_hex: String,
        hub_pubkey: String,
        hub_sig_hex: String,
    },
    HelloResponse {
        device_id: String,
        device_pubkey: String,
        client_nonce_hex: String,
        timestamp: u64,
        device_sig_hex: String,
        manifest: DeviceManifest,
    },
    HelloAck {
        accepted: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
    },
    Ping {
        ts: u64,
    },
    Pong {
        ts: u64,
        resources: HostResources,
    },
    ExecuteRequest(Box<SignedRpcEnvelope>),
    ExecuteResponse {
        request_id: String,
        outcome: ExecuteOutcome,
    },
    SubmitApproval {
        request_id: String,
        unlock: ApprovalUnlock,
    },
    TransferStart {
        transfer_id: String,
        peer_x25519_pub_hex: String,
        peer_kex_sig_hex: String,
    },
    TransferChunk {
        transfer_id: String,
        seq: u64,
        final_chunk: bool,
        ciphertext_b64: String,
    },
    TransferAck {
        transfer_id: String,
        ok: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        sha256_hex: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        error: Option<String>,
    },
    KillSwitch {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        grant_id: Option<String>,
        #[serde(default)]
        revoke_all_grants: bool,
        kill_all_jobs: bool,
        reason: String,
    },
    KillSwitchAck {
        revoked_grants: usize,
        killed_jobs: usize,
    },
}

/// Append-only tamper-evident hash-chained audit record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditRecord {
    pub seq: u64,
    pub timestamp: u64,
    pub event: String,
    pub device_id: Option<String>,
    pub grant_id: Option<String>,
    pub request_id: Option<String>,
    pub summary: String,
    pub outcome: String,
    pub prev_hash: String,
    pub hash: String,
}
