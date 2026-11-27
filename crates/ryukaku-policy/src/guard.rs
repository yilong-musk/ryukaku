use std::collections::{HashMap, VecDeque};
use std::path::{Path, PathBuf};

use ryukaku_crypto::{
    Ed25519Identity, Ed25519PublicKey, MAX_CLOCK_SKEW_SECS, MAX_GRANT_TTL_SECS,
    compute_action_digest, random_hex, sign_approval_notice, verify_approval, verify_rpc_envelope,
};
use ryukaku_proto::{
    AccessTier, Action, ApprovalUnlock, PendingApprovalNotice, SignedRpcEnvelope, TaintLevel,
    TrustZone, hex_encode,
};
use serde::{Deserialize, Serialize};

use crate::{
    DevicePolicy, LandlockMode, PolicyError, RedactionPolicy, WolTarget, check_path_access,
    normalize_lexical_path,
};

pub const DEFAULT_APPROVAL_TTL_SECS: u64 = 300;
const MAX_STORED_NONCES: usize = 32_768;
const NONCE_RETENTION_SECS: u64 = MAX_CLOCK_SKEW_SECS * 2 + 60;
const REVOCATION_RETENTION_SECS: u64 = MAX_GRANT_TTL_SECS + MAX_CLOCK_SKEW_SECS + 60;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RevocationSnapshot {
    #[serde(default)]
    pub revoked_grants: HashMap<String, u64>,
    #[serde(default)]
    pub revoke_all_issued_before: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DenyReason {
    HardDeniedPath {
        path: String,
        rule: String,
    },
    OutsideAllowedRoots {
        path: String,
    },
    HardDeniedBinary {
        bin: String,
    },
    InsufficientTier {
        required: AccessTier,
        effective: AccessTier,
    },
    DelegationDisabled,
    AgentNotAllowed {
        agent: String,
    },
    NestedDelegationForbidden,
    WolDisabled,
    WolTargetNotAllowed {
        target_name: String,
    },
    UntrustedPeerDevice {
        device_id: String,
    },
    InvalidArguments(String),
}

impl DenyReason {
    pub fn code(&self) -> &'static str {
        match self {
            Self::HardDeniedPath { .. } => "hard_denied_path",
            Self::OutsideAllowedRoots { .. } => "outside_allowed_roots",
            Self::HardDeniedBinary { .. } => "hard_denied_binary",
            Self::InsufficientTier { .. } => "insufficient_tier",
            Self::DelegationDisabled => "delegation_disabled",
            Self::AgentNotAllowed { .. } => "agent_not_allowed",
            Self::NestedDelegationForbidden => "nested_delegation_forbidden",
            Self::WolDisabled => "wol_disabled",
            Self::WolTargetNotAllowed { .. } => "wol_target_not_allowed",
            Self::UntrustedPeerDevice { .. } => "untrusted_peer_device",
            Self::InvalidArguments(_) => "invalid_arguments",
        }
    }

    pub fn message(&self) -> String {
        match self {
            Self::HardDeniedPath { path, rule } => {
                format!("path `{path}` is permanently blocked by hard_deny rule `{rule}`")
            }
            Self::OutsideAllowedRoots { path } => {
                format!("path `{path}` is outside allowed workspace roots")
            }
            Self::HardDeniedBinary { bin } => {
                format!("binary `{bin}` is permanently blocked by hard_deny_bins")
            }
            Self::InsufficientTier {
                required,
                effective,
            } => format!(
                "action requires tier `{}` but effective tier is `{}`",
                required.as_str(),
                effective.as_str()
            ),
            Self::DelegationDisabled => {
                "local agent delegation is disabled on this device".to_owned()
            }
            Self::AgentNotAllowed { agent } => {
                format!("agent `{agent}` is not in delegation.allowed_agents")
            }
            Self::NestedDelegationForbidden => {
                "nested delegation across devices is forbidden".to_owned()
            }
            Self::WolDisabled => "Wake-on-LAN relay is disabled on this device".to_owned(),
            Self::WolTargetNotAllowed { target_name } => {
                format!("WoL target `{target_name}` is not in wol.allowed_targets")
            }
            Self::UntrustedPeerDevice { device_id } => {
                format!(
                    "peer device `{device_id}` lacks a user-signed Ed25519 public key in SessionGrant.device_pubkeys"
                )
            }
            Self::InvalidArguments(msg) => msg.clone(),
        }
    }
}

/// Cryptographically verified request carrying the intersected effective permission tier.
#[derive(Debug, Clone)]
pub struct VerifiedRequest {
    pub request_id: String,
    pub grant_id: String,
    pub device_id: String,
    pub action: Action,
    pub effective_tier: AccessTier,
    pub taint: TaintLevel,
    pub action_digest_hex: String,
    pub grant_device_pubkeys: std::collections::BTreeMap<String, String>,
}

/// Execution constraints attached to every `ApprovedExecution` for `ryukaku-sandbox`.
#[derive(Debug, Clone)]
pub struct SandboxConstraints {
    pub allow_roots: Vec<PathBuf>,
    pub hard_deny_paths: Vec<String>,
    pub max_read_bytes: u64,
    pub max_write_bytes: u64,
    pub max_transfer_bytes: u64,
    pub run_as_user: Option<String>,
    pub landlock: LandlockMode,
    pub timeout_secs: u64,
    pub max_memory_mb: u64,
    pub require_git_worktree: bool,
    pub max_concurrent_tasks: usize,
    pub wol_target: Option<WolTarget>,
    pub peer_device_id: Option<String>,
    pub peer_device_pubkey: Option<Ed25519PublicKey>,
    pub redaction: RedactionPolicy,
}

/// Sealed execution capability token.
///
/// Because `_sealed` is private, NO external crate (not even `ryukaku-node` or `ryukaku-sandbox`)
/// can construct an `ApprovedExecution` directly—every execution MUST flow through `PolicyGuard`.
#[derive(Debug, Clone)]
pub struct ApprovedExecution {
    request_id: String,
    grant_id: String,
    device_id: String,
    action: Action,
    effective_tier: AccessTier,
    constraints: SandboxConstraints,
    _sealed: (),
}

impl ApprovedExecution {
    pub fn request_id(&self) -> &str {
        &self.request_id
    }

    pub fn grant_id(&self) -> &str {
        &self.grant_id
    }

    pub fn device_id(&self) -> &str {
        &self.device_id
    }

    pub fn action(&self) -> &Action {
        &self.action
    }

    pub fn effective_tier(&self) -> AccessTier {
        self.effective_tier
    }

    pub fn constraints(&self) -> &SandboxConstraints {
        &self.constraints
    }
}

/// Pending high-risk action awaiting an end-to-end Ed25519 signature from the user's trusted device.
/// Cannot be passed to `ryukaku-sandbox::execute` until unlocked with a valid signature.
#[derive(Debug, Clone)]
pub struct PendingApproval {
    pub notice: PendingApprovalNotice,
    request_id: String,
    grant_id: String,
    action: Action,
    effective_tier: AccessTier,
    constraints: SandboxConstraints,
}

impl PendingApproval {
    /// Consumes `self` (one-time use!) and verifies the user's Ed25519 approval signature
    /// against `pinned_user_keys`, bound to exact `action_digest` and `challenge_nonce`.
    pub fn unlock(
        self,
        unlock: &ApprovalUnlock,
        pinned_user_keys: &[Ed25519PublicKey],
        now_unix: u64,
    ) -> Result<ApprovedExecution, PolicyError> {
        verify_approval(unlock, &self.notice, pinned_user_keys, now_unix)?;
        Ok(ApprovedExecution {
            request_id: self.request_id,
            grant_id: self.grant_id,
            device_id: self.notice.device_id,
            action: self.action,
            effective_tier: self.effective_tier,
            constraints: self.constraints,
            _sealed: (),
        })
    }
}

/// Exhaustive policy evaluation outcome.
#[derive(Debug)]
pub enum PolicyDecision {
    Denied(DenyReason),
    RequireUserSignature(Box<PendingApprovalNotice>),
    Allowed(Box<ApprovedExecution>),
}

/// Stateful per-device security guard living inside `ryukaku-node`.
#[derive(Debug)]
pub struct PolicyGuard {
    policy: DevicePolicy,
    pinned_user_keys: Vec<Ed25519PublicKey>,
    device_identity: Option<Ed25519Identity>,
    allow_roots: Vec<PathBuf>,
    revoked_grants: HashMap<String, u64>,
    revoke_all_issued_before: Option<u64>,
    seen_grants: HashMap<String, u64>,
    seen_nonces: HashMap<String, u64>,
    nonce_order: VecDeque<(String, u64)>,
    pending: HashMap<String, PendingApproval>,
}

#[derive(Default)]
struct ExtraConstraints {
    wol_target: Option<WolTarget>,
    peer_device_id: Option<String>,
    peer_device_pubkey: Option<Ed25519PublicKey>,
}

impl PolicyGuard {
    pub fn new(policy: DevicePolicy) -> Result<Self, PolicyError> {
        policy.validate()?;
        let pinned_user_keys = policy.parsed_user_pubkeys()?;
        let allow_roots = policy
            .fs
            .allow_roots
            .iter()
            .map(|r| normalize_lexical_path(r))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Self {
            policy,
            pinned_user_keys,
            device_identity: None,
            allow_roots,
            revoked_grants: HashMap::new(),
            revoke_all_issued_before: None,
            seen_grants: HashMap::new(),
            seen_nonces: HashMap::new(),
            nonce_order: VecDeque::new(),
            pending: HashMap::new(),
        })
    }

    pub fn set_device_identity(&mut self, identity: Ed25519Identity) {
        self.device_identity = Some(identity);
    }

    pub fn with_device_identity(mut self, identity: Ed25519Identity) -> Self {
        self.device_identity = Some(identity);
        self
    }

    pub fn policy(&self) -> &DevicePolicy {
        &self.policy
    }

    pub fn revoke_grant(&mut self, grant_id: &str) {
        self.revoke_grant_at(grant_id, u64::MAX / 2);
    }

    pub fn revoke_grant_at(&mut self, grant_id: &str, now_unix: u64) {
        let exp = now_unix.saturating_add(REVOCATION_RETENTION_SECS);
        self.revoked_grants.insert(grant_id.to_owned(), exp);
        self.pending.retain(|_, p| p.grant_id != grant_id);
    }

    /// Global emergency revocation: revokes all active/seen grants and blocks any grant issued
    /// at or before `now_unix`, while clearing all pending approvals.
    pub fn revoke_all_grants(&mut self, now_unix: u64) -> usize {
        self.prune_housekeeping(now_unix);
        let cutoff = self
            .revoke_all_issued_before
            .map_or(now_unix, |prev| prev.max(now_unix));
        self.revoke_all_issued_before = Some(cutoff);
        let exp = now_unix.saturating_add(REVOCATION_RETENTION_SECS);
        let mut count = self.pending.len();
        self.pending.clear();
        for (gid, _) in self.seen_grants.drain() {
            self.revoked_grants.insert(gid, exp);
            count += 1;
        }
        count.max(1)
    }

    pub fn revoke_all_pending(&mut self) -> usize {
        let count = self.pending.len();
        self.pending.clear();
        count
    }

    pub fn export_revocations(&mut self, now_unix: u64) -> RevocationSnapshot {
        self.prune_housekeeping(now_unix);
        RevocationSnapshot {
            revoked_grants: self.revoked_grants.clone(),
            revoke_all_issued_before: self.revoke_all_issued_before,
        }
    }

    pub fn import_revocations(&mut self, snap: RevocationSnapshot, now_unix: u64) {
        for (gid, exp) in snap.revoked_grants {
            if exp >= now_unix {
                self.revoked_grants.insert(gid, exp);
            }
        }
        if let Some(cutoff) = snap.revoke_all_issued_before {
            self.revoke_all_issued_before = Some(
                self.revoke_all_issued_before
                    .map_or(cutoff, |prev| prev.max(cutoff)),
            );
        }
    }

    pub fn prune_expired_approvals(&mut self, now_unix: u64) {
        self.prune_housekeeping(now_unix);
    }

    fn prune_housekeeping(&mut self, now_unix: u64) {
        self.pending.retain(|_, p| p.notice.expires_at >= now_unix);
        if now_unix > 0 && now_unix < u64::MAX / 4 {
            self.revoked_grants.retain(|_, exp| *exp >= now_unix);
            self.seen_grants.retain(|_, exp| *exp >= now_unix);
            while let Some((front_key, exp)) = self.nonce_order.front() {
                if *exp < now_unix {
                    let key = front_key.clone();
                    self.nonce_order.pop_front();
                    if self.seen_nonces.get(&key).is_some_and(|e| *e < now_unix) {
                        self.seen_nonces.remove(&key);
                    }
                } else {
                    break;
                }
            }
        }
    }

    /// Step 1: Verify cryptographic envelope (`SessionGrant` + `session_sig` + replay nonce)
    /// and intersect grant tier with device local `max_tier`.
    pub fn verify_envelope(
        &mut self,
        envelope: &SignedRpcEnvelope,
        now_unix: u64,
    ) -> Result<VerifiedRequest, PolicyError> {
        self.prune_housekeeping(now_unix);

        let grant_id = &envelope.grant.grant.grant_id;
        if self.revoked_grants.contains_key(grant_id) {
            return Err(PolicyError::GrantRevoked);
        }
        if let Some(cutoff) = self.revoke_all_issued_before
            && envelope.grant.grant.issued_at <= cutoff
        {
            return Err(PolicyError::GrantRevoked);
        }

        let grant_tier = verify_rpc_envelope(
            envelope,
            &self.pinned_user_keys,
            &self.policy.device_id,
            now_unix,
        )?;

        if envelope.body.nonce_hex.len() < 8 {
            return Err(PolicyError::ReplayDetected);
        }
        let replay_key = format!("{grant_id}:{}", envelope.body.nonce_hex);
        if self.seen_nonces.contains_key(&replay_key) {
            return Err(PolicyError::ReplayDetected);
        }
        while self.seen_nonces.len() >= MAX_STORED_NONCES {
            if let Some((oldest_key, oldest_exp)) = self.nonce_order.pop_front() {
                if self.seen_nonces.get(&oldest_key) == Some(&oldest_exp) {
                    self.seen_nonces.remove(&oldest_key);
                }
            } else {
                break;
            }
        }
        let nonce_exp = now_unix.saturating_add(NONCE_RETENTION_SECS);
        self.seen_nonces.insert(replay_key.clone(), nonce_exp);
        self.nonce_order.push_back((replay_key, nonce_exp));
        self.seen_grants
            .insert(grant_id.clone(), envelope.grant.grant.expires_at);

        let effective_tier = self.policy.max_tier.intersect(grant_tier);
        let digest = compute_action_digest(&self.policy.device_id, &envelope.body.action)?;

        Ok(VerifiedRequest {
            request_id: envelope.body.request_id.clone(),
            grant_id: grant_id.clone(),
            device_id: self.policy.device_id.clone(),
            action: envelope.body.action.clone(),
            effective_tier,
            taint: envelope.body.taint,
            action_digest_hex: hex_encode(&digest),
            grant_device_pubkeys: envelope.grant.grant.device_pubkeys.clone(),
        })
    }

    /// Step 2: Evaluate verified request against local policy, hard denies, and taint escalation.
    pub fn evaluate(
        &mut self,
        req: VerifiedRequest,
        now_unix: u64,
    ) -> Result<PolicyDecision, PolicyError> {
        self.prune_expired_approvals(now_unix);

        if req.effective_tier == AccessTier::Deny {
            return Ok(PolicyDecision::Denied(DenyReason::InsufficientTier {
                required: AccessTier::ReadOnly,
                effective: AccessTier::Deny,
            }));
        }

        let tainted = req.taint >= TaintLevel::ExternalData;
        let is_sensitive = self.policy.trust_zone == TrustZone::Sensitive;

        match &req.action {
            Action::SysInfo | Action::JobPoll { .. } => Ok(PolicyDecision::Allowed(self.seal(
                &req,
                req.effective_tier,
                None,
            ))),

            Action::JobKill { .. } => {
                if req.effective_tier < AccessTier::WorkspaceWrite {
                    return Ok(PolicyDecision::Denied(DenyReason::InsufficientTier {
                        required: AccessTier::WorkspaceWrite,
                        effective: req.effective_tier,
                    }));
                }
                Ok(PolicyDecision::Allowed(self.seal(
                    &req,
                    req.effective_tier,
                    None,
                )))
            }

            Action::FsRead { path, .. } | Action::FsList { path, .. } => {
                let norm = normalize_lexical_path(path)?;
                if let Err(deny) = check_path_access(&self.policy.fs, &norm) {
                    return Ok(PolicyDecision::Denied(deny));
                }
                if is_sensitive && tainted {
                    return self.require_approval(
                        &req,
                        req.effective_tier,
                        None,
                        now_unix,
                        "Tainted session reading sensitive device".to_owned(),
                    );
                }
                Ok(PolicyDecision::Allowed(self.seal(
                    &req,
                    req.effective_tier,
                    None,
                )))
            }

            Action::FsWrite { path, content, .. } => {
                let norm = normalize_lexical_path(path)?;
                if let Err(deny) = check_path_access(&self.policy.fs, &norm) {
                    return Ok(PolicyDecision::Denied(deny));
                }
                if content.len() as u64 > self.policy.fs.max_write_bytes {
                    return Ok(PolicyDecision::Denied(DenyReason::InvalidArguments(
                        format!(
                            "write size {} exceeds max_write_bytes {}",
                            content.len(),
                            self.policy.fs.max_write_bytes
                        ),
                    )));
                }
                if req.effective_tier < AccessTier::WorkspaceWrite {
                    return Ok(PolicyDecision::Denied(DenyReason::InsufficientTier {
                        required: AccessTier::WorkspaceWrite,
                        effective: req.effective_tier,
                    }));
                }
                if is_sensitive || (self.policy.taint_escalate_writes_to_approval && tainted) {
                    let reason = if tainted {
                        "Tainted session attempting file write (cross-zone injection guard)"
                    } else {
                        "File write on sensitive device requires signed approval"
                    };
                    return self.require_approval(
                        &req,
                        req.effective_tier,
                        None,
                        now_unix,
                        reason.to_owned(),
                    );
                }
                Ok(PolicyDecision::Allowed(self.seal(
                    &req,
                    req.effective_tier,
                    None,
                )))
            }

            Action::Exec {
                bin,
                args,
                cwd,
                timeout_secs,
                env,
                ..
            } => {
                if bin.trim().is_empty() || bin.contains('\0') {
                    return Ok(PolicyDecision::Denied(DenyReason::InvalidArguments(
                        "binary path must be non-empty".to_owned(),
                    )));
                }
                if args.iter().any(|a| a.contains('\0')) {
                    return Ok(PolicyDecision::Denied(DenyReason::InvalidArguments(
                        "exec arguments must not contain NUL bytes".to_owned(),
                    )));
                }
                // Reject forbidden env injection keys (LD_PRELOAD, DYLD_*, GIT_*, etc.)
                for k in env.keys() {
                    let upper = k.to_ascii_uppercase();
                    if upper.starts_with("LD_")
                        || upper.starts_with("DYLD_")
                        || upper.starts_with("RYUKAKU_")
                        || upper.starts_with("GIT_")
                        || upper == "PATH"
                    {
                        return Ok(PolicyDecision::Denied(DenyReason::InvalidArguments(
                            format!("environment variable override `{k}` is forbidden"),
                        )));
                    }
                }
                // L0 Hard-Deny binaries (match both full path and basename)
                let basename = Path::new(bin)
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or(bin.as_str());
                if self
                    .policy
                    .exec
                    .hard_deny_bins
                    .iter()
                    .any(|b| b == bin || b == basename)
                {
                    return Ok(PolicyDecision::Denied(DenyReason::HardDeniedBinary {
                        bin: bin.clone(),
                    }));
                }
                // Validate cwd if supplied
                let resolved_base_dir = if let Some(dir) = cwd {
                    let norm_dir = normalize_lexical_path(dir)?;
                    if let Err(deny) = check_path_access(&self.policy.fs, &norm_dir) {
                        return Ok(PolicyDecision::Denied(deny));
                    }
                    Some(norm_dir)
                } else {
                    self.allow_roots.first().cloned()
                };

                // Check L1 Auto-Allow exact binary + subcommand + strict flag/path allowlist
                match self.check_auto_allow(bin, args, resolved_base_dir.as_deref()) {
                    Ok(true) if env.is_empty() && !(is_sensitive && tainted) => {
                        return Ok(PolicyDecision::Allowed(self.seal(
                            &req,
                            req.effective_tier,
                            *timeout_secs,
                        )));
                    }
                    Err(deny) => return Ok(PolicyDecision::Denied(deny)),
                    Ok(_) => {}
                }

                if req.effective_tier < AccessTier::WorkspaceWrite {
                    return Ok(PolicyDecision::Denied(DenyReason::InsufficientTier {
                        required: AccessTier::WorkspaceWrite,
                        effective: req.effective_tier,
                    }));
                }

                let reason = if tainted {
                    "Tainted session requesting command execution".to_owned()
                } else {
                    format!(
                        "Command `{bin}` (or its flags) is not in auto_allow_bins; signed approval required"
                    )
                };
                self.require_approval(&req, req.effective_tier, *timeout_secs, now_unix, reason)
            }

            Action::TransferSendInit {
                path, dst_device, ..
            } => {
                if dst_device == &self.policy.device_id {
                    return Ok(PolicyDecision::Denied(DenyReason::InvalidArguments(
                        "src_device and dst_device must be distinct".to_owned(),
                    )));
                }
                let norm = normalize_lexical_path(path)?;
                if let Err(deny) = check_path_access(&self.policy.fs, &norm) {
                    return Ok(PolicyDecision::Denied(deny));
                }
                let Some(peer_pk_str) = req.grant_device_pubkeys.get(dst_device) else {
                    return Ok(PolicyDecision::Denied(DenyReason::UntrustedPeerDevice {
                        device_id: dst_device.clone(),
                    }));
                };
                let peer_pk = Ed25519PublicKey::from_prefixed_string(peer_pk_str)?;
                let extra = ExtraConstraints {
                    wol_target: None,
                    peer_device_id: Some(dst_device.clone()),
                    peer_device_pubkey: Some(peer_pk),
                };
                if is_sensitive && tainted {
                    return self.require_approval_with_extra(
                        &req,
                        req.effective_tier,
                        None,
                        extra,
                        now_unix,
                        "Tainted session transferring file out of sensitive device".to_owned(),
                    );
                }
                Ok(PolicyDecision::Allowed(self.seal_with_extra(
                    &req,
                    req.effective_tier,
                    None,
                    extra,
                )))
            }

            Action::TransferRecvInit {
                path,
                src_device,
                total_bytes,
                ..
            } => {
                if src_device == &self.policy.device_id {
                    return Ok(PolicyDecision::Denied(DenyReason::InvalidArguments(
                        "src_device and dst_device must be distinct".to_owned(),
                    )));
                }
                let norm = normalize_lexical_path(path)?;
                if let Err(deny) = check_path_access(&self.policy.fs, &norm) {
                    return Ok(PolicyDecision::Denied(deny));
                }
                if *total_bytes > self.policy.fs.max_transfer_bytes {
                    return Ok(PolicyDecision::Denied(DenyReason::InvalidArguments(
                        format!(
                            "transfer size {total_bytes} exceeds max_transfer_bytes {}",
                            self.policy.fs.max_transfer_bytes
                        ),
                    )));
                }
                if req.effective_tier < AccessTier::WorkspaceWrite {
                    return Ok(PolicyDecision::Denied(DenyReason::InsufficientTier {
                        required: AccessTier::WorkspaceWrite,
                        effective: req.effective_tier,
                    }));
                }
                let Some(peer_pk_str) = req.grant_device_pubkeys.get(src_device) else {
                    return Ok(PolicyDecision::Denied(DenyReason::UntrustedPeerDevice {
                        device_id: src_device.clone(),
                    }));
                };
                let peer_pk = Ed25519PublicKey::from_prefixed_string(peer_pk_str)?;
                let extra = ExtraConstraints {
                    wol_target: None,
                    peer_device_id: Some(src_device.clone()),
                    peer_device_pubkey: Some(peer_pk),
                };
                if is_sensitive || (self.policy.taint_escalate_writes_to_approval && tainted) {
                    return self.require_approval_with_extra(
                        &req,
                        req.effective_tier,
                        None,
                        extra,
                        now_unix,
                        "Incoming cross-device file transfer requires signed approval".to_owned(),
                    );
                }
                Ok(PolicyDecision::Allowed(self.seal_with_extra(
                    &req,
                    req.effective_tier,
                    None,
                    extra,
                )))
            }

            Action::WakeOnLan { target_name } => {
                if !self.policy.wol.enabled {
                    return Ok(PolicyDecision::Denied(DenyReason::WolDisabled));
                }
                let Some(target) = self
                    .policy
                    .wol
                    .allowed_targets
                    .iter()
                    .find(|t| t.name == *target_name)
                    .cloned()
                else {
                    return Ok(PolicyDecision::Denied(DenyReason::WolTargetNotAllowed {
                        target_name: target_name.clone(),
                    }));
                };
                let extra = ExtraConstraints {
                    wol_target: Some(target),
                    peer_device_id: None,
                    peer_device_pubkey: None,
                };
                if self.policy.wol.require_approval || (is_sensitive && tainted) {
                    return self.require_approval_with_extra(
                        &req,
                        req.effective_tier,
                        None,
                        extra,
                        now_unix,
                        format!("Wake-on-LAN for `{target_name}` requires signed approval"),
                    );
                }
                Ok(PolicyDecision::Allowed(self.seal_with_extra(
                    &req,
                    req.effective_tier,
                    None,
                    extra,
                )))
            }

            Action::DelegateTask {
                workspace,
                agent,
                mode_ceiling,
                timeout_secs,
                ..
            } => {
                if !self.policy.delegation.enabled {
                    return Ok(PolicyDecision::Denied(DenyReason::DelegationDisabled));
                }
                if !self
                    .policy
                    .delegation
                    .allowed_agents
                    .iter()
                    .any(|a| a == agent)
                {
                    return Ok(PolicyDecision::Denied(DenyReason::AgentNotAllowed {
                        agent: agent.clone(),
                    }));
                }
                let norm_ws = normalize_lexical_path(workspace)?;
                if let Err(deny) = check_path_access(&self.policy.fs, &norm_ws) {
                    return Ok(PolicyDecision::Denied(deny));
                }
                // Monotonic narrowing: delegated agent NEVER exceeds min(local, grant, mode_ceiling).
                let delegated_tier = req.effective_tier.intersect(*mode_ceiling);
                if delegated_tier == AccessTier::Deny {
                    return Ok(PolicyDecision::Denied(DenyReason::InsufficientTier {
                        required: AccessTier::ReadOnly,
                        effective: AccessTier::Deny,
                    }));
                }
                if self.policy.delegation.require_approval || is_sensitive || tainted {
                    return self.require_approval(
                        &req,
                        delegated_tier,
                        *timeout_secs,
                        now_unix,
                        format!(
                            "Delegated local agent `{agent}` (capped at `{}`) requires signed approval",
                            delegated_tier.as_str()
                        ),
                    );
                }
                Ok(PolicyDecision::Allowed(self.seal(
                    &req,
                    delegated_tier,
                    *timeout_secs,
                )))
            }

            Action::WorktreeMerge {
                workspace,
                worktree_path,
                target_branch,
                ..
            } => {
                if req.effective_tier < AccessTier::WorkspaceWrite {
                    return Ok(PolicyDecision::Denied(DenyReason::InsufficientTier {
                        required: AccessTier::WorkspaceWrite,
                        effective: req.effective_tier,
                    }));
                }
                let norm_ws = normalize_lexical_path(workspace)?;
                if let Err(deny) = check_path_access(&self.policy.fs, &norm_ws) {
                    return Ok(PolicyDecision::Denied(deny));
                }
                let norm_wt = normalize_lexical_path(worktree_path)?;
                let wt_root = norm_ws.join(".ryukaku-worktrees");
                if !norm_wt.starts_with(&wt_root) || norm_wt == wt_root {
                    return Ok(PolicyDecision::Denied(DenyReason::InvalidArguments(
                        "worktree_path must reside inside `<workspace>/.ryukaku-worktrees/<task>`"
                            .to_owned(),
                    )));
                }
                if let Some(branch) = target_branch
                    && !is_safe_git_ref(branch)
                {
                    return Ok(PolicyDecision::Denied(DenyReason::InvalidArguments(
                        format!("invalid target_branch `{branch}`"),
                    )));
                }
                if is_sensitive
                    || (self.policy.taint_escalate_writes_to_approval && tainted)
                    || self.policy.delegation.require_approval
                {
                    return self.require_approval(
                        &req,
                        req.effective_tier,
                        None,
                        now_unix,
                        "Merging delegated Git worktree into main workspace requires signed approval"
                            .to_owned(),
                    );
                }
                Ok(PolicyDecision::Allowed(self.seal(
                    &req,
                    req.effective_tier,
                    None,
                )))
            }

            Action::WorktreeCleanup {
                workspace,
                worktree_path,
                ..
            } => {
                if req.effective_tier < AccessTier::WorkspaceWrite {
                    return Ok(PolicyDecision::Denied(DenyReason::InsufficientTier {
                        required: AccessTier::WorkspaceWrite,
                        effective: req.effective_tier,
                    }));
                }
                let norm_ws = normalize_lexical_path(workspace)?;
                if let Err(deny) = check_path_access(&self.policy.fs, &norm_ws) {
                    return Ok(PolicyDecision::Denied(deny));
                }
                if let Some(wt) = worktree_path {
                    let norm_wt = normalize_lexical_path(wt)?;
                    let wt_root = norm_ws.join(".ryukaku-worktrees");
                    if !norm_wt.starts_with(&wt_root) || norm_wt == wt_root {
                        return Ok(PolicyDecision::Denied(DenyReason::InvalidArguments(
                            "worktree_path must reside inside `<workspace>/.ryukaku-worktrees/<task>`"
                                .to_owned(),
                        )));
                    }
                }
                if is_sensitive || (self.policy.taint_escalate_writes_to_approval && tainted) {
                    return self.require_approval(
                        &req,
                        req.effective_tier,
                        None,
                        now_unix,
                        "Cleaning up Git worktrees on sensitive/tainted session requires signed approval"
                            .to_owned(),
                    );
                }
                Ok(PolicyDecision::Allowed(self.seal(
                    &req,
                    req.effective_tier,
                    None,
                )))
            }
        }
    }

    /// Step 3: Unlock a pending high-risk action using the user's Ed25519 signature.
    /// The pending record is removed upon lookup (strict one-time consumption).
    pub fn unlock_approval(
        &mut self,
        unlock: &ApprovalUnlock,
        now_unix: u64,
    ) -> Result<ApprovedExecution, PolicyError> {
        self.prune_expired_approvals(now_unix);
        let pending = self
            .pending
            .remove(&unlock.approval_id)
            .ok_or(PolicyError::ApprovalNotFound)?;
        pending.unlock(unlock, &self.pinned_user_keys, now_unix)
    }

    fn check_auto_allow(
        &self,
        bin: &str,
        args: &[String],
        base_dir: Option<&Path>,
    ) -> Result<bool, DenyReason> {
        let Some(rule) = self
            .policy
            .exec
            .auto_allow_bins
            .iter()
            .find(|r| r.bin == bin)
        else {
            return Ok(false);
        };
        let tail = if rule.allow_subcommands.is_empty() {
            args
        } else {
            let Some(first) = args.first() else {
                return Ok(false);
            };
            if !rule.allow_subcommands.iter().any(|sub| sub == first) {
                return Ok(false);
            }
            &args[1..]
        };

        let mut after_double_dash = false;
        for arg in tail {
            if !after_double_dash && arg == "--" {
                after_double_dash = true;
                continue;
            }
            if !after_double_dash && arg.starts_with('-') {
                if !rule.allow_flags.iter().any(|f| f == arg) {
                    // Unallowlisted flag escalates to normal approval/tier evaluation rather than auto-allow.
                    return Ok(false);
                }
                continue;
            }
            if !rule.allow_path_args {
                return Ok(false);
            }
            let candidate = if Path::new(arg).is_absolute() {
                normalize_lexical_path(arg)
                    .map_err(|e| DenyReason::InvalidArguments(e.to_string()))?
            } else if let Some(base) = base_dir {
                let joined = base.join(arg);
                normalize_lexical_path(&joined.to_string_lossy())
                    .map_err(|e| DenyReason::InvalidArguments(e.to_string()))?
            } else {
                return Ok(false);
            };
            check_path_access(&self.policy.fs, &candidate)?;
        }
        Ok(true)
    }

    fn constraints(
        &self,
        requested_timeout: Option<u64>,
        extra: ExtraConstraints,
    ) -> SandboxConstraints {
        let timeout_secs = requested_timeout
            .unwrap_or(self.policy.exec.default_timeout_secs)
            .clamp(1, self.policy.exec.max_timeout_secs);
        SandboxConstraints {
            allow_roots: self.allow_roots.clone(),
            hard_deny_paths: self.policy.fs.hard_deny_paths.clone(),
            max_read_bytes: self.policy.fs.max_read_bytes,
            max_write_bytes: self.policy.fs.max_write_bytes,
            max_transfer_bytes: self.policy.fs.max_transfer_bytes,
            run_as_user: self.policy.exec.run_as_user.clone(),
            landlock: self.policy.exec.landlock,
            timeout_secs,
            max_memory_mb: self.policy.exec.max_memory_mb,
            require_git_worktree: self.policy.delegation.require_git_worktree,
            max_concurrent_tasks: self.policy.delegation.max_concurrent_tasks,
            wol_target: extra.wol_target,
            peer_device_id: extra.peer_device_id,
            peer_device_pubkey: extra.peer_device_pubkey,
            redaction: self.policy.redaction.clone(),
        }
    }

    fn seal(
        &self,
        req: &VerifiedRequest,
        effective_tier: AccessTier,
        timeout_secs: Option<u64>,
    ) -> Box<ApprovedExecution> {
        self.seal_with_extra(
            req,
            effective_tier,
            timeout_secs,
            ExtraConstraints::default(),
        )
    }

    fn seal_with_extra(
        &self,
        req: &VerifiedRequest,
        effective_tier: AccessTier,
        timeout_secs: Option<u64>,
        extra: ExtraConstraints,
    ) -> Box<ApprovedExecution> {
        Box::new(ApprovedExecution {
            request_id: req.request_id.clone(),
            grant_id: req.grant_id.clone(),
            device_id: req.device_id.clone(),
            action: req.action.clone(),
            effective_tier,
            constraints: self.constraints(timeout_secs, extra),
            _sealed: (),
        })
    }

    fn require_approval(
        &mut self,
        req: &VerifiedRequest,
        effective_tier: AccessTier,
        timeout_secs: Option<u64>,
        now_unix: u64,
        reason: String,
    ) -> Result<PolicyDecision, PolicyError> {
        self.require_approval_with_extra(
            req,
            effective_tier,
            timeout_secs,
            ExtraConstraints::default(),
            now_unix,
            reason,
        )
    }

    fn require_approval_with_extra(
        &mut self,
        req: &VerifiedRequest,
        effective_tier: AccessTier,
        timeout_secs: Option<u64>,
        extra: ExtraConstraints,
        now_unix: u64,
        reason: String,
    ) -> Result<PolicyDecision, PolicyError> {
        let approval_id = format!("apr-{}", random_hex::<8>()?);
        let challenge_nonce_hex = random_hex::<16>()?;
        let mut notice = PendingApprovalNotice {
            approval_id: approval_id.clone(),
            device_id: req.device_id.clone(),
            action: req.action.clone(),
            challenge_nonce_hex,
            action_digest_hex: req.action_digest_hex.clone(),
            expires_at: now_unix.saturating_add(DEFAULT_APPROVAL_TTL_SECS),
            taint: req.taint,
            summary: req.action.human_summary(),
            reason,
            device_pubkey: String::new(),
            device_sig_hex: String::new(),
        };
        if let Some(ref dev_id) = self.device_identity {
            sign_approval_notice(dev_id, &mut notice)?;
        }
        let pending = PendingApproval {
            notice: notice.clone(),
            request_id: req.request_id.clone(),
            grant_id: req.grant_id.clone(),
            action: req.action.clone(),
            effective_tier,
            constraints: self.constraints(timeout_secs, extra),
        };
        self.pending.insert(approval_id, pending);
        Ok(PolicyDecision::RequireUserSignature(Box::new(notice)))
    }
}

fn is_safe_git_ref(s: &str) -> bool {
    !s.is_empty()
        && !s.starts_with('-')
        && !s.ends_with('.')
        && !s.ends_with(".lock")
        && !s.contains("..")
        && !s.contains("@{")
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'_' | b'-' | b'.'))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use ryukaku_crypto::{Ed25519Identity, sign_approval, sign_grant, sign_rpc};
    use ryukaku_proto::{RpcRequestBody, SessionGrant};

    use super::*;

    fn setup(
        zone: TrustZone,
    ) -> Option<(
        Ed25519Identity,
        Ed25519Identity,
        SignedSessionGrant,
        PolicyGuard,
    )> {
        let user = Ed25519Identity::generate().ok()?;
        let session = Ed25519Identity::generate().ok()?;
        let mut policy = DevicePolicy::default_template(
            "home-pc".to_owned(),
            user.public_key().to_prefixed_string(),
            "/tmp/ryukaku-work".to_owned(),
            zone,
        );
        policy.max_tier = AccessTier::WorkspaceWrite;
        let guard = PolicyGuard::new(policy).ok()?;

        let mut devices = BTreeMap::new();
        devices.insert("home-pc".to_owned(), AccessTier::Privileged);
        let grant = sign_grant(
            &user,
            SessionGrant {
                version: 1,
                grant_id: "grant-1".to_owned(),
                session_pubkey: session.public_key().to_prefixed_string(),
                devices,
                device_pubkeys: BTreeMap::new(),
                issued_at: 1000,
                expires_at: 4600,
            },
        )
        .ok()?;
        Some((user, session, grant, guard))
    }

    use ryukaku_proto::SignedSessionGrant;

    fn make_env(
        session: &Ed25519Identity,
        grant: &SignedSessionGrant,
        action: Action,
        taint: TaintLevel,
        nonce: &str,
    ) -> Option<SignedRpcEnvelope> {
        sign_rpc(
            session,
            grant.clone(),
            RpcRequestBody {
                request_id: format!("req-{nonce}"),
                device_id: "home-pc".to_owned(),
                action,
                taint,
                issued_at: 1010,
                nonce_hex: nonce.to_owned(),
            },
        )
        .ok()
    }

    #[test]
    fn hard_deny_cannot_be_bypassed_even_with_privileged_grant() -> Result<(), String> {
        let (_user, session, grant, mut guard) =
            setup(TrustZone::Dev).ok_or_else(|| "setup failed".to_owned())?;
        let env = make_env(
            &session,
            &grant,
            Action::FsRead {
                path: "/tmp/ryukaku-work/.ssh/id_ed25519".to_owned(),
                max_bytes: None,
            },
            TaintLevel::Clean,
            "nonce0001",
        )
        .ok_or_else(|| "sign rpc failed".to_owned())?;
        let v = guard
            .verify_envelope(&env, 1020)
            .map_err(|e| e.to_string())?;
        // Local policy capped max_tier at WorkspaceWrite even though grant asked Privileged!
        assert_eq!(v.effective_tier, AccessTier::WorkspaceWrite);
        let decision = guard.evaluate(v, 1020).map_err(|e| e.to_string())?;
        assert!(matches!(
            decision,
            PolicyDecision::Denied(DenyReason::HardDeniedPath { .. })
        ));
        Ok(())
    }

    #[test]
    fn taint_escalates_dev_write_to_signed_approval_and_one_time_unlock() -> Result<(), String> {
        let (user, session, grant, mut guard) =
            setup(TrustZone::Dev).ok_or_else(|| "setup failed".to_owned())?;
        let attacker = Ed25519Identity::generate().map_err(|e| e.to_string())?;

        let env = make_env(
            &session,
            &grant,
            Action::FsWrite {
                path: "/tmp/ryukaku-work/main.rs".to_owned(),
                content: "fn main() {}".to_owned(),
                expected_sha256: None,
                create_dirs: false,
            },
            TaintLevel::ExternalData, // Contaminated by untrusted data!
            "nonce0002",
        )
        .ok_or_else(|| "sign rpc failed".to_owned())?;
        let verified = guard
            .verify_envelope(&env, 1020)
            .map_err(|e| e.to_string())?;
        // Replaying the same nonce MUST fail
        assert_eq!(
            guard.verify_envelope(&env, 1020).err(),
            Some(PolicyError::ReplayDetected)
        );

        let PolicyDecision::RequireUserSignature(notice) =
            guard.evaluate(verified, 1020).map_err(|e| e.to_string())?
        else {
            return Err("expected RequireUserSignature".to_owned());
        };

        // Attacker signature MUST fail
        let bad_unlock = sign_approval(&attacker, &notice).map_err(|e| e.to_string())?;
        assert!(guard.unlock_approval(&bad_unlock, 1030).is_err());

        // Re-evaluate fresh request and unlock with genuine user key
        let env2 = make_env(
            &session,
            &grant,
            Action::FsWrite {
                path: "/tmp/ryukaku-work/main.rs".to_owned(),
                content: "fn main() {}".to_owned(),
                expected_sha256: None,
                create_dirs: false,
            },
            TaintLevel::ExternalData,
            "nonce0003",
        )
        .ok_or_else(|| "sign rpc 2 failed".to_owned())?;
        let v2 = guard
            .verify_envelope(&env2, 1040)
            .map_err(|e| e.to_string())?;
        let PolicyDecision::RequireUserSignature(notice2) =
            guard.evaluate(v2, 1040).map_err(|e| e.to_string())?
        else {
            return Err("expected RequireUserSignature on second write".to_owned());
        };
        let good_unlock = sign_approval(&user, &notice2).map_err(|e| e.to_string())?;
        let approved = guard.unlock_approval(&good_unlock, 1050);
        assert!(approved.is_ok());
        // Re-using the same approval signature MUST fail (one-time consume)
        assert_eq!(
            guard.unlock_approval(&good_unlock, 1051).err(),
            Some(PolicyError::ApprovalNotFound)
        );
        Ok(())
    }
}
