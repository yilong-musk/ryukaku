use std::net::SocketAddr;
use std::path::Path;

use ryukaku_crypto::Ed25519PublicKey;
use ryukaku_proto::{AccessTier, TrustZone};
use serde::{Deserialize, Serialize};

use crate::PolicyError;

/// Fail-closed local device policy (`deny_unknown_fields` rejects typos at startup).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DevicePolicy {
    pub version: u32,
    pub device_id: String,
    pub trust_zone: TrustZone,
    pub pinned_user_pubkeys: Vec<String>,
    pub max_tier: AccessTier,
    #[serde(default = "default_true")]
    pub taint_escalate_writes_to_approval: bool,
    #[serde(default)]
    pub tags: Vec<String>,
    pub fs: FsPolicy,
    pub exec: ExecPolicy,
    pub delegation: DelegationPolicy,
    #[serde(default)]
    pub wol: WolPolicy,
    pub redaction: RedactionPolicy,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FsPolicy {
    pub allow_roots: Vec<String>,
    pub hard_deny_paths: Vec<String>,
    #[serde(default = "default_max_read_bytes")]
    pub max_read_bytes: u64,
    #[serde(default = "default_max_write_bytes")]
    pub max_write_bytes: u64,
    /// Separate cap for streaming disk-to-disk E2E encrypted transfers (default 512 MiB).
    #[serde(default = "default_max_transfer_bytes")]
    pub max_transfer_bytes: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LandlockMode {
    Off,
    #[default]
    BestEffort,
    Enforce,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecPolicy {
    #[serde(default)]
    pub run_as_user: Option<String>,
    #[serde(default)]
    pub landlock: LandlockMode,
    #[serde(default = "default_timeout_secs")]
    pub default_timeout_secs: u64,
    #[serde(default = "default_max_timeout_secs")]
    pub max_timeout_secs: u64,
    #[serde(default = "default_max_memory_mb")]
    pub max_memory_mb: u64,
    #[serde(default)]
    pub auto_allow_bins: Vec<AutoAllowBin>,
    #[serde(default)]
    pub hard_deny_bins: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WolPolicy {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub require_approval: bool,
    #[serde(default)]
    pub allowed_targets: Vec<WolTarget>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WolTarget {
    pub name: String,
    pub mac: String,
    #[serde(default = "default_wol_broadcast")]
    pub broadcast: String,
}

fn default_wol_broadcast() -> String {
    "255.255.255.255:9".to_owned()
}

/// Parses `AA:BB:CC:DD:EE:FF` or `AA-BB-CC-DD-EE-FF` into 6 raw MAC bytes.
pub fn parse_mac_address(mac: &str) -> Result<[u8; 6], PolicyError> {
    let sep = if mac.contains(':') { ':' } else { '-' };
    let parts: Vec<&str> = mac.split(sep).collect();
    if parts.len() != 6 {
        return Err(PolicyError::InvalidConfig(format!(
            "invalid MAC address `{mac}` (expected 6 hex octets)"
        )));
    }
    let mut out = [0u8; 6];
    for (idx, part) in parts.iter().enumerate() {
        if part.len() != 2 {
            return Err(PolicyError::InvalidConfig(format!(
                "invalid MAC octet `{part}` in `{mac}`"
            )));
        }
        out[idx] = u8::from_str_radix(part, 16).map_err(|_| {
            PolicyError::InvalidConfig(format!("non-hex MAC octet `{part}` in `{mac}`"))
        })?;
    }
    Ok(out)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AutoAllowBin {
    pub bin: String,
    #[serde(default)]
    pub allow_subcommands: Vec<String>,
    #[serde(default)]
    pub allow_flags: Vec<String>,
    #[serde(default)]
    pub allow_path_args: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DelegationPolicy {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_true")]
    pub require_git_worktree: bool,
    #[serde(default)]
    pub allow_nested_delegation: bool,
    #[serde(default = "default_max_concurrent_tasks")]
    pub max_concurrent_tasks: usize,
    #[serde(default)]
    pub allowed_agents: Vec<String>,
    #[serde(default = "default_true")]
    pub require_approval: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RedactionPolicy {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_true")]
    pub redact_private_keys: bool,
    #[serde(default = "default_true")]
    pub redact_known_tokens: bool,
    #[serde(default = "default_true")]
    pub redact_env_assignments: bool,
}

fn default_true() -> bool {
    true
}

fn default_max_read_bytes() -> u64 {
    1024 * 1024 // 1 MiB
}

fn default_max_write_bytes() -> u64 {
    2 * 1024 * 1024 // 2 MiB
}

fn default_max_transfer_bytes() -> u64 {
    512 * 1024 * 1024 // 512 MiB
}

fn default_timeout_secs() -> u64 {
    120
}

fn default_max_timeout_secs() -> u64 {
    1800
}

fn default_max_memory_mb() -> u64 {
    4096
}

fn default_max_concurrent_tasks() -> usize {
    2
}

impl DevicePolicy {
    pub fn from_json_str(raw: &str) -> Result<Self, PolicyError> {
        let policy: Self =
            serde_json::from_str(raw).map_err(|e| PolicyError::InvalidConfig(e.to_string()))?;
        policy.validate()?;
        Ok(policy)
    }

    pub fn validate(&self) -> Result<(), PolicyError> {
        if self.version != 1 {
            return Err(PolicyError::InvalidConfig(format!(
                "unsupported policy version {}",
                self.version
            )));
        }
        if self.device_id.trim().is_empty()
            || self
                .device_id
                .chars()
                .any(|c| !(c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.'))
        {
            return Err(PolicyError::InvalidConfig(
                "device_id must be non-empty ASCII [a-zA-Z0-9._-]".to_owned(),
            ));
        }
        if self.pinned_user_pubkeys.is_empty() {
            return Err(PolicyError::InvalidConfig(
                "pinned_user_pubkeys must contain at least one Ed25519 public key".to_owned(),
            ));
        }
        for pk in &self.pinned_user_pubkeys {
            Ed25519PublicKey::from_prefixed_string(pk)
                .map_err(|e| PolicyError::InvalidConfig(format!("bad pinned user pubkey: {e}")))?;
        }
        for root in &self.fs.allow_roots {
            if !Path::new(root).is_absolute() {
                return Err(PolicyError::InvalidConfig(format!(
                    "fs.allow_roots entry `{root}` must be an absolute path"
                )));
            }
        }
        if self.exec.default_timeout_secs == 0 || self.exec.max_timeout_secs == 0 {
            return Err(PolicyError::InvalidConfig(
                "exec timeouts must be > 0".to_owned(),
            ));
        }
        if self.exec.default_timeout_secs > self.exec.max_timeout_secs {
            return Err(PolicyError::InvalidConfig(
                "exec.default_timeout_secs cannot exceed exec.max_timeout_secs".to_owned(),
            ));
        }
        if self.delegation.allow_nested_delegation {
            return Err(PolicyError::InvalidConfig(
                "allow_nested_delegation=true is forbidden by zero-lateral-movement invariant"
                    .to_owned(),
            ));
        }
        for target in &self.wol.allowed_targets {
            if target.name.trim().is_empty() {
                return Err(PolicyError::InvalidConfig(
                    "wol.allowed_targets entry has empty name".to_owned(),
                ));
            }
            parse_mac_address(&target.mac)?;
            target.broadcast.parse::<SocketAddr>().map_err(|_| {
                PolicyError::InvalidConfig(format!(
                    "invalid wol broadcast SocketAddr `{}` for target `{}`",
                    target.broadcast, target.name
                ))
            })?;
        }
        Ok(())
    }

    pub fn parsed_user_pubkeys(&self) -> Result<Vec<Ed25519PublicKey>, PolicyError> {
        self.pinned_user_pubkeys
            .iter()
            .map(|s| {
                Ed25519PublicKey::from_prefixed_string(s)
                    .map_err(|e| PolicyError::InvalidConfig(e.to_string()))
            })
            .collect()
    }

    /// Safe default template for `ryukaku-node init`.
    pub fn default_template(
        device_id: String,
        pinned_user_pubkey: String,
        allow_root: String,
        trust_zone: TrustZone,
    ) -> Self {
        let max_tier = match trust_zone {
            TrustZone::Sensitive => AccessTier::ReadOnly,
            TrustZone::Dev | TrustZone::Untrusted => AccessTier::WorkspaceWrite,
        };
        Self {
            version: 1,
            device_id,
            trust_zone,
            pinned_user_pubkeys: vec![pinned_user_pubkey],
            max_tier,
            taint_escalate_writes_to_approval: true,
            tags: vec![],
            fs: FsPolicy {
                allow_roots: vec![allow_root],
                hard_deny_paths: vec![
                    "**/.git/**".to_owned(),
                    "**/.gitmodules".to_owned(),
                    "**/.ssh/**".to_owned(),
                    "**/.aws/**".to_owned(),
                    "**/.gnupg/**".to_owned(),
                    "**/.env".to_owned(),
                    "**/.env.*".to_owned(),
                    "**/id_rsa*".to_owned(),
                    "**/id_ed25519*".to_owned(),
                    "/etc/ryukaku/**".to_owned(),
                ],
                max_read_bytes: default_max_read_bytes(),
                max_write_bytes: default_max_write_bytes(),
                max_transfer_bytes: default_max_transfer_bytes(),
            },
            exec: ExecPolicy {
                run_as_user: None,
                landlock: LandlockMode::BestEffort,
                default_timeout_secs: 120,
                max_timeout_secs: 1800,
                max_memory_mb: 4096,
                auto_allow_bins: vec![
                    AutoAllowBin {
                        bin: "/usr/bin/git".to_owned(),
                        allow_subcommands: vec![
                            "status".to_owned(),
                            "diff".to_owned(),
                            "log".to_owned(),
                            "branch".to_owned(),
                            "show".to_owned(),
                        ],
                        allow_flags: vec![
                            "--short".to_owned(),
                            "-s".to_owned(),
                            "--stat".to_owned(),
                            "--oneline".to_owned(),
                            "-1".to_owned(),
                            "-5".to_owned(),
                            "-10".to_owned(),
                            "-20".to_owned(),
                        ],
                        allow_path_args: false,
                    },
                    AutoAllowBin {
                        bin: "/bin/ls".to_owned(),
                        allow_subcommands: vec![],
                        allow_flags: vec![
                            "-l".to_owned(),
                            "-a".to_owned(),
                            "-la".to_owned(),
                            "-lh".to_owned(),
                        ],
                        allow_path_args: true,
                    },
                    AutoAllowBin {
                        bin: "/usr/bin/ls".to_owned(),
                        allow_subcommands: vec![],
                        allow_flags: vec![
                            "-l".to_owned(),
                            "-a".to_owned(),
                            "-la".to_owned(),
                            "-lh".to_owned(),
                        ],
                        allow_path_args: true,
                    },
                ],
                hard_deny_bins: vec![
                    "mkfs".to_owned(),
                    "dd".to_owned(),
                    "shutdown".to_owned(),
                    "reboot".to_owned(),
                    "passwd".to_owned(),
                    "sudo".to_owned(),
                    "su".to_owned(),
                ],
            },
            delegation: DelegationPolicy {
                enabled: false,
                require_git_worktree: true,
                allow_nested_delegation: false,
                max_concurrent_tasks: 2,
                allowed_agents: vec!["claude".to_owned(), "codex".to_owned()],
                require_approval: true,
            },
            wol: WolPolicy::default(),
            redaction: RedactionPolicy {
                enabled: true,
                redact_private_keys: true,
                redact_known_tokens: true,
                redact_env_assignments: true,
            },
        }
    }
}
