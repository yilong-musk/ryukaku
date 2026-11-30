//! Pure, zero-unsafe, zero-IO security policy & compile-time typestate guard.
//!
//! Security invariant: `ApprovedExecution` has a private `_sealed` marker and can ONLY be
//! constructed inside this crate after either passing local L1/L2 rules OR verifying a
//! user-signed Ed25519 approval bound to the exact `action_digest` and one-time `challenge_nonce`.

#![forbid(unsafe_code)]

pub mod config;
pub mod guard;
pub mod path;
pub mod redact;

pub use config::{
    AutoAllowBin, DelegationPolicy, DevicePolicy, ExecPolicy, FsPolicy, LandlockMode,
    RedactionPolicy, WolPolicy, WolTarget, parse_mac_address,
};
pub use guard::{
    ApprovedExecution, DenyReason, PendingApproval, PolicyDecision, PolicyGuard,
    RevocationSnapshot, SandboxConstraints, VerifiedRequest,
};
pub use path::{check_path_access, glob_match, normalize_lexical_path};
pub use redact::redact_secrets;

use std::fmt;

use ryukaku_crypto::CryptoError;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyError {
    InvalidConfig(String),
    Crypto(CryptoError),
    GrantRevoked,
    ReplayDetected,
    ApprovalNotFound,
    InvalidPath(String),
}

impl fmt::Display for PolicyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfig(msg) => write!(f, "invalid policy config: {msg}"),
            Self::Crypto(err) => write!(f, "crypto verification failed: {err}"),
            Self::GrantRevoked => write!(f, "session grant has been revoked"),
            Self::ReplayDetected => write!(f, "replayed RPC nonce detected"),
            Self::ApprovalNotFound => write!(f, "pending approval not found or already consumed"),
            Self::InvalidPath(msg) => write!(f, "invalid path: {msg}"),
        }
    }
}

impl std::error::Error for PolicyError {}

impl From<CryptoError> for PolicyError {
    fn from(value: CryptoError) -> Self {
        Self::Crypto(value)
    }
}
