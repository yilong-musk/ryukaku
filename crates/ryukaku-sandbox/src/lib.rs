//! OS-level sandboxing, symlink-safe filesystem primitives, process-group isolation,
//! durable async job manager, and host telemetry.
//!
//! Compile-time security boundary: `JobManager::execute` ONLY accepts an
//! `ryukaku_policy::ApprovedExecution` token whose constructor is private to `ryukaku-policy`.

pub mod delegation;
pub mod fs;
pub mod jobs;
pub mod landlock;
pub mod privdrop;
pub mod sysinfo;
pub mod wol;

pub use delegation::{build_delegated_invocation, parse_delegated_ndjson};
pub use fs::{
    StreamingDestFile, StreamingSourceMeta, open_streaming_source_file, prepare_streaming_source,
    safe_list_dir, safe_read_file, safe_write_file_atomic,
};
pub use jobs::JobManager;
pub use landlock::{PreparedLandlock, prepare_landlock, probe_landlock_abi};
pub use sysinfo::{collect_host_resources, host_name};
pub use wol::{build_magic_packet, send_wol_packet};

use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SandboxError {
    PolicyViolation(String),
    Io(String),
    Timeout { timeout_secs: u64 },
    ConcurrencyLimitReached { limit: usize },
    JobNotFound(String),
    Conflict(String),
    Unsupported(String),
}

impl fmt::Display for SandboxError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PolicyViolation(msg) => write!(f, "sandbox policy violation: {msg}"),
            Self::Io(msg) => write!(f, "sandbox I/O error: {msg}"),
            Self::Timeout { timeout_secs } => {
                write!(
                    f,
                    "execution timed out after {timeout_secs}s and process group was killed"
                )
            }
            Self::ConcurrencyLimitReached { limit } => {
                write!(f, "max concurrent delegated tasks ({limit}) reached")
            }
            Self::JobNotFound(id) => write!(f, "job `{id}` not found"),
            Self::Conflict(msg) => write!(f, "conflict: {msg}"),
            Self::Unsupported(msg) => write!(f, "unsupported: {msg}"),
        }
    }
}

impl std::error::Error for SandboxError {}
