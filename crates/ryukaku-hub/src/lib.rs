//! `ryukaku-hub` — Untrusted-by-design cloud routing hub, standard MCP JSON-RPC 2.0 server,
//! approval relay, kill-switch broadcaster, and hash-chained append-only audit log.
//!
//! Security property: `ryukaku-hub` NEVER holds the user's root private key (`SK_user`) and
//! therefore CANNOT forge `SessionGrant`s or high-risk `ApprovalUnlock` signatures.

#![forbid(unsafe_code)]

pub mod audit;
pub mod http;
pub mod mcp;
pub mod state;

pub use audit::AuditLog;
pub use http::serve_http_listener;
pub use state::{ActiveMcpSession, HubState, serve_agent_listener};
