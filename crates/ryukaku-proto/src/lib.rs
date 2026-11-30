//! Pure wire types, deterministic Canonical JSON, zero-dependency encodings,
//! domain-separated signing payloads, and length-prefixed framing for Ryukaku.

#![forbid(unsafe_code)]

pub mod encoding;
pub mod frame;
pub mod signing;
pub mod types;

pub use encoding::{b64url_decode, b64url_encode, canonical_json_bytes, hex_decode, hex_encode};
pub use frame::{MAX_FRAME_BYTES, decode_frame_body, encode_frame, encode_frame_parts};
pub use signing::TransferKex;
pub use types::*;

use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProtoError {
    InvalidHex(String),
    InvalidBase64(String),
    Json(String),
    FrameTooLarge { len: usize, max: usize },
    InvalidFrame(String),
}

impl fmt::Display for ProtoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidHex(msg) => write!(f, "invalid hex: {msg}"),
            Self::InvalidBase64(msg) => write!(f, "invalid base64url: {msg}"),
            Self::Json(msg) => write!(f, "json error: {msg}"),
            Self::FrameTooLarge { len, max } => {
                write!(f, "frame length {len} exceeds maximum {max}")
            }
            Self::InvalidFrame(msg) => write!(f, "invalid frame: {msg}"),
        }
    }
}

impl std::error::Error for ProtoError {}
