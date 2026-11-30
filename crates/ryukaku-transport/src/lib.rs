//! Strict TLS 1.3 transport with SHA-256 certificate pinning, mutual Ed25519
//! challenge-response handshake, and bounded length-prefixed framing.

#![forbid(unsafe_code)]

pub mod framed;
pub mod handshake;
pub mod tls;

pub use framed::{FramedReader, FramedStream, FramedWriter};
pub use handshake::{AuthenticatedPeer, client_handshake, server_handshake};
pub use tls::{
    GeneratedTlsMaterial, build_pinned_client_config, build_tls13_server_config,
    cert_sha256_fingerprint_der, generate_self_signed_tls, load_pem_certs_and_key,
};

use std::fmt;

use ryukaku_crypto::CryptoError;
use ryukaku_proto::ProtoError;

#[derive(Debug)]
pub enum TransportError {
    Io(std::io::Error),
    Tls(String),
    Proto(ProtoError),
    Crypto(CryptoError),
    HandshakeRejected(String),
    UnexpectedMessage(&'static str),
}

impl fmt::Display for TransportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "transport I/O error: {e}"),
            Self::Tls(msg) => write!(f, "TLS error: {msg}"),
            Self::Proto(e) => write!(f, "protocol error: {e}"),
            Self::Crypto(e) => write!(f, "crypto error: {e}"),
            Self::HandshakeRejected(msg) => write!(f, "handshake rejected: {msg}"),
            Self::UnexpectedMessage(expected) => {
                write!(f, "unexpected wire message (expected {expected})")
            }
        }
    }
}

impl std::error::Error for TransportError {}

impl From<std::io::Error> for TransportError {
    fn from(value: std::io::Error) -> Self {
        Self::Io(value)
    }
}

impl From<ProtoError> for TransportError {
    fn from(value: ProtoError) -> Self {
        Self::Proto(value)
    }
}

impl From<CryptoError> for TransportError {
    fn from(value: CryptoError) -> Self {
        Self::Crypto(value)
    }
}
