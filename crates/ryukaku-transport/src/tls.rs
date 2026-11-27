use std::sync::Arc;

use rcgen::{CertificateParams, KeyPair, PKCS_ED25519};
use rustls::{
    ClientConfig, DigitallySignedStruct, Error as TlsError, ServerConfig, SignatureScheme,
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    crypto::{ring as ring_provider, verify_tls13_signature},
    version::TLS13,
};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime, pem::PemObject};
use ryukaku_crypto::{constant_time_eq, sha256_hex};
use ryukaku_proto::hex_decode;

use crate::TransportError;

#[derive(Debug, Clone)]
pub struct GeneratedTlsMaterial {
    pub cert_pem: String,
    pub key_pem: String,
    pub sha256_fingerprint_hex: String,
}

/// Generates a self-signed Ed25519 TLS certificate for `ryukaku-hub` so no external CA is needed;
/// nodes pin its exact SHA-256 fingerprint.
pub fn generate_self_signed_tls(
    san_names: Vec<String>,
) -> Result<GeneratedTlsMaterial, TransportError> {
    let key_pair =
        KeyPair::generate_for(&PKCS_ED25519).map_err(|e| TransportError::Tls(e.to_string()))?;
    let mut params =
        CertificateParams::new(san_names).map_err(|e| TransportError::Tls(e.to_string()))?;
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "ryukaku-hub");
    let cert = params
        .self_signed(&key_pair)
        .map_err(|e| TransportError::Tls(e.to_string()))?;
    let der = cert.der().to_vec();
    let fp = cert_sha256_fingerprint_der(&der);
    let key_der = key_pair.serialize_der();
    Ok(GeneratedTlsMaterial {
        cert_pem: der_to_pem("CERTIFICATE", &der),
        key_pem: der_to_pem("PRIVATE KEY", &key_der),
        sha256_fingerprint_hex: fp,
    })
}

const B64_STD: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn der_to_pem(label: &str, der: &[u8]) -> String {
    let mut b64 = String::with_capacity(der.len().div_ceil(3) * 4);
    let mut chunks = der.chunks_exact(3);
    for c in chunks.by_ref() {
        let n = ((c[0] as u32) << 16) | ((c[1] as u32) << 8) | (c[2] as u32);
        b64.push(B64_STD[((n >> 18) & 0x3f) as usize] as char);
        b64.push(B64_STD[((n >> 12) & 0x3f) as usize] as char);
        b64.push(B64_STD[((n >> 6) & 0x3f) as usize] as char);
        b64.push(B64_STD[(n & 0x3f) as usize] as char);
    }
    let rem = chunks.remainder();
    match rem.len() {
        1 => {
            let n = (rem[0] as u32) << 16;
            b64.push(B64_STD[((n >> 18) & 0x3f) as usize] as char);
            b64.push(B64_STD[((n >> 12) & 0x3f) as usize] as char);
            b64.push_str("==");
        }
        2 => {
            let n = ((rem[0] as u32) << 16) | ((rem[1] as u32) << 8);
            b64.push(B64_STD[((n >> 18) & 0x3f) as usize] as char);
            b64.push(B64_STD[((n >> 12) & 0x3f) as usize] as char);
            b64.push(B64_STD[((n >> 6) & 0x3f) as usize] as char);
            b64.push('=');
        }
        _ => {}
    }
    let mut pem = format!("-----BEGIN {label}-----\n");
    for line in b64.as_bytes().chunks(64) {
        if let Ok(s) = std::str::from_utf8(line) {
            pem.push_str(s);
            pem.push('\n');
        }
    }
    pem.push_str(&format!("-----END {label}-----\n"));
    pem
}

pub fn cert_sha256_fingerprint_der(der: &[u8]) -> String {
    sha256_hex(der)
}

pub fn load_pem_certs_and_key(
    cert_pem: &str,
    key_pem: &str,
) -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>, String), TransportError> {
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(cert_pem.as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| TransportError::Tls(format!("parse cert PEM: {e}")))?;
    let first = certs
        .first()
        .ok_or_else(|| TransportError::Tls("cert PEM contains no certificates".to_owned()))?;
    let fp = cert_sha256_fingerprint_der(first.as_ref());
    let key = PrivateKeyDer::from_pem_slice(key_pem.as_bytes())
        .map_err(|e| TransportError::Tls(format!("parse key PEM: {e}")))?;
    Ok((certs, key, fp))
}

/// Builds a strict TLS 1.3-ONLY server config backed by `ring`.
pub fn build_tls13_server_config(
    certs: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
) -> Result<Arc<ServerConfig>, TransportError> {
    let provider = Arc::new(ring_provider::default_provider());
    let cfg = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&TLS13])
        .map_err(|e| TransportError::Tls(e.to_string()))?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| TransportError::Tls(e.to_string()))?;
    Ok(Arc::new(cfg))
}

/// Builds a strict TLS 1.3-ONLY client config that pins the Hub's exact SHA-256 cert fingerprint.
pub fn build_pinned_client_config(
    expected_sha256_hex: &str,
) -> Result<Arc<ClientConfig>, TransportError> {
    let expected = hex_decode(expected_sha256_hex)
        .map_err(|e| TransportError::Tls(format!("invalid pinned cert sha256 hex: {e}")))?;
    if expected.len() != 32 {
        return Err(TransportError::Tls(
            "pinned cert fingerprint must be 32-byte SHA-256 hex".to_owned(),
        ));
    }
    let provider = Arc::new(ring_provider::default_provider());
    let verifier = Arc::new(PinnedCertVerifier {
        expected_sha256: expected,
        provider: Arc::clone(&provider),
    });
    let cfg = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&TLS13])
        .map_err(|e| TransportError::Tls(e.to_string()))?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    Ok(Arc::new(cfg))
}

#[derive(Debug)]
struct PinnedCertVerifier {
    expected_sha256: Vec<u8>,
    provider: Arc<rustls::crypto::CryptoProvider>,
}

impl ServerCertVerifier for PinnedCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        let actual = ryukaku_crypto::sha256(end_entity.as_ref());
        if constant_time_eq(&actual, &self.expected_sha256) {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(TlsError::General(
                "server TLS certificate SHA-256 fingerprint does not match pinned digest"
                    .to_owned(),
            ))
        }
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        Err(TlsError::General(
            "TLS 1.2 is disabled; TLS 1.3 required".to_owned(),
        ))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}
