//! Zero-unsafe cryptography built exclusively on `ring` + `zeroize`.
//! Provides Ed25519 identity/grants/approvals, X25519+HKDF+ChaCha20-Poly1305 E2E streams,
//! and SHA-256 helpers.

use std::fmt;

use ring::{
    aead::{Aad, CHACHA20_POLY1305, LessSafeKey, Nonce, UnboundKey},
    agreement::{self, EphemeralPrivateKey, UnparsedPublicKey, X25519},
    digest::{self, SHA256},
    hkdf::{self, HKDF_SHA256},
    rand::{SecureRandom, SystemRandom},
    signature::{self, ED25519, Ed25519KeyPair, KeyPair},
};
use ryukaku_proto::{
    AccessTier, Action, ApprovalUnlock, PendingApprovalNotice, ProtoError, RpcRequestBody,
    SessionGrant, SignedRpcEnvelope, SignedSessionGrant, hex_decode, hex_encode,
    signing::{
        action_digest_payload, approval_notice_signing_payload, approval_signing_payload,
        grant_signing_payload, rpc_signing_payload, transfer_kex_payload,
    },
};
use zeroize::Zeroizing;

pub const ED25519_PREFIX: &str = "ed25519:";
pub const MAX_CLOCK_SKEW_SECS: u64 = 300;
pub const MAX_GRANT_TTL_SECS: u64 = 24 * 3600;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CryptoError {
    RngFailed,
    KeyGenerationFailed,
    InvalidKey(String),
    InvalidSignature,
    UntrustedSigner,
    Expired,
    NotYetValid,
    DeviceNotAuthorized,
    GrantInvalid(String),
    EncryptionFailed,
    DecryptionFailed,
    Proto(ProtoError),
}

impl fmt::Display for CryptoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RngFailed => write!(f, "system CSPRNG failed"),
            Self::KeyGenerationFailed => write!(f, "key generation failed"),
            Self::InvalidKey(msg) => write!(f, "invalid key: {msg}"),
            Self::InvalidSignature => write!(f, "invalid cryptographic signature"),
            Self::UntrustedSigner => write!(f, "signer public key is not trusted"),
            Self::Expired => write!(f, "credential or approval has expired"),
            Self::NotYetValid => write!(f, "credential timestamp is in the future"),
            Self::DeviceNotAuthorized => write!(f, "device is not authorized in session grant"),
            Self::GrantInvalid(msg) => write!(f, "invalid session grant: {msg}"),
            Self::EncryptionFailed => write!(f, "AEAD encryption failed"),
            Self::DecryptionFailed => write!(f, "AEAD decryption or authentication failed"),
            Self::Proto(e) => write!(f, "protocol error: {e}"),
        }
    }
}

impl std::error::Error for CryptoError {}

impl From<ProtoError> for CryptoError {
    fn from(value: ProtoError) -> Self {
        Self::Proto(value)
    }
}

pub fn sha256(data: &[u8]) -> [u8; 32] {
    let d = digest::digest(&SHA256, data);
    let mut out = [0u8; 32];
    out.copy_from_slice(d.as_ref());
    out
}

pub fn sha256_hex(data: &[u8]) -> String {
    hex_encode(&sha256(data))
}

/// Incremental streaming SHA-256 hasher backed by `ring` (for constant-memory large file transfers).
pub struct StreamingSha256 {
    ctx: digest::Context,
}

impl fmt::Debug for StreamingSha256 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("StreamingSha256(..)")
    }
}

impl Default for StreamingSha256 {
    fn default() -> Self {
        Self::new()
    }
}

impl StreamingSha256 {
    pub fn new() -> Self {
        Self {
            ctx: digest::Context::new(&SHA256),
        }
    }

    pub fn update(&mut self, chunk: &[u8]) {
        self.ctx.update(chunk);
    }

    pub fn finish_hex(self) -> String {
        let d = self.ctx.finish();
        hex_encode(d.as_ref())
    }
}

pub fn random_bytes<const N: usize>() -> Result<[u8; N], CryptoError> {
    let rng = SystemRandom::new();
    let mut buf = [0u8; N];
    rng.fill(&mut buf).map_err(|_| CryptoError::RngFailed)?;
    Ok(buf)
}

pub fn random_hex<const N: usize>() -> Result<String, CryptoError> {
    Ok(hex_encode(&random_bytes::<N>()?))
}

pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    std::hint::black_box(diff) == 0
}

#[derive(Clone, PartialEq, Eq, Hash)]
pub struct Ed25519PublicKey([u8; 32]);

impl fmt::Debug for Ed25519PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Ed25519PublicKey({})", self.fingerprint())
    }
}

impl Ed25519PublicKey {
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    pub fn to_prefixed_string(&self) -> String {
        format!("{ED25519_PREFIX}{}", hex_encode(&self.0))
    }

    pub fn from_prefixed_string(s: &str) -> Result<Self, CryptoError> {
        let hex_part = s
            .strip_prefix(ED25519_PREFIX)
            .ok_or_else(|| CryptoError::InvalidKey("missing `ed25519:` prefix".to_owned()))?;
        let raw =
            hex_decode(hex_part).map_err(|e| CryptoError::InvalidKey(format!("bad hex: {e}")))?;
        if raw.len() != 32 {
            return Err(CryptoError::InvalidKey(format!(
                "expected 32 bytes, got {}",
                raw.len()
            )));
        }
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&raw);
        Ok(Self(arr))
    }

    pub fn verify(&self, message: &[u8], signature_bytes: &[u8]) -> Result<(), CryptoError> {
        if signature_bytes.len() != 64 {
            return Err(CryptoError::InvalidSignature);
        }
        let peer_pk = signature::UnparsedPublicKey::new(&ED25519, &self.0);
        peer_pk
            .verify(message, signature_bytes)
            .map_err(|_| CryptoError::InvalidSignature)
    }

    pub fn verify_hex(&self, message: &[u8], signature_hex: &str) -> Result<(), CryptoError> {
        let sig = hex_decode(signature_hex).map_err(|_| CryptoError::InvalidSignature)?;
        self.verify(message, &sig)
    }

    /// Short human-verifiable SAS fingerprint (e.g. `A1B2-C3D4-E5F6-0718`).
    pub fn fingerprint(&self) -> String {
        let digest = sha256(&self.0);
        let hex = hex_encode(&digest[..8]).to_uppercase();
        format!(
            "{}-{}-{}-{}",
            &hex[0..4],
            &hex[4..8],
            &hex[8..12],
            &hex[12..16]
        )
    }
}

/// Ed25519 signing identity whose PKCS#8 secret bytes are automatically zeroized on Drop.
pub struct Ed25519Identity {
    pkcs8: Zeroizing<Vec<u8>>,
    keypair: Ed25519KeyPair,
}

impl fmt::Debug for Ed25519Identity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Ed25519Identity({})", self.public_key().fingerprint())
    }
}

impl Ed25519Identity {
    pub fn generate() -> Result<Self, CryptoError> {
        let rng = SystemRandom::new();
        let doc =
            Ed25519KeyPair::generate_pkcs8(&rng).map_err(|_| CryptoError::KeyGenerationFailed)?;
        Self::from_pkcs8_bytes(doc.as_ref().to_vec())
    }

    pub fn from_pkcs8_bytes(bytes: Vec<u8>) -> Result<Self, CryptoError> {
        let pkcs8 = Zeroizing::new(bytes);
        let keypair = Ed25519KeyPair::from_pkcs8(&pkcs8)
            .map_err(|_| CryptoError::InvalidKey("invalid PKCS#8 Ed25519 key".to_owned()))?;
        Ok(Self { pkcs8, keypair })
    }

    pub fn pkcs8_bytes(&self) -> &[u8] {
        &self.pkcs8
    }

    pub fn public_key(&self) -> Ed25519PublicKey {
        let mut out = [0u8; 32];
        out.copy_from_slice(self.keypair.public_key().as_ref());
        Ed25519PublicKey(out)
    }

    pub fn sign(&self, message: &[u8]) -> [u8; 64] {
        let sig = self.keypair.sign(message);
        let mut out = [0u8; 64];
        out.copy_from_slice(sig.as_ref());
        out
    }

    pub fn sign_hex(&self, message: &[u8]) -> String {
        hex_encode(&self.sign(message))
    }
}

pub fn compute_action_digest(device_id: &str, action: &Action) -> Result<[u8; 32], CryptoError> {
    let payload = action_digest_payload(device_id, action)?;
    Ok(sha256(&payload))
}

pub fn sign_grant(
    user_identity: &Ed25519Identity,
    grant: SessionGrant,
) -> Result<SignedSessionGrant, CryptoError> {
    let payload = grant_signing_payload(&grant)?;
    let signature_hex = user_identity.sign_hex(&payload);
    Ok(SignedSessionGrant {
        grant,
        signer_pubkey: user_identity.public_key().to_prefixed_string(),
        signature_hex,
    })
}

pub fn verify_grant(
    signed: &SignedSessionGrant,
    pinned_user_keys: &[Ed25519PublicKey],
    now_unix: u64,
) -> Result<(), CryptoError> {
    if signed.grant.version != 1 {
        return Err(CryptoError::GrantInvalid(format!(
            "unsupported grant version {}",
            signed.grant.version
        )));
    }
    if signed.grant.grant_id.trim().is_empty() {
        return Err(CryptoError::GrantInvalid("empty grant_id".to_owned()));
    }
    if signed.grant.expires_at <= signed.grant.issued_at {
        return Err(CryptoError::GrantInvalid(
            "expires_at <= issued_at".to_owned(),
        ));
    }
    if signed.grant.expires_at - signed.grant.issued_at > MAX_GRANT_TTL_SECS {
        return Err(CryptoError::GrantInvalid(
            "grant TTL exceeds maximum allowed 24h".to_owned(),
        ));
    }
    if now_unix > signed.grant.expires_at {
        return Err(CryptoError::Expired);
    }
    if signed.grant.issued_at > now_unix.saturating_add(MAX_CLOCK_SKEW_SECS) {
        return Err(CryptoError::NotYetValid);
    }

    let claimed_pk = Ed25519PublicKey::from_prefixed_string(&signed.signer_pubkey)?;
    if !pinned_user_keys
        .iter()
        .any(|pk| constant_time_eq(pk.as_bytes(), claimed_pk.as_bytes()))
    {
        return Err(CryptoError::UntrustedSigner);
    }

    let payload = grant_signing_payload(&signed.grant)?;
    claimed_pk.verify_hex(&payload, &signed.signature_hex)?;
    // Validate session_pubkey and any pinned device_pubkeys formats early.
    let _ = Ed25519PublicKey::from_prefixed_string(&signed.grant.session_pubkey)?;
    for (dev_id, pk_str) in &signed.grant.device_pubkeys {
        if dev_id.trim().is_empty() {
            return Err(CryptoError::GrantInvalid(
                "empty device_id in grant.device_pubkeys".to_owned(),
            ));
        }
        let _ = Ed25519PublicKey::from_prefixed_string(pk_str)?;
    }
    Ok(())
}

pub fn sign_rpc(
    session_identity: &Ed25519Identity,
    grant: SignedSessionGrant,
    body: RpcRequestBody,
) -> Result<SignedRpcEnvelope, CryptoError> {
    let payload = rpc_signing_payload(&body)?;
    let session_sig_hex = session_identity.sign_hex(&payload);
    Ok(SignedRpcEnvelope {
        grant,
        body,
        session_sig_hex,
    })
}

/// Verifies BOTH the user-signed `SessionGrant` against `pinned_user_keys` AND the
/// session-signed RPC envelope against `grant.session_pubkey`, returning the grant's
/// authorized `AccessTier` for `expected_device_id`.
pub fn verify_rpc_envelope(
    envelope: &SignedRpcEnvelope,
    pinned_user_keys: &[Ed25519PublicKey],
    expected_device_id: &str,
    now_unix: u64,
) -> Result<AccessTier, CryptoError> {
    verify_grant(&envelope.grant, pinned_user_keys, now_unix)?;

    if envelope.body.device_id != expected_device_id {
        return Err(CryptoError::DeviceNotAuthorized);
    }
    if envelope.body.issued_at > now_unix.saturating_add(MAX_CLOCK_SKEW_SECS) {
        return Err(CryptoError::NotYetValid);
    }
    if now_unix > envelope.body.issued_at.saturating_add(MAX_CLOCK_SKEW_SECS) {
        return Err(CryptoError::Expired);
    }

    let grant_tier = envelope
        .grant
        .grant
        .devices
        .get(expected_device_id)
        .copied()
        .ok_or(CryptoError::DeviceNotAuthorized)?;
    if grant_tier == AccessTier::Deny {
        return Err(CryptoError::DeviceNotAuthorized);
    }

    let session_pk = Ed25519PublicKey::from_prefixed_string(&envelope.grant.grant.session_pubkey)?;
    let rpc_payload = rpc_signing_payload(&envelope.body)?;
    session_pk.verify_hex(&rpc_payload, &envelope.session_sig_hex)?;
    Ok(grant_tier)
}

/// Signs a `PendingApprovalNotice` on the originating device (`SK_device`) so the user's
/// approval CLI can cryptographically verify the notice origin and recompute `action_digest_hex`.
pub fn sign_approval_notice(
    device_identity: &Ed25519Identity,
    notice: &mut PendingApprovalNotice,
) -> Result<(), CryptoError> {
    let recomputed = hex_encode(&compute_action_digest(&notice.device_id, &notice.action)?);
    if !constant_time_eq(recomputed.as_bytes(), notice.action_digest_hex.as_bytes()) {
        return Err(CryptoError::InvalidSignature);
    }
    notice.device_pubkey = device_identity.public_key().to_prefixed_string();
    let payload = approval_notice_signing_payload(
        &notice.device_id,
        &notice.approval_id,
        &notice.challenge_nonce_hex,
        &notice.action_digest_hex,
        notice.expires_at,
        notice.taint,
        &notice.reason,
    );
    notice.device_sig_hex = device_identity.sign_hex(&payload);
    Ok(())
}

/// Verifies that `notice.action_digest_hex` matches the canonical digest of `(notice.device_id, notice.action)`
/// (blocking untrusted-Hub blind-signing attacks), and verifies the originating device's Ed25519
/// signature when present or when `pinned_device_pk` is required.
pub fn verify_approval_notice(
    notice: &PendingApprovalNotice,
    pinned_device_pk: Option<&Ed25519PublicKey>,
) -> Result<(), CryptoError> {
    let recomputed = hex_encode(&compute_action_digest(&notice.device_id, &notice.action)?);
    if !constant_time_eq(recomputed.as_bytes(), notice.action_digest_hex.as_bytes()) {
        return Err(CryptoError::InvalidSignature);
    }
    if pinned_device_pk.is_some()
        || !notice.device_pubkey.is_empty()
        || !notice.device_sig_hex.is_empty()
    {
        let claimed_pk = Ed25519PublicKey::from_prefixed_string(&notice.device_pubkey)?;
        if let Some(expected) = pinned_device_pk
            && !constant_time_eq(expected.as_bytes(), claimed_pk.as_bytes())
        {
            return Err(CryptoError::UntrustedSigner);
        }
        let payload = approval_notice_signing_payload(
            &notice.device_id,
            &notice.approval_id,
            &notice.challenge_nonce_hex,
            &notice.action_digest_hex,
            notice.expires_at,
            notice.taint,
            &notice.reason,
        );
        claimed_pk.verify_hex(&payload, &notice.device_sig_hex)?;
    }
    Ok(())
}

pub fn sign_approval(
    user_identity: &Ed25519Identity,
    notice: &PendingApprovalNotice,
) -> Result<ApprovalUnlock, CryptoError> {
    verify_approval_notice(notice, None)?;
    let payload = approval_signing_payload(
        &notice.device_id,
        &notice.approval_id,
        &notice.challenge_nonce_hex,
        &notice.action_digest_hex,
        notice.expires_at,
    );
    let signature_hex = user_identity.sign_hex(&payload);
    Ok(ApprovalUnlock {
        approval_id: notice.approval_id.clone(),
        device_id: notice.device_id.clone(),
        signer_pubkey: user_identity.public_key().to_prefixed_string(),
        signature_hex,
    })
}

#[allow(clippy::too_many_arguments)]
pub fn sign_transfer_kex(
    device_identity: &Ed25519Identity,
    transfer_id: &str,
    src_device: &str,
    dst_device: &str,
    role: &str,
    x25519_pub_hex: &str,
    total_bytes: u64,
    sha256_hex: &str,
) -> String {
    let payload = transfer_kex_payload(
        transfer_id,
        src_device,
        dst_device,
        role,
        x25519_pub_hex,
        total_bytes,
        sha256_hex,
    );
    device_identity.sign_hex(&payload)
}

#[allow(clippy::too_many_arguments)]
pub fn verify_transfer_kex(
    expected_peer_pk: &Ed25519PublicKey,
    transfer_id: &str,
    src_device: &str,
    dst_device: &str,
    role: &str,
    x25519_pub_hex: &str,
    total_bytes: u64,
    sha256_hex: &str,
    sig_hex: &str,
) -> Result<(), CryptoError> {
    let payload = transfer_kex_payload(
        transfer_id,
        src_device,
        dst_device,
        role,
        x25519_pub_hex,
        total_bytes,
        sha256_hex,
    );
    expected_peer_pk.verify_hex(&payload, sig_hex)
}

pub fn verify_approval(
    unlock: &ApprovalUnlock,
    notice: &PendingApprovalNotice,
    pinned_user_keys: &[Ed25519PublicKey],
    now_unix: u64,
) -> Result<(), CryptoError> {
    if now_unix > notice.expires_at {
        return Err(CryptoError::Expired);
    }
    if unlock.approval_id != notice.approval_id || unlock.device_id != notice.device_id {
        return Err(CryptoError::InvalidSignature);
    }
    let claimed_pk = Ed25519PublicKey::from_prefixed_string(&unlock.signer_pubkey)?;
    if !pinned_user_keys
        .iter()
        .any(|pk| constant_time_eq(pk.as_bytes(), claimed_pk.as_bytes()))
    {
        return Err(CryptoError::UntrustedSigner);
    }
    let payload = approval_signing_payload(
        &notice.device_id,
        &notice.approval_id,
        &notice.challenge_nonce_hex,
        &notice.action_digest_hex,
        notice.expires_at,
    );
    claimed_pk.verify_hex(&payload, &unlock.signature_hex)
}

/// Ephemeral X25519 key pair for end-to-end encrypted cross-device file transfers.
pub struct EphemeralX25519 {
    private_key: EphemeralPrivateKey,
    public_bytes: [u8; 32],
}

impl fmt::Debug for EphemeralX25519 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "EphemeralX25519({})",
            hex_encode(&self.public_bytes[..6])
        )
    }
}

impl EphemeralX25519 {
    pub fn generate() -> Result<Self, CryptoError> {
        let rng = SystemRandom::new();
        let private_key = EphemeralPrivateKey::generate(&X25519, &rng)
            .map_err(|_| CryptoError::KeyGenerationFailed)?;
        let pub_key = private_key
            .compute_public_key()
            .map_err(|_| CryptoError::KeyGenerationFailed)?;
        let mut public_bytes = [0u8; 32];
        public_bytes.copy_from_slice(pub_key.as_ref());
        Ok(Self {
            private_key,
            public_bytes,
        })
    }

    pub fn public_hex(&self) -> String {
        hex_encode(&self.public_bytes)
    }

    /// Consumes the ephemeral private key and derives a symmetric AEAD chunk cipher
    /// using X25519 + HKDF-SHA256 bound to `transfer_id` and `(src_device, dst_device)`.
    pub fn derive_cipher(
        self,
        peer_public_hex: &str,
        transfer_id: &str,
    ) -> Result<ChunkCipher, CryptoError> {
        self.derive_cipher_bound(peer_public_hex, transfer_id, "", "")
    }

    pub fn derive_cipher_bound(
        self,
        peer_public_hex: &str,
        transfer_id: &str,
        src_device: &str,
        dst_device: &str,
    ) -> Result<ChunkCipher, CryptoError> {
        let peer_raw = hex_decode(peer_public_hex)
            .map_err(|e| CryptoError::InvalidKey(format!("bad peer x25519 hex: {e}")))?;
        if peer_raw.len() != 32 {
            return Err(CryptoError::InvalidKey(
                "peer x25519 key must be 32 bytes".to_owned(),
            ));
        }
        let peer_pub = UnparsedPublicKey::new(&X25519, peer_raw);
        let key_bytes = agreement::agree_ephemeral(self.private_key, &peer_pub, |shared_secret| {
            let salt = hkdf::Salt::new(HKDF_SHA256, b"ryukaku:xfer-hkdf:v1");
            let prk = salt.extract(shared_secret);
            let info_slices = [
                transfer_id.as_bytes(),
                b"\0",
                src_device.as_bytes(),
                b"\0",
                dst_device.as_bytes(),
            ];
            let okm = prk
                .expand(&info_slices, KeyLen32)
                .map_err(|_| CryptoError::KeyGenerationFailed)?;
            let mut derived = Zeroizing::new([0u8; 32]);
            okm.fill(&mut derived[..])
                .map_err(|_| CryptoError::KeyGenerationFailed)?;
            Ok::<Zeroizing<[u8; 32]>, CryptoError>(derived)
        })
        .map_err(|_| CryptoError::KeyGenerationFailed)??;

        ChunkCipher::from_key(&key_bytes, transfer_id.to_owned())
    }
}

struct KeyLen32;
impl hkdf::KeyType for KeyLen32 {
    fn len(&self) -> usize {
        32
    }
}

/// Chunked ChaCha20-Poly1305 AEAD cipher for Hub-opaque cross-device file streams.
pub struct ChunkCipher {
    key: LessSafeKey,
    transfer_id: String,
}

impl fmt::Debug for ChunkCipher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ChunkCipher(transfer={})", self.transfer_id)
    }
}

impl ChunkCipher {
    fn from_key(raw: &[u8; 32], transfer_id: String) -> Result<Self, CryptoError> {
        let unbound = UnboundKey::new(&CHACHA20_POLY1305, raw)
            .map_err(|_| CryptoError::KeyGenerationFailed)?;
        Ok(Self {
            key: LessSafeKey::new(unbound),
            transfer_id,
        })
    }

    fn chunk_nonce(seq: u64, final_chunk: bool) -> Nonce {
        let mut n = [0u8; 12];
        n[3] = u8::from(final_chunk);
        n[4..12].copy_from_slice(&seq.to_be_bytes());
        Nonce::assume_unique_for_key(n)
    }

    fn chunk_aad(&self, seq: u64, final_chunk: bool) -> Vec<u8> {
        let mut aad = Vec::with_capacity(self.transfer_id.len() + 9);
        aad.extend_from_slice(self.transfer_id.as_bytes());
        aad.push(u8::from(final_chunk));
        aad.extend_from_slice(&seq.to_be_bytes());
        aad
    }

    pub fn seal(
        &self,
        seq: u64,
        final_chunk: bool,
        plaintext: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        self.seal_vec(seq, final_chunk, plaintext.to_vec())
    }

    pub fn seal_vec(
        &self,
        seq: u64,
        final_chunk: bool,
        mut buf: Vec<u8>,
    ) -> Result<Vec<u8>, CryptoError> {
        let aad = self.chunk_aad(seq, final_chunk);
        self.key
            .seal_in_place_append_tag(
                Self::chunk_nonce(seq, final_chunk),
                Aad::from(&aad),
                &mut buf,
            )
            .map_err(|_| CryptoError::EncryptionFailed)?;
        Ok(buf)
    }

    pub fn open(
        &self,
        seq: u64,
        final_chunk: bool,
        ciphertext: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        let mut buf = ciphertext.to_vec();
        let aad = self.chunk_aad(seq, final_chunk);
        let plain = self
            .key
            .open_in_place(
                Self::chunk_nonce(seq, final_chunk),
                Aad::from(&aad),
                &mut buf,
            )
            .map_err(|_| CryptoError::DecryptionFailed)?;
        let plain_len = plain.len();
        buf.truncate(plain_len);
        Ok(buf)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use ryukaku_proto::TaintLevel;

    use super::*;

    #[test]
    fn grant_and_rpc_roundtrip_and_tamper_rejection() {
        let user = Ed25519Identity::generate().ok();
        let session = Ed25519Identity::generate().ok();
        let attacker = Ed25519Identity::generate().ok();
        assert!(user.is_some() && session.is_some() && attacker.is_some());
        let (Some(user), Some(session), Some(attacker)) = (user, session, attacker) else {
            return;
        };

        let mut devices = BTreeMap::new();
        devices.insert("home-pc".to_owned(), AccessTier::WorkspaceWrite);
        let grant = SessionGrant {
            version: 1,
            grant_id: "g-1".to_owned(),
            session_pubkey: session.public_key().to_prefixed_string(),
            devices,
            device_pubkeys: BTreeMap::new(),
            issued_at: 1000,
            expires_at: 4600,
        };
        let signed_grant = sign_grant(&user, grant).ok();
        assert!(signed_grant.is_some());
        let Some(signed_grant) = signed_grant else {
            return;
        };

        let body = RpcRequestBody {
            request_id: "r-1".to_owned(),
            device_id: "home-pc".to_owned(),
            action: Action::SysInfo,
            taint: TaintLevel::Clean,
            issued_at: 1010,
            nonce_hex: "00112233".to_owned(),
        };
        let env = sign_rpc(&session, signed_grant.clone(), body.clone()).ok();
        assert!(env.is_some());
        let Some(mut env) = env else {
            return;
        };

        let pinned = vec![user.public_key()];
        let tier = verify_rpc_envelope(&env, &pinned, "home-pc", 1020);
        assert_eq!(tier, Ok(AccessTier::WorkspaceWrite));

        // Wrong device must fail
        assert_eq!(
            verify_rpc_envelope(&env, &pinned, "prod-vps", 1020),
            Err(CryptoError::DeviceNotAuthorized)
        );

        // Tampered action must fail
        env.body.taint = TaintLevel::ExternalData;
        assert_eq!(
            verify_rpc_envelope(&env, &pinned, "home-pc", 1020),
            Err(CryptoError::InvalidSignature)
        );

        // Untrusted signer must fail
        let bad_grant = sign_grant(&attacker, signed_grant.grant).ok();
        assert!(bad_grant.is_some());
        if let Some(bg) = bad_grant {
            let bad_env = sign_rpc(&session, bg, body).ok();
            assert!(bad_env.is_some());
            if let Some(be) = bad_env {
                assert_eq!(
                    verify_rpc_envelope(&be, &pinned, "home-pc", 1020),
                    Err(CryptoError::UntrustedSigner)
                );
            }
        }
    }

    #[test]
    fn e2e_chunk_cipher_detects_reordering_and_truncation() {
        let sender = EphemeralX25519::generate().ok();
        let receiver = EphemeralX25519::generate().ok();
        assert!(sender.is_some() && receiver.is_some());
        let (Some(sender), Some(receiver)) = (sender, receiver) else {
            return;
        };
        let sender_pub = sender.public_hex();
        let receiver_pub = receiver.public_hex();
        let c_send = sender.derive_cipher(&receiver_pub, "xfer-42").ok();
        let c_recv = receiver.derive_cipher(&sender_pub, "xfer-42").ok();
        assert!(c_send.is_some() && c_recv.is_some());
        let (Some(c_send), Some(c_recv)) = (c_send, c_recv) else {
            return;
        };

        let ct = c_send.seal(0, true, b"secret payload").ok();
        assert!(ct.is_some());
        let Some(ct) = ct else {
            return;
        };
        assert_eq!(
            c_recv.open(0, true, &ct).ok().as_deref(),
            Some(b"secret payload".as_slice())
        );
        // Wrong seq or final flag MUST fail AEAD auth
        assert_eq!(
            c_recv.open(1, true, &ct),
            Err(CryptoError::DecryptionFailed)
        );
        assert_eq!(
            c_recv.open(0, false, &ct),
            Err(CryptoError::DecryptionFailed)
        );
    }
}
