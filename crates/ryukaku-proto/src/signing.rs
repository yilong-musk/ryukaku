use crate::{
    Action, DeviceManifest, ProtoError, RpcRequestBody, SessionGrant, TaintLevel,
    canonical_json_bytes,
};

const DOMAIN_GRANT: &[u8] = b"ryukaku:grant:v1\0";
const DOMAIN_RPC: &[u8] = b"ryukaku:rpc:v1\0";
const DOMAIN_ACTION_DIGEST: &[u8] = b"ryukaku:action-digest:v1\0";
const DOMAIN_APPROVAL: &[u8] = b"ryukaku:approve:v1\0";
const DOMAIN_APPROVAL_NOTICE: &[u8] = b"ryukaku:approval-notice:v1\0";
const DOMAIN_HELLO_HUB: &[u8] = b"ryukaku:hello-hub:v1\0";
const DOMAIN_HELLO_DEVICE: &[u8] = b"ryukaku:hello-device:v1\0";
const DOMAIN_TRANSFER_KEX: &[u8] = b"ryukaku:xfer-kex:v1\0";

pub fn grant_signing_payload(grant: &SessionGrant) -> Result<Vec<u8>, ProtoError> {
    let body = canonical_json_bytes(grant)?;
    let mut out = Vec::with_capacity(DOMAIN_GRANT.len() + body.len());
    out.extend_from_slice(DOMAIN_GRANT);
    out.extend_from_slice(&body);
    Ok(out)
}

pub fn rpc_signing_payload(body: &RpcRequestBody) -> Result<Vec<u8>, ProtoError> {
    let encoded = canonical_json_bytes(body)?;
    let mut out = Vec::with_capacity(DOMAIN_RPC.len() + encoded.len());
    out.extend_from_slice(DOMAIN_RPC);
    out.extend_from_slice(&encoded);
    Ok(out)
}

pub fn action_digest_payload(device_id: &str, action: &Action) -> Result<Vec<u8>, ProtoError> {
    let encoded = canonical_json_bytes(action)?;
    let mut out =
        Vec::with_capacity(DOMAIN_ACTION_DIGEST.len() + device_id.len() + 1 + encoded.len());
    out.extend_from_slice(DOMAIN_ACTION_DIGEST);
    out.extend_from_slice(device_id.as_bytes());
    out.push(0);
    out.extend_from_slice(&encoded);
    Ok(out)
}

pub fn approval_signing_payload(
    device_id: &str,
    approval_id: &str,
    challenge_nonce_hex: &str,
    action_digest_hex: &str,
    expires_at: u64,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(
        DOMAIN_APPROVAL.len()
            + device_id.len()
            + approval_id.len()
            + challenge_nonce_hex.len()
            + action_digest_hex.len()
            + 12,
    );
    out.extend_from_slice(DOMAIN_APPROVAL);
    out.extend_from_slice(device_id.as_bytes());
    out.push(0);
    out.extend_from_slice(approval_id.as_bytes());
    out.push(0);
    out.extend_from_slice(challenge_nonce_hex.as_bytes());
    out.push(0);
    out.extend_from_slice(action_digest_hex.as_bytes());
    out.push(0);
    out.extend_from_slice(&expires_at.to_be_bytes());
    out
}

pub fn approval_notice_signing_payload(
    device_id: &str,
    approval_id: &str,
    challenge_nonce_hex: &str,
    action_digest_hex: &str,
    expires_at: u64,
    taint: TaintLevel,
    reason: &str,
) -> Vec<u8> {
    let taint_byte = match taint {
        TaintLevel::Clean => 0u8,
        TaintLevel::ExternalData => 1u8,
    };
    let mut out = Vec::with_capacity(
        DOMAIN_APPROVAL_NOTICE.len()
            + device_id.len()
            + approval_id.len()
            + challenge_nonce_hex.len()
            + action_digest_hex.len()
            + reason.len()
            + 16,
    );
    out.extend_from_slice(DOMAIN_APPROVAL_NOTICE);
    out.extend_from_slice(device_id.as_bytes());
    out.push(0);
    out.extend_from_slice(approval_id.as_bytes());
    out.push(0);
    out.extend_from_slice(challenge_nonce_hex.as_bytes());
    out.push(0);
    out.extend_from_slice(action_digest_hex.as_bytes());
    out.push(0);
    out.extend_from_slice(&expires_at.to_be_bytes());
    out.push(taint_byte);
    out.extend_from_slice(reason.as_bytes());
    out
}

pub fn hello_hub_payload(server_nonce_hex: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(DOMAIN_HELLO_HUB.len() + server_nonce_hex.len());
    out.extend_from_slice(DOMAIN_HELLO_HUB);
    out.extend_from_slice(server_nonce_hex.as_bytes());
    out
}

pub fn hello_device_payload(
    device_id: &str,
    server_nonce_hex: &str,
    client_nonce_hex: &str,
    timestamp: u64,
    manifest: &DeviceManifest,
) -> Result<Vec<u8>, ProtoError> {
    let manifest_bytes = canonical_json_bytes(manifest)?;
    let mut out = Vec::with_capacity(
        DOMAIN_HELLO_DEVICE.len()
            + device_id.len()
            + server_nonce_hex.len()
            + client_nonce_hex.len()
            + manifest_bytes.len()
            + 16,
    );
    out.extend_from_slice(DOMAIN_HELLO_DEVICE);
    out.extend_from_slice(device_id.as_bytes());
    out.push(0);
    out.extend_from_slice(server_nonce_hex.as_bytes());
    out.push(0);
    out.extend_from_slice(client_nonce_hex.as_bytes());
    out.push(0);
    out.extend_from_slice(&timestamp.to_be_bytes());
    out.push(0);
    out.extend_from_slice(&manifest_bytes);
    Ok(out)
}

#[derive(Debug, Clone, Copy)]
pub struct TransferKex<'a> {
    pub transfer_id: &'a str,
    pub src_device: &'a str,
    pub dst_device: &'a str,
    pub role: &'a str,
    pub x25519_pub_hex: &'a str,
    pub total_bytes: u64,
    pub sha256_hex: &'a str,
}

pub fn transfer_kex_payload(kex: &TransferKex<'_>) -> Vec<u8> {
    let mut out = Vec::with_capacity(
        DOMAIN_TRANSFER_KEX.len()
            + kex.transfer_id.len()
            + kex.src_device.len()
            + kex.dst_device.len()
            + kex.role.len()
            + kex.x25519_pub_hex.len()
            + kex.sha256_hex.len()
            + 16,
    );
    out.extend_from_slice(DOMAIN_TRANSFER_KEX);
    out.extend_from_slice(kex.transfer_id.as_bytes());
    out.push(0);
    out.extend_from_slice(kex.src_device.as_bytes());
    out.push(0);
    out.extend_from_slice(kex.dst_device.as_bytes());
    out.push(0);
    out.extend_from_slice(kex.role.as_bytes());
    out.push(0);
    out.extend_from_slice(kex.x25519_pub_hex.as_bytes());
    out.push(0);
    out.extend_from_slice(&kex.total_bytes.to_be_bytes());
    out.push(0);
    out.extend_from_slice(kex.sha256_hex.as_bytes());
    out
}
