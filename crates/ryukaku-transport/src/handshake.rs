use std::time::{SystemTime, UNIX_EPOCH};

use ryukaku_crypto::{
    Ed25519Identity, Ed25519PublicKey, MAX_CLOCK_SKEW_SECS, constant_time_eq, random_hex,
};
use ryukaku_proto::{
    DeviceManifest, WireMessage,
    signing::{hello_device_payload, hello_hub_payload},
};
use tokio::io::{AsyncRead, AsyncWrite};

use crate::{FramedStream, TransportError};

#[derive(Debug, Clone)]
pub struct AuthenticatedPeer {
    pub device_id: String,
    pub device_pubkey: Ed25519PublicKey,
    pub manifest: DeviceManifest,
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Hub-side mutual Ed25519 handshake over TLS 1.3.
pub async fn server_handshake<S, F>(
    stream: &mut FramedStream<S>,
    hub_identity: &Ed25519Identity,
    lookup_registered_device_pk: F,
) -> Result<AuthenticatedPeer, TransportError>
where
    S: AsyncRead + AsyncWrite + Unpin,
    F: Fn(&str) -> Option<Ed25519PublicKey>,
{
    let server_nonce_hex = random_hex::<32>()?;
    let hub_sig_hex = hub_identity.sign_hex(&hello_hub_payload(&server_nonce_hex));
    stream
        .send(&WireMessage::HelloChallenge {
            server_nonce_hex: server_nonce_hex.clone(),
            hub_pubkey: hub_identity.public_key().to_prefixed_string(),
            hub_sig_hex,
        })
        .await?;

    let resp = stream
        .recv()
        .await?
        .ok_or_else(|| TransportError::HandshakeRejected("EOF before HelloResponse".to_owned()))?;

    let WireMessage::HelloResponse {
        device_id,
        device_pubkey,
        client_nonce_hex,
        timestamp,
        device_sig_hex,
        manifest,
    } = resp
    else {
        return Err(TransportError::UnexpectedMessage("HelloResponse"));
    };

    if manifest.device_id != device_id {
        let _ = stream
            .send(&WireMessage::HelloAck {
                accepted: false,
                reason: Some("manifest device_id mismatch".to_owned()),
            })
            .await;
        return Err(TransportError::HandshakeRejected(
            "manifest device_id mismatch".to_owned(),
        ));
    }

    let now = now_unix();
    if timestamp.abs_diff(now) > MAX_CLOCK_SKEW_SECS {
        let _ = stream
            .send(&WireMessage::HelloAck {
                accepted: false,
                reason: Some("clock skew exceeded".to_owned()),
            })
            .await;
        return Err(TransportError::HandshakeRejected(
            "device handshake timestamp outside allowed clock skew".to_owned(),
        ));
    }

    let Some(expected_pk) = lookup_registered_device_pk(&device_id) else {
        let _ = stream
            .send(&WireMessage::HelloAck {
                accepted: false,
                reason: Some("unknown device_id".to_owned()),
            })
            .await;
        return Err(TransportError::HandshakeRejected(format!(
            "unregistered device `{device_id}`"
        )));
    };

    let claimed_pk = Ed25519PublicKey::from_prefixed_string(&device_pubkey)?;
    if !constant_time_eq(expected_pk.as_bytes(), claimed_pk.as_bytes()) {
        let _ = stream
            .send(&WireMessage::HelloAck {
                accepted: false,
                reason: Some("device public key mismatch".to_owned()),
            })
            .await;
        return Err(TransportError::HandshakeRejected(
            "device public key does not match registry".to_owned(),
        ));
    }

    let payload = hello_device_payload(
        &device_id,
        &server_nonce_hex,
        &client_nonce_hex,
        timestamp,
        &manifest,
    )?;
    if expected_pk.verify_hex(&payload, &device_sig_hex).is_err() {
        let _ = stream
            .send(&WireMessage::HelloAck {
                accepted: false,
                reason: Some("invalid device signature".to_owned()),
            })
            .await;
        return Err(TransportError::HandshakeRejected(
            "invalid device Ed25519 signature".to_owned(),
        ));
    }

    stream
        .send(&WireMessage::HelloAck {
            accepted: true,
            reason: None,
        })
        .await?;

    Ok(AuthenticatedPeer {
        device_id,
        device_pubkey: expected_pk,
        manifest,
    })
}

/// Device-side mutual Ed25519 handshake over TLS 1.3 (verifies pinned Hub Ed25519 identity).
pub async fn client_handshake<S>(
    stream: &mut FramedStream<S>,
    device_id: &str,
    device_identity: &Ed25519Identity,
    pinned_hub_pk: &Ed25519PublicKey,
    manifest: DeviceManifest,
) -> Result<(), TransportError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let msg = stream
        .recv()
        .await?
        .ok_or_else(|| TransportError::HandshakeRejected("EOF before HelloChallenge".to_owned()))?;

    let WireMessage::HelloChallenge {
        server_nonce_hex,
        hub_pubkey,
        hub_sig_hex,
    } = msg
    else {
        return Err(TransportError::UnexpectedMessage("HelloChallenge"));
    };

    let claimed_hub = Ed25519PublicKey::from_prefixed_string(&hub_pubkey)?;
    if !constant_time_eq(pinned_hub_pk.as_bytes(), claimed_hub.as_bytes()) {
        return Err(TransportError::HandshakeRejected(
            "hub Ed25519 public key does not match pinned hub identity".to_owned(),
        ));
    }
    pinned_hub_pk.verify_hex(&hello_hub_payload(&server_nonce_hex), &hub_sig_hex)?;

    let client_nonce_hex = random_hex::<32>()?;
    let timestamp = now_unix();
    let payload = hello_device_payload(
        device_id,
        &server_nonce_hex,
        &client_nonce_hex,
        timestamp,
        &manifest,
    )?;
    let device_sig_hex = device_identity.sign_hex(&payload);

    stream
        .send(&WireMessage::HelloResponse {
            device_id: device_id.to_owned(),
            device_pubkey: device_identity.public_key().to_prefixed_string(),
            client_nonce_hex,
            timestamp,
            device_sig_hex,
            manifest,
        })
        .await?;

    let ack = stream
        .recv()
        .await?
        .ok_or_else(|| TransportError::HandshakeRejected("EOF before HelloAck".to_owned()))?;
    match ack {
        WireMessage::HelloAck { accepted: true, .. } => Ok(()),
        WireMessage::HelloAck {
            accepted: false,
            reason,
        } => Err(TransportError::HandshakeRejected(
            reason.unwrap_or_else(|| "rejected by hub".to_owned()),
        )),
        _ => Err(TransportError::UnexpectedMessage("HelloAck")),
    }
}
