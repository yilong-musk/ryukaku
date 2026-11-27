//! Constant-memory (O(64 KiB) RAM) disk-to-disk X25519 + HKDF-SHA256 + ChaCha20-Poly1305
//! end-to-end encrypted file transfer coordinator with mutual Ed25519 KEX authentication.
//!
//! Security guarantees:
//! - Both source read and destination write MUST arrive wrapped in `ryukaku_policy::ApprovedExecution`
//!   carrying a `SK_user`-signed peer `Ed25519PublicKey`.
//! - Ephemeral X25519 public keys are signed with `SK_device` (`DOMAIN_TRANSFER_KEX`) and verified
//!   against the peer device's pinned Ed25519 identity before deriving `ChunkCipher`, preventing
//!   active Man-in-the-Middle attacks even by a fully compromised `ryukaku-hub`.
//! - Neither source nor destination buffers the full file in memory; staging temp files use
//!   `0600` + `O_NOFOLLOW` and are automatically unlinked on error, expiry, or Kill Switch.

use std::collections::HashMap;
use std::io::Read;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use ryukaku_crypto::{
    ChunkCipher, Ed25519Identity, Ed25519PublicKey, EphemeralX25519, StreamingSha256,
    constant_time_eq, sign_transfer_kex, verify_transfer_kex,
};
use ryukaku_policy::{ApprovedExecution, SandboxConstraints};
use ryukaku_proto::{Action, ActionResult, WireMessage, b64url_decode, b64url_encode};
use ryukaku_sandbox::{StreamingDestFile, open_streaming_source_file, prepare_streaming_source};
use tokio::sync::mpsc;

const TRANSFER_CHUNK_BYTES: usize = 64 * 1024;
const TRANSFER_TTL: Duration = Duration::from_secs(300);
const MAX_CONCURRENT_TRANSFERS: usize = 8;

struct PendingSend {
    src_device: String,
    dst_device: String,
    dst_pubkey: Ed25519PublicKey,
    canonical_path: PathBuf,
    total_bytes: u64,
    expected_sha256: String,
    constraints: SandboxConstraints,
    kex: EphemeralX25519,
    cancelled: Arc<AtomicBool>,
    created_at: Instant,
}

struct ActiveRecv {
    expected_sha256: String,
    total_bytes: u64,
    dest: StreamingDestFile,
    cipher: ChunkCipher,
    next_seq: u64,
    created_at: Instant,
}

#[derive(Default)]
struct TransferInner {
    pending_sends: HashMap<String, PendingSend>,
    active_send_cancels: HashMap<String, Arc<AtomicBool>>,
    active_recvs: HashMap<String, ActiveRecv>,
}

#[derive(Clone, Default)]
pub struct TransferManager {
    inner: Arc<Mutex<TransferInner>>,
}

impl std::fmt::Debug for TransferManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if let Ok(g) = self.inner.lock() {
            f.debug_struct("TransferManager")
                .field("pending_sends", &g.pending_sends.len())
                .field("active_sends", &g.active_send_cancels.len())
                .field("active_recvs", &g.active_recvs.len())
                .finish()
        } else {
            f.write_str("TransferManager(<poisoned>)")
        }
    }
}

impl TransferManager {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn prune_expired(&self) {
        if let Ok(mut g) = self.inner.lock() {
            let now = Instant::now();
            g.pending_sends
                .retain(|_, v| now.duration_since(v.created_at) < TRANSFER_TTL);
            g.active_recvs
                .retain(|_, v| now.duration_since(v.created_at) < TRANSFER_TTL);
        }
    }

    pub fn clear_all(&self) -> usize {
        let Ok(mut g) = self.inner.lock() else {
            return 0;
        };
        for cancel in g.active_send_cancels.values() {
            cancel.store(true, Ordering::Relaxed);
        }
        let n = g.pending_sends.len() + g.active_send_cancels.len() + g.active_recvs.len();
        g.pending_sends.clear();
        g.active_send_cancels.clear();
        g.active_recvs.clear();
        n
    }

    /// Source Phase A: hashes source file on `spawn_blocking`, generates ephemeral X25519 keypair,
    /// signs the KEX parameters with `SK_device`, and returns `TransferReady`.
    pub async fn prepare_send(
        &self,
        approved: ApprovedExecution,
        device_identity: &Ed25519Identity,
    ) -> Result<ActionResult, String> {
        self.prune_expired();
        {
            let g = self
                .inner
                .lock()
                .map_err(|_| "transfer lock poisoned".to_owned())?;
            if g.pending_sends.len() + g.active_send_cancels.len() >= MAX_CONCURRENT_TRANSFERS {
                return Err("too many concurrent outbound transfers".to_owned());
            }
        }

        let Action::TransferSendInit {
            path,
            transfer_id,
            dst_device,
        } = approved.action().clone()
        else {
            return Err("expected TransferSendInit action".to_owned());
        };
        let src_device = approved.device_id().to_owned();
        let constraints = approved.constraints().clone();
        let dst_pubkey = constraints
            .peer_device_pubkey
            .clone()
            .ok_or_else(|| "missing pinned peer device pubkey in ApprovedExecution".to_owned())?;

        let c_for_hash = constraints.clone();
        let meta =
            tokio::task::spawn_blocking(move || prepare_streaming_source(&path, &c_for_hash))
                .await
                .map_err(|e| format!("transfer source hash worker failed: {e}"))?
                .map_err(|e| e.to_string())?;

        let kex = EphemeralX25519::generate().map_err(|e| e.to_string())?;
        let x25519_pub_hex = kex.public_hex();
        let kex_sig_hex = sign_transfer_kex(
            device_identity,
            &transfer_id,
            &src_device,
            &dst_device,
            "sender",
            &x25519_pub_hex,
            meta.total_bytes,
            &meta.sha256_hex,
        );

        let mut g = self
            .inner
            .lock()
            .map_err(|_| "transfer lock poisoned".to_owned())?;
        g.pending_sends.insert(
            transfer_id.clone(),
            PendingSend {
                src_device,
                dst_device,
                dst_pubkey,
                canonical_path: meta.canonical_path,
                total_bytes: meta.total_bytes,
                expected_sha256: meta.sha256_hex.clone(),
                constraints,
                kex,
                cancelled: Arc::new(AtomicBool::new(false)),
                created_at: Instant::now(),
            },
        );

        Ok(ActionResult::TransferReady {
            transfer_id,
            x25519_pub_hex,
            kex_sig_hex,
            total_bytes: meta.total_bytes,
            sha256_hex: meta.sha256_hex,
        })
    }

    /// Destination Phase B: verifies source device's Ed25519 KEX signature against `SK_user`-pinned
    /// `src_pubkey`, creates `0600` disk staging file on `spawn_blocking`, derives `ChunkCipher`,
    /// and signs destination X25519 public key with `SK_device`.
    pub async fn prepare_recv(
        &self,
        approved: ApprovedExecution,
        device_identity: &Ed25519Identity,
    ) -> Result<ActionResult, String> {
        self.prune_expired();
        {
            let g = self
                .inner
                .lock()
                .map_err(|_| "transfer lock poisoned".to_owned())?;
            if g.active_recvs.len() >= MAX_CONCURRENT_TRANSFERS {
                return Err("too many concurrent active inbound transfers".to_owned());
            }
        }

        let Action::TransferRecvInit {
            path,
            transfer_id,
            src_device,
            peer_x25519_pub_hex,
            peer_kex_sig_hex,
            expected_sha256,
            total_bytes,
            create_dirs,
        } = approved.action().clone()
        else {
            return Err("expected TransferRecvInit action".to_owned());
        };
        let dst_device = approved.device_id().to_owned();
        let constraints = approved.constraints().clone();
        let src_pubkey = constraints
            .peer_device_pubkey
            .clone()
            .ok_or_else(|| "missing pinned peer device pubkey in ApprovedExecution".to_owned())?;

        // Verify source device Ed25519 signature over KEX parameters (blocks untrusted-Hub MitM).
        verify_transfer_kex(
            &src_pubkey,
            &transfer_id,
            &src_device,
            &dst_device,
            "sender",
            &peer_x25519_pub_hex,
            total_bytes,
            &expected_sha256,
            &peer_kex_sig_hex,
        )
        .map_err(|e| format!("source transfer KEX signature verification failed: {e}"))?;

        let dest = tokio::task::spawn_blocking(move || {
            StreamingDestFile::prepare(&path, create_dirs, total_bytes, &constraints)
        })
        .await
        .map_err(|e| format!("transfer dest prepare worker failed: {e}"))?
        .map_err(|e| e.to_string())?;

        let kex = EphemeralX25519::generate().map_err(|e| e.to_string())?;
        let my_pub_hex = kex.public_hex();
        let kex_sig_hex = sign_transfer_kex(
            device_identity,
            &transfer_id,
            &src_device,
            &dst_device,
            "receiver",
            &my_pub_hex,
            total_bytes,
            &expected_sha256,
        );
        let cipher = kex
            .derive_cipher_bound(&peer_x25519_pub_hex, &transfer_id, &src_device, &dst_device)
            .map_err(|e| e.to_string())?;

        let mut g = self
            .inner
            .lock()
            .map_err(|_| "transfer lock poisoned".to_owned())?;
        g.active_recvs.insert(
            transfer_id.clone(),
            ActiveRecv {
                expected_sha256: expected_sha256.clone(),
                total_bytes,
                dest,
                cipher,
                next_seq: 0,
                created_at: Instant::now(),
            },
        );

        Ok(ActionResult::TransferReady {
            transfer_id,
            x25519_pub_hex: my_pub_hex,
            kex_sig_hex,
            total_bytes,
            sha256_hex: expected_sha256,
        })
    }

    /// Source Phase C: verifies destination device's Ed25519 KEX signature, then streams 64 KiB
    /// chunks from disk via a bounded blocking reader task onto `out_tx` without blocking the
    /// node's inbound control loop.
    pub async fn stream_send(
        &self,
        transfer_id: String,
        peer_x25519_pub_hex: String,
        peer_kex_sig_hex: String,
        out_tx: mpsc::Sender<WireMessage>,
    ) {
        self.prune_expired();
        let maybe_pending = self
            .inner
            .lock()
            .ok()
            .and_then(|mut g| g.pending_sends.remove(&transfer_id));

        let Some(pending) = maybe_pending else {
            let _ = out_tx
                .send(WireMessage::TransferAck {
                    transfer_id: transfer_id.clone(),
                    ok: false,
                    sha256_hex: None,
                    error: Some(format!("pending send transfer `{transfer_id}` not found")),
                })
                .await;
            return;
        };

        if let Err(e) = verify_transfer_kex(
            &pending.dst_pubkey,
            &transfer_id,
            &pending.src_device,
            &pending.dst_device,
            "receiver",
            &peer_x25519_pub_hex,
            pending.total_bytes,
            &pending.expected_sha256,
            &peer_kex_sig_hex,
        ) {
            let _ = out_tx
                .send(WireMessage::TransferAck {
                    transfer_id,
                    ok: false,
                    sha256_hex: None,
                    error: Some(format!(
                        "destination transfer KEX signature verification failed: {e}"
                    )),
                })
                .await;
            return;
        }

        let cipher = match pending.kex.derive_cipher_bound(
            &peer_x25519_pub_hex,
            &transfer_id,
            &pending.src_device,
            &pending.dst_device,
        ) {
            Ok(c) => c,
            Err(e) => {
                let _ = out_tx
                    .send(WireMessage::TransferAck {
                        transfer_id,
                        ok: false,
                        sha256_hex: None,
                        error: Some(e.to_string()),
                    })
                    .await;
                return;
            }
        };

        let cancel_flag = Arc::clone(&pending.cancelled);
        if let Ok(mut g) = self.inner.lock() {
            g.active_send_cancels
                .insert(transfer_id.clone(), Arc::clone(&cancel_flag));
        }

        let (frame_tx, mut frame_rx) = mpsc::channel::<WireMessage>(4);
        let tid_worker = transfer_id.clone();
        let cancel_worker = Arc::clone(&cancel_flag);

        // Dedicated blocking disk-reader + AEAD sealer task (bounded 4-frame backpressure).
        tokio::task::spawn_blocking(move || {
            let mut file =
                match open_streaming_source_file(&pending.canonical_path, &pending.constraints) {
                    Ok(f) => f,
                    Err(e) => {
                        let _ = frame_tx.blocking_send(WireMessage::TransferAck {
                            transfer_id: tid_worker,
                            ok: false,
                            sha256_hex: None,
                            error: Some(e.to_string()),
                        });
                        return;
                    }
                };

            let mut hasher = StreamingSha256::new();
            let mut sent_bytes = 0u64;
            let mut seq = 0u64;

            let mut cur = match read_chunk(&mut file) {
                Ok(b) => b,
                Err(e) => {
                    let _ = frame_tx.blocking_send(WireMessage::TransferAck {
                        transfer_id: tid_worker,
                        ok: false,
                        sha256_hex: None,
                        error: Some(format!("read source chunk failed: {e}")),
                    });
                    return;
                }
            };

            if cur.is_empty() {
                if pending.total_bytes != 0 {
                    let _ = frame_tx.blocking_send(WireMessage::TransferAck {
                        transfer_id: tid_worker,
                        ok: false,
                        sha256_hex: None,
                        error: Some(
                            "source file truncated between prepare and stream (TOCTOU aborted)"
                                .to_owned(),
                        ),
                    });
                    return;
                }
                if let Ok(ct) = cipher.seal_vec(0, true, Vec::new()) {
                    let _ = frame_tx.blocking_send(WireMessage::TransferChunk {
                        transfer_id: tid_worker,
                        seq: 0,
                        final_chunk: true,
                        ciphertext_b64: b64url_encode(&ct),
                    });
                }
                return;
            }

            loop {
                if cancel_worker.load(Ordering::Relaxed) {
                    let _ = frame_tx.blocking_send(WireMessage::TransferAck {
                        transfer_id: tid_worker,
                        ok: false,
                        sha256_hex: None,
                        error: Some("transfer cancelled by kill switch".to_owned()),
                    });
                    return;
                }

                let next = match read_chunk(&mut file) {
                    Ok(b) => b,
                    Err(e) => {
                        let _ = frame_tx.blocking_send(WireMessage::TransferAck {
                            transfer_id: tid_worker,
                            ok: false,
                            sha256_hex: None,
                            error: Some(format!("read source chunk failed: {e}")),
                        });
                        return;
                    }
                };
                let is_final = next.is_empty();
                sent_bytes = sent_bytes.saturating_add(cur.len() as u64);
                if sent_bytes > pending.total_bytes {
                    let _ = frame_tx.blocking_send(WireMessage::TransferAck {
                        transfer_id: tid_worker,
                        ok: false,
                        sha256_hex: None,
                        error: Some("source file grew during streaming transfer".to_owned()),
                    });
                    return;
                }
                hasher.update(&cur);

                if is_final {
                    let actual_sha = hasher.finish_hex();
                    if sent_bytes != pending.total_bytes
                        || !constant_time_eq(
                            actual_sha.as_bytes(),
                            pending.expected_sha256.as_bytes(),
                        )
                    {
                        let _ = frame_tx.blocking_send(WireMessage::TransferAck {
                            transfer_id: tid_worker,
                            ok: false,
                            sha256_hex: None,
                            error: Some(
                                "source file changed between prepare and stream (TOCTOU aborted)"
                                    .to_owned(),
                            ),
                        });
                        return;
                    }
                    match cipher.seal_vec(seq, true, cur) {
                        Ok(ct) => {
                            let _ = frame_tx.blocking_send(WireMessage::TransferChunk {
                                transfer_id: tid_worker,
                                seq,
                                final_chunk: true,
                                ciphertext_b64: b64url_encode(&ct),
                            });
                        }
                        Err(e) => {
                            let _ = frame_tx.blocking_send(WireMessage::TransferAck {
                                transfer_id: tid_worker,
                                ok: false,
                                sha256_hex: None,
                                error: Some(e.to_string()),
                            });
                        }
                    }
                    return;
                }

                match cipher.seal_vec(seq, false, cur) {
                    Ok(ct) => {
                        if frame_tx
                            .blocking_send(WireMessage::TransferChunk {
                                transfer_id: tid_worker.clone(),
                                seq,
                                final_chunk: false,
                                ciphertext_b64: b64url_encode(&ct),
                            })
                            .is_err()
                        {
                            return;
                        }
                    }
                    Err(e) => {
                        let _ = frame_tx.blocking_send(WireMessage::TransferAck {
                            transfer_id: tid_worker,
                            ok: false,
                            sha256_hex: None,
                            error: Some(e.to_string()),
                        });
                        return;
                    }
                }
                seq += 1;
                cur = next;
            }
        });

        while let Some(msg) = frame_rx.recv().await {
            if out_tx.send(msg).await.is_err() {
                cancel_flag.store(true, Ordering::Relaxed);
                break;
            }
        }

        if let Ok(mut g) = self.inner.lock() {
            g.active_send_cancels.remove(&transfer_id);
        }
    }

    /// Destination Phase C: decrypts each chunk in strict order on `spawn_blocking`, writes
    /// directly to the `0600` disk staging file, and on `final_chunk` verifies SHA-256 + atomic rename.
    pub fn receive_chunk_sync(
        &self,
        transfer_id: &str,
        seq: u64,
        final_chunk: bool,
        ciphertext_b64: &str,
    ) -> Option<WireMessage> {
        let mut g = self.inner.lock().ok()?;
        let Some(recv) = g.active_recvs.get_mut(transfer_id) else {
            return Some(WireMessage::TransferAck {
                transfer_id: transfer_id.to_owned(),
                ok: false,
                sha256_hex: None,
                error: Some(format!("unknown inbound transfer `{transfer_id}`")),
            });
        };

        if seq != recv.next_seq {
            let expected = recv.next_seq;
            g.active_recvs.remove(transfer_id);
            return Some(WireMessage::TransferAck {
                transfer_id: transfer_id.to_owned(),
                ok: false,
                sha256_hex: None,
                error: Some(format!(
                    "chunk sequence mismatch: expected {expected}, got {seq}"
                )),
            });
        }

        let ct = match b64url_decode(ciphertext_b64) {
            Ok(b) => b,
            Err(e) => {
                g.active_recvs.remove(transfer_id);
                return Some(WireMessage::TransferAck {
                    transfer_id: transfer_id.to_owned(),
                    ok: false,
                    sha256_hex: None,
                    error: Some(format!("bad chunk base64: {e}")),
                });
            }
        };

        let plain = match recv.cipher.open(seq, final_chunk, &ct) {
            Ok(p) => p,
            Err(e) => {
                g.active_recvs.remove(transfer_id);
                return Some(WireMessage::TransferAck {
                    transfer_id: transfer_id.to_owned(),
                    ok: false,
                    sha256_hex: None,
                    error: Some(format!("E2E chunk decryption/auth failed: {e}")),
                });
            }
        };

        if let Err(e) = recv.dest.write_chunk(&plain) {
            g.active_recvs.remove(transfer_id);
            return Some(WireMessage::TransferAck {
                transfer_id: transfer_id.to_owned(),
                ok: false,
                sha256_hex: None,
                error: Some(e.to_string()),
            });
        }
        recv.next_seq += 1;

        if !final_chunk {
            return None;
        }

        let finished = g.active_recvs.remove(transfer_id)?;
        drop(g);

        match finished
            .dest
            .commit(finished.total_bytes, &finished.expected_sha256)
        {
            Ok(actual_sha) => Some(WireMessage::TransferAck {
                transfer_id: transfer_id.to_owned(),
                ok: true,
                sha256_hex: Some(actual_sha),
                error: None,
            }),
            Err(e) => Some(WireMessage::TransferAck {
                transfer_id: transfer_id.to_owned(),
                ok: false,
                sha256_hex: None,
                error: Some(e.to_string()),
            }),
        }
    }
}

fn read_chunk(file: &mut std::fs::File) -> std::io::Result<Vec<u8>> {
    let mut buf = vec![0u8; TRANSFER_CHUNK_BYTES];
    let mut filled = 0;
    while filled < TRANSFER_CHUNK_BYTES {
        let n = file.read(&mut buf[filled..])?;
        if n == 0 {
            break;
        }
        filled += n;
    }
    buf.truncate(filled);
    Ok(buf)
}
