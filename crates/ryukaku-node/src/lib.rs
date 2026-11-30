//! `ryukaku-node` runtime library: connects outbound over TLS 1.3 to `ryukaku-hub`,
//! enforces fail-closed local policy via `ryukaku-policy::PolicyGuard`, executes
//! approved actions concurrently inside `ryukaku-sandbox::JobManager` without head-of-line
//! blocking, and coordinates mutually authenticated E2E encrypted transfers.

#![forbid(unsafe_code)]

pub mod transfer;

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rustls_pki_types::ServerName;
use ryukaku_crypto::{Ed25519Identity, Ed25519PublicKey};
use ryukaku_policy::{
    ApprovedExecution, DevicePolicy, PolicyDecision, PolicyGuard, RevocationSnapshot,
};
use ryukaku_proto::{Action, DeviceManifest, ExecuteOutcome, WireMessage};
use ryukaku_sandbox::{JobManager, collect_host_resources, host_name};
use ryukaku_transport::{
    FramedStream, TransportError, build_pinned_client_config, client_handshake,
};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio::sync::{Semaphore, mpsc};
use tokio_rustls::TlsConnector;

use crate::transfer::TransferManager;

const MAX_CONCURRENT_NODE_RPCS: usize = 32;

#[derive(Debug, Clone)]
pub struct NodeConnectConfig {
    pub hub_addr: String,
    pub hub_sni: String,
    pub hub_cert_sha256: String,
    pub pinned_hub_pubkey: Ed25519PublicKey,
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn build_manifest(policy: &DevicePolicy) -> DeviceManifest {
    let mut capabilities = vec![
        "sysinfo".to_owned(),
        "fs".to_owned(),
        "exec".to_owned(),
        "transfer".to_owned(),
    ];
    if policy.delegation.enabled {
        capabilities.push("delegation".to_owned());
        capabilities.push("worktree".to_owned());
    }
    if policy.wol.enabled {
        capabilities.push("wol".to_owned());
    }
    DeviceManifest {
        device_id: policy.device_id.clone(),
        hostname: host_name(),
        os: std::env::consts::OS.to_owned(),
        arch: std::env::consts::ARCH.to_owned(),
        trust_zone: policy.trust_zone,
        max_tier: policy.max_tier,
        capabilities,
        tags: policy.tags.clone(),
        resources: collect_host_resources(),
        delegation_enabled: policy.delegation.enabled,
        allowed_agents: policy.delegation.allowed_agents.clone(),
    }
}

pub fn load_identity(path: &Path) -> Result<Ed25519Identity, String> {
    let raw = fs::read(path).map_err(|e| format!("read device key `{}`: {e}", path.display()))?;
    Ed25519Identity::from_pkcs8_bytes(raw).map_err(|e| format!("parse device key: {e}"))
}

/// Atomically writes secret material with `0600` permissions at creation time (zero `0644` window).
pub fn write_secret_file(path: &Path, bytes: &[u8]) -> Result<(), String> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).map_err(|e| format!("mkdir `{}`: {e}", parent.display()))?;
    }
    if fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_symlink()) {
        return Err(format!(
            "refusing to write secret through symlink `{}`",
            path.display()
        ));
    }
    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts
        .open(path)
        .map_err(|e| format!("open `{}`: {e}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("chmod 0600 `{}`: {e}", path.display()))?;
    }
    file.write_all(bytes)
        .and_then(|()| file.sync_all())
        .map_err(|e| format!("write `{}`: {e}", path.display()))
}

fn persist_revocations(path: Option<&Path>, guard: &Mutex<PolicyGuard>, now: u64) {
    let Some(p) = path else {
        return;
    };
    let snap = match guard.lock() {
        Ok(mut g) => g.export_revocations(now),
        Err(_) => return,
    };
    if let Ok(json) = serde_json::to_vec_pretty(&snap) {
        let _ = write_secret_file(p, &json);
    }
}

fn load_revocations_into(path: Option<&Path>, guard: &Mutex<PolicyGuard>) {
    let Some(p) = path else {
        return;
    };
    let Ok(raw) = fs::read_to_string(p) else {
        return;
    };
    let Ok(snap) = serde_json::from_str::<RevocationSnapshot>(&raw) else {
        return;
    };
    if let Ok(mut g) = guard.lock() {
        g.import_revocations(snap, now_unix());
    }
}

async fn run_approved(
    approved: ApprovedExecution,
    jobs: &JobManager,
    transfers: &TransferManager,
    device_identity: &Ed25519Identity,
) -> ExecuteOutcome {
    match approved.action() {
        Action::TransferSendInit { .. } => {
            match transfers.prepare_send(approved, device_identity).await {
                Ok(result) => ExecuteOutcome::Success { result },
                Err(message) => ExecuteOutcome::Error { message },
            }
        }
        Action::TransferRecvInit { .. } => {
            match transfers.prepare_recv(approved, device_identity).await {
                Ok(result) => ExecuteOutcome::Success { result },
                Err(message) => ExecuteOutcome::Error { message },
            }
        }
        _ => match jobs.execute(approved).await {
            Ok(result) => ExecuteOutcome::Success { result },
            Err(err) => ExecuteOutcome::Error {
                message: err.to_string(),
            },
        },
    }
}

/// Runs a single connected session until EOF or transport error, using split reader/writer tasks
/// so long-running `Exec`s or file transfers never block `KillSwitch`, `Ping`, or concurrent RPCs.
pub async fn run_node_session<S>(
    stream: FramedStream<S>,
    device_identity: Arc<Ed25519Identity>,
    guard: Arc<Mutex<PolicyGuard>>,
    jobs: JobManager,
    revocation_store: Option<PathBuf>,
) -> Result<(), TransportError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (mut reader, mut writer) = stream.split();
    let (out_tx, mut out_rx) = mpsc::channel::<WireMessage>(256);

    let writer_handle = tokio::spawn(async move {
        while let Some(msg) = out_rx.recv().await {
            writer.send(&msg).await?;
        }
        Ok::<(), TransportError>(())
    });

    let transfers = TransferManager::new();
    let rpc_sem = Arc::new(Semaphore::new(MAX_CONCURRENT_NODE_RPCS));

    // Dedicated ordered inbound chunk consumer so disk writes / final fsync never stall control frames.
    let (chunk_tx, mut chunk_rx) = mpsc::channel::<(String, u64, bool, String)>(64);
    let xfer_recv_mgr = transfers.clone();
    let xfer_recv_out = out_tx.clone();
    let chunk_worker = tokio::spawn(async move {
        while let Some((tid, seq, final_chunk, ct_b64)) = chunk_rx.recv().await {
            let mgr = xfer_recv_mgr.clone();
            let maybe_ack = tokio::task::spawn_blocking(move || {
                mgr.receive_chunk_sync(&tid, seq, final_chunk, &ct_b64)
            })
            .await
            .ok()
            .flatten();
            if let Some(ack) = maybe_ack {
                let _ = xfer_recv_out.send(ack).await;
            }
        }
    });

    let mut read_res: Result<(), TransportError> = Ok(());

    loop {
        let msg = match reader.recv().await {
            Ok(Some(m)) => m,
            Ok(None) => break,
            Err(e) => {
                read_res = Err(e);
                break;
            }
        };

        match msg {
            WireMessage::Ping { ts } => {
                transfers.prune_expired();
                let pong_tx = out_tx.clone();
                tokio::spawn(async move {
                    let resources = tokio::task::spawn_blocking(collect_host_resources)
                        .await
                        .unwrap_or_else(|_| collect_host_resources());
                    let _ = pong_tx.send(WireMessage::Pong { ts, resources }).await;
                });
            }

            WireMessage::KillSwitch {
                grant_id,
                revoke_all_grants,
                kill_all_jobs,
                ..
            } => {
                let now = now_unix();
                let revoked_grants = if let Ok(mut g) = guard.lock() {
                    if revoke_all_grants || grant_id.is_none() {
                        if let Some(ref gid) = grant_id {
                            g.revoke_grant_at(gid, now);
                        }
                        g.revoke_all_grants(now)
                    } else if let Some(ref gid) = grant_id {
                        g.revoke_grant_at(gid, now);
                        1
                    } else {
                        g.revoke_all_pending()
                    }
                } else {
                    0
                };
                persist_revocations(revocation_store.as_deref(), &guard, now);
                let killed_jobs = if kill_all_jobs { jobs.kill_all() } else { 0 };
                let _ = transfers.clear_all();
                let _ = out_tx
                    .send(WireMessage::KillSwitchAck {
                        revoked_grants,
                        killed_jobs,
                    })
                    .await;
            }

            WireMessage::ExecuteRequest(envelope) => {
                let Ok(permit) = rpc_sem.clone().acquire_owned().await else {
                    break;
                };
                let g_arc = Arc::clone(&guard);
                let j_mgr = jobs.clone();
                let t_mgr = transfers.clone();
                let dev_id = Arc::clone(&device_identity);
                let tx = out_tx.clone();

                tokio::spawn(async move {
                    let _permit = permit;
                    let request_id = envelope.body.request_id.clone();
                    let now = now_unix();
                    let eval_result = match g_arc.lock() {
                        Ok(mut g) => Ok(g
                            .verify_envelope(&envelope, now)
                            .and_then(|verified| g.evaluate(verified, now))),
                        Err(_) => Err(()),
                    };

                    let outcome = match eval_result {
                        Err(()) => ExecuteOutcome::Error {
                            message: "internal policy lock error".to_owned(),
                        },
                        Ok(Ok(PolicyDecision::Allowed(approved))) => {
                            run_approved(*approved, &j_mgr, &t_mgr, &dev_id).await
                        }
                        Ok(Ok(PolicyDecision::RequireUserSignature(notice))) => {
                            ExecuteOutcome::ApprovalRequired { notice: *notice }
                        }
                        Ok(Ok(PolicyDecision::Denied(reason))) => ExecuteOutcome::Denied {
                            code: reason.code().to_owned(),
                            message: reason.message(),
                        },
                        Ok(Err(err)) => ExecuteOutcome::Denied {
                            code: "auth_or_policy_error".to_owned(),
                            message: err.to_string(),
                        },
                    };

                    let _ = tx
                        .send(WireMessage::ExecuteResponse {
                            request_id,
                            outcome,
                        })
                        .await;
                });
            }

            WireMessage::SubmitApproval { request_id, unlock } => {
                let Ok(permit) = rpc_sem.clone().acquire_owned().await else {
                    break;
                };
                let g_arc = Arc::clone(&guard);
                let j_mgr = jobs.clone();
                let t_mgr = transfers.clone();
                let dev_id = Arc::clone(&device_identity);
                let tx = out_tx.clone();

                tokio::spawn(async move {
                    let _permit = permit;
                    let now = now_unix();
                    let unlock_result = match g_arc.lock() {
                        Ok(mut g) => Ok(g.unlock_approval(&unlock, now)),
                        Err(_) => Err(()),
                    };

                    let outcome = match unlock_result {
                        Err(()) => ExecuteOutcome::Error {
                            message: "internal policy lock error".to_owned(),
                        },
                        Ok(Ok(approved)) => run_approved(approved, &j_mgr, &t_mgr, &dev_id).await,
                        Ok(Err(err)) => ExecuteOutcome::Denied {
                            code: "approval_rejected".to_owned(),
                            message: err.to_string(),
                        },
                    };

                    let _ = tx
                        .send(WireMessage::ExecuteResponse {
                            request_id,
                            outcome,
                        })
                        .await;
                });
            }

            WireMessage::TransferStart {
                transfer_id,
                peer_x25519_pub_hex,
                peer_kex_sig_hex,
            } => {
                let t_mgr = transfers.clone();
                let tx = out_tx.clone();
                tokio::spawn(async move {
                    t_mgr
                        .stream_send(transfer_id, peer_x25519_pub_hex, peer_kex_sig_hex, tx)
                        .await;
                });
            }

            WireMessage::TransferChunk {
                transfer_id,
                seq,
                final_chunk,
                ciphertext_b64,
            } => {
                let _ = chunk_tx
                    .send((transfer_id, seq, final_chunk, ciphertext_b64))
                    .await;
            }

            _ => {}
        }
    }

    drop(chunk_tx);
    let _ = chunk_worker.await;
    let _ = transfers.clear_all();
    drop(out_tx);
    if let Ok(Err(write_err)) = writer_handle.await
        && read_res.is_ok()
    {
        return Err(write_err);
    }
    read_res
}

/// Connects outbound over TLS 1.3 (with SHA-256 cert pinning + Ed25519 mutual auth) once.
pub async fn connect_and_serve_once(
    cfg: &NodeConnectConfig,
    identity: &Ed25519Identity,
    guard: Arc<Mutex<PolicyGuard>>,
    jobs: JobManager,
) -> Result<(), TransportError> {
    connect_and_serve_once_with_store(cfg, identity, guard, jobs, None).await
}

pub async fn connect_and_serve_once_with_store(
    cfg: &NodeConnectConfig,
    identity: &Ed25519Identity,
    guard: Arc<Mutex<PolicyGuard>>,
    jobs: JobManager,
    revocation_store: Option<PathBuf>,
) -> Result<(), TransportError> {
    let dev_id_copy = Ed25519Identity::from_pkcs8_bytes(identity.pkcs8_bytes().to_vec())?;
    let dev_id_for_guard = Ed25519Identity::from_pkcs8_bytes(identity.pkcs8_bytes().to_vec())?;

    let tls_cfg = build_pinned_client_config(&cfg.hub_cert_sha256)?;
    let connector = TlsConnector::from(tls_cfg);
    let tcp = tokio::time::timeout(Duration::from_secs(15), TcpStream::connect(&cfg.hub_addr))
        .await
        .map_err(|_| {
            TransportError::Io(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "TCP connect timed out",
            ))
        })??;
    let server_name = ServerName::try_from(cfg.hub_sni.clone())
        .map_err(|e| TransportError::Tls(format!("invalid SNI `{}`: {e}", cfg.hub_sni)))?;
    let tls_stream =
        tokio::time::timeout(Duration::from_secs(15), connector.connect(server_name, tcp))
            .await
            .map_err(|_| TransportError::Tls("TLS 1.3 handshake timed out".to_owned()))??;
    let mut framed = FramedStream::new(tls_stream);

    let (device_id, manifest) = {
        let mut g = guard
            .lock()
            .map_err(|_| TransportError::HandshakeRejected("policy lock poisoned".to_owned()))?;
        g.set_device_identity(dev_id_for_guard);
        (g.policy().device_id.clone(), build_manifest(g.policy()))
    };

    tokio::time::timeout(
        Duration::from_secs(15),
        client_handshake(
            &mut framed,
            &device_id,
            identity,
            &cfg.pinned_hub_pubkey,
            manifest,
        ),
    )
    .await
    .map_err(|_| TransportError::HandshakeRejected("Ed25519 handshake timed out".to_owned()))??;

    run_node_session(framed, Arc::new(dev_id_copy), guard, jobs, revocation_store).await
}

/// Reconnect loop with capped exponential backoff for unattended home PCs & cloud VPSes.
pub async fn run_reconnect_loop(
    cfg: NodeConnectConfig,
    identity: Ed25519Identity,
    policy: DevicePolicy,
) -> Result<(), String> {
    run_reconnect_loop_with_store(cfg, identity, policy, None).await
}

pub async fn run_reconnect_loop_with_store(
    cfg: NodeConnectConfig,
    identity: Ed25519Identity,
    policy: DevicePolicy,
    revocation_store: Option<PathBuf>,
) -> Result<(), String> {
    let guard = Arc::new(Mutex::new(
        PolicyGuard::new(policy).map_err(|e| e.to_string())?,
    ));
    load_revocations_into(revocation_store.as_deref(), &guard);

    let jobs = JobManager::new();
    let mut backoff_secs = 1u64;

    loop {
        let started = std::time::Instant::now();
        match connect_and_serve_once_with_store(
            &cfg,
            &identity,
            Arc::clone(&guard),
            jobs.clone(),
            revocation_store.clone(),
        )
        .await
        {
            Ok(()) => {
                eprintln!("[ryukaku-node] hub closed connection cleanly; reconnecting...");
            }
            Err(err) => {
                eprintln!("[ryukaku-node] connection error: {err}; retrying in {backoff_secs}s");
            }
        }
        if started.elapsed() > Duration::from_secs(30) {
            backoff_secs = 1;
        }
        tokio::select! {
            _ = tokio::time::sleep(Duration::from_secs(backoff_secs)) => {}
            _ = tokio::signal::ctrl_c() => {
                let killed = jobs.kill_all();
                eprintln!("[ryukaku-node] shutdown signal received; terminated {killed} jobs");
                return Ok(());
            }
        }
        backoff_secs = (backoff_secs * 2).min(60);
    }
}
