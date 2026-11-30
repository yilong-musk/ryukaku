use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ryukaku_crypto::{
    Ed25519Identity, Ed25519PublicKey, MAX_GRANT_TTL_SECS, constant_time_eq, random_hex, sign_rpc,
};
use ryukaku_proto::{
    Action, ActionResult, ApprovalResolution, ApprovalUnlock, DeviceManifest, ExecuteOutcome,
    PendingApprovalNotice, RpcRequestBody, SessionInfo, SignedRpcEnvelope, SignedSessionGrant,
    TaintLevel, TrustZone, WireMessage,
};
use ryukaku_transport::{FramedStream, server_handshake};
use tokio::net::TcpListener;
use tokio::sync::{Semaphore, mpsc, oneshot};
use tokio_rustls::TlsAcceptor;

use crate::AuditLog;

const DEFAULT_RPC_TIMEOUT_SECS: u64 = 90;
const HANDSHAKE_TIMEOUT_SECS: u64 = 10;
const MAX_AGENT_CONNECTIONS: usize = 1024;
const MAX_APPROVAL_WAIT_SECS: u64 = 45;
const MAX_RESOLVED_APPROVALS: usize = 512;

#[derive(Debug)]
pub struct ActiveMcpSession {
    pub grant: SignedSessionGrant,
    pub session_identity: Ed25519Identity,
}

#[derive(Debug, Clone)]
pub struct ConnectedDevice {
    pub conn_id: u64,
    pub manifest: DeviceManifest,
    pub tx: mpsc::Sender<WireMessage>,
}

#[derive(Debug, Clone)]
struct PendingApprovalEntry {
    notice: PendingApprovalNotice,
    device_id: String,
    grant_id: String,
    requested_timeout_secs: u64,
    transfer_continuation: Option<PendingTransferContinuation>,
}

#[derive(Debug, Clone)]
struct PendingTransferContinuation {
    transfer_id: String,
    src_device: String,
    dst_device: String,
    total_bytes: u64,
    expected_sha256: String,
}

struct TransferStreamRoute<'a> {
    transfer_id: &'a str,
    src_device: &'a str,
    dst_device: &'a str,
    dst_x25519_pub_hex: &'a str,
    dst_kex_sig_hex: &'a str,
    total_bytes: u64,
    expected_sha256: &'a str,
}

#[derive(Debug)]
struct ActiveTransferRoute {
    src_device: String,
    dst_device: String,
    ack_tx: oneshot::Sender<Result<String, String>>,
}

#[derive(Debug)]
pub struct HubState {
    pub admin_token: String,
    pub mcp_token: Option<String>,
    pub audit: AuditLog,
    next_conn_id: AtomicU64,
    registered_devices: RwLock<HashMap<String, Ed25519PublicKey>>,
    connected_devices: RwLock<HashMap<String, ConnectedDevice>>,
    waiters: Mutex<HashMap<String, oneshot::Sender<ExecuteOutcome>>>,
    pending_approvals: Mutex<HashMap<String, PendingApprovalEntry>>,
    approval_resolutions: Mutex<HashMap<String, ApprovalResolution>>,
    resolution_order: Mutex<VecDeque<String>>,
    approval_waiters: Mutex<HashMap<String, Vec<oneshot::Sender<ApprovalResolution>>>>,
    active_transfers: Mutex<HashMap<String, ActiveTransferRoute>>,
    session_taints: Mutex<HashMap<String, (TaintLevel, u64)>>,
    revoked_grants: Mutex<HashMap<String, u64>>,
    revoke_all_before: Mutex<Option<u64>>,
    sessions: RwLock<HashMap<String, ActiveMcpSession>>,
    default_session_id: RwLock<Option<String>>,
}

impl HubState {
    pub fn new(
        admin_token: String,
        audit: AuditLog,
        registered_devices: HashMap<String, Ed25519PublicKey>,
        initial_session: Option<ActiveMcpSession>,
    ) -> Self {
        let mut sessions = HashMap::new();
        let mut default_id = None;
        if let Some(s) = initial_session {
            sessions.insert("default".to_owned(), s);
            default_id = Some("default".to_owned());
        }
        Self {
            admin_token,
            mcp_token: None,
            audit,
            next_conn_id: AtomicU64::new(1),
            registered_devices: RwLock::new(registered_devices),
            connected_devices: RwLock::new(HashMap::new()),
            waiters: Mutex::new(HashMap::new()),
            pending_approvals: Mutex::new(HashMap::new()),
            approval_resolutions: Mutex::new(HashMap::new()),
            resolution_order: Mutex::new(VecDeque::new()),
            approval_waiters: Mutex::new(HashMap::new()),
            active_transfers: Mutex::new(HashMap::new()),
            session_taints: Mutex::new(HashMap::new()),
            revoked_grants: Mutex::new(HashMap::new()),
            revoke_all_before: Mutex::new(None),
            sessions: RwLock::new(sessions),
            default_session_id: RwLock::new(default_id),
        }
    }

    pub fn with_mcp_token(mut self, token: String) -> Self {
        if !token.trim().is_empty() {
            self.mcp_token = Some(token);
        }
        self
    }

    fn alloc_conn_id(&self) -> u64 {
        self.next_conn_id.fetch_add(1, Ordering::Relaxed)
    }

    pub fn lookup_registered_device(&self, device_id: &str) -> Option<Ed25519PublicKey> {
        self.registered_devices
            .read()
            .ok()
            .and_then(|m| m.get(device_id).cloned())
    }

    pub fn register_device_runtime(&self, device_id: String, pk: Ed25519PublicKey) {
        if let Ok(mut m) = self.registered_devices.write() {
            m.insert(device_id, pk);
        }
    }

    pub fn set_mcp_session(&self, session: ActiveMcpSession) {
        let _ = self.upsert_session("default".to_owned(), session, true);
    }

    fn prune_expired_state(&self, now: u64) {
        if let Ok(mut taints) = self.session_taints.lock() {
            taints.retain(|_, (_, exp)| *exp >= now);
        }
        if let Ok(mut rev) = self.revoked_grants.lock() {
            rev.retain(|_, exp| *exp >= now);
        }
        if let Ok(mut sessions) = self.sessions.write() {
            sessions.retain(|_, s| s.grant.grant.expires_at >= now);
            if let Ok(mut def) = self.default_session_id.write()
                && let Some(ref cur_def) = *def
                && !sessions.contains_key(cur_def)
            {
                *def = sessions.keys().next().cloned();
            }
        }
    }

    /// Hot-reloads or registers a user-signed `SessionGrant` + ephemeral session key without
    /// restarting Hub. Verifies that `session_identity` matches `grant.session_pubkey`,
    /// verifies the grant signature format, and auto-populates `device_pubkeys` check if registered.
    pub fn upsert_session(
        &self,
        session_id: String,
        session: ActiveMcpSession,
        set_default: bool,
    ) -> Result<SessionInfo, String> {
        if session_id.trim().is_empty() {
            return Err("session_id must be non-empty".to_owned());
        }
        let expected_pk =
            Ed25519PublicKey::from_prefixed_string(&session.grant.grant.session_pubkey)
                .map_err(|e| format!("invalid grant.session_pubkey: {e}"))?;
        let actual_pk = session.session_identity.public_key();
        if !constant_time_eq(expected_pk.as_bytes(), actual_pk.as_bytes()) {
            return Err("session_key public key does not match grant.session_pubkey".to_owned());
        }
        // Non-user clients must not be able to install malformed or unsigned sessions.
        let claimed_signer = Ed25519PublicKey::from_prefixed_string(&session.grant.signer_pubkey)
            .map_err(|e| format!("invalid grant.signer_pubkey: {e}"))?;
        let now = now_unix();
        ryukaku_crypto::verify_grant(&session.grant, &[claimed_signer], now)
            .map_err(|e| format!("invalid SessionGrant: {e}"))?;

        self.prune_expired_state(now);

        let grant_id = session.grant.grant.grant_id.clone();
        let signer_pubkey = session.grant.signer_pubkey.clone();
        let devices = session.grant.grant.devices.clone();
        let issued_at = session.grant.grant.issued_at;
        let expires_at = session.grant.grant.expires_at;
        let taint = self.session_taint(&grant_id);

        if let Ok(mut map) = self.sessions.write() {
            map.insert(session_id.clone(), session);
        }
        let is_default = if let Ok(mut def) = self.default_session_id.write() {
            if set_default || def.is_none() {
                *def = Some(session_id.clone());
            }
            def.as_deref() == Some(session_id.as_str())
        } else {
            false
        };

        let info = SessionInfo {
            session_id,
            grant_id,
            signer_pubkey,
            devices,
            issued_at,
            expires_at,
            taint,
            is_default,
        };

        let _ = self.audit.append(
            "session_upsert",
            None,
            Some(info.grant_id.clone()),
            None,
            format!(
                "session_id={} signer={} devices={}",
                info.session_id,
                info.signer_pubkey,
                info.devices.len()
            ),
            "loaded".to_owned(),
        );
        Ok(info)
    }

    pub fn list_sessions(&self) -> Vec<SessionInfo> {
        self.prune_expired_state(now_unix());
        let Ok(map) = self.sessions.read() else {
            return Vec::new();
        };
        let default_id = self.default_session_id.read().ok().and_then(|d| d.clone());
        let mut out: Vec<SessionInfo> = map
            .iter()
            .map(|(sid, s)| SessionInfo {
                session_id: sid.clone(),
                grant_id: s.grant.grant.grant_id.clone(),
                signer_pubkey: s.grant.signer_pubkey.clone(),
                devices: s.grant.grant.devices.clone(),
                issued_at: s.grant.grant.issued_at,
                expires_at: s.grant.grant.expires_at,
                taint: self.session_taint(&s.grant.grant.grant_id),
                is_default: default_id.as_deref() == Some(sid.as_str()),
            })
            .collect();
        out.sort_by(|a, b| a.session_id.cmp(&b.session_id));
        out
    }

    pub fn remove_session(&self, session_id: &str) -> bool {
        let removed = self
            .sessions
            .write()
            .ok()
            .and_then(|mut map| map.remove(session_id));
        if let Some(s) = removed {
            if let Ok(mut def) = self.default_session_id.write()
                && def.as_deref() == Some(session_id)
            {
                *def = self
                    .sessions
                    .read()
                    .ok()
                    .and_then(|m| m.keys().next().cloned());
            }
            let _ = self.audit.append(
                "session_remove",
                None,
                Some(s.grant.grant.grant_id),
                None,
                format!("session_id={session_id}"),
                "removed".to_owned(),
            );
            true
        } else {
            false
        }
    }

    pub fn with_session<F, R>(&self, session_id: Option<&str>, f: F) -> Result<R, String>
    where
        F: FnOnce(&ActiveMcpSession) -> Result<R, String>,
    {
        let resolved_id = match session_id {
            Some(id) if !id.trim().is_empty() => id.to_owned(),
            _ => self
                .default_session_id
                .read()
                .ok()
                .and_then(|d| d.clone())
                .ok_or_else(|| "no active user-signed SessionGrant loaded on hub".to_owned())?,
        };
        let guard = self
            .sessions
            .read()
            .map_err(|_| "sessions lock poisoned".to_owned())?;
        let session = guard.get(&resolved_id).ok_or_else(|| {
            format!(
                "session `{resolved_id}` not found; push a SessionGrant via POST /api/v1/sessions"
            )
        })?;
        f(session)
    }

    pub fn connected_manifests(&self) -> Vec<DeviceManifest> {
        self.connected_devices
            .read()
            .map(|m| m.values().map(|d| d.manifest.clone()).collect())
            .unwrap_or_default()
    }

    pub fn get_device_manifest(&self, device_id: &str) -> Option<DeviceManifest> {
        self.connected_devices
            .read()
            .ok()
            .and_then(|m| m.get(device_id).map(|d| d.manifest.clone()))
    }

    pub fn device_connection_id(&self, device_id: &str) -> Option<u64> {
        self.connected_devices
            .read()
            .ok()
            .and_then(|m| m.get(device_id).map(|d| d.conn_id))
    }

    fn device_tx(&self, device_id: &str) -> Result<mpsc::Sender<WireMessage>, String> {
        self.connected_devices
            .read()
            .ok()
            .and_then(|m| m.get(device_id).map(|d| d.tx.clone()))
            .ok_or_else(|| format!("device `{device_id}` is offline"))
    }

    pub fn session_taint(&self, grant_id: &str) -> TaintLevel {
        self.session_taints
            .lock()
            .ok()
            .and_then(|m| m.get(grant_id).map(|(t, _)| *t))
            .unwrap_or(TaintLevel::Clean)
    }

    pub fn escalate_session_taint(&self, grant_id: &str, level: TaintLevel) {
        let exp = now_unix().saturating_add(MAX_GRANT_TTL_SECS + 300);
        if let Ok(mut m) = self.session_taints.lock() {
            let entry = m
                .entry(grant_id.to_owned())
                .or_insert((TaintLevel::Clean, exp));
            entry.0 = entry.0.escalate(level);
            entry.1 = entry.1.max(exp);
        }
    }

    pub fn list_pending_approvals(&self) -> Vec<PendingApprovalNotice> {
        let now = now_unix();
        let expired: Vec<String> = if let Ok(mut guard) = self.pending_approvals.lock() {
            let mut exp = Vec::new();
            guard.retain(|id, e| {
                if e.notice.expires_at < now {
                    exp.push(id.clone());
                    false
                } else {
                    true
                }
            });
            exp
        } else {
            Vec::new()
        };
        for id in expired {
            self.record_approval_resolution(
                &id,
                ApprovalResolution::Expired {
                    approval_id: id.clone(),
                },
            );
        }
        self.pending_approvals
            .lock()
            .map(|g| g.values().map(|e| e.notice.clone()).collect())
            .unwrap_or_default()
    }

    pub fn get_approval_status(&self, approval_id: &str) -> Option<ApprovalResolution> {
        let now = now_unix();
        let pending_check =
            self.pending_approvals
                .lock()
                .ok()
                .and_then(|mut g| match g.get(approval_id) {
                    Some(entry) if entry.notice.expires_at < now => {
                        g.remove(approval_id);
                        Some(ApprovalResolution::Expired {
                            approval_id: approval_id.to_owned(),
                        })
                    }
                    Some(entry) => Some(ApprovalResolution::Pending {
                        notice: entry.notice.clone(),
                    }),
                    None => None,
                });
        if let Some(res) = pending_check {
            if matches!(res, ApprovalResolution::Expired { .. }) {
                self.record_approval_resolution(approval_id, res.clone());
            }
            return Some(res);
        }
        self.approval_resolutions
            .lock()
            .ok()
            .and_then(|g| g.get(approval_id).cloned())
    }

    pub async fn wait_for_approval(
        &self,
        approval_id: &str,
        timeout_secs: u64,
    ) -> Result<ApprovalResolution, String> {
        let wait_secs = timeout_secs.clamp(1, MAX_APPROVAL_WAIT_SECS);
        let Some(current) = self.get_approval_status(approval_id) else {
            return Err(format!("approval `{approval_id}` not found"));
        };
        let ApprovalResolution::Pending { notice } = current else {
            return Ok(current);
        };

        let (tx, rx) = oneshot::channel();
        if let Ok(resolved) = self.approval_resolutions.lock()
            && let Some(done) = resolved.get(approval_id)
        {
            return Ok(done.clone());
        }
        if let Ok(mut waiters) = self.approval_waiters.lock() {
            let list = waiters.entry(approval_id.to_owned()).or_default();
            list.retain(|w| !w.is_closed());
            list.push(tx);
        }

        match tokio::time::timeout(Duration::from_secs(wait_secs), rx).await {
            Ok(Ok(resolution)) => Ok(resolution),
            Ok(Err(_)) | Err(_) => Ok(self
                .get_approval_status(approval_id)
                .unwrap_or(ApprovalResolution::Pending { notice })),
        }
    }

    fn record_approval_resolution(&self, approval_id: &str, resolution: ApprovalResolution) {
        if let (Ok(mut res_map), Ok(mut order)) = (
            self.approval_resolutions.lock(),
            self.resolution_order.lock(),
        ) {
            while res_map.len() >= MAX_RESOLVED_APPROVALS {
                if let Some(oldest) = order.pop_front() {
                    res_map.remove(&oldest);
                } else {
                    break;
                }
            }
            if !res_map.contains_key(approval_id) {
                order.push_back(approval_id.to_owned());
            }
            res_map.insert(approval_id.to_owned(), resolution.clone());
        }
        if let Ok(mut waiters) = self.approval_waiters.lock()
            && let Some(list) = waiters.remove(approval_id)
        {
            for tx in list {
                let _ = tx.send(resolution.clone());
            }
        }
    }

    pub fn sign_mcp_envelope(
        &self,
        device_id: &str,
        action: Action,
    ) -> Result<SignedRpcEnvelope, String> {
        self.sign_mcp_envelope_for(None, device_id, action)
    }

    pub fn sign_mcp_envelope_for(
        &self,
        session_id: Option<&str>,
        device_id: &str,
        action: Action,
    ) -> Result<SignedRpcEnvelope, String> {
        let target_manifest = self
            .get_device_manifest(device_id)
            .ok_or_else(|| format!("device `{device_id}` is offline"))?;
        let target_is_untrusted = target_manifest.trust_zone == TrustZone::Untrusted;

        self.with_session(session_id, |session| {
            let grant_id = &session.grant.grant.grant_id;
            let expires_at = session.grant.grant.expires_at;
            let now = now_unix();
            if now > expires_at {
                return Err(format!("SessionGrant `{grant_id}` has expired"));
            }

            // Atomically read current taint and escalate if touching an Untrusted device.
            let current_taint = {
                let mut taints = self
                    .session_taints
                    .lock()
                    .map_err(|_| "taint lock poisoned".to_owned())?;
                let entry = taints
                    .entry(grant_id.clone())
                    .or_insert((TaintLevel::Clean, expires_at.saturating_add(300)));
                let before = entry.0;
                if target_is_untrusted {
                    entry.0 = entry.0.escalate(TaintLevel::ExternalData);
                }
                before
            };

            let nonce_hex = random_hex::<16>().map_err(|e| e.to_string())?;
            let request_id = format!("mcp-{}", random_hex::<8>().map_err(|e| e.to_string())?);
            let body = RpcRequestBody {
                request_id,
                device_id: device_id.to_owned(),
                action,
                taint: current_taint,
                issued_at: now,
                nonce_hex,
            };
            sign_rpc(&session.session_identity, session.grant.clone(), body)
                .map_err(|e| e.to_string())
        })
    }

    pub async fn dispatch_envelope(
        &self,
        envelope: SignedRpcEnvelope,
    ) -> Result<ExecuteOutcome, String> {
        let device_id = envelope.body.device_id.clone();
        let request_id = envelope.body.request_id.clone();
        let grant_id = envelope.grant.grant.grant_id.clone();
        let summary = envelope.body.action.human_summary();
        let rpc_timeout_secs = rpc_timeout_for_action(&envelope.body.action);

        let tx = self.device_tx(&device_id)?;

        let (resp_tx, resp_rx) = oneshot::channel();
        if let Ok(mut w) = self.waiters.lock() {
            w.insert(request_id.clone(), resp_tx);
        }

        if tx
            .send(WireMessage::ExecuteRequest(Box::new(envelope)))
            .await
            .is_err()
        {
            if let Ok(mut w) = self.waiters.lock() {
                w.remove(&request_id);
            }
            return Err(format!("failed to send request to device `{device_id}`"));
        }

        let outcome =
            match tokio::time::timeout(Duration::from_secs(rpc_timeout_secs), resp_rx).await {
                Ok(Ok(outcome)) => outcome,
                Ok(Err(_)) => {
                    return Err(format!(
                        "device `{device_id}` disconnected during execution"
                    ));
                }
                Err(_) => {
                    if let Ok(mut w) = self.waiters.lock() {
                        w.remove(&request_id);
                    }
                    return Err(format!(
                        "device `{device_id}` timed out after {rpc_timeout_secs}s"
                    ));
                }
            };

        let outcome_label = match &outcome {
            ExecuteOutcome::Success { .. } => "success".to_owned(),
            ExecuteOutcome::ApprovalRequired { notice } => {
                if let Ok(mut p) = self.pending_approvals.lock() {
                    p.insert(
                        notice.approval_id.clone(),
                        PendingApprovalEntry {
                            notice: notice.clone(),
                            device_id: device_id.clone(),
                            grant_id: grant_id.clone(),
                            requested_timeout_secs: rpc_timeout_secs,
                            transfer_continuation: None,
                        },
                    );
                }
                format!("approval_required:{}", notice.approval_id)
            }
            ExecuteOutcome::Denied { code, .. } => format!("denied:{code}"),
            ExecuteOutcome::Error { message } => format!("error:{message}"),
        };

        let _ = self.audit.append(
            "execute_request",
            Some(device_id),
            Some(grant_id),
            Some(request_id),
            summary,
            outcome_label,
        );

        Ok(outcome)
    }

    /// Orchestrates a constant-memory E2E encrypted (`X25519` + `ChaCha20-Poly1305`) cross-device
    /// file transfer with mutually authenticated Ed25519 KEX signatures.
    pub async fn orchestrate_e2e_transfer(
        &self,
        session_id: Option<&str>,
        src_device: &str,
        src_path: &str,
        dst_device: &str,
        dst_path: &str,
        create_dirs: bool,
    ) -> Result<ExecuteOutcome, String> {
        if src_device == dst_device {
            return Err("src_device and dst_device must be different devices".to_owned());
        }
        let transfer_id = format!("xfer-{}", random_hex::<8>().map_err(|e| e.to_string())?);

        let src_env = self.sign_mcp_envelope_for(
            session_id,
            src_device,
            Action::TransferSendInit {
                path: src_path.to_owned(),
                transfer_id: transfer_id.clone(),
                dst_device: dst_device.to_owned(),
            },
        )?;
        let src_outcome = self.dispatch_envelope(src_env).await?;
        let (src_x25519_pub, src_kex_sig, total_bytes, expected_sha256) = match src_outcome {
            ExecuteOutcome::Success {
                result:
                    ActionResult::TransferReady {
                        x25519_pub_hex,
                        kex_sig_hex,
                        total_bytes,
                        sha256_hex,
                        ..
                    },
            } => (x25519_pub_hex, kex_sig_hex, total_bytes, sha256_hex),
            other => return Ok(other),
        };

        let dst_env = self.sign_mcp_envelope_for(
            session_id,
            dst_device,
            Action::TransferRecvInit {
                path: dst_path.to_owned(),
                transfer_id: transfer_id.clone(),
                src_device: src_device.to_owned(),
                peer_x25519_pub_hex: src_x25519_pub,
                peer_kex_sig_hex: src_kex_sig,
                expected_sha256: expected_sha256.clone(),
                total_bytes,
                create_dirs,
            },
        )?;
        let dst_outcome = self.dispatch_envelope(dst_env).await?;
        match dst_outcome {
            ExecuteOutcome::ApprovalRequired { notice } => {
                if let Ok(mut p) = self.pending_approvals.lock()
                    && let Some(entry) = p.get_mut(&notice.approval_id)
                {
                    entry.transfer_continuation = Some(PendingTransferContinuation {
                        transfer_id,
                        src_device: src_device.to_owned(),
                        dst_device: dst_device.to_owned(),
                        total_bytes,
                        expected_sha256,
                    });
                }
                Ok(ExecuteOutcome::ApprovalRequired { notice })
            }
            ExecuteOutcome::Success {
                result:
                    ActionResult::TransferReady {
                        x25519_pub_hex: dst_x25519_pub,
                        kex_sig_hex: dst_kex_sig,
                        ..
                    },
            } => {
                self.run_transfer_stream(TransferStreamRoute {
                    transfer_id: &transfer_id,
                    src_device,
                    dst_device,
                    dst_x25519_pub_hex: &dst_x25519_pub,
                    dst_kex_sig_hex: &dst_kex_sig,
                    total_bytes,
                    expected_sha256: &expected_sha256,
                })
                .await
            }
            other => Ok(other),
        }
    }

    async fn run_transfer_stream(
        &self,
        route: TransferStreamRoute<'_>,
    ) -> Result<ExecuteOutcome, String> {
        let TransferStreamRoute {
            transfer_id,
            src_device,
            dst_device,
            dst_x25519_pub_hex,
            dst_kex_sig_hex,
            total_bytes,
            expected_sha256,
        } = route;
        let src_tx = self.device_tx(src_device)?;
        let (ack_tx, ack_rx) = oneshot::channel();
        if let Ok(mut active) = self.active_transfers.lock() {
            active.insert(
                transfer_id.to_owned(),
                ActiveTransferRoute {
                    src_device: src_device.to_owned(),
                    dst_device: dst_device.to_owned(),
                    ack_tx,
                },
            );
        }

        if src_tx
            .send(WireMessage::TransferStart {
                transfer_id: transfer_id.to_owned(),
                peer_x25519_pub_hex: dst_x25519_pub_hex.to_owned(),
                peer_kex_sig_hex: dst_kex_sig_hex.to_owned(),
            })
            .await
            .is_err()
        {
            if let Ok(mut active) = self.active_transfers.lock() {
                active.remove(transfer_id);
            }
            return Err(format!("source device `{src_device}` disconnected"));
        }

        // Scale stream timeout with payload size (at least 120s, ~256 KiB/s floor up to 3600s).
        let stream_timeout_secs = (total_bytes / (256 * 1024))
            .saturating_add(120)
            .clamp(120, 3600);
        let res = match tokio::time::timeout(Duration::from_secs(stream_timeout_secs), ack_rx).await
        {
            Ok(Ok(r)) => r,
            Ok(Err(_)) => Err("transfer channel closed before completion".to_owned()),
            Err(_) => {
                if let Ok(mut active) = self.active_transfers.lock() {
                    active.remove(transfer_id);
                }
                Err(format!(
                    "transfer `{transfer_id}` timed out after {stream_timeout_secs}s"
                ))
            }
        };

        let outcome = match res {
            Ok(actual_sha) => ExecuteOutcome::Success {
                result: ActionResult::TransferCompleted {
                    transfer_id: transfer_id.to_owned(),
                    bytes_transferred: total_bytes,
                    sha256_hex: actual_sha,
                },
            },
            Err(message) => ExecuteOutcome::Error { message },
        };

        let outcome_str = match &outcome {
            ExecuteOutcome::Success { .. } => "transfer_ok".to_owned(),
            ExecuteOutcome::Error { message } => format!("transfer_failed:{message}"),
            _ => "transfer_other".to_owned(),
        };
        let _ = self.audit.append(
            "e2e_transfer",
            Some(dst_device.to_owned()),
            None,
            Some(transfer_id.to_owned()),
            format!("{src_device} -> {dst_device} ({total_bytes} bytes, sha256={expected_sha256})"),
            outcome_str,
        );
        Ok(outcome)
    }

    pub async fn submit_approval(&self, unlock: ApprovalUnlock) -> Result<ExecuteOutcome, String> {
        let approval_id = unlock.approval_id.clone();
        let entry = self
            .pending_approvals
            .lock()
            .ok()
            .and_then(|mut m| m.remove(&approval_id))
            .ok_or_else(|| format!("pending approval `{approval_id}` not found"))?;

        let tx = self.device_tx(&entry.device_id)?;

        let request_id = format!("unlock-{}", random_hex::<8>().map_err(|e| e.to_string())?);
        let (resp_tx, resp_rx) = oneshot::channel();
        if let Ok(mut w) = self.waiters.lock() {
            w.insert(request_id.clone(), resp_tx);
        }

        if tx
            .send(WireMessage::SubmitApproval {
                request_id: request_id.clone(),
                unlock: unlock.clone(),
            })
            .await
            .is_err()
        {
            if let Ok(mut w) = self.waiters.lock() {
                w.remove(&request_id);
            }
            return Err(format!("device `{}` disconnected", entry.device_id));
        }

        let initial_outcome =
            match tokio::time::timeout(Duration::from_secs(entry.requested_timeout_secs), resp_rx)
                .await
            {
                Ok(Ok(outcome)) => outcome,
                Ok(Err(_)) => return Err("device disconnected during approval unlock".to_owned()),
                Err(_) => {
                    if let Ok(mut w) = self.waiters.lock() {
                        w.remove(&request_id);
                    }
                    return Err("approval execution timed out".to_owned());
                }
            };

        let outcome_label = match &initial_outcome {
            ExecuteOutcome::Success { .. } => "approved_and_executed".to_owned(),
            ExecuteOutcome::Denied { code, .. } => format!("denied:{code}"),
            ExecuteOutcome::Error { message } => format!("error:{message}"),
            ExecuteOutcome::ApprovalRequired { .. } => "unexpected_approval_required".to_owned(),
        };

        let _ = self.audit.append(
            "approval_submit",
            Some(entry.device_id),
            Some(entry.grant_id),
            Some(request_id),
            format!(
                "approval={} signer={} summary={}",
                approval_id, unlock.signer_pubkey, entry.notice.summary
            ),
            outcome_label,
        );

        let final_outcome = if let (
            Some(cont),
            ExecuteOutcome::Success {
                result:
                    ActionResult::TransferReady {
                        x25519_pub_hex: dst_pub,
                        kex_sig_hex: dst_sig,
                        ..
                    },
            },
        ) = (entry.transfer_continuation, &initial_outcome)
        {
            self.run_transfer_stream(TransferStreamRoute {
                transfer_id: &cont.transfer_id,
                src_device: &cont.src_device,
                dst_device: &cont.dst_device,
                dst_x25519_pub_hex: dst_pub,
                dst_kex_sig_hex: dst_sig,
                total_bytes: cont.total_bytes,
                expected_sha256: &cont.expected_sha256,
            })
            .await?
        } else {
            initial_outcome
        };

        self.record_approval_resolution(
            &approval_id,
            ApprovalResolution::Completed {
                approval_id: approval_id.clone(),
                outcome: final_outcome.clone(),
            },
        );
        Ok(final_outcome)
    }

    pub fn reject_approval(&self, approval_id: &str) -> Result<(), String> {
        let entry = self
            .pending_approvals
            .lock()
            .ok()
            .and_then(|mut m| m.remove(approval_id))
            .ok_or_else(|| format!("pending approval `{approval_id}` not found"))?;
        let _ = self.audit.append(
            "approval_reject",
            Some(entry.device_id),
            Some(entry.grant_id),
            None,
            format!("approval={approval_id} summary={}", entry.notice.summary),
            "rejected_by_user".to_owned(),
        );
        self.record_approval_resolution(
            approval_id,
            ApprovalResolution::Rejected {
                approval_id: approval_id.to_owned(),
                reason: "rejected by user".to_owned(),
            },
        );
        Ok(())
    }

    pub async fn trigger_kill_switch(
        &self,
        device_id: Option<&str>,
        grant_id: Option<String>,
        kill_all_jobs: bool,
        reason: String,
    ) -> Result<Vec<String>, String> {
        let now = now_unix();
        let revoke_all_grants = grant_id.is_none();

        // Revoke active sessions on Hub immediately so subsequent MCP calls fail closed too.
        if let Some(ref gid) = grant_id {
            if let Ok(mut rev) = self.revoked_grants.lock() {
                rev.insert(gid.clone(), now.saturating_add(MAX_GRANT_TTL_SECS + 300));
            }
            if device_id.is_none()
                && let Ok(mut sessions) = self.sessions.write()
            {
                sessions.retain(|_, s| &s.grant.grant.grant_id != gid);
                if let Ok(mut def) = self.default_session_id.write()
                    && let Some(ref cur) = *def
                    && !sessions.contains_key(cur)
                {
                    *def = sessions.keys().next().cloned();
                }
            }
        } else if device_id.is_none() {
            if let Ok(mut cut) = self.revoke_all_before.lock() {
                *cut = Some(cut.map_or(now, |prev| prev.max(now)));
            }
            if let Ok(mut sessions) = self.sessions.write() {
                if let Ok(mut rev) = self.revoked_grants.lock() {
                    for s in sessions.values() {
                        rev.insert(
                            s.grant.grant.grant_id.clone(),
                            now.saturating_add(MAX_GRANT_TTL_SECS + 300),
                        );
                    }
                }
                sessions.clear();
            }
            if let Ok(mut def) = self.default_session_id.write() {
                *def = None;
            }
        }

        let cancelled: Vec<String> = if let Ok(mut p) = self.pending_approvals.lock() {
            let mut ids = Vec::new();
            p.retain(|id, e| {
                let dev_match = device_id.is_none_or(|d| d == e.device_id);
                let grant_match = grant_id.as_deref().is_none_or(|g| g == e.grant_id);
                if dev_match && grant_match {
                    ids.push(id.clone());
                    false
                } else {
                    true
                }
            });
            ids
        } else {
            Vec::new()
        };
        for id in cancelled {
            self.record_approval_resolution(
                &id,
                ApprovalResolution::Rejected {
                    approval_id: id.clone(),
                    reason: format!("cancelled by kill switch: {reason}"),
                },
            );
        }

        let targets: Vec<(String, mpsc::Sender<WireMessage>)> = self
            .connected_devices
            .read()
            .map(|m| {
                m.iter()
                    .filter(|(id, _)| device_id.is_none_or(|target| target == id.as_str()))
                    .map(|(id, d)| (id.clone(), d.tx.clone()))
                    .collect()
            })
            .unwrap_or_default();

        let mut notified = Vec::new();
        for (id, tx) in targets {
            let msg = WireMessage::KillSwitch {
                grant_id: grant_id.clone(),
                revoke_all_grants,
                kill_all_jobs,
                reason: reason.clone(),
            };
            if tx.send(msg).await.is_ok() {
                notified.push(id);
            }
        }

        let _ = self.audit.append(
            "kill_switch",
            device_id.map(str::to_owned),
            grant_id,
            None,
            reason,
            format!("notified={}", notified.join(",")),
        );

        Ok(notified)
    }

    fn pending_revocations_for_reconnect(&self, now: u64) -> Vec<WireMessage> {
        let mut msgs = Vec::new();
        if let Ok(mut rev) = self.revoked_grants.lock() {
            rev.retain(|_, exp| *exp >= now);
            for gid in rev.keys() {
                msgs.push(WireMessage::KillSwitch {
                    grant_id: Some(gid.clone()),
                    revoke_all_grants: false,
                    kill_all_jobs: false,
                    reason: "re-sync revoked grant on reconnect".to_owned(),
                });
            }
        }
        msgs
    }

    async fn relay_transfer_chunk(
        &self,
        from_device: &str,
        transfer_id: String,
        seq: u64,
        final_chunk: bool,
        ciphertext_b64: String,
    ) {
        let dst_id = self.active_transfers.lock().ok().and_then(|m| {
            m.get(&transfer_id)
                .filter(|route| route.src_device == from_device)
                .map(|route| route.dst_device.clone())
        });
        let Some(dst_id) = dst_id else {
            return;
        };
        if let Ok(dst_tx) = self.device_tx(&dst_id) {
            let _ = dst_tx
                .send(WireMessage::TransferChunk {
                    transfer_id,
                    seq,
                    final_chunk,
                    ciphertext_b64,
                })
                .await;
        }
    }

    fn resolve_transfer_ack(
        &self,
        from_device: &str,
        transfer_id: &str,
        ok: bool,
        sha256_hex: Option<String>,
        error: Option<String>,
    ) {
        let route = self.active_transfers.lock().ok().and_then(|mut m| {
            let authorized = m.get(transfer_id).is_some_and(|r| {
                r.dst_device == from_device || (!ok && r.src_device == from_device)
            });
            if authorized {
                m.remove(transfer_id)
            } else {
                None
            }
        });
        if let Some(route) = route {
            let result = if ok {
                Ok(sha256_hex.unwrap_or_default())
            } else {
                Err(error.unwrap_or_else(|| "transfer failed".to_owned()))
            };
            let _ = route.ack_tx.send(result);
        }
    }

    fn resolve_waiter(&self, request_id: &str, outcome: ExecuteOutcome) {
        if let Ok(mut w) = self.waiters.lock()
            && let Some(tx) = w.remove(request_id)
        {
            let _ = tx.send(outcome);
        }
    }

    fn update_resources(&self, device_id: &str, resources: ryukaku_proto::HostResources) {
        if let Ok(mut m) = self.connected_devices.write()
            && let Some(dev) = m.get_mut(device_id)
        {
            dev.manifest.resources = resources;
        }
    }
}

fn rpc_timeout_for_action(action: &Action) -> u64 {
    match action {
        Action::Exec {
            timeout_secs,
            async_job: false,
            ..
        } => timeout_secs
            .unwrap_or(120)
            .clamp(1, 1800)
            .saturating_add(15),
        Action::WorktreeMerge { .. } | Action::WorktreeCleanup { .. } => 135,
        Action::TransferSendInit { .. } | Action::TransferRecvInit { .. } => 180,
        _ => DEFAULT_RPC_TIMEOUT_SECS,
    }
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Accepts outbound TLS 1.3 connections from `ryukaku-node` daemons with bounded concurrency,
/// strict handshake timeouts, and connection-ID-guarded disconnect cleanup.
pub async fn serve_agent_listener(
    listener: TcpListener,
    tls_acceptor: TlsAcceptor,
    hub_identity: Arc<Ed25519Identity>,
    state: Arc<HubState>,
) {
    let conn_sem = Arc::new(Semaphore::new(MAX_AGENT_CONNECTIONS));

    loop {
        let Ok((tcp, peer_addr)) = listener.accept().await else {
            continue;
        };
        let Ok(permit) = conn_sem.clone().try_acquire_owned() else {
            eprintln!(
                "[ryukaku-hub] dropping agent connection from {peer_addr}: max connections reached"
            );
            continue;
        };
        let acceptor = tls_acceptor.clone();
        let hub_id = Arc::clone(&hub_identity);
        let st = Arc::clone(&state);

        tokio::spawn(async move {
            let _permit = permit;
            let Ok(Ok(tls_stream)) = tokio::time::timeout(
                Duration::from_secs(HANDSHAKE_TIMEOUT_SECS),
                acceptor.accept(tcp),
            )
            .await
            else {
                eprintln!("[ryukaku-hub] TLS 1.3 handshake failed/timed out from {peer_addr}");
                return;
            };
            let mut framed = FramedStream::new(tls_stream);
            let peer = match tokio::time::timeout(
                Duration::from_secs(HANDSHAKE_TIMEOUT_SECS),
                server_handshake(&mut framed, &hub_id, |dev_id| {
                    st.lookup_registered_device(dev_id)
                }),
            )
            .await
            {
                Ok(Ok(p)) => p,
                Ok(Err(err)) => {
                    eprintln!("[ryukaku-hub] device auth rejected from {peer_addr}: {err}");
                    return;
                }
                Err(_) => {
                    eprintln!("[ryukaku-hub] device handshake timed out from {peer_addr}");
                    return;
                }
            };

            let device_id = peer.device_id.clone();
            let conn_id = st.alloc_conn_id();
            let (tx, mut rx) = mpsc::channel::<WireMessage>(256);

            for rev_msg in st.pending_revocations_for_reconnect(now_unix()) {
                let _ = tx.try_send(rev_msg);
            }

            if let Ok(mut map) = st.connected_devices.write() {
                map.insert(
                    device_id.clone(),
                    ConnectedDevice {
                        conn_id,
                        manifest: peer.manifest.clone(),
                        tx,
                    },
                );
            }
            let _ = st.audit.append(
                "device_connected",
                Some(device_id.clone()),
                None,
                None,
                format!(
                    "peer={peer_addr} conn_id={conn_id} zone={:?} max_tier={:?}",
                    peer.manifest.trust_zone, peer.manifest.max_tier
                ),
                "online".to_owned(),
            );
            eprintln!(
                "[ryukaku-hub] device `{device_id}` (conn={conn_id}) authenticated from {peer_addr}"
            );

            let (mut reader, mut writer) = framed.split();
            let writer_task = tokio::spawn(async move {
                let mut ping_interval = tokio::time::interval(Duration::from_secs(20));
                ping_interval.tick().await;
                loop {
                    tokio::select! {
                        maybe_out = rx.recv() => {
                            match maybe_out {
                                Some(msg) => {
                                    if writer.send(&msg).await.is_err() {
                                        break;
                                    }
                                }
                                None => break,
                            }
                        }
                        _ = ping_interval.tick() => {
                            if writer.send(&WireMessage::Ping { ts: now_unix() }).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            });

            loop {
                match reader.recv().await {
                    Ok(Some(WireMessage::ExecuteResponse {
                        request_id,
                        outcome,
                    })) => {
                        st.resolve_waiter(&request_id, outcome);
                    }
                    Ok(Some(WireMessage::TransferChunk {
                        transfer_id,
                        seq,
                        final_chunk,
                        ciphertext_b64,
                    })) => {
                        st.relay_transfer_chunk(
                            &device_id,
                            transfer_id,
                            seq,
                            final_chunk,
                            ciphertext_b64,
                        )
                        .await;
                    }
                    Ok(Some(WireMessage::TransferAck {
                        transfer_id,
                        ok,
                        sha256_hex,
                        error,
                    })) => {
                        st.resolve_transfer_ack(&device_id, &transfer_id, ok, sha256_hex, error);
                    }
                    Ok(Some(WireMessage::Pong { resources, .. })) => {
                        st.update_resources(&device_id, resources);
                    }
                    Ok(Some(WireMessage::KillSwitchAck {
                        revoked_grants,
                        killed_jobs,
                    })) => {
                        eprintln!(
                            "[ryukaku-hub] kill switch ack from `{device_id}`: revoked={revoked_grants}, killed_jobs={killed_jobs}"
                        );
                    }
                    Ok(Some(_)) => {}
                    Ok(None) | Err(_) => break,
                }
            }

            writer_task.abort();
            let mut removed_active = false;
            if let Ok(mut map) = st.connected_devices.write()
                && map.get(&device_id).is_some_and(|c| c.conn_id == conn_id)
            {
                map.remove(&device_id);
                removed_active = true;
            }
            if removed_active {
                let _ = st.audit.append(
                    "device_disconnected",
                    Some(device_id.clone()),
                    None,
                    None,
                    format!("peer={peer_addr} conn_id={conn_id}"),
                    "offline".to_owned(),
                );
                eprintln!("[ryukaku-hub] device `{device_id}` (conn={conn_id}) disconnected");
            }
        });
    }
}
