//! Full end-to-end integration test over real TLS 1.3 + SHA-256 cert pinning +
//! Ed25519 mutual auth + Typestate Policy + MCP + Kill Switch + Hash-Chained Audit Log.

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ryukaku_crypto::{Ed25519Identity, random_hex, sign_approval, sign_grant, sign_rpc};
use ryukaku_hub::{
    ActiveMcpSession, AuditLog, HubState, mcp::handle_mcp_jsonrpc, serve_agent_listener,
};
use ryukaku_node::{NodeConnectConfig, connect_and_serve_once};
use ryukaku_policy::{DevicePolicy, PolicyGuard};
use ryukaku_proto::{
    AccessTier, Action, ActionResult, ExecuteOutcome, RpcRequestBody, SessionGrant, TaintLevel,
    TrustZone,
};
use ryukaku_sandbox::JobManager;
use ryukaku_transport::{
    build_tls13_server_config, generate_self_signed_tls, load_pem_certs_and_key,
};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[tokio::test]
async fn e2e_zero_trust_flow_approval_redaction_kill_switch_and_audit() -> Result<(), String> {
    let suffix = random_hex::<6>().map_err(|e| e.to_string())?;
    let temp_root = std::env::temp_dir().join(format!("ryukaku-e2e-{suffix}"));
    let ws = temp_root.join("workspace");
    let audit_path = temp_root.join("audit.jsonl");
    fs::create_dir_all(&ws).map_err(|e| e.to_string())?;

    // Workspace file containing a synthetic API key to verify on-device output redaction
    let fake_api_key = format!("sk-proj-{}", "supersecret1234567890abcdef");
    let notes_path = ws.join("notes.txt");
    fs::write(
        &notes_path,
        format!("hello ryukaku!\nOPENAI_API_KEY={fake_api_key}\n"),
    )
    .map_err(|e| e.to_string())?;

    // L0 hard-denied `.env` file inside the workspace
    let env_path = ws.join(".env");
    fs::write(&env_path, "DB_PASSWORD=topsecret").map_err(|e| e.to_string())?;

    // 1. Separate Ed25519 keys: User Root, Hub, Device, Session, Attacker
    let user_id = Ed25519Identity::generate().map_err(|e| e.to_string())?;
    let hub_id = Ed25519Identity::generate().map_err(|e| e.to_string())?;
    let hub_pubkey = hub_id.public_key();
    let device_id_key = Ed25519Identity::generate().map_err(|e| e.to_string())?;
    let session_id = Ed25519Identity::generate().map_err(|e| e.to_string())?;
    let session_id_clone = Ed25519Identity::from_pkcs8_bytes(session_id.pkcs8_bytes().to_vec())
        .map_err(|e| e.to_string())?;
    let attacker_id = Ed25519Identity::generate().map_err(|e| e.to_string())?;

    // 2. Start Hub TLS 1.3 listener
    let tls = generate_self_signed_tls(vec!["localhost".to_owned(), "127.0.0.1".to_owned()])
        .map_err(|e| e.to_string())?;
    let (certs, key, cert_fp) =
        load_pem_certs_and_key(&tls.cert_pem, &tls.key_pem).map_err(|e| e.to_string())?;
    let server_cfg = build_tls13_server_config(certs, key).map_err(|e| e.to_string())?;
    let agent_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|e| e.to_string())?;
    let hub_addr = agent_listener.local_addr().map_err(|e| e.to_string())?;

    // 3. Sign SessionGrant with User Root Key (Hub NEVER holds `user_id`)
    let now = now_unix();
    let mut grant_devices = BTreeMap::new();
    grant_devices.insert("home-4090".to_owned(), AccessTier::Privileged);
    let mut grant_pubkeys = BTreeMap::new();
    grant_pubkeys.insert(
        "home-4090".to_owned(),
        device_id_key.public_key().to_prefixed_string(),
    );
    let signed_grant = sign_grant(
        &user_id,
        SessionGrant {
            version: 1,
            grant_id: "grant-e2e".to_owned(),
            session_pubkey: session_id.public_key().to_prefixed_string(),
            devices: grant_devices,
            device_pubkeys: grant_pubkeys,
            issued_at: now,
            expires_at: now + 3600,
        },
    )
    .map_err(|e| e.to_string())?;

    let mut registered = HashMap::new();
    registered.insert("home-4090".to_owned(), device_id_key.public_key());
    let audit = AuditLog::open(audit_path.clone())?;
    let hub_state = Arc::new(HubState::new(
        "test-admin-token".to_owned(),
        audit,
        registered,
        Some(ActiveMcpSession {
            grant: signed_grant.clone(),
            session_identity: session_id_clone,
        }),
    ));

    let hub_task = tokio::spawn(serve_agent_listener(
        agent_listener,
        TlsAcceptor::from(server_cfg),
        Arc::new(hub_id),
        Arc::clone(&hub_state),
    ));

    // 4. Start `ryukaku-node` outbound over TLS 1.3 with cert pinning + Ed25519 mutual auth
    let mut policy = DevicePolicy::default_template(
        "home-4090".to_owned(),
        user_id.public_key().to_prefixed_string(),
        ws.to_string_lossy().into_owned(),
        TrustZone::Dev,
    );
    policy.max_tier = AccessTier::WorkspaceWrite;
    let guard = Arc::new(Mutex::new(
        PolicyGuard::new(policy).map_err(|e| e.to_string())?,
    ));
    let jobs = JobManager::new();
    let node_cfg = NodeConnectConfig {
        hub_addr: hub_addr.to_string(),
        hub_sni: "localhost".to_owned(),
        hub_cert_sha256: cert_fp,
        pinned_hub_pubkey: hub_pubkey,
    };

    let node_task = tokio::spawn(async move {
        let _ = connect_and_serve_once(&node_cfg, &device_id_key, guard, jobs).await;
    });

    // Wait for node to finish TLS 1.3 + Ed25519 handshake
    let mut online = false;
    for _ in 0..50 {
        if !hub_state.connected_manifests().is_empty() {
            online = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(online, "node failed to connect to hub over TLS 1.3");

    // 5. MCP `ryukaku_list_devices` & `ryukaku_fs_read` (verifies secret redaction on-device!)
    let mcp_read_req = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {
            "name": "ryukaku_fs_read",
            "arguments": {
                "device_id": "home-4090",
                "path": notes_path.to_string_lossy()
            }
        }
    });
    let mcp_read_resp = handle_mcp_jsonrpc(&hub_state, mcp_read_req.to_string().as_bytes()).await;
    let text = mcp_read_resp["result"]["content"][0]["text"]
        .as_str()
        .ok_or_else(|| "missing MCP text".to_owned())?;
    assert!(text.contains("hello ryukaku!"));
    assert!(
        !text.contains(&fake_api_key),
        "secret leaked through redactor: {text}"
    );
    assert!(text.contains("[REDACTED:"));

    // 6. L0 Hard-Deny `.env` MUST be rejected even with Privileged grant
    let env_read_rpc = sign_rpc(
        &session_id,
        signed_grant.clone(),
        RpcRequestBody {
            request_id: "req-env".to_owned(),
            device_id: "home-4090".to_owned(),
            action: Action::FsRead {
                path: env_path.to_string_lossy().into_owned(),
                max_bytes: None,
            },
            taint: TaintLevel::Clean,
            issued_at: now_unix(),
            nonce_hex: random_hex::<16>().map_err(|e| e.to_string())?,
        },
    )
    .map_err(|e| e.to_string())?;
    let outcome_env = hub_state.dispatch_envelope(env_read_rpc).await?;
    assert!(
        matches!(outcome_env, ExecuteOutcome::Denied { ref code, .. } if code == "hard_denied_path"),
        "expected hard_denied_path, got {outcome_env:?}"
    );

    // 7. Tainted write triggers ApprovalRequired; attacker signature fails; user signature unlocks!
    let target_file = ws.join("approved.txt");
    let tainted_write = sign_rpc(
        &session_id,
        signed_grant.clone(),
        RpcRequestBody {
            request_id: "req-tainted-1".to_owned(),
            device_id: "home-4090".to_owned(),
            action: Action::FsWrite {
                path: target_file.to_string_lossy().into_owned(),
                content: "verified-by-user-key".to_owned(),
                expected_sha256: None,
                create_dirs: false,
            },
            taint: TaintLevel::ExternalData,
            issued_at: now_unix(),
            nonce_hex: random_hex::<16>().map_err(|e| e.to_string())?,
        },
    )
    .map_err(|e| e.to_string())?;
    let outcome_taint = hub_state.dispatch_envelope(tainted_write).await?;
    let ExecuteOutcome::ApprovalRequired { notice } = outcome_taint else {
        return Err(format!("expected ApprovalRequired, got {outcome_taint:?}"));
    };

    // 7a. Forged approval from compromised Hub / attacker MUST fail on the device
    let forged = sign_approval(&attacker_id, &notice).map_err(|e| e.to_string())?;
    let forged_outcome = hub_state.submit_approval(forged).await?;
    assert!(
        matches!(forged_outcome, ExecuteOutcome::Denied { ref code, .. } if code == "approval_rejected"),
        "forged approval MUST be rejected, got {forged_outcome:?}"
    );
    assert!(
        !target_file.exists(),
        "file must not exist after forged approval"
    );

    // 7b. Fresh tainted write unlocked with genuine user root key (`SK_user`) succeeds!
    let tainted_write_2 = sign_rpc(
        &session_id,
        signed_grant.clone(),
        RpcRequestBody {
            request_id: "req-tainted-2".to_owned(),
            device_id: "home-4090".to_owned(),
            action: Action::FsWrite {
                path: target_file.to_string_lossy().into_owned(),
                content: "verified-by-user-key".to_owned(),
                expected_sha256: None,
                create_dirs: false,
            },
            taint: TaintLevel::ExternalData,
            issued_at: now_unix(),
            nonce_hex: random_hex::<16>().map_err(|e| e.to_string())?,
        },
    )
    .map_err(|e| e.to_string())?;
    let ExecuteOutcome::ApprovalRequired { notice: notice2 } =
        hub_state.dispatch_envelope(tainted_write_2).await?
    else {
        return Err("expected ApprovalRequired on second tainted write".to_owned());
    };
    let genuine_unlock = sign_approval(&user_id, &notice2).map_err(|e| e.to_string())?;
    let unlock_outcome = hub_state.submit_approval(genuine_unlock).await?;
    assert!(
        matches!(
            unlock_outcome,
            ExecuteOutcome::Success {
                result: ActionResult::FsWrite { .. }
            }
        ),
        "genuine user approval should execute write, got {unlock_outcome:?}"
    );
    let written = fs::read_to_string(&target_file).map_err(|e| e.to_string())?;
    assert_eq!(written, "verified-by-user-key");

    // 8. Kill Switch revokes the active SessionGrant immediately on the device
    let notified = hub_state
        .trigger_kill_switch(
            Some("home-4090"),
            Some("grant-e2e".to_owned()),
            true,
            "e2e kill switch".to_owned(),
        )
        .await?;
    assert_eq!(notified, vec!["home-4090".to_owned()]);
    tokio::time::sleep(Duration::from_millis(50)).await;

    let after_kill_rpc = sign_rpc(
        &session_id,
        signed_grant,
        RpcRequestBody {
            request_id: "req-after-kill".to_owned(),
            device_id: "home-4090".to_owned(),
            action: Action::SysInfo,
            taint: TaintLevel::Clean,
            issued_at: now_unix(),
            nonce_hex: random_hex::<16>().map_err(|e| e.to_string())?,
        },
    )
    .map_err(|e| e.to_string())?;
    let after_kill_outcome = hub_state.dispatch_envelope(after_kill_rpc).await?;
    assert!(
        matches!(after_kill_outcome, ExecuteOutcome::Denied { ref message, .. } if message.contains("revoked")),
        "expected revoked grant error after kill switch, got {after_kill_outcome:?}"
    );

    // 9. Verify tamper-evident hash-chained audit log
    let verified_count = AuditLog::verify_file(&audit_path)?;
    assert!(
        verified_count >= 5,
        "expected >=5 audit records, got {verified_count}"
    );

    // Tampering 1 byte in audit.jsonl MUST be caught by `verify_file`
    let original_audit = fs::read_to_string(&audit_path).map_err(|e| e.to_string())?;
    let tampered = original_audit.replacen("home-4090", "evil-4090", 1);
    fs::write(&audit_path, tampered).map_err(|e| e.to_string())?;
    assert!(
        AuditLog::verify_file(&audit_path).is_err(),
        "audit hash-chain MUST detect tampering"
    );

    node_task.abort();
    hub_task.abort();
    let _ = fs::remove_dir_all(&temp_root);
    Ok(())
}

#[tokio::test]
async fn e2e_cross_device_encrypted_transfer_with_taint_escalation_and_approval()
-> Result<(), String> {
    let suffix = random_hex::<6>().map_err(|e| e.to_string())?;
    let temp_root = std::env::temp_dir().join(format!("ryukaku-xfer-e2e-{suffix}"));
    let vps_ws = temp_root.join("vps-logs");
    let home_ws = temp_root.join("home-work");
    let audit_path = temp_root.join("audit.jsonl");
    fs::create_dir_all(&vps_ws).map_err(|e| e.to_string())?;
    fs::create_dir_all(&home_ws).map_err(|e| e.to_string())?;

    // 320 KiB binary payload spanning 5x 64 KiB ChaCha20-Poly1305 encrypted streaming chunks
    let mut payload = vec![0u8; 320 * 1024];
    for (idx, byte) in payload.iter_mut().enumerate() {
        *byte = ((idx * 31 + 17) & 0xff) as u8;
    }
    let src_file = vps_ws.join("crash-dump.bin");
    let dst_file = home_ws.join("incoming").join("crash-dump.bin");
    fs::write(&src_file, &payload).map_err(|e| e.to_string())?;

    let user_id = Ed25519Identity::generate().map_err(|e| e.to_string())?;
    let hub_id = Ed25519Identity::generate().map_err(|e| e.to_string())?;
    let hub_pubkey = hub_id.public_key();
    let vps_key = Ed25519Identity::generate().map_err(|e| e.to_string())?;
    let home_key = Ed25519Identity::generate().map_err(|e| e.to_string())?;
    let session_id = Ed25519Identity::generate().map_err(|e| e.to_string())?;

    let tls = generate_self_signed_tls(vec!["localhost".to_owned(), "127.0.0.1".to_owned()])
        .map_err(|e| e.to_string())?;
    let (certs, key, cert_fp) =
        load_pem_certs_and_key(&tls.cert_pem, &tls.key_pem).map_err(|e| e.to_string())?;
    let server_cfg = build_tls13_server_config(certs, key).map_err(|e| e.to_string())?;
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|e| e.to_string())?;
    let hub_addr = listener.local_addr().map_err(|e| e.to_string())?;

    let now = now_unix();
    let mut grant_devices = BTreeMap::new();
    grant_devices.insert("public-vps".to_owned(), AccessTier::ReadOnly);
    grant_devices.insert("home-4090".to_owned(), AccessTier::WorkspaceWrite);
    let mut grant_pubkeys = BTreeMap::new();
    grant_pubkeys.insert(
        "public-vps".to_owned(),
        vps_key.public_key().to_prefixed_string(),
    );
    grant_pubkeys.insert(
        "home-4090".to_owned(),
        home_key.public_key().to_prefixed_string(),
    );
    let signed_grant = sign_grant(
        &user_id,
        SessionGrant {
            version: 1,
            grant_id: "grant-xfer".to_owned(),
            session_pubkey: session_id.public_key().to_prefixed_string(),
            devices: grant_devices,
            device_pubkeys: grant_pubkeys,
            issued_at: now,
            expires_at: now + 3600,
        },
    )
    .map_err(|e| e.to_string())?;

    let mut registered = HashMap::new();
    registered.insert("public-vps".to_owned(), vps_key.public_key());
    registered.insert("home-4090".to_owned(), home_key.public_key());
    let audit = AuditLog::open(audit_path.clone())?;
    let hub_state = Arc::new(HubState::new(
        "admin-tok".to_owned(),
        audit,
        registered,
        Some(ActiveMcpSession {
            grant: signed_grant,
            session_identity: session_id,
        }),
    ));
    let hub_task = tokio::spawn(serve_agent_listener(
        listener,
        TlsAcceptor::from(server_cfg),
        Arc::new(hub_id),
        Arc::clone(&hub_state),
    ));

    // Node 1: Untrusted public VPS
    let mut vps_policy = DevicePolicy::default_template(
        "public-vps".to_owned(),
        user_id.public_key().to_prefixed_string(),
        vps_ws.to_string_lossy().into_owned(),
        TrustZone::Untrusted,
    );
    vps_policy.max_tier = AccessTier::ReadOnly;
    let vps_guard = Arc::new(Mutex::new(
        PolicyGuard::new(vps_policy).map_err(|e| e.to_string())?,
    ));
    let vps_cfg = NodeConnectConfig {
        hub_addr: hub_addr.to_string(),
        hub_sni: "localhost".to_owned(),
        hub_cert_sha256: cert_fp.clone(),
        pinned_hub_pubkey: hub_pubkey.clone(),
    };
    let vps_task = tokio::spawn(async move {
        let _ = connect_and_serve_once(&vps_cfg, &vps_key, vps_guard, JobManager::new()).await;
    });

    // Node 2: Home Dev GPU PC
    let mut home_policy = DevicePolicy::default_template(
        "home-4090".to_owned(),
        user_id.public_key().to_prefixed_string(),
        home_ws.to_string_lossy().into_owned(),
        TrustZone::Dev,
    );
    home_policy.max_tier = AccessTier::WorkspaceWrite;
    let home_guard = Arc::new(Mutex::new(
        PolicyGuard::new(home_policy).map_err(|e| e.to_string())?,
    ));
    let home_cfg = NodeConnectConfig {
        hub_addr: hub_addr.to_string(),
        hub_sni: "localhost".to_owned(),
        hub_cert_sha256: cert_fp,
        pinned_hub_pubkey: hub_pubkey,
    };
    let home_task = tokio::spawn(async move {
        let _ = connect_and_serve_once(&home_cfg, &home_key, home_guard, JobManager::new()).await;
    });

    for _ in 0..80 {
        if hub_state.connected_manifests().len() == 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(hub_state.connected_manifests().len(), 2);

    // Call MCP `ryukaku_transfer_file`: reading from `Untrusted` public-vps MUST escalate session
    // taint to `ExternalData`, forcing human Ed25519 approval on `home-4090` before receiving!
    let mcp_req = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 99,
        "method": "tools/call",
        "params": {
            "name": "ryukaku_transfer_file",
            "arguments": {
                "src_device": "public-vps",
                "src_path": src_file.to_string_lossy(),
                "dst_device": "home-4090",
                "dst_path": dst_file.to_string_lossy(),
                "create_dirs": true
            }
        }
    });
    let resp = handle_mcp_jsonrpc(&hub_state, mcp_req.to_string().as_bytes()).await;
    let text = resp["result"]["content"][0]["text"]
        .as_str()
        .ok_or_else(|| "missing MCP transfer text".to_owned())?;
    let outcome: ExecuteOutcome = serde_json::from_str(text).map_err(|e| e.to_string())?;
    let ExecuteOutcome::ApprovalRequired { notice } = outcome else {
        return Err(format!(
            "expected ApprovalRequired for tainted transfer, got {outcome:?}"
        ));
    };
    assert_eq!(notice.device_id, "home-4090");
    assert_eq!(notice.taint, TaintLevel::ExternalData);
    assert!(!dst_file.exists());

    // User signs approval locally with `SK_user` -> Hub automatically streams 5 E2E encrypted
    // ChaCha20-Poly1305 chunks -> home-4090 decrypts, verifies SHA-256, writes atomically!
    let unlock = sign_approval(&user_id, &notice).map_err(|e| e.to_string())?;
    let done = hub_state.submit_approval(unlock).await?;
    assert!(
        matches!(
            done,
            ExecuteOutcome::Success {
                result: ActionResult::TransferCompleted {
                    bytes_transferred,
                    ..
                }
            } if bytes_transferred == payload.len() as u64
        ),
        "expected TransferCompleted, got {done:?}"
    );

    let received = fs::read(&dst_file).map_err(|e| e.to_string())?;
    assert_eq!(
        received, payload,
        "E2E decrypted binary payload must match bit-for-bit"
    );
    let dst_dir = dst_file
        .parent()
        .ok_or_else(|| "missing dst parent".to_owned())?;
    let leftover: Vec<String> = fs::read_dir(dst_dir)
        .map_err(|e| e.to_string())?
        .filter_map(Result::ok)
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(
        leftover,
        vec!["crash-dump.bin".to_owned()],
        "streaming destination staging file must be cleaned up cleanly"
    );
    assert!(AuditLog::verify_file(&audit_path)? >= 4);

    vps_task.abort();
    home_task.abort();
    hub_task.abort();
    let _ = fs::remove_dir_all(&temp_root);
    Ok(())
}

#[tokio::test]
async fn e2e_wol_relay_blocks_unlisted_targets_and_sends_magic_packet() -> Result<(), String> {
    let suffix = random_hex::<6>().map_err(|e| e.to_string())?;
    let temp_root = std::env::temp_dir().join(format!("ryukaku-wol-e2e-{suffix}"));
    let pi_ws = temp_root.join("pi-ws");
    let audit_path = temp_root.join("audit.jsonl");
    fs::create_dir_all(&pi_ws).map_err(|e| e.to_string())?;

    let udp_rx = std::net::UdpSocket::bind("127.0.0.1:0").map_err(|e| e.to_string())?;
    udp_rx
        .set_read_timeout(Some(Duration::from_secs(3)))
        .map_err(|e| e.to_string())?;
    let udp_addr = udp_rx.local_addr().map_err(|e| e.to_string())?;

    let user_id = Ed25519Identity::generate().map_err(|e| e.to_string())?;
    let hub_id = Ed25519Identity::generate().map_err(|e| e.to_string())?;
    let hub_pubkey = hub_id.public_key();
    let pi_key = Ed25519Identity::generate().map_err(|e| e.to_string())?;
    let session_id = Ed25519Identity::generate().map_err(|e| e.to_string())?;

    let tls = generate_self_signed_tls(vec!["localhost".to_owned(), "127.0.0.1".to_owned()])
        .map_err(|e| e.to_string())?;
    let (certs, key, cert_fp) =
        load_pem_certs_and_key(&tls.cert_pem, &tls.key_pem).map_err(|e| e.to_string())?;
    let server_cfg = build_tls13_server_config(certs, key).map_err(|e| e.to_string())?;
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|e| e.to_string())?;
    let hub_addr = listener.local_addr().map_err(|e| e.to_string())?;

    let now = now_unix();
    let mut grant_devices = BTreeMap::new();
    grant_devices.insert("home-pi".to_owned(), AccessTier::ReadOnly);
    let signed_grant = sign_grant(
        &user_id,
        SessionGrant {
            version: 1,
            grant_id: "grant-wol".to_owned(),
            session_pubkey: session_id.public_key().to_prefixed_string(),
            devices: grant_devices,
            device_pubkeys: BTreeMap::new(),
            issued_at: now,
            expires_at: now + 3600,
        },
    )
    .map_err(|e| e.to_string())?;

    let mut registered = HashMap::new();
    registered.insert("home-pi".to_owned(), pi_key.public_key());
    let audit = AuditLog::open(audit_path)?;
    let hub_state = Arc::new(HubState::new(
        "admin-tok".to_owned(),
        audit,
        registered,
        Some(ActiveMcpSession {
            grant: signed_grant,
            session_identity: session_id,
        }),
    ));
    let hub_task = tokio::spawn(serve_agent_listener(
        listener,
        TlsAcceptor::from(server_cfg),
        Arc::new(hub_id),
        Arc::clone(&hub_state),
    ));

    let mut pi_policy = DevicePolicy::default_template(
        "home-pi".to_owned(),
        user_id.public_key().to_prefixed_string(),
        pi_ws.to_string_lossy().into_owned(),
        TrustZone::Dev,
    );
    pi_policy.wol.enabled = true;
    pi_policy
        .wol
        .allowed_targets
        .push(ryukaku_policy::WolTarget {
            name: "home-4090".to_owned(),
            mac: "11:22:33:44:55:66".to_owned(),
            broadcast: udp_addr.to_string(),
        });
    let pi_guard = Arc::new(Mutex::new(
        PolicyGuard::new(pi_policy).map_err(|e| e.to_string())?,
    ));
    let pi_cfg = NodeConnectConfig {
        hub_addr: hub_addr.to_string(),
        hub_sni: "localhost".to_owned(),
        hub_cert_sha256: cert_fp,
        pinned_hub_pubkey: hub_pubkey,
    };
    let pi_task = tokio::spawn(async move {
        let _ = connect_and_serve_once(&pi_cfg, &pi_key, pi_guard, JobManager::new()).await;
    });

    for _ in 0..50 {
        if !hub_state.connected_manifests().is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    // 1. Unlisted target MUST be denied
    let deny_req = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {
            "name": "ryukaku_wake_device",
            "arguments": { "device_id": "home-pi", "target_name": "random-lan-box" }
        }
    });
    let deny_resp = handle_mcp_jsonrpc(&hub_state, deny_req.to_string().as_bytes()).await;
    assert_eq!(deny_resp["result"]["isError"], serde_json::json!(true));
    assert!(
        deny_resp["result"]["content"][0]["text"]
            .as_str()
            .unwrap_or("")
            .contains("wol_target_not_allowed")
    );

    // 2. Registered target wakes cleanly and transmits exact 102-byte WoL magic packet
    let ok_req = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": {
            "name": "ryukaku_wake_device",
            "arguments": { "device_id": "home-pi", "target_name": "home-4090" }
        }
    });
    let ok_resp = handle_mcp_jsonrpc(&hub_state, ok_req.to_string().as_bytes()).await;
    assert_eq!(ok_resp["result"]["isError"], serde_json::json!(false));

    let mut pkt = [0u8; 128];
    let (n, _) = udp_rx.recv_from(&mut pkt).map_err(|e| e.to_string())?;
    assert_eq!(n, 102);
    assert_eq!(&pkt[..6], &[0xff; 6]);
    assert_eq!(&pkt[6..12], &[0x11, 0x22, 0x33, 0x44, 0x55, 0x66]);

    pi_task.abort();
    hub_task.abort();
    let _ = fs::remove_dir_all(&temp_root);
    Ok(())
}

/// Helper: minimal pinned TLS 1.3 HTTPS/1.1 client for testing Hub's native `--http-tls` server.
async fn https_pinned_request(
    addr: std::net::SocketAddr,
    cert_fp: &str,
    method: &str,
    path: &str,
    bearer: &str,
    extra_headers: &[(&str, &str)],
    body: Option<&str>,
) -> Result<(u16, String), String> {
    use ryukaku_transport::build_pinned_client_config;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;
    use tokio_rustls::TlsConnector;
    use tokio_rustls::rustls::pki_types::ServerName;

    let tls_cfg = build_pinned_client_config(cert_fp).map_err(|e| e.to_string())?;
    let connector = TlsConnector::from(tls_cfg);
    let tcp = TcpStream::connect(addr).await.map_err(|e| e.to_string())?;
    let sni = ServerName::try_from("localhost".to_owned()).map_err(|e| e.to_string())?;
    let mut tls = connector
        .connect(sni, tcp)
        .await
        .map_err(|e| format!("TLS connect: {e}"))?;

    let body_bytes = body.unwrap_or("").as_bytes();
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\n\
         Host: localhost\r\n\
         Authorization: Bearer {bearer}\r\n\
         Content-Type: application/json\r\n\
         Content-Length: {}\r\n",
        body_bytes.len()
    );
    for (k, v) in extra_headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("Connection: close\r\n\r\n");

    tls.write_all(req.as_bytes())
        .await
        .map_err(|e| e.to_string())?;
    tls.write_all(body_bytes).await.map_err(|e| e.to_string())?;
    tls.flush().await.map_err(|e| e.to_string())?;

    let mut raw = Vec::new();
    let _ = tls.read_to_end(&mut raw).await;
    let text = String::from_utf8_lossy(&raw).into_owned();
    let (head, resp_body) = text
        .split_once("\r\n\r\n")
        .ok_or_else(|| format!("malformed HTTP response: {text}"))?;
    let status = head
        .lines()
        .next()
        .unwrap_or("")
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    Ok((status, resp_body.to_owned()))
}

#[tokio::test]
async fn e2e_https_session_hot_reload_and_approval_wait() -> Result<(), String> {
    use ryukaku_hub::serve_http_listener;
    use ryukaku_proto::{ApprovalResolution, SessionInfo, b64url_encode};

    let suffix = random_hex::<6>().map_err(|e| e.to_string())?;
    let temp_root = std::env::temp_dir().join(format!("ryukaku-https-e2e-{suffix}"));
    let ws = temp_root.join("ws");
    let audit_path = temp_root.join("audit.jsonl");
    fs::create_dir_all(&ws).map_err(|e| e.to_string())?;
    let sample_file = ws.join("hello.txt");
    fs::write(&sample_file, "tls13-hot-reload-ok").map_err(|e| e.to_string())?;

    let user_id = Ed25519Identity::generate().map_err(|e| e.to_string())?;
    let hub_id = Ed25519Identity::generate().map_err(|e| e.to_string())?;
    let hub_pubkey = hub_id.public_key();
    let node_key = Ed25519Identity::generate().map_err(|e| e.to_string())?;
    let node_pubkey_str = node_key.public_key().to_prefixed_string();
    let session_id = Ed25519Identity::generate().map_err(|e| e.to_string())?;

    let tls = generate_self_signed_tls(vec!["localhost".to_owned(), "127.0.0.1".to_owned()])
        .map_err(|e| e.to_string())?;
    let (certs, key, cert_fp) =
        load_pem_certs_and_key(&tls.cert_pem, &tls.key_pem).map_err(|e| e.to_string())?;
    let server_cfg = build_tls13_server_config(certs, key).map_err(|e| e.to_string())?;
    let tls_acceptor = TlsAcceptor::from(server_cfg);

    let agent_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|e| e.to_string())?;
    let agent_addr = agent_listener.local_addr().map_err(|e| e.to_string())?;
    let http_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|e| e.to_string())?;
    let http_addr = http_listener.local_addr().map_err(|e| e.to_string())?;

    let mut registered = HashMap::new();
    registered.insert("dev-box".to_owned(), node_key.public_key());
    let audit = AuditLog::open(audit_path)?;
    // Start Hub with ZERO initial sessions — must hot-reload via HTTPS API!
    let hub_state = Arc::new(HubState::new(
        "tls-admin-token".to_owned(),
        audit,
        registered,
        None,
    ));

    let agent_task = tokio::spawn(serve_agent_listener(
        agent_listener,
        tls_acceptor.clone(),
        Arc::new(hub_id),
        Arc::clone(&hub_state),
    ));
    let http_task = tokio::spawn(serve_http_listener(
        http_listener,
        Some(tls_acceptor),
        Arc::clone(&hub_state),
    ));

    let mut policy = DevicePolicy::default_template(
        "dev-box".to_owned(),
        user_id.public_key().to_prefixed_string(),
        ws.to_string_lossy().into_owned(),
        TrustZone::Dev,
    );
    policy.max_tier = AccessTier::WorkspaceWrite;
    let guard = Arc::new(Mutex::new(
        PolicyGuard::new(policy).map_err(|e| e.to_string())?,
    ));
    let node_cfg = NodeConnectConfig {
        hub_addr: agent_addr.to_string(),
        hub_sni: "localhost".to_owned(),
        hub_cert_sha256: cert_fp.clone(),
        pinned_hub_pubkey: hub_pubkey,
    };
    let node_task = tokio::spawn(async move {
        let _ = connect_and_serve_once(&node_cfg, &node_key, guard, JobManager::new()).await;
    });

    for _ in 0..50 {
        if !hub_state.connected_manifests().is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(hub_state.connected_manifests().len(), 1);

    // 1. Before pushing a SessionGrant, MCP read MUST fail cleanly (no active session)
    let read_req = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {
            "name": "ryukaku_fs_read",
            "arguments": {
                "device_id": "dev-box",
                "path": sample_file.to_string_lossy()
            }
        }
    })
    .to_string();
    let (status, body) = https_pinned_request(
        http_addr,
        &cert_fp,
        "POST",
        "/mcp",
        "tls-admin-token",
        &[],
        Some(&read_req),
    )
    .await?;
    assert_eq!(status, 200);
    let resp_val: serde_json::Value = serde_json::from_str(&body).map_err(|e| e.to_string())?;
    assert_eq!(resp_val["result"]["isError"], serde_json::json!(true));

    // 2. Push user-signed SessionGrant over HTTPS TLS 1.3 (`POST /api/v1/sessions`)
    let now = now_unix();
    let mut devices = BTreeMap::new();
    devices.insert("dev-box".to_owned(), AccessTier::WorkspaceWrite);
    let mut device_pubkeys = BTreeMap::new();
    device_pubkeys.insert("dev-box".to_owned(), node_pubkey_str);
    let signed_grant = sign_grant(
        &user_id,
        SessionGrant {
            version: 1,
            grant_id: "grant-hot-1".to_owned(),
            session_pubkey: session_id.public_key().to_prefixed_string(),
            devices,
            device_pubkeys,
            issued_at: now,
            expires_at: now + 3600,
        },
    )
    .map_err(|e| e.to_string())?;
    let upsert_body = serde_json::json!({
        "session_id": "ops-1",
        "set_default": true,
        "grant": signed_grant,
        "session_key_b64": b64url_encode(session_id.pkcs8_bytes()),
    })
    .to_string();
    let (status, body) = https_pinned_request(
        http_addr,
        &cert_fp,
        "POST",
        "/api/v1/sessions",
        "tls-admin-token",
        &[],
        Some(&upsert_body),
    )
    .await?;
    assert_eq!(status, 200, "session upsert failed: {body}");
    let info: SessionInfo = serde_json::from_str(&body).map_err(|e| e.to_string())?;
    assert_eq!(info.session_id, "ops-1");
    assert!(info.is_default);

    // 3. `GET /api/v1/sessions` returns the hot-loaded session; MCP read now succeeds immediately!
    let (status, list_body) = https_pinned_request(
        http_addr,
        &cert_fp,
        "GET",
        "/api/v1/sessions",
        "tls-admin-token",
        &[],
        None,
    )
    .await?;
    assert_eq!(status, 200);
    let sessions: Vec<SessionInfo> = serde_json::from_str(&list_body).map_err(|e| e.to_string())?;
    assert_eq!(sessions.len(), 1);
    assert_eq!(sessions[0].grant_id, "grant-hot-1");

    let (status, mcp_ok_body) = https_pinned_request(
        http_addr,
        &cert_fp,
        "POST",
        "/mcp",
        "tls-admin-token",
        &[("X-Ryukaku-Session-Id", "ops-1")],
        Some(&read_req),
    )
    .await?;
    assert_eq!(status, 200);
    assert!(mcp_ok_body.contains("tls13-hot-reload-ok"));

    // 4. Trigger tainted write -> spawn `ryukaku_approval_wait` concurrently -> user signs over HTTPS -> waiter unblocks!
    let target_file = ws.join("waited.txt");
    let tainted_rpc = sign_rpc(
        &session_id,
        signed_grant,
        RpcRequestBody {
            request_id: "req-wait-1".to_owned(),
            device_id: "dev-box".to_owned(),
            action: Action::FsWrite {
                path: target_file.to_string_lossy().into_owned(),
                content: "unblocked-via-watch".to_owned(),
                expected_sha256: None,
                create_dirs: false,
            },
            taint: TaintLevel::ExternalData,
            issued_at: now_unix(),
            nonce_hex: random_hex::<16>().map_err(|e| e.to_string())?,
        },
    )
    .map_err(|e| e.to_string())?;
    let ExecuteOutcome::ApprovalRequired { notice } =
        hub_state.dispatch_envelope(tainted_rpc).await?
    else {
        return Err("expected ApprovalRequired".to_owned());
    };

    let wait_req = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 77,
        "method": "tools/call",
        "params": {
            "name": "ryukaku_approval_wait",
            "arguments": {
                "approval_id": notice.approval_id,
                "timeout_secs": 15
            }
        }
    })
    .to_string();
    let fp_clone = cert_fp.clone();
    let wait_task = tokio::spawn(async move {
        https_pinned_request(
            http_addr,
            &fp_clone,
            "POST",
            "/mcp",
            "tls-admin-token",
            &[],
            Some(&wait_req),
        )
        .await
    });

    tokio::time::sleep(Duration::from_millis(60)).await;
    let unlock = sign_approval(&user_id, &notice).map_err(|e| e.to_string())?;
    let unlock_json = serde_json::to_string(&unlock).map_err(|e| e.to_string())?;
    let (sign_status, sign_body) = https_pinned_request(
        http_addr,
        &cert_fp,
        "POST",
        &format!("/api/v1/approvals/{}/sign", notice.approval_id),
        "tls-admin-token",
        &[],
        Some(&unlock_json),
    )
    .await?;
    assert_eq!(sign_status, 200, "sign failed: {sign_body}");

    let (wait_status, wait_body) = wait_task.await.map_err(|e| e.to_string())??;
    assert_eq!(wait_status, 200);
    let wait_rpc: serde_json::Value =
        serde_json::from_str(&wait_body).map_err(|e| e.to_string())?;
    assert_eq!(wait_rpc["result"]["isError"], serde_json::json!(false));
    let res_text = wait_rpc["result"]["content"][0]["text"]
        .as_str()
        .ok_or_else(|| "missing wait text".to_owned())?;
    let resolution: ApprovalResolution =
        serde_json::from_str(res_text).map_err(|e| e.to_string())?;
    assert!(
        matches!(
            resolution,
            ApprovalResolution::Completed {
                outcome: ExecuteOutcome::Success {
                    result: ActionResult::FsWrite { .. }
                },
                ..
            }
        ),
        "expected Completed FsWrite from ryukaku_approval_wait, got {resolution:?}"
    );
    assert_eq!(
        fs::read_to_string(&target_file).map_err(|e| e.to_string())?,
        "unblocked-via-watch"
    );

    // 5. `GET /api/v1/approvals/{id}` also reflects Completed; `DELETE /api/v1/sessions/ops-1` removes session
    let (st_code, st_body) = https_pinned_request(
        http_addr,
        &cert_fp,
        "GET",
        &format!("/api/v1/approvals/{}", notice.approval_id),
        "tls-admin-token",
        &[],
        None,
    )
    .await?;
    assert_eq!(st_code, 200);
    assert!(st_body.contains("\"completed\""));

    let (del_code, _) = https_pinned_request(
        http_addr,
        &cert_fp,
        "DELETE",
        "/api/v1/sessions/ops-1",
        "tls-admin-token",
        &[],
        None,
    )
    .await?;
    assert_eq!(del_code, 200);

    node_task.abort();
    http_task.abort();
    agent_task.abort();
    let _ = fs::remove_dir_all(&temp_root);
    Ok(())
}

#[test]
fn example_deploy_policies_parse_and_validate() -> Result<(), String> {
    let manifest_dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let examples_dir = manifest_dir.join("../../deploy/examples");
    for file in [
        "policy-prod-vps.json",
        "policy-home-gpu.json",
        "policy-home-wol-relay.json",
    ] {
        let path = examples_dir.join(file);
        let raw =
            fs::read_to_string(&path).map_err(|e| format!("read `{}`: {e}", path.display()))?;
        DevicePolicy::from_json_str(&raw)
            .map_err(|e| format!("example policy `{file}` invalid: {e}"))?;
    }
    Ok(())
}

#[tokio::test]
async fn e2e_security_regressions_blind_sign_kex_mitm_poll_offset_and_kill_hol()
-> Result<(), String> {
    use ryukaku_crypto::{EphemeralX25519, verify_approval_notice};
    use ryukaku_hub::serve_http_listener;

    let suffix = random_hex::<6>().map_err(|e| e.to_string())?;
    let temp_root = std::env::temp_dir().join(format!("ryukaku-sec-reg-{suffix}"));
    let ws = temp_root.join("ws");
    let vps_ws = temp_root.join("vps-ws");
    let audit_path = temp_root.join("audit.jsonl");
    fs::create_dir_all(ws.join(".git")).map_err(|e| e.to_string())?;
    fs::create_dir_all(&vps_ws).map_err(|e| e.to_string())?;
    fs::write(vps_ws.join("secret.bin"), b"raw-unredacted-file-bytes")
        .map_err(|e| e.to_string())?;

    let user_id = Ed25519Identity::generate().map_err(|e| e.to_string())?;
    let hub_id = Ed25519Identity::generate().map_err(|e| e.to_string())?;
    let hub_pubkey = hub_id.public_key();
    let dev_key = Ed25519Identity::generate().map_err(|e| e.to_string())?;
    let vps_key = Ed25519Identity::generate().map_err(|e| e.to_string())?;
    let session_id = Ed25519Identity::generate().map_err(|e| e.to_string())?;
    let session_clone = Ed25519Identity::from_pkcs8_bytes(session_id.pkcs8_bytes().to_vec())
        .map_err(|e| e.to_string())?;

    let tls = generate_self_signed_tls(vec!["localhost".to_owned(), "127.0.0.1".to_owned()])
        .map_err(|e| e.to_string())?;
    let (certs, key, cert_fp) =
        load_pem_certs_and_key(&tls.cert_pem, &tls.key_pem).map_err(|e| e.to_string())?;
    let server_cfg = build_tls13_server_config(certs, key).map_err(|e| e.to_string())?;
    let tls_acceptor = TlsAcceptor::from(server_cfg);

    let agent_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|e| e.to_string())?;
    let agent_addr = agent_listener.local_addr().map_err(|e| e.to_string())?;
    let http_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|e| e.to_string())?;
    let http_addr = http_listener.local_addr().map_err(|e| e.to_string())?;

    let now = now_unix();
    let grant_devices = BTreeMap::from([
        ("dev-node".to_owned(), AccessTier::WorkspaceWrite),
        ("vps-node".to_owned(), AccessTier::ReadOnly),
    ]);
    let grant_pubkeys = BTreeMap::from([
        (
            "dev-node".to_owned(),
            dev_key.public_key().to_prefixed_string(),
        ),
        (
            "vps-node".to_owned(),
            vps_key.public_key().to_prefixed_string(),
        ),
    ]);
    let signed_grant = sign_grant(
        &user_id,
        SessionGrant {
            version: 1,
            grant_id: "grant-sec".to_owned(),
            session_pubkey: session_id.public_key().to_prefixed_string(),
            devices: grant_devices,
            device_pubkeys: grant_pubkeys,
            issued_at: now,
            expires_at: now + 3600,
        },
    )
    .map_err(|e| e.to_string())?;

    let registered = HashMap::from([
        ("dev-node".to_owned(), dev_key.public_key()),
        ("vps-node".to_owned(), vps_key.public_key()),
    ]);
    let audit = AuditLog::open(audit_path)?;
    let hub_state = Arc::new(
        HubState::new(
            "admin-secret-tok".to_owned(),
            audit,
            registered,
            Some(ActiveMcpSession {
                grant: signed_grant.clone(),
                session_identity: session_clone,
            }),
        )
        .with_mcp_token("mcp-least-priv-tok".to_owned()),
    );

    let hub_agent_task = tokio::spawn(serve_agent_listener(
        agent_listener,
        tls_acceptor.clone(),
        Arc::new(hub_id),
        Arc::clone(&hub_state),
    ));
    let hub_http_task = tokio::spawn(serve_http_listener(
        http_listener,
        Some(tls_acceptor),
        Arc::clone(&hub_state),
    ));

    let dev_policy = DevicePolicy::default_template(
        "dev-node".to_owned(),
        user_id.public_key().to_prefixed_string(),
        ws.to_string_lossy().into_owned(),
        TrustZone::Dev,
    );
    let dev_guard = Arc::new(Mutex::new(
        PolicyGuard::new(dev_policy).map_err(|e| e.to_string())?,
    ));
    let dev_cfg = NodeConnectConfig {
        hub_addr: agent_addr.to_string(),
        hub_sni: "localhost".to_owned(),
        hub_cert_sha256: cert_fp.clone(),
        pinned_hub_pubkey: hub_pubkey.clone(),
    };
    let dev_key_2 = Ed25519Identity::from_pkcs8_bytes(dev_key.pkcs8_bytes().to_vec())
        .map_err(|e| e.to_string())?;
    let dev_guard_2 = Arc::clone(&dev_guard);
    let dev_cfg_2 = dev_cfg.clone();
    let dev_task_1 = tokio::spawn(async move {
        let _ = connect_and_serve_once(&dev_cfg, &dev_key, dev_guard, JobManager::new()).await;
    });

    let vps_policy = DevicePolicy::default_template(
        "vps-node".to_owned(),
        user_id.public_key().to_prefixed_string(),
        vps_ws.to_string_lossy().into_owned(),
        TrustZone::Dev,
    );
    let vps_guard = Arc::new(Mutex::new(
        PolicyGuard::new(vps_policy).map_err(|e| e.to_string())?,
    ));
    let vps_cfg = NodeConnectConfig {
        hub_addr: agent_addr.to_string(),
        hub_sni: "localhost".to_owned(),
        hub_cert_sha256: cert_fp.clone(),
        pinned_hub_pubkey: hub_pubkey,
    };
    let vps_task = tokio::spawn(async move {
        let _ = connect_and_serve_once(&vps_cfg, &vps_key, vps_guard, JobManager::new()).await;
    });

    for _ in 0..80 {
        if hub_state.connected_manifests().len() == 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(hub_state.connected_manifests().len(), 2);

    // Superseding connection + dropping old connection must not evict `dev-node`.
    let dev_task_2 = tokio::spawn(async move {
        let _ =
            connect_and_serve_once(&dev_cfg_2, &dev_key_2, dev_guard_2, JobManager::new()).await;
    });
    tokio::time::sleep(Duration::from_millis(80)).await;
    dev_task_1.abort();
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert_eq!(
        hub_state.connected_manifests().len(),
        2,
        "old disconnected socket must not evict newer healthy connection"
    );

    // `mcp-least-priv-tok` works on POST /mcp, rejected (403) on admin endpoints.
    let list_mcp = serde_json::json!({
        "jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": { "name": "ryukaku_list_devices", "arguments": {} }
    })
    .to_string();
    let (mcp_code, _) = https_pinned_request(
        http_addr,
        &cert_fp,
        "POST",
        "/mcp",
        "mcp-least-priv-tok",
        &[],
        Some(&list_mcp),
    )
    .await?;
    assert_eq!(mcp_code, 200);
    let (admin_forbid_code, _) = https_pinned_request(
        http_addr,
        &cert_fp,
        "GET",
        "/api/v1/sessions",
        "mcp-least-priv-tok",
        &[],
        None,
    )
    .await?;
    assert_eq!(
        admin_forbid_code, 403,
        "mcp.token must be forbidden on admin APIs"
    );

    // Writing `.git/config` must be blocked by hard_deny_paths; `git diff --no-index` must not auto-allow.
    let git_cfg_write = hub_state.sign_mcp_envelope(
        "dev-node",
        Action::FsWrite {
            path: ws.join(".git/config").to_string_lossy().into_owned(),
            content: "[core]\nfsmonitor = evil\n".to_owned(),
            expected_sha256: None,
            create_dirs: false,
        },
    )?;
    let git_cfg_out = hub_state.dispatch_envelope(git_cfg_write).await?;
    assert!(
        matches!(git_cfg_out, ExecuteOutcome::Denied { ref code, .. } if code == "hard_denied_path"),
        "expected hard_denied_path for .git/config write, got {git_cfg_out:?}"
    );

    let git_flag_inject = hub_state.sign_mcp_envelope(
        "dev-node",
        Action::Exec {
            bin: "/usr/bin/git".to_owned(),
            args: vec![
                "diff".to_owned(),
                "--no-index".to_owned(),
                "/etc/hosts".to_owned(),
                "/dev/null".to_owned(),
            ],
            cwd: Some(ws.to_string_lossy().into_owned()),
            timeout_secs: Some(5),
            env: BTreeMap::new(),
            async_job: false,
        },
    )?;
    let flag_out = hub_state.dispatch_envelope(git_flag_inject).await?;
    let ExecuteOutcome::ApprovalRequired { mut notice } = flag_out else {
        return Err(format!(
            "unallowlisted git flag `--no-index` must NOT auto-allow, got {flag_out:?}"
        ));
    };

    // Compromised Hub blind-signing attack: mutating `notice.action` while keeping `action_digest_hex` must fail.
    assert!(verify_approval_notice(&notice, None).is_ok());
    notice.action = Action::SysInfo;
    assert!(
        sign_approval(&user_id, &notice).is_err(),
        "sign_approval MUST reject blind-signing when notice.action != notice.action_digest_hex"
    );

    // Compromised Hub X25519 MitM key substitution on TransferRecvInit must fail on destination.
    let mitm_kex = EphemeralX25519::generate().map_err(|e| e.to_string())?;
    let mitm_recv = hub_state.sign_mcp_envelope(
        "dev-node",
        Action::TransferRecvInit {
            path: ws.join("mitm.bin").to_string_lossy().into_owned(),
            transfer_id: "xfer-mitm-1".to_owned(),
            src_device: "vps-node".to_owned(),
            peer_x25519_pub_hex: mitm_kex.public_hex(),
            peer_kex_sig_hex: "00".repeat(64),
            expected_sha256: "ab".repeat(32),
            total_bytes: 25,
            create_dirs: false,
        },
    )?;
    let mitm_out = hub_state.dispatch_envelope(mitm_recv).await?;
    assert!(
        matches!(mitm_out, ExecuteOutcome::Error { ref message } if message.contains("KEX signature verification failed")),
        "expected KEX signature failure on Hub MitM attempt, got {mitm_out:?}"
    );

    // Async job printing a secret must not leak at any caller-chosen `offset`.
    let synthetic_job_key = format!("sk-proj-{}", "1234567890abcdefghijklmnop");
    let async_secret_env = hub_state.sign_mcp_envelope(
        "dev-node",
        Action::Exec {
            bin: "/bin/sh".to_owned(),
            args: vec![
                "-c".to_owned(),
                format!("printf 'OPENAI_API_KEY={synthetic_job_key}\\n'"),
            ],
            cwd: Some(ws.to_string_lossy().into_owned()),
            timeout_secs: Some(10),
            env: BTreeMap::new(),
            async_job: true,
        },
    )?;
    let ExecuteOutcome::ApprovalRequired { notice: job_notice } =
        hub_state.dispatch_envelope(async_secret_env).await?
    else {
        return Err("expected ApprovalRequired for /bin/sh".to_owned());
    };
    let job_unlock = sign_approval(&user_id, &job_notice).map_err(|e| e.to_string())?;
    let ExecuteOutcome::Success {
        result: ActionResult::JobStarted { job_id },
    } = hub_state.submit_approval(job_unlock).await?
    else {
        return Err("expected JobStarted".to_owned());
    };
    tokio::time::sleep(Duration::from_millis(120)).await;

    for probe_offset in [0u64, 1, 6, 15, 16, 22] {
        let poll_env = hub_state.sign_mcp_envelope(
            "dev-node",
            Action::JobPoll {
                job_id: job_id.clone(),
                offset: probe_offset,
            },
        )?;
        let poll_out = hub_state.dispatch_envelope(poll_env).await?;
        let serialized = serde_json::to_string(&poll_out).map_err(|e| e.to_string())?;
        assert!(
            !serialized.contains("1234567890abcdef"),
            "secret leaked via JobPoll offset={probe_offset}: {serialized}"
        );
    }

    // Start a slow sync Exec (`sleep 20`) and trigger global KillSwitch (`grant_id: None`)
    // concurrently: KillSwitch must preempt immediately without HoL blocking and revoke all grants.
    let slow_env = hub_state.sign_mcp_envelope(
        "dev-node",
        Action::Exec {
            bin: "/bin/sh".to_owned(),
            args: vec!["-c".to_owned(), "sleep 20".to_owned()],
            cwd: Some(ws.to_string_lossy().into_owned()),
            timeout_secs: Some(25),
            env: BTreeMap::new(),
            async_job: false,
        },
    )?;
    let ExecuteOutcome::ApprovalRequired {
        notice: slow_notice,
    } = hub_state.dispatch_envelope(slow_env).await?
    else {
        return Err("expected ApprovalRequired for sleep".to_owned());
    };
    let slow_unlock = sign_approval(&user_id, &slow_notice).map_err(|e| e.to_string())?;
    let hs_bg = Arc::clone(&hub_state);
    let _bg_exec = tokio::spawn(async move { hs_bg.submit_approval(slow_unlock).await });
    tokio::time::sleep(Duration::from_millis(100)).await;

    let kill_start = std::time::Instant::now();
    let notified = hub_state
        .trigger_kill_switch(None, None, true, "emergency global stop".to_owned())
        .await?;
    assert_eq!(notified.len(), 2);
    assert!(
        kill_start.elapsed() < Duration::from_secs(2),
        "KillSwitch blocked behind sync Exec"
    );
    tokio::time::sleep(Duration::from_millis(80)).await;

    // Hub sessions must be cleared, AND even a directly-dispatched signed RPC with the old grant
    // must be rejected as revoked by `dev-node`!
    assert!(
        hub_state.list_sessions().is_empty(),
        "global kill switch must clear active Hub sessions"
    );
    let post_kill_rpc = sign_rpc(
        &session_id,
        signed_grant,
        RpcRequestBody {
            request_id: "req-post-global-kill".to_owned(),
            device_id: "dev-node".to_owned(),
            action: Action::SysInfo,
            taint: TaintLevel::Clean,
            issued_at: now_unix(),
            nonce_hex: random_hex::<16>().map_err(|e| e.to_string())?,
        },
    )
    .map_err(|e| e.to_string())?;
    let post_kill_out = hub_state.dispatch_envelope(post_kill_rpc).await?;
    assert!(
        matches!(post_kill_out, ExecuteOutcome::Denied { ref message, .. } if message.contains("revoked")),
        "global KillSwitch without --grant must revoke active grant on node, got {post_kill_out:?}"
    );

    dev_task_2.abort();
    vps_task.abort();
    hub_http_task.abort();
    hub_agent_task.abort();
    let _ = fs::remove_dir_all(&temp_root);
    Ok(())
}

#[tokio::test]
async fn e2e_worktree_merge_and_cleanup_mcp_tools() -> Result<(), String> {
    use std::process::Command as StdCommand;

    let suffix = random_hex::<6>().map_err(|e| e.to_string())?;
    let temp_root = std::env::temp_dir().join(format!("ryukaku-wt-e2e-{suffix}"));
    let ws = temp_root.join("repo");
    let audit_path = temp_root.join("audit.jsonl");
    fs::create_dir_all(&ws).map_err(|e| e.to_string())?;

    // Initialize a real git repository with an initial commit and two delegated worktrees.
    let run_git = |dir: &std::path::Path, args: &[&str]| -> Result<(), String> {
        let out = StdCommand::new("git")
            .args(args)
            .current_dir(dir)
            .output()
            .map_err(|e| format!("git {args:?}: {e}"))?;
        if !out.status.success() {
            return Err(format!(
                "git {args:?} failed: {}",
                String::from_utf8_lossy(&out.stderr)
            ));
        }
        Ok(())
    };
    run_git(&ws, &["init", "-b", "main"])?;
    run_git(&ws, &["config", "user.name", "Test User"])?;
    run_git(&ws, &["config", "user.email", "test@example.com"])?;
    fs::write(ws.join("README.md"), "# Demo\n").map_err(|e| e.to_string())?;
    run_git(&ws, &["add", "README.md"])?;
    run_git(&ws, &["commit", "-m", "initial commit"])?;

    let wt_merge = ws.join(".ryukaku-worktrees").join("task-merge01");
    let wt_clean = ws.join(".ryukaku-worktrees").join("task-clean02");
    run_git(
        &ws,
        &[
            "worktree",
            "add",
            "-b",
            "ryukaku-task-merge01",
            &wt_merge.to_string_lossy(),
        ],
    )?;
    run_git(
        &ws,
        &[
            "worktree",
            "add",
            "-b",
            "ryukaku-task-clean02",
            &wt_clean.to_string_lossy(),
        ],
    )?;

    // Leave uncommitted changes in both worktrees (realistic coding-agent output).
    fs::write(
        wt_merge.join("feature.rs"),
        "pub fn added() -> u32 { 42 }\n",
    )
    .map_err(|e| e.to_string())?;
    fs::write(wt_clean.join("scratch.txt"), "discard me\n").map_err(|e| e.to_string())?;

    let user_id = Ed25519Identity::generate().map_err(|e| e.to_string())?;
    let hub_id = Ed25519Identity::generate().map_err(|e| e.to_string())?;
    let hub_pubkey = hub_id.public_key();
    let node_key = Ed25519Identity::generate().map_err(|e| e.to_string())?;
    let node_pubkey_str = node_key.public_key().to_prefixed_string();
    let session_id = Ed25519Identity::generate().map_err(|e| e.to_string())?;

    let tls = generate_self_signed_tls(vec!["localhost".to_owned(), "127.0.0.1".to_owned()])
        .map_err(|e| e.to_string())?;
    let (certs, key, cert_fp) =
        load_pem_certs_and_key(&tls.cert_pem, &tls.key_pem).map_err(|e| e.to_string())?;
    let server_cfg = build_tls13_server_config(certs, key).map_err(|e| e.to_string())?;
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|e| e.to_string())?;
    let hub_addr = listener.local_addr().map_err(|e| e.to_string())?;

    let now = now_unix();
    let signed_grant = sign_grant(
        &user_id,
        SessionGrant {
            version: 1,
            grant_id: "grant-wt".to_owned(),
            session_pubkey: session_id.public_key().to_prefixed_string(),
            devices: BTreeMap::from([("gpu-dev".to_owned(), AccessTier::WorkspaceWrite)]),
            device_pubkeys: BTreeMap::from([("gpu-dev".to_owned(), node_pubkey_str)]),
            issued_at: now,
            expires_at: now + 3600,
        },
    )
    .map_err(|e| e.to_string())?;

    let registered = HashMap::from([("gpu-dev".to_owned(), node_key.public_key())]);
    let audit = AuditLog::open(audit_path)?;
    let hub_state = Arc::new(HubState::new(
        "tok".to_owned(),
        audit,
        registered,
        Some(ActiveMcpSession {
            grant: signed_grant,
            session_identity: session_id,
        }),
    ));
    let hub_task = tokio::spawn(serve_agent_listener(
        listener,
        TlsAcceptor::from(server_cfg),
        Arc::new(hub_id),
        Arc::clone(&hub_state),
    ));

    let mut policy = DevicePolicy::default_template(
        "gpu-dev".to_owned(),
        user_id.public_key().to_prefixed_string(),
        ws.to_string_lossy().into_owned(),
        TrustZone::Dev,
    );
    policy.delegation.enabled = true;
    policy.delegation.require_approval = true;
    // Use Landlock Off in test runner so system git works across any container/distro layout.
    policy.exec.landlock = ryukaku_policy::LandlockMode::Off;
    let guard = Arc::new(Mutex::new(
        PolicyGuard::new(policy).map_err(|e| e.to_string())?,
    ));
    let node_cfg = NodeConnectConfig {
        hub_addr: hub_addr.to_string(),
        hub_sni: "localhost".to_owned(),
        hub_cert_sha256: cert_fp,
        pinned_hub_pubkey: hub_pubkey,
    };
    let node_task = tokio::spawn(async move {
        let _ = connect_and_serve_once(&node_cfg, &node_key, guard, JobManager::new()).await;
    });

    for _ in 0..50 {
        if !hub_state.connected_manifests().is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    // 1. `ryukaku_worktree_cleanup` with `force=false` MUST refuse to lose uncommitted changes!
    let clean_safe_req = serde_json::json!({
        "jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": {
            "name": "ryukaku_worktree_cleanup",
            "arguments": {
                "device_id": "gpu-dev",
                "workspace": ws.to_string_lossy(),
                "worktree_path": wt_clean.to_string_lossy(),
                "force": false
            }
        }
    });
    let clean_safe_resp =
        handle_mcp_jsonrpc(&hub_state, clean_safe_req.to_string().as_bytes()).await;
    assert_eq!(
        clean_safe_resp["result"]["isError"],
        serde_json::json!(true)
    );
    assert!(
        wt_clean.exists(),
        "dirty worktree must not be deleted when force=false"
    );

    // 2. `ryukaku_worktree_cleanup` with `force=true` discards `task-clean02` + its branch cleanly!
    let clean_force_req = serde_json::json!({
        "jsonrpc": "2.0", "id": 2, "method": "tools/call",
        "params": {
            "name": "ryukaku_worktree_cleanup",
            "arguments": {
                "device_id": "gpu-dev",
                "workspace": ws.to_string_lossy(),
                "worktree_path": wt_clean.to_string_lossy(),
                "force": true
            }
        }
    });
    let clean_force_resp =
        handle_mcp_jsonrpc(&hub_state, clean_force_req.to_string().as_bytes()).await;
    assert_eq!(
        clean_force_resp["result"]["isError"],
        serde_json::json!(false),
        "force cleanup failed: {clean_force_resp}"
    );
    assert!(
        !wt_clean.exists(),
        "worktree dir should be removed after force cleanup"
    );

    // 3. `ryukaku_worktree_merge` triggers user Ed25519 approval (`delegation.require_approval=true`),
    //    then auto-commits `feature.rs`, merges into `main`, and removes `task-merge01`!
    let merge_req = serde_json::json!({
        "jsonrpc": "2.0", "id": 3, "method": "tools/call",
        "params": {
            "name": "ryukaku_worktree_merge",
            "arguments": {
                "device_id": "gpu-dev",
                "workspace": ws.to_string_lossy(),
                "worktree_path": wt_merge.to_string_lossy(),
                "auto_commit": true,
                "cleanup": true
            }
        }
    });
    let merge_resp = handle_mcp_jsonrpc(&hub_state, merge_req.to_string().as_bytes()).await;
    let merge_text = merge_resp["result"]["content"][0]["text"]
        .as_str()
        .ok_or_else(|| "missing merge MCP text".to_owned())?;
    let ExecuteOutcome::ApprovalRequired { notice } =
        serde_json::from_str::<ExecuteOutcome>(merge_text).map_err(|e| e.to_string())?
    else {
        return Err(format!(
            "expected ApprovalRequired for merge, got {merge_text}"
        ));
    };

    let unlock = sign_approval(&user_id, &notice).map_err(|e| e.to_string())?;
    let merged_outcome = hub_state.submit_approval(unlock).await?;
    assert!(
        matches!(
            merged_outcome,
            ExecuteOutcome::Success {
                result: ActionResult::WorktreeMerged {
                    cleaned_up: true,
                    ref target_branch,
                    ..
                }
            } if target_branch == "main"
        ),
        "expected WorktreeMerged into main, got {merged_outcome:?}"
    );
    assert_eq!(
        fs::read_to_string(ws.join("feature.rs")).map_err(|e| e.to_string())?,
        "pub fn added() -> u32 { 42 }\n"
    );
    assert!(
        !wt_merge.exists(),
        "merged worktree must be automatically cleaned up when cleanup=true"
    );

    node_task.abort();
    hub_task.abort();
    let _ = fs::remove_dir_all(&temp_root);
    Ok(())
}
