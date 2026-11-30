//! `ryukaku-cli` — user root-trust key generator, SessionGrant signer/hot-pusher, and end-to-end
//! Ed25519 approval signer (holds `SK_user` locally; pinned TLS 1.3 HTTP/1.1 client with zero
//! external HTTP client crates).

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rustls_pki_types::ServerName;
use ryukaku_crypto::{
    Ed25519Identity, Ed25519PublicKey, random_hex, sign_approval, sign_grant,
    verify_approval_notice,
};
use ryukaku_proto::{
    AccessTier, ApprovalResolution, PendingApprovalNotice, SessionGrant, SessionInfo,
    SignedSessionGrant, b64url_encode,
};
use ryukaku_transport::build_pinned_client_config;

fn main() -> ExitCode {
    match real_main() {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("error: {msg}");
            ExitCode::FAILURE
        }
    }
}

fn real_main() -> Result<(), String> {
    let mut args = std::env::args().skip(1);
    let Some(cmd) = args.next() else {
        print_usage();
        return Err("missing subcommand".to_owned());
    };
    let rest: Vec<String> = args.collect();

    match cmd.as_str() {
        "keygen" => cmd_keygen(&rest),
        "grant" => cmd_grant(&rest),
        "push-grant" => cmd_push_grant(&rest),
        "sessions" => cmd_sessions(&rest),
        "approvals" => cmd_approvals(&rest),
        "approval-status" => cmd_approval_status(&rest),
        "approve" => cmd_approve(&rest),
        "reject" => cmd_reject(&rest),
        "kill" => cmd_kill(&rest),
        "-h" | "--help" | "help" => {
            print_usage();
            Ok(())
        }
        other => {
            print_usage();
            Err(format!("unknown subcommand `{other}`"))
        }
    }
}

fn print_usage() {
    eprintln!(
        "ryukaku-cli — user root-trust key, SessionGrant & approval signer\n\n\
         USAGE:\n  \
           ryukaku-cli keygen          --out <user.key>\n  \
           ryukaku-cli grant           --user-key <user.key> --session-key-out <session.key> --out <grant.json> [--ttl-secs 7200] --device <id>=<tier>[@ed25519:...] [--device-pubkey <id>=<ed25519:...>] [--devices-file <devices.json>] [--push --hub <host:port> --token <tok> [--session-id default] [--no-default] [--hub-cert-sha256 <hex>]]\n  \
           ryukaku-cli push-grant      --grant <grant.json> --session-key <session.key> --hub <host:port> --token <tok> [--session-id default] [--no-default] [--hub-cert-sha256 <hex>]\n  \
           ryukaku-cli sessions        --hub <host:port> --token <tok> [--delete <session-id>] [--hub-cert-sha256 <hex>]\n  \
           ryukaku-cli approvals       --hub <host:port> --token <tok> [--hub-cert-sha256 <hex>]\n  \
           ryukaku-cli approval-status --hub <host:port> --token <tok> --id <approval-id> [--hub-cert-sha256 <hex>]\n  \
           ryukaku-cli approve         --user-key <user.key> --hub <host:port> --token <tok> --id <approval-id> [--device-pubkey <ed25519:...>] [--yes] [--hub-cert-sha256 <hex>]\n  \
           ryukaku-cli reject          --hub <host:port> --token <tok> --id <approval-id> [--hub-cert-sha256 <hex>]\n  \
           ryukaku-cli kill            --hub <host:port> --token <tok> [--device <id>] [--grant <grant-id>] [--hub-cert-sha256 <hex>]\n\n\
         TLS FLAGS (all hub commands):\n  \
           --hub-cert-sha256 <64-hex>  Enable strict pinned TLS 1.3 (required for https:// or remote hubs)\n  \
           --hub-sni <hostname>        TLS SNI hostname (default: localhost)\n  \
           --allow-insecure-http       Allow plaintext HTTP to non-loopback addresses (only over WireGuard/Tailscale)"
    );
}

fn has_flag(args: &[String], name: &str) -> bool {
    args.iter().any(|a| a == name)
}

fn flag_val(args: &[String], name: &str) -> Option<String> {
    args.windows(2).find(|w| w[0] == name).map(|w| w[1].clone())
}

fn flag_vals(args: &[String], name: &str) -> Vec<String> {
    args.windows(2)
        .filter(|w| w[0] == name)
        .map(|w| w[1].clone())
        .collect()
}

fn req_flag(args: &[String], name: &str) -> Result<String, String> {
    flag_val(args, name).ok_or_else(|| format!("missing required flag `{name}`"))
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn write_secret(path: &PathBuf, bytes: &[u8]) -> Result<(), String> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    let mut opts = fs::OpenOptions::new();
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

fn load_user_key(path: &PathBuf) -> Result<Ed25519Identity, String> {
    let raw = fs::read(path).map_err(|e| format!("read `{}`: {e}", path.display()))?;
    Ed25519Identity::from_pkcs8_bytes(raw).map_err(|e| e.to_string())
}

struct HubClientConfig {
    hub: String,
    token: String,
    cert_sha256: Option<String>,
    sni: String,
    allow_insecure_http: bool,
}

fn parse_hub_config(args: &[String]) -> Result<HubClientConfig, String> {
    Ok(HubClientConfig {
        hub: req_flag(args, "--hub")?,
        token: req_flag(args, "--token")?,
        cert_sha256: flag_val(args, "--hub-cert-sha256"),
        sni: flag_val(args, "--hub-sni").unwrap_or_else(|| "localhost".to_owned()),
        allow_insecure_http: has_flag(args, "--allow-insecure-http"),
    })
}

fn cmd_keygen(args: &[String]) -> Result<(), String> {
    let out = PathBuf::from(req_flag(args, "--out")?);
    let id = Ed25519Identity::generate().map_err(|e| e.to_string())?;
    write_secret(&out, id.pkcs8_bytes())?;
    let pk = id.public_key();
    println!("Generated user root key: {}", out.display());
    println!("  user_pubkey : {}", pk.to_prefixed_string());
    println!("  fingerprint : {}", pk.fingerprint());
    println!("\nPin this public key in each device's policy.json (`pinned_user_pubkeys`).");
    Ok(())
}

fn cmd_grant(args: &[String]) -> Result<(), String> {
    let user_key_path = PathBuf::from(req_flag(args, "--user-key")?);
    let session_key_out = PathBuf::from(req_flag(args, "--session-key-out")?);
    let grant_out = PathBuf::from(req_flag(args, "--out")?);
    let ttl_secs: u64 = flag_val(args, "--ttl-secs")
        .unwrap_or_else(|| "7200".to_owned())
        .parse()
        .map_err(|_| "invalid --ttl-secs".to_owned())?;

    let device_specs = flag_vals(args, "--device");
    if device_specs.is_empty() {
        return Err(
            "provide at least one `--device <id>=<read_only|workspace_write|privileged>`"
                .to_owned(),
        );
    }
    let mut devices = BTreeMap::new();
    let mut device_pubkeys = BTreeMap::new();

    if let Some(dev_file) = flag_val(args, "--devices-file") {
        let raw = fs::read_to_string(&dev_file)
            .map_err(|e| format!("read --devices-file `{dev_file}`: {e}"))?;
        let parsed: BTreeMap<String, String> =
            serde_json::from_str(&raw).map_err(|e| format!("parse `{dev_file}`: {e}"))?;
        for (id, pk_str) in parsed {
            let pk = Ed25519PublicKey::from_prefixed_string(&pk_str)
                .map_err(|e| format!("invalid pubkey for `{id}` in `{dev_file}`: {e}"))?;
            device_pubkeys.insert(id, pk.to_prefixed_string());
        }
    }

    for spec in device_specs {
        let Some((id, rhs)) = spec.split_once('=') else {
            return Err(format!(
                "invalid --device `{spec}`, expected `<id>=<tier>[@ed25519:...]`"
            ));
        };
        let (tier_str, maybe_pk) = match rhs.split_once('@') {
            Some((t, pk)) => (t, Some(pk)),
            None => (rhs, None),
        };
        let tier = AccessTier::parse(tier_str)
            .ok_or_else(|| format!("unknown tier `{tier_str}` in `--device {spec}`"))?;
        devices.insert(id.to_owned(), tier);
        if let Some(pk_str) = maybe_pk {
            let pk = Ed25519PublicKey::from_prefixed_string(pk_str)
                .map_err(|e| format!("invalid device pubkey in `--device {spec}`: {e}"))?;
            device_pubkeys.insert(id.to_owned(), pk.to_prefixed_string());
        }
    }

    for pk_spec in flag_vals(args, "--device-pubkey") {
        let Some((id, pk_str)) = pk_spec.split_once('=') else {
            return Err(format!(
                "invalid --device-pubkey `{pk_spec}`, expected `<id>=<ed25519:...>`"
            ));
        };
        let pk = Ed25519PublicKey::from_prefixed_string(pk_str)
            .map_err(|e| format!("invalid pubkey in `--device-pubkey {pk_spec}`: {e}"))?;
        device_pubkeys.insert(id.to_owned(), pk.to_prefixed_string());
    }

    let user_id = load_user_key(&user_key_path)?;
    let session_id = Ed25519Identity::generate().map_err(|e| e.to_string())?;
    write_secret(&session_key_out, session_id.pkcs8_bytes())?;

    let now = now_unix();
    let grant = SessionGrant {
        version: 1,
        grant_id: format!("grant-{}", random_hex::<8>().map_err(|e| e.to_string())?),
        session_pubkey: session_id.public_key().to_prefixed_string(),
        devices,
        device_pubkeys,
        issued_at: now,
        expires_at: now.saturating_add(ttl_secs),
    };
    let signed = sign_grant(&user_id, grant).map_err(|e| e.to_string())?;
    let json = serde_json::to_string_pretty(&signed).map_err(|e| e.to_string())?;
    fs::write(&grant_out, json).map_err(|e| format!("write `{}`: {e}", grant_out.display()))?;

    println!("Issued signed SessionGrant: {}", grant_out.display());
    println!("  grant_id    : {}", signed.grant.grant_id);
    println!("  expires_at  : {}", signed.grant.expires_at);
    println!("  session_key : {}", session_key_out.display());

    if has_flag(args, "--push") {
        let cfg = parse_hub_config(args)?;
        let sid = flag_val(args, "--session-id").unwrap_or_else(|| "default".to_owned());
        let set_default = !has_flag(args, "--no-default");
        let info = push_session_to_hub(&cfg, &sid, set_default, &signed, session_id.pkcs8_bytes())?;
        println!(
            "Hot-loaded session `{}` onto Hub (grant_id={}, default={}).",
            info.session_id, info.grant_id, info.is_default
        );
    }
    Ok(())
}

fn cmd_push_grant(args: &[String]) -> Result<(), String> {
    let grant_path = PathBuf::from(req_flag(args, "--grant")?);
    let session_key_path = PathBuf::from(req_flag(args, "--session-key")?);
    let sid = flag_val(args, "--session-id").unwrap_or_else(|| "default".to_owned());
    let set_default = !has_flag(args, "--no-default");
    let cfg = parse_hub_config(args)?;

    let raw_grant = fs::read_to_string(&grant_path)
        .map_err(|e| format!("read grant `{}`: {e}", grant_path.display()))?;
    let signed: SignedSessionGrant =
        serde_json::from_str(&raw_grant).map_err(|e| format!("parse grant: {e}"))?;
    let key_bytes = fs::read(&session_key_path)
        .map_err(|e| format!("read session key `{}`: {e}", session_key_path.display()))?;
    let info = push_session_to_hub(&cfg, &sid, set_default, &signed, &key_bytes)?;
    println!(
        "Hot-loaded session `{}` onto Hub (grant_id={}, default={}, expires_at={}).",
        info.session_id, info.grant_id, info.is_default, info.expires_at
    );
    Ok(())
}

fn push_session_to_hub(
    cfg: &HubClientConfig,
    session_id: &str,
    set_default: bool,
    grant: &SignedSessionGrant,
    session_key_pkcs8: &[u8],
) -> Result<SessionInfo, String> {
    let payload = serde_json::json!({
        "session_id": session_id,
        "set_default": set_default,
        "grant": grant,
        "session_key_b64": b64url_encode(session_key_pkcs8),
    })
    .to_string();
    let resp = http_request(cfg, "POST", "/api/v1/sessions", Some(&payload))?;
    serde_json::from_str(&resp).map_err(|e| format!("parse session info: {e}"))
}

fn cmd_sessions(args: &[String]) -> Result<(), String> {
    let cfg = parse_hub_config(args)?;
    if let Some(del_id) = flag_val(args, "--delete") {
        let resp = http_request(&cfg, "DELETE", &format!("/api/v1/sessions/{del_id}"), None)?;
        println!("Removed session `{del_id}`: {resp}");
        return Ok(());
    }

    let body = http_request(&cfg, "GET", "/api/v1/sessions", None)?;
    let sessions: Vec<SessionInfo> =
        serde_json::from_str(&body).map_err(|e| format!("parse sessions: {e}"))?;
    if sessions.is_empty() {
        println!("No active sessions loaded on Hub.");
        return Ok(());
    }
    for s in sessions {
        println!(
            "Session : {}{}",
            s.session_id,
            if s.is_default { " (default)" } else { "" }
        );
        println!("Grant   : {}", s.grant_id);
        println!("Taint   : {:?}", s.taint);
        println!("Expires : {}", s.expires_at);
        println!("Devices : {:?}", s.devices);
        println!("---");
    }
    Ok(())
}

fn cmd_approvals(args: &[String]) -> Result<(), String> {
    let cfg = parse_hub_config(args)?;
    let body = http_request(&cfg, "GET", "/api/v1/approvals", None)?;
    let notices: Vec<PendingApprovalNotice> =
        serde_json::from_str(&body).map_err(|e| format!("parse approvals: {e}"))?;
    if notices.is_empty() {
        println!("No pending approvals.");
        return Ok(());
    }
    for n in notices {
        let integrity = match verify_approval_notice(&n, None) {
            Ok(()) if !n.device_sig_hex.is_empty() => "VERIFIED (digest + device Ed25519 sig)",
            Ok(()) => "DIGEST_OK (unsigned notice)",
            Err(_) => "TAMPERED / DIGEST MISMATCH — DO NOT APPROVE!",
        };
        println!("ID        : {}", n.approval_id);
        println!("Device    : {}", n.device_id);
        if !n.device_pubkey.is_empty() {
            println!("DeviceKey : {}", n.device_pubkey);
        }
        println!("Integrity : {integrity}");
        println!("Taint     : {:?}", n.taint);
        println!("Action    : {}", n.action.human_summary());
        println!("Reason    : {}", n.reason);
        println!("Digest    : {}", n.action_digest_hex);
        println!("Expires   : {}", n.expires_at);
        println!("---");
    }
    Ok(())
}

fn cmd_approval_status(args: &[String]) -> Result<(), String> {
    let cfg = parse_hub_config(args)?;
    let id = req_flag(args, "--id")?;
    let body = http_request(&cfg, "GET", &format!("/api/v1/approvals/{id}"), None)?;
    let status: ApprovalResolution =
        serde_json::from_str(&body).map_err(|e| format!("parse approval status: {e}"))?;
    let pretty = serde_json::to_string_pretty(&status).map_err(|e| e.to_string())?;
    println!("{pretty}");
    Ok(())
}

fn cmd_approve(args: &[String]) -> Result<(), String> {
    let user_key_path = PathBuf::from(req_flag(args, "--user-key")?);
    let cfg = parse_hub_config(args)?;
    let id = req_flag(args, "--id")?;
    let auto_yes = has_flag(args, "--yes") || has_flag(args, "-y");
    let pinned_dev_pk = match flag_val(args, "--device-pubkey") {
        Some(s) => Some(
            Ed25519PublicKey::from_prefixed_string(&s)
                .map_err(|e| format!("invalid --device-pubkey: {e}"))?,
        ),
        None => None,
    };

    let list_body = http_request(&cfg, "GET", "/api/v1/approvals", None)?;
    let notices: Vec<PendingApprovalNotice> =
        serde_json::from_str(&list_body).map_err(|e| format!("parse approvals: {e}"))?;
    let notice = notices
        .into_iter()
        .find(|n| n.approval_id == id)
        .ok_or_else(|| format!("pending approval `{id}` not found on hub"))?;

    // Cryptographically recompute action_digest from `notice.action` and verify device Ed25519 sig
    // BEFORE displaying or signing anything (eliminates untrusted-Hub blind-signing).
    verify_approval_notice(&notice, pinned_dev_pk.as_ref()).map_err(|e| {
        format!(
            "SECURITY ALERT: approval notice `{id}` failed end-to-end verification ({e}); refusing to sign!"
        )
    })?;

    let action_json = serde_json::to_string_pretty(&notice.action).map_err(|e| e.to_string())?;
    eprintln!("=== Verified Pending Approval ===");
    eprintln!("  Approval ID : {}", notice.approval_id);
    eprintln!("  Device ID   : {}", notice.device_id);
    if let Ok(dev_pk) = Ed25519PublicKey::from_prefixed_string(&notice.device_pubkey) {
        eprintln!(
            "  Device Key  : {} (SAS={})",
            notice.device_pubkey,
            dev_pk.fingerprint()
        );
    }
    eprintln!("  Taint Level : {:?}", notice.taint);
    eprintln!("  Reason      : {}", notice.reason);
    eprintln!("  Summary     : {}", notice.action.human_summary());
    eprintln!("  Digest      : {}", notice.action_digest_hex);
    eprintln!("  Action JSON :\n{action_json}");

    if !auto_yes {
        eprint!("\nSign this exact action with your root Ed25519 key? [y/N]: ");
        let _ = io::stderr().flush();
        let mut answer = String::new();
        io::stdin()
            .read_line(&mut answer)
            .map_err(|e| format!("read confirmation failed: {e}"))?;
        let trimmed = answer.trim();
        if !trimmed.eq_ignore_ascii_case("y") && !trimmed.eq_ignore_ascii_case("yes") {
            return Err("approval aborted by user".to_owned());
        }
    }

    let user_id = load_user_key(&user_key_path)?;
    let unlock = sign_approval(&user_id, &notice).map_err(|e| e.to_string())?;
    let payload = serde_json::to_string(&unlock).map_err(|e| e.to_string())?;
    let resp = http_request(
        &cfg,
        "POST",
        &format!("/api/v1/approvals/{id}/sign"),
        Some(&payload),
    )?;
    println!(
        "Signed & submitted approval `{id}` for device `{}`.",
        notice.device_id
    );
    println!("Response: {resp}");
    Ok(())
}

fn cmd_reject(args: &[String]) -> Result<(), String> {
    let cfg = parse_hub_config(args)?;
    let id = req_flag(args, "--id")?;
    let resp = http_request(
        &cfg,
        "POST",
        &format!("/api/v1/approvals/{id}/reject"),
        Some("{}"),
    )?;
    println!("Rejected approval `{id}`: {resp}");
    Ok(())
}

fn cmd_kill(args: &[String]) -> Result<(), String> {
    let cfg = parse_hub_config(args)?;
    let device_id = flag_val(args, "--device");
    let grant_id = flag_val(args, "--grant");
    let payload = serde_json::json!({
        "device_id": device_id,
        "grant_id": grant_id,
        "kill_all_jobs": true,
        "reason": "manual kill switch via ryukaku-cli"
    })
    .to_string();
    let resp = http_request(&cfg, "POST", "/api/v1/kill", Some(&payload))?;
    println!("Kill switch executed: {resp}");
    Ok(())
}

fn is_loopback_addr(host_port: &str) -> bool {
    if let Ok(sock) = host_port.parse::<SocketAddr>() {
        return sock.ip().is_loopback();
    }
    host_port.starts_with("localhost:")
}

/// Minimal zero-dependency HTTP/1.1 client supporting strict pinned TLS 1.3 (`rustls::StreamOwned`)
/// or loopback-only plaintext HTTP.
fn http_request(
    cfg: &HubClientConfig,
    method: &str,
    path: &str,
    body: Option<&str>,
) -> Result<String, String> {
    let explicit_https = cfg.hub.starts_with("https://");
    let addr = cfg
        .hub
        .strip_prefix("https://")
        .or_else(|| cfg.hub.strip_prefix("http://"))
        .unwrap_or(&cfg.hub);

    if explicit_https && cfg.cert_sha256.is_none() {
        return Err(
            "https:// requires `--hub-cert-sha256 <64-hex>` to pin the Hub TLS certificate"
                .to_owned(),
        );
    }

    let use_tls = explicit_https || cfg.cert_sha256.is_some();
    if !use_tls && !cfg.allow_insecure_http && !is_loopback_addr(addr) {
        return Err(format!(
            "refusing plaintext HTTP to non-loopback Hub `{addr}`. \
             Pass `--hub-cert-sha256 <hex>` for pinned TLS 1.3 (recommended) \
             or `--allow-insecure-http` (only over WireGuard/Tailscale)."
        ));
    }

    let tcp = TcpStream::connect(addr).map_err(|e| format!("connect `{addr}` failed: {e}"))?;
    let _ = tcp.set_read_timeout(Some(Duration::from_secs(30)));
    let _ = tcp.set_write_timeout(Some(Duration::from_secs(10)));

    if let Some(fp) = cfg.cert_sha256.as_deref() {
        let tls_cfg = build_pinned_client_config(fp).map_err(|e| e.to_string())?;
        let server_name = ServerName::try_from(cfg.sni.clone())
            .map_err(|_| format!("invalid --hub-sni `{}`", cfg.sni))?;
        let conn = rustls::ClientConnection::new(tls_cfg, server_name)
            .map_err(|e| format!("TLS 1.3 client init failed: {e}"))?;
        let mut tls_stream = rustls::StreamOwned::new(conn, tcp);
        exchange_http(&mut tls_stream, addr, method, path, &cfg.token, body)
    } else {
        let mut plain = tcp;
        exchange_http(&mut plain, addr, method, path, &cfg.token, body)
    }
}

fn exchange_http<S: Read + Write>(
    stream: &mut S,
    host_header: &str,
    method: &str,
    path: &str,
    bearer: &str,
    body: Option<&str>,
) -> Result<String, String> {
    let body_bytes = body.unwrap_or("").as_bytes();
    let req = format!(
        "{method} {path} HTTP/1.1\r\n\
         Host: {host_header}\r\n\
         Authorization: Bearer {bearer}\r\n\
         Content-Type: application/json\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\r\n",
        body_bytes.len()
    );
    stream
        .write_all(req.as_bytes())
        .and_then(|()| stream.write_all(body_bytes))
        .and_then(|()| stream.flush())
        .map_err(|e| format!("write HTTP request failed: {e}"))?;

    let mut raw = Vec::new();
    let mut buf = [0u8; 4096];
    let max_resp: usize = 2 * 1024 * 1024;
    loop {
        match stream.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                let remaining = max_resp.saturating_sub(raw.len());
                if remaining == 0 {
                    break;
                }
                raw.extend_from_slice(&buf[..n.min(remaining)]);
            }
            // Some TLS peers drop TCP after writing response without close_notify.
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof && !raw.is_empty() => break,
            Err(e) => return Err(format!("read HTTP response failed: {e}")),
        }
    }

    let text = String::from_utf8_lossy(&raw).into_owned();
    let Some((head, resp_body)) = text.split_once("\r\n\r\n") else {
        return Err("malformed HTTP response".to_owned());
    };
    let status_line = head.lines().next().unwrap_or("");
    let status_code: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    if !(200..300).contains(&status_code) {
        return Err(format!("HTTP {status_code}: {resp_body}"));
    }
    Ok(resp_body.to_owned())
}
