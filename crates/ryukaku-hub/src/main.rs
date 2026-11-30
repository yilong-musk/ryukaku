#![forbid(unsafe_code)]

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

use ryukaku_crypto::{Ed25519Identity, Ed25519PublicKey, random_hex};
use ryukaku_hub::{
    ActiveMcpSession, AuditLog, HubState, serve_agent_listener, serve_http_listener,
};
use ryukaku_proto::SignedSessionGrant;
use ryukaku_transport::{
    build_tls13_server_config, generate_self_signed_tls, load_pem_certs_and_key,
};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

#[tokio::main]
async fn main() -> ExitCode {
    match real_main().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("error: {msg}");
            ExitCode::FAILURE
        }
    }
}

async fn real_main() -> Result<(), String> {
    let mut args = std::env::args().skip(1);
    let Some(cmd) = args.next() else {
        print_usage();
        return Err("missing subcommand".to_owned());
    };
    let rest: Vec<String> = args.collect();

    match cmd.as_str() {
        "init" => cmd_init(&rest),
        "register-device" => cmd_register_device(&rest),
        "verify-audit" => cmd_verify_audit(&rest),
        "serve" => cmd_serve(&rest).await,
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
        "ryukaku-hub — zero-trust routing hub & MCP server\n\n\
         USAGE:\n  \
           ryukaku-hub init            --dir <dir> [--san localhost,127.0.0.1]\n  \
           ryukaku-hub register-device --dir <dir> --device-id <id> --pubkey <ed25519:...>\n  \
           ryukaku-hub verify-audit    --audit <audit.jsonl>\n  \
           ryukaku-hub serve           --dir <dir> [--agent-listen 0.0.0.0:9443] [--http-listen 127.0.0.1:8080] [--http-tls] [--allow-insecure-http] [--session-grant <grant.json> --session-key <session.key>]"
    );
}

fn has_flag(args: &[String], name: &str) -> bool {
    args.iter().any(|a| a == name)
}

fn is_loopback_listen(addr: &str) -> bool {
    if let Ok(sock) = addr.parse::<std::net::SocketAddr>() {
        return sock.ip().is_loopback();
    }
    addr.starts_with("localhost:")
}

fn flag_val(args: &[String], name: &str) -> Option<String> {
    args.windows(2).find(|w| w[0] == name).map(|w| w[1].clone())
}

fn req_flag(args: &[String], name: &str) -> Result<String, String> {
    flag_val(args, name).ok_or_else(|| format!("missing required flag `{name}`"))
}

fn write_secret(path: &Path, bytes: &[u8]) -> Result<(), String> {
    use std::io::Write;
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    if fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_symlink()) {
        return Err(format!(
            "refusing to write secret through symlink `{}`",
            path.display()
        ));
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

fn cmd_init(args: &[String]) -> Result<(), String> {
    let dir = PathBuf::from(req_flag(args, "--dir")?);
    let san_raw = flag_val(args, "--san").unwrap_or_else(|| "localhost,127.0.0.1".to_owned());
    let sans: Vec<String> = san_raw
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect();

    fs::create_dir_all(&dir).map_err(|e| format!("mkdir `{}`: {e}", dir.display()))?;
    let hub_id = Ed25519Identity::generate().map_err(|e| e.to_string())?;
    let tls = generate_self_signed_tls(sans).map_err(|e| e.to_string())?;
    let admin_token = random_hex::<32>().map_err(|e| e.to_string())?;
    let mcp_token = random_hex::<32>().map_err(|e| e.to_string())?;

    write_secret(&dir.join("hub.key"), hub_id.pkcs8_bytes())?;
    fs::write(dir.join("tls-cert.pem"), &tls.cert_pem).map_err(|e| e.to_string())?;
    write_secret(&dir.join("tls-key.pem"), tls.key_pem.as_bytes())?;
    write_secret(&dir.join("admin.token"), admin_token.as_bytes())?;
    write_secret(&dir.join("mcp.token"), mcp_token.as_bytes())?;
    let devices_path = dir.join("devices.json");
    if !devices_path.exists() {
        fs::write(&devices_path, "{}\n").map_err(|e| e.to_string())?;
    }

    let pk = hub_id.public_key();
    println!("Initialized ryukaku-hub in {}", dir.display());
    println!("  hub_pubkey      : {}", pk.to_prefixed_string());
    println!("  hub_fingerprint : {}", pk.fingerprint());
    println!("  tls_cert_sha256 : {}", tls.sha256_fingerprint_hex);
    println!("  admin_token_file: {}", dir.join("admin.token").display());
    println!(
        "  mcp_token_file  : {} (least-privilege token for POST /mcp)",
        dir.join("mcp.token").display()
    );
    Ok(())
}

fn cmd_register_device(args: &[String]) -> Result<(), String> {
    let dir = PathBuf::from(req_flag(args, "--dir")?);
    let device_id = req_flag(args, "--device-id")?;
    let pubkey_str = req_flag(args, "--pubkey")?;
    let pk = Ed25519PublicKey::from_prefixed_string(&pubkey_str).map_err(|e| e.to_string())?;

    let devices_path = dir.join("devices.json");
    let mut map: BTreeMap<String, String> = if devices_path.exists() {
        let raw = fs::read_to_string(&devices_path).map_err(|e| e.to_string())?;
        serde_json::from_str(&raw).map_err(|e| format!("parse devices.json: {e}"))?
    } else {
        BTreeMap::new()
    };
    map.insert(device_id.clone(), pk.to_prefixed_string());
    let encoded = serde_json::to_string_pretty(&map).map_err(|e| e.to_string())?;
    fs::write(&devices_path, encoded).map_err(|e| e.to_string())?;
    println!(
        "Registered device `{device_id}` (fingerprint={}) in {}",
        pk.fingerprint(),
        devices_path.display()
    );
    Ok(())
}

fn cmd_verify_audit(args: &[String]) -> Result<(), String> {
    let path = PathBuf::from(req_flag(args, "--audit")?);
    let count = AuditLog::verify_file(&path)?;
    println!("Audit log OK: verified {count} hash-chained records.");
    Ok(())
}

async fn cmd_serve(args: &[String]) -> Result<(), String> {
    let dir = PathBuf::from(req_flag(args, "--dir")?);
    let agent_listen =
        flag_val(args, "--agent-listen").unwrap_or_else(|| "0.0.0.0:9443".to_owned());
    let http_listen =
        flag_val(args, "--http-listen").unwrap_or_else(|| "127.0.0.1:8080".to_owned());
    let http_tls = has_flag(args, "--http-tls");
    let allow_insecure_http = has_flag(args, "--allow-insecure-http");

    if !http_tls && !allow_insecure_http && !is_loopback_listen(&http_listen) {
        return Err(format!(
            "refusing to expose plaintext HTTP/MCP on non-loopback address `{http_listen}`. \
             Pass `--http-tls` (recommended) or `--allow-insecure-http` (only behind a local TLS reverse proxy / tailnet)."
        ));
    }

    let hub_key_bytes = fs::read(dir.join("hub.key")).map_err(|e| format!("read hub.key: {e}"))?;
    let hub_identity =
        Arc::new(Ed25519Identity::from_pkcs8_bytes(hub_key_bytes).map_err(|e| e.to_string())?);
    let cert_pem =
        fs::read_to_string(dir.join("tls-cert.pem")).map_err(|e| format!("read cert: {e}"))?;
    let key_pem =
        fs::read_to_string(dir.join("tls-key.pem")).map_err(|e| format!("read key: {e}"))?;
    let (certs, key, cert_fp) =
        load_pem_certs_and_key(&cert_pem, &key_pem).map_err(|e| e.to_string())?;
    let tls_cfg = build_tls13_server_config(certs, key).map_err(|e| e.to_string())?;
    let tls_acceptor = TlsAcceptor::from(tls_cfg);

    let admin_token = fs::read_to_string(dir.join("admin.token"))
        .map_err(|e| format!("read admin.token: {e}"))?
        .trim()
        .to_owned();
    let mcp_token = fs::read_to_string(dir.join("mcp.token"))
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());

    let raw_devices = fs::read_to_string(dir.join("devices.json")).unwrap_or_else(|_| "{}".into());
    let device_map_str: HashMap<String, String> =
        serde_json::from_str(&raw_devices).map_err(|e| format!("parse devices.json: {e}"))?;
    let mut registered = HashMap::new();
    for (id, pk_s) in device_map_str {
        let pk = Ed25519PublicKey::from_prefixed_string(&pk_s).map_err(|e| e.to_string())?;
        registered.insert(id, pk);
    }

    let mcp_session = match (
        flag_val(args, "--session-grant"),
        flag_val(args, "--session-key"),
    ) {
        (Some(grant_p), Some(key_p)) => {
            let raw_grant =
                fs::read_to_string(&grant_p).map_err(|e| format!("read grant `{grant_p}`: {e}"))?;
            let grant: SignedSessionGrant =
                serde_json::from_str(&raw_grant).map_err(|e| format!("parse grant: {e}"))?;
            let key_bytes =
                fs::read(&key_p).map_err(|e| format!("read session key `{key_p}`: {e}"))?;
            let session_identity =
                Ed25519Identity::from_pkcs8_bytes(key_bytes).map_err(|e| e.to_string())?;
            Some(ActiveMcpSession {
                grant,
                session_identity,
            })
        }
        (None, None) => None,
        _ => {
            return Err(
                "provide both --session-grant and --session-key together, or neither".to_owned(),
            );
        }
    };

    let audit = AuditLog::open(dir.join("audit.jsonl"))?;
    let mut hub_state = HubState::new(admin_token, audit, registered, mcp_session);
    if let Some(mcp_tok) = mcp_token {
        hub_state = hub_state.with_mcp_token(mcp_tok);
    }
    let state = Arc::new(hub_state);

    let agent_listener = TcpListener::bind(&agent_listen)
        .await
        .map_err(|e| format!("bind agent listener `{agent_listen}`: {e}"))?;
    let http_listener = TcpListener::bind(&http_listen)
        .await
        .map_err(|e| format!("bind http listener `{http_listen}`: {e}"))?;

    eprintln!("[ryukaku-hub] listening:");
    eprintln!("  agent TLS 1.3 : {agent_listen} (cert_sha256={cert_fp})");
    eprintln!(
        "  MCP / API {} : {http_listen}",
        if http_tls { "HTTPS (TLS 1.3)" } else { "HTTP" }
    );
    eprintln!(
        "  hub_pubkey    : {}",
        hub_identity.public_key().to_prefixed_string()
    );

    let st_agent = Arc::clone(&state);
    let agent_task = tokio::spawn(serve_agent_listener(
        agent_listener,
        tls_acceptor.clone(),
        hub_identity,
        st_agent,
    ));
    let st_http = Arc::clone(&state);
    let http_tls_acceptor = if http_tls { Some(tls_acceptor) } else { None };
    let http_task = tokio::spawn(serve_http_listener(
        http_listener,
        http_tls_acceptor,
        st_http,
    ));

    let _ = tokio::signal::ctrl_c().await;
    eprintln!("[ryukaku-hub] shutting down...");
    agent_task.abort();
    http_task.abort();
    Ok(())
}
