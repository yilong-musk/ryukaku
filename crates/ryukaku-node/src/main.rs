#![forbid(unsafe_code)]

use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;

use ryukaku_crypto::{Ed25519Identity, Ed25519PublicKey};
use ryukaku_node::{
    NodeConnectConfig, load_identity, run_reconnect_loop_with_store, write_secret_file,
};
use ryukaku_policy::DevicePolicy;
use ryukaku_proto::TrustZone;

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
        "run" => cmd_run(&rest).await,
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
        "ryukaku-node — zero-trust multi-device daemon\n\n\
         USAGE:\n  \
           ryukaku-node init --dir <dir> --device-id <id> --user-pubkey <ed25519:...> --workspace <abs-path> [--zone dev|sensitive|untrusted]\n  \
           ryukaku-node run  --policy <policy.json> --key <device.key> --hub <host:port> --hub-pubkey <ed25519:...> --hub-cert-sha256 <hex> [--hub-sni localhost]"
    );
}

fn flag_val(args: &[String], name: &str) -> Option<String> {
    args.windows(2).find(|w| w[0] == name).map(|w| w[1].clone())
}

fn req_flag(args: &[String], name: &str) -> Result<String, String> {
    flag_val(args, name).ok_or_else(|| format!("missing required flag `{name}`"))
}

fn cmd_init(args: &[String]) -> Result<(), String> {
    let dir = PathBuf::from(req_flag(args, "--dir")?);
    let device_id = req_flag(args, "--device-id")?;
    let user_pk = req_flag(args, "--user-pubkey")?;
    let workspace = req_flag(args, "--workspace")?;
    let zone = match flag_val(args, "--zone").as_deref().unwrap_or("dev") {
        "untrusted" => TrustZone::Untrusted,
        "dev" => TrustZone::Dev,
        "sensitive" => TrustZone::Sensitive,
        other => {
            return Err(format!(
                "invalid --zone `{other}` (use untrusted|dev|sensitive)"
            ));
        }
    };

    let identity = Ed25519Identity::generate().map_err(|e| e.to_string())?;
    let policy = DevicePolicy::default_template(device_id.clone(), user_pk, workspace, zone);
    policy.validate().map_err(|e| e.to_string())?;

    let key_path = dir.join("device.key");
    let policy_path = dir.join("policy.json");
    write_secret_file(&key_path, identity.pkcs8_bytes())?;
    let policy_json = serde_json::to_string_pretty(&policy).map_err(|e| e.to_string())?;
    fs::write(&policy_path, policy_json)
        .map_err(|e| format!("write `{}`: {e}", policy_path.display()))?;

    let pk = identity.public_key();
    println!("Initialized ryukaku-node in {}", dir.display());
    println!("  device_id     : {device_id}");
    println!("  device_pubkey : {}", pk.to_prefixed_string());
    println!("  fingerprint   : {}", pk.fingerprint());
    println!("  policy_file   : {}", policy_path.display());
    println!("\nNext: register this device on ryukaku-hub:");
    println!(
        "  ryukaku-hub register-device --dir <hub-dir> --device-id {device_id} --pubkey {}",
        pk.to_prefixed_string()
    );
    Ok(())
}

async fn cmd_run(args: &[String]) -> Result<(), String> {
    let policy_path = PathBuf::from(req_flag(args, "--policy")?);
    let key_path = PathBuf::from(req_flag(args, "--key")?);
    let hub_addr = req_flag(args, "--hub")?;
    let hub_pk_str = req_flag(args, "--hub-pubkey")?;
    let hub_cert_sha256 = req_flag(args, "--hub-cert-sha256")?;
    let hub_sni = flag_val(args, "--hub-sni").unwrap_or_else(|| "localhost".to_owned());

    let raw_policy = fs::read_to_string(&policy_path)
        .map_err(|e| format!("read policy `{}`: {e}", policy_path.display()))?;
    let policy = DevicePolicy::from_json_str(&raw_policy).map_err(|e| e.to_string())?;
    let identity = load_identity(&key_path)?;
    let pinned_hub_pubkey =
        Ed25519PublicKey::from_prefixed_string(&hub_pk_str).map_err(|e| e.to_string())?;

    eprintln!(
        "[ryukaku-node] starting device `{}` (zone={:?}, max_tier={:?}) -> hub {}",
        policy.device_id, policy.trust_zone, policy.max_tier, hub_addr
    );

    let rev_store = key_path.parent().map(|p| p.join("revoked-grants.json"));
    let cfg = NodeConnectConfig {
        hub_addr,
        hub_sni,
        hub_cert_sha256,
        pinned_hub_pubkey,
    };
    run_reconnect_loop_with_store(cfg, identity, policy, rev_store).await
}
