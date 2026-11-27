# Ryukaku

Security-first, minimal-dependency **Rust** control plane for letting AI agents safely manage multiple devices (cloud servers + home computers) under a hybrid **Thin Executor + Fenced Local Agent Delegation** architecture.

## Core Security Invariants

1. **Local Policy Is Supreme**: Each device runs `ryukaku-node` with a strict fail-closed `policy.json` (`#[serde(deny_unknown_fields)]`). Even a fully compromised cloud `ryukaku-hub` cannot bypass local hard-deny paths, allow-roots, or approval gates.
2. **Untrusted Hub / Cryptographic Approvals**:
   - User root private key (`SK_user`, Ed25519) lives only on the user's personal device (`ryukaku-cli`).
   - Short-lived `SessionGrant`s authorize an MCP/Orchestrator session for specific devices and permission ceilings, and can be hot-reloaded or rotated at runtime without restarting the Hub.
   - High-risk actions (arbitrary `exec`, sensitive writes, tainted writes, delegated agents, worktree merges) require an **end-to-end Ed25519 signature** bound to exact `action_digest` + one-time `challenge_nonce`, with `ryukaku-cli` locally recomputing the digest from `Action` and verifying the originating device's Ed25519 signature to prevent blind signing.
3. **Compile-Time Typestate Boundary**: `ryukaku-sandbox::JobManager::execute` ONLY accepts an `ryukaku-policy::ApprovedExecution` whose constructor is private (`_sealed: ()`) to `ryukaku-policy`.
4. **Cross-Trust-Zone Taint Escalation**: Reading data from an `untrusted` zone device monotonically marks the session as `ExternalData`, forcing human-signed approval before writing to `dev`/`sensitive` devices.
5. **Zero-Secret-In-Context & Strict Supply Chain**:
   - Linear-time, zero-regex secret redactor strips PEM keys, API keys, JWTs, URL credentials, and `KEY=VALUE`/JSON secrets on the device before output leaves the host (including offset-safe pre-redacted job polling).
   - Strict TLS 1.3-only transport with SHA-256 certificate pinning + mutual Ed25519 challenge-response handshake on the agent tunnel, plus native `--http-tls` (TLS 1.3), separate least-privilege `mcp.token`, and non-loopback plaintext fail-closed guards on the Hub HTTP/MCP server and `ryukaku-cli`.
   - Constant-memory (`O(64 KiB)` RAM) disk-to-disk streaming E2E encrypted cross-device transfers (mutually Ed25519-authenticated X25519 + HKDF + ChaCha20-Poly1305) with `0600` RAII staging files and mid-transfer TOCTOU SHA-256 verification.
   - Structured NDJSON output parsing and permission-capped flags for delegated local agents (`claude --output-format stream-json --permission-mode ...` and `codex exec --json --sandbox ...`) inside isolated Git worktrees, paired with explicit `ryukaku_worktree_merge` and `ryukaku_worktree_cleanup` MCP tools.
   - Workspace-wide `#![forbid(unsafe_code)]` (except narrowly scoped OS syscall isolation inside `ryukaku-sandbox`), plus `deny.toml` banning bloated/C-bound crates (`openssl`, `clap`, `axum`, `tonic`, `regex`, `rusqlite`, etc.).
   - Tamper-evident hash-chained append-only JSONL audit log (`ryukaku-hub verify-audit`).

## Workspace Layout

- `crates/ryukaku-proto` — Pure wire types, Canonical JSON, zero-dependency hex/base64url, domain-separated signing payloads, 2 MiB bounded framing (WASM-ready)
- `crates/ryukaku-crypto` — `ring` + `zeroize` Ed25519, X25519+HKDF+ChaCha20-Poly1305 E2E chunk cipher, streaming & one-shot SHA-256 (WASM-ready)
- `crates/ryukaku-policy` — Fail-closed `DevicePolicy` (including `fs.max_transfer_bytes`), Typestate `PolicyGuard`, polynomial-time glob matcher, zero-regex secret redactor
- `crates/ryukaku-sandbox` — Symlink-escape-proof FS (`canonicalize` + `O_NOFOLLOW`), constant-memory streaming disk staging (`0600` RAII auto-cleanup), atomic writes, Linux Landlock LSM (`off|best_effort|enforce`), pre-resolved `run_as_user` privilege dropping + `PR_SET_NO_NEW_PRIVS`, process-group isolation (`setsid`, `RLIMIT_CORE=0`, Windows `CREATE_NEW_PROCESS_GROUP`), Linux/macOS host telemetry, durable async jobs, fenced Git Worktree delegation with structured NDJSON parsing (`claude`/`codex`), Wake-on-LAN relay (`wol`), global Kill Switch
- `crates/ryukaku-transport` — Strict TLS 1.3 + SHA-256 cert pinning + mutual Ed25519 handshake
- `crates/ryukaku-node` — Outbound-only device daemon (`init`, `run`) + constant-memory X25519/ChaCha20-Poly1305 E2E cross-device streaming transfer coordinator
- `crates/ryukaku-hub` — Cloud hub + native TLS 1.3 HTTP/MCP JSON-RPC 2.0 server (`/mcp`, including `ryukaku_approval_wait`, `ryukaku_transfer_file`, `ryukaku_wake_device`, `ryukaku_delegate_task`, `ryukaku_worktree_merge`, `ryukaku_worktree_cleanup`) + least-privilege `mcp.token` + multi-session runtime hot-reload API (`/api/v1/sessions`, `X-Ryukaku-Session-Id`) + Hub-opaque ciphertext transfer router + Approval/Control API (`/api/v1/approvals/{id}`) + hash-chained audit log
- `crates/ryukaku-cli` — User root-trust key generator, `SessionGrant` signer & runtime hot-pusher (`grant --push`, `push-grant`, `sessions`), pinned TLS 1.3 client (`--hub-cert-sha256`), and approval/kill-switch CLI
- `deploy/` — Production `systemd` units, macOS `launchd` plist, hardened example policies (`policy-prod-vps.json`, `policy-home-gpu.json`, `policy-home-wol-relay.json`), and auditable Linux installer (`install-linux.sh`)

## Quickstart (Local Demo)

```bash
# 1. Generate user root key (keep private on your personal machine, never upload to hub)
cargo run -p ryukaku-cli -- keygen --out ./.ryukaku-state/user.key

# 2. Initialize Hub (prints hub_pubkey & tls_cert_sha256)
cargo run -p ryukaku-hub -- init --dir ./.ryukaku-state/hub

# 3. Initialize a device node (pin user_pubkey!)
cargo run -p ryukaku-node -- init \
  --dir ./.ryukaku-state/node-home \
  --device-id home-pc \
  --user-pubkey "ed25519:<USER_PUBKEY>" \
  --workspace /tmp/ryukaku-work \
  --zone dev

# 4. Register device on Hub
cargo run -p ryukaku-hub -- register-device \
  --dir ./.ryukaku-state/hub \
  --device-id home-pc \
  --pubkey "ed25519:<DEVICE_PUBKEY>"

# 5. Start Hub with native TLS 1.3 on the HTTP/MCP port (no restart needed when rotating grants!)
cargo run -p ryukaku-hub -- serve \
  --dir ./.ryukaku-state/hub \
  --http-listen 127.0.0.1:8443 \
  --http-tls

# 6. Issue a short-lived SessionGrant and hot-push it over pinned TLS 1.3
cargo run -p ryukaku-cli -- grant \
  --user-key ./.ryukaku-state/user.key \
  --session-key-out ./.ryukaku-state/session.key \
  --out ./.ryukaku-state/grant.json \
  --device home-pc=workspace_write \
  --push \
  --hub https://127.0.0.1:8443 \
  --token "$(cat ./.ryukaku-state/hub/admin.token)" \
  --hub-cert-sha256 "<TLS_CERT_SHA256>"

# 7. Run Node, call MCP tools (including `ryukaku_approval_wait`), and sign approvals via `ryukaku-cli approve`
```

## Production Deployment

See [`deploy/install-linux.sh`](deploy/install-linux.sh), [`deploy/systemd/`](deploy/systemd/), [`deploy/launchd/`](deploy/launchd/), and hardened starter policies in [`deploy/examples/`](deploy/examples/).
