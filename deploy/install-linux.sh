#!/usr/bin/env bash
set -euo pipefail

# Auditable Linux installer for Ryukaku (hub or node).
# Build release binaries first with: cargo build --release --workspace
# Then run as root: sudo ./deploy/install-linux.sh hub   OR   sudo ./deploy/install-linux.sh node

ROLE="${1:-}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
BIN_DIR="${REPO_ROOT}/target/release"

if [[ "${ROLE}" != "hub" && "${ROLE}" != "node" ]]; then
  echo "Usage: sudo $0 <hub|node>" >&2
  exit 1
fi

if [[ "${EUID}" -ne 0 ]]; then
  echo "error: please run as root (sudo $0 ${ROLE})" >&2
  exit 1
fi

install -d -m 0750 /etc/ryukaku

if [[ "${ROLE}" == "hub" ]]; then
  if [[ ! -x "${BIN_DIR}/ryukaku-hub" ]]; then
    echo "error: ${BIN_DIR}/ryukaku-hub not found. Run 'cargo build --release -p ryukaku-hub' first." >&2
    exit 1
  fi
  if ! id -u ryukaku-hub >/dev/null 2>&1; then
    useradd --system --no-create-home --shell /usr/sbin/nologin ryukaku-hub
  fi
  install -m 0755 "${BIN_DIR}/ryukaku-hub" /usr/local/bin/ryukaku-hub
  install -d -m 0700 -o ryukaku-hub -g ryukaku-hub /etc/ryukaku/hub
  install -m 0644 "${SCRIPT_DIR}/systemd/ryukaku-hub.service" /etc/systemd/system/ryukaku-hub.service

  echo "Installed ryukaku-hub binary and systemd unit."
  echo "Next steps:"
  echo "  1. Initialize hub keys & TLS 1.3 cert:"
  echo "       sudo -u ryukaku-hub /usr/local/bin/ryukaku-hub init --dir /etc/ryukaku/hub --san hub.example.com,127.0.0.1"
  echo "  2. Register device public keys:"
  echo "       sudo -u ryukaku-hub /usr/local/bin/ryukaku-hub register-device --dir /etc/ryukaku/hub --device-id <id> --pubkey ed25519:..."
  echo "  3. Enable and start service:"
  echo "       systemctl daemon-reload && systemctl enable --now ryukaku-hub.service"
  echo "  4. Push a short-lived SessionGrant from your personal laptop (never upload user.key!):"
  echo "       ryukaku-cli grant --user-key user.key --session-key-out session.key --out grant.json --device <id>=read_only --push --hub https://hub.example.com:8443 --token <admin-token> --hub-cert-sha256 <sha256>"
else
  if [[ ! -x "${BIN_DIR}/ryukaku-node" ]]; then
    echo "error: ${BIN_DIR}/ryukaku-node not found. Run 'cargo build --release -p ryukaku-node' first." >&2
    exit 1
  fi
  if ! id -u ryukaku-worker >/dev/null 2>&1; then
    useradd --system --no-create-home --shell /usr/sbin/nologin ryukaku-worker
  fi
  install -m 0755 "${BIN_DIR}/ryukaku-node" /usr/local/bin/ryukaku-node
  install -m 0644 "${SCRIPT_DIR}/systemd/ryukaku-node.service" /etc/systemd/system/ryukaku-node.service
  if [[ ! -f /etc/ryukaku/node.env ]]; then
    cat >/etc/ryukaku/node.env <<'EOF'
RYUKAKU_HUB_ADDR=hub.example.com:9443
RYUKAKU_HUB_PUBKEY=ed25519:REPLACE_WITH_HUB_PUBKEY
RYUKAKU_HUB_CERT_SHA256=REPLACE_WITH_64_HEX_HUB_TLS_CERT_SHA256
RYUKAKU_HUB_SNI=hub.example.com
EOF
    chmod 0600 /etc/ryukaku/node.env
  fi

  echo "Installed ryukaku-node binary and systemd unit."
  echo "Next steps:"
  echo "  1. Initialize device key & policy (or copy from deploy/examples/policy-*.json and set pinned_user_pubkeys):"
  echo "       /usr/local/bin/ryukaku-node init --dir /etc/ryukaku --device-id <id> --user-pubkey ed25519:... --workspace <abs-path> --zone sensitive"
  echo "  2. Ensure root owns /etc/ryukaku/policy.json (chmod 0644) and device.key (chmod 0600)."
  echo "  3. Fill in /etc/ryukaku/node.env (chmod 0600)."
  echo "  4. Enable and start service:"
  echo "       systemctl daemon-reload && systemctl enable --now ryukaku-node.service"
fi
