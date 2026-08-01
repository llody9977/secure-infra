#!/usr/bin/env bash
# Stands up HashiCorp Vault in mgmt: the secrets store this repo's services
# fetch TLS private keys and other long-lived credentials from at runtime,
# instead of those keys sitting as permanent plaintext files on each
# container's own disk (see docs/DEPLOYMENT.md's "Note on Vault" for the
# honest tradeoffs this does and doesn't solve).
#
# Single-node deployment using Vault's integrated Raft storage (no separate
# Consul cluster needed), a self-signed TLS listener (same pattern as every
# other internal-only service in this repo), and Shamir unsealing with
# VAULT_KEY_SHARES/VAULT_KEY_THRESHOLD from config/vault.env (defaults to
# 1/1 — see that file's comment for why more shares wouldn't add real
# security here).
set -euo pipefail
exec </dev/null   # never block on stdin — some remote-exec transports don't inherit /dev/null reliably
cd "$(dirname "${BASH_SOURCE[0]}")"
source ../lib.sh
source ../../../config/common.env
source ../../../config/networks/zones.env
source ../../../config/dns/hosts.env
source ../../../config/vault.env

VAULT_CONTAINER="vault"
VAULT_ZONE="$(host_entry_for "$VAULT_CONTAINER" | cut -d: -f1)"
VAULT_ADDRESS="$(resolve_host_ip "$VAULT_CONTAINER")"
VAULT_FQDN="vault.${DOMAIN}"
VAULT_URL="https://${VAULT_ADDRESS}:8200"
VAULT_DOWNLOAD_URL="https://releases.hashicorp.com/vault/${VAULT_VERSION}/vault_${VAULT_VERSION}_linux_amd64.zip"

if container_exists "$VAULT_CONTAINER"; then
    log "container '$VAULT_CONTAINER' already exists, skipping create"
else
    log "creating container '$VAULT_CONTAINER' on '$VAULT_ZONE' at $VAULT_ADDRESS"
    incus init "$IMAGE" "$VAULT_CONTAINER" --network "$VAULT_ZONE"
    incus config device set "$VAULT_CONTAINER" eth0 ipv4.address="$VAULT_ADDRESS"
    incus start "$VAULT_CONTAINER"
fi

log "waiting for network inside $VAULT_CONTAINER"
for _ in $(seq 1 30); do
    if incus exec "$VAULT_CONTAINER" -- getent hosts archive.ubuntu.com >/dev/null 2>&1; then
        break
    fi
    sleep 2
done

if incus exec "$VAULT_CONTAINER" -- test -x /usr/local/bin/vault; then
    log "vault binary already installed, skipping download"
else
    log "installing vault ${VAULT_VERSION} (pinned release, checksum-verified)"
    incus exec "$VAULT_CONTAINER" -- bash -c "
        set -e
        apt-get update -qq
        DEBIAN_FRONTEND=noninteractive apt-get install -y unzip openssl >/dev/null
        curl -fsSL '${VAULT_DOWNLOAD_URL}' -o /tmp/vault.zip
        echo '${VAULT_SHA256}  /tmp/vault.zip' | sha256sum -c -
        unzip -o /tmp/vault.zip -d /usr/local/bin
        rm -f /tmp/vault.zip
        chmod +x /usr/local/bin/vault
    "
    incus exec "$VAULT_CONTAINER" -- vault --version
fi

log "creating vault user, data/config/tls directories"
incus exec "$VAULT_CONTAINER" -- bash -c '
    id vault >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin vault
    mkdir -p /opt/vault/data /etc/vault.d/tls
    chown -R vault:vault /opt/vault
'

if incus exec "$VAULT_CONTAINER" -- test -f /etc/vault.d/tls/vault.crt; then
    log "vault TLS listener cert already exists, skipping"
else
    log "generating self-signed TLS cert for vault's own API listener"
    incus exec "$VAULT_CONTAINER" -- openssl req -x509 -newkey rsa:4096 -nodes -days 3650 \
        -keyout /etc/vault.d/tls/vault.key -out /etc/vault.d/tls/vault.crt \
        -subj "/CN=${VAULT_FQDN}" \
        -addext "subjectAltName=DNS:${VAULT_FQDN},IP:${VAULT_ADDRESS}"
    incus exec "$VAULT_CONTAINER" -- bash -c 'chown vault:vault /etc/vault.d/tls/vault.* && chmod 640 /etc/vault.d/tls/vault.key'
fi

log "writing vault server config"
VAULT_HCL="$(mktemp)"
cat > "$VAULT_HCL" <<EOF
storage "raft" {
  path    = "/opt/vault/data"
  node_id = "vault-1"
}

listener "tcp" {
  address       = "0.0.0.0:8200"
  tls_cert_file = "/etc/vault.d/tls/vault.crt"
  tls_key_file  = "/etc/vault.d/tls/vault.key"
}

api_addr     = "https://${VAULT_ADDRESS}:8200"
cluster_addr = "https://${VAULT_ADDRESS}:8201"
ui           = true

# Runs in an Incus/LXC container without guaranteed CAP_IPC_LOCK — mlock
# would otherwise fail Vault's own startup check. Accepted tradeoff for a
# containerized single-node deployment: swap is disabled at the host level
# on this NUC already, so the realistic exposure this protects against
# (secrets swapped to disk) doesn't apply here regardless.
disable_mlock = true
EOF
incus file push "$VAULT_HCL" "$VAULT_CONTAINER/etc/vault.d/vault.hcl"
rm -f "$VAULT_HCL"
incus exec "$VAULT_CONTAINER" -- chown vault:vault /etc/vault.d/vault.hcl

log "installing vault systemd service"
VAULT_SERVICE="$(mktemp)"
cat > "$VAULT_SERVICE" <<'EOF'
[Unit]
Description=HashiCorp Vault
After=network-online.target
Wants=network-online.target

[Service]
User=vault
Group=vault
ExecStart=/usr/local/bin/vault server -config=/etc/vault.d/vault.hcl
ExecReload=/bin/kill --signal HUP $MAINPID
KillMode=process
KillSignal=SIGINT
Restart=on-failure
RestartSec=5
LimitNOFILE=65536
LimitMEMLOCK=infinity

[Install]
WantedBy=multi-user.target
EOF
incus file push "$VAULT_SERVICE" "$VAULT_CONTAINER/etc/systemd/system/vault.service"
rm -f "$VAULT_SERVICE"
incus exec "$VAULT_CONTAINER" -- systemctl daemon-reload
incus exec "$VAULT_CONTAINER" -- systemctl enable vault
incus exec "$VAULT_CONTAINER" -- systemctl restart vault

log "waiting for vault API to respond"
for _ in $(seq 1 30); do
    # curl exits 0 on any HTTP response including 5xx (sealed/uninitialized
    # both return non-200 but valid JSON) — checking for a real reply, not
    # a specific status, since "sealed" is the expected state before init.
    if incus exec "$VAULT_CONTAINER" -- curl -sk -o /dev/null "https://127.0.0.1:8200/v1/sys/health?standbyok=true&sealedcode=200&uninitcode=200"; then
        break
    fi
    sleep 2
done

# vault exec helper: every vault CLI call needs these two env vars against
# our self-signed listener cert.
vexec() { incus exec "$VAULT_CONTAINER" -- env VAULT_ADDR=https://127.0.0.1:8200 VAULT_SKIP_VERIFY=true "$@"; }

CREDS_FILE="/root/vault-init-credentials.json"
if incus exec "$VAULT_CONTAINER" -- test -f "$CREDS_FILE"; then
    log "vault already initialized, credentials already at $CREDS_FILE"
else
    log "initializing vault (key-shares=${VAULT_KEY_SHARES}, threshold=${VAULT_KEY_THRESHOLD})"
    INIT_OUTPUT="$(vexec vault operator init -key-shares="$VAULT_KEY_SHARES" -key-threshold="$VAULT_KEY_THRESHOLD" -format=json)"
    TMP_CREDS="$(mktemp)"
    echo "$INIT_OUTPUT" > "$TMP_CREDS"
    incus file push "$TMP_CREDS" "$VAULT_CONTAINER$CREDS_FILE"
    incus exec "$VAULT_CONTAINER" -- chmod 600 "$CREDS_FILE"
    rm -f "$TMP_CREDS"
fi

log "checking vault seal status"
# vault status intentionally exits 2 when sealed (0 = unsealed, 2 = sealed,
# 1 = a real error) even though it still emits valid JSON either way —
# piping that through a JSON parser under `set -o pipefail` makes the
# pipeline itself report failure (2) regardless of whether the parse
# succeeded, which broke an earlier version of this check entirely (a
# `|| echo True` fallback ran *in addition to* the parser's own correct
# "True" output, producing the literal string "True\nTrue" — which never
# equals "True" in the comparison below, so the script silently skipped
# unsealing every time). Checking the exit code directly instead.
set +e
vexec vault status >/dev/null 2>&1
STATUS_EXIT=$?
set -e

if [ "$STATUS_EXIT" -eq 2 ]; then
    log "vault is sealed, unsealing with the stored key(s)"
    UNSEAL_KEYS="$(incus exec "$VAULT_CONTAINER" -- python3 -c "
import json
d = json.load(open('$CREDS_FILE'))
for k in d['unseal_keys_hex'][:${VAULT_KEY_THRESHOLD}]:
    print(k)
")"
    while IFS= read -r key; do
        [ -n "$key" ] && vexec vault operator unseal "$key" >/dev/null
    done <<< "$UNSEAL_KEYS"
elif [ "$STATUS_EXIT" -eq 0 ]; then
    log "vault already unsealed"
else
    echo "unexpected 'vault status' exit code: $STATUS_EXIT (expected 0 or 2)" >&2
    exit 1
fi

ROOT_TOKEN="$(incus exec "$VAULT_CONTAINER" -- python3 -c "import json; print(json.load(open('$CREDS_FILE'))['root_token'])")"
vroot() { incus exec "$VAULT_CONTAINER" -- env VAULT_ADDR=https://127.0.0.1:8200 VAULT_SKIP_VERIFY=true VAULT_TOKEN="$ROOT_TOKEN" "$@"; }

log "enabling KV v2 secrets engine at '${VAULT_KV_MOUNT}/'"
if vroot vault secrets list -format=json | python3 -c "import json,sys; sys.exit(0 if '${VAULT_KV_MOUNT}/' in json.load(sys.stdin) else 1)"; then
    log "kv engine already enabled, skipping"
else
    vroot vault secrets enable -path="$VAULT_KV_MOUNT" -version=2 kv
fi

log "enabling AppRole auth method"
if vroot vault auth list -format=json | python3 -c "import json,sys; sys.exit(0 if 'approle/' in json.load(sys.stdin) else 1)"; then
    log "approle auth already enabled, skipping"
else
    vroot vault auth enable approle
fi

log "enabling file audit logging"
if vroot vault audit list -format=json | python3 -c "import json,sys; sys.exit(0 if len(json.load(sys.stdin)) > 0 else 1)"; then
    log "audit logging already enabled, skipping"
else
    incus exec "$VAULT_CONTAINER" -- bash -c 'mkdir -p /var/log/vault && chown vault:vault /var/log/vault'
    vroot vault audit enable file file_path=/var/log/vault/audit.log
fi

log "done. Vault API: ${VAULT_URL}  UI: ${VAULT_URL}/ui"
log "root token + unseal key(s) are in ${CREDS_FILE} inside '$VAULT_CONTAINER' (600, root-only)"
log "see docs/DEPLOYMENT.md's Note on Vault before treating this as done — read it."
