#!/usr/bin/env bash
# Stands up n8n in mgmt: orchestrates the scan pipeline
# (scripts/services/scanning/run-all.sh) on a schedule, chosen deliberately
# over a bare systemd timer for the audit trail and GUI it provides — see
# docs/DEPLOYMENT.md's "Note on n8n".
#
# Installed natively via npm, not Docker — n8n is pure Node.js with no
# native dependencies that need it, so this avoids the
# nesting/privileged/AppArmor complexity Harbor and DefectDojo genuinely
# need for running Docker itself.
#
# n8n reaches this NUC host over SSH to run the pipeline, using a
# dedicated keypair whose public half is installed in the host's
# authorized_keys with a forced command — that key can run *only*
# run-all.sh, nothing else, even if it's ever exposed.
set -euo pipefail
exec </dev/null   # never block on stdin — some remote-exec transports don't inherit /dev/null reliably
cd "$(dirname "${BASH_SOURCE[0]}")"
source ../lib.sh
source ../../../config/common.env
source ../../../config/networks/zones.env
source ../../../config/dns/hosts.env
source ../../../config/n8n.env
source ../../../config/vault.env

N8N_CONTAINER="n8n"
N8N_ZONE="$(host_entry_for "$N8N_CONTAINER" | cut -d: -f1)"
N8N_ADDRESS="$(resolve_host_ip "$N8N_CONTAINER")"
N8N_FQDN="n8n.${DOMAIN}"
N8N_URL="https://${N8N_ADDRESS}:5678"

if container_exists "$N8N_CONTAINER"; then
    log "container '$N8N_CONTAINER' already exists, skipping create"
else
    log "creating container '$N8N_CONTAINER' on '$N8N_ZONE' at $N8N_ADDRESS"
    incus init "$IMAGE" "$N8N_CONTAINER" --network "$N8N_ZONE"
    incus config device set "$N8N_CONTAINER" eth0 ipv4.address="$N8N_ADDRESS"
    incus start "$N8N_CONTAINER"
fi

log "waiting for network inside $N8N_CONTAINER"
for _ in $(seq 1 30); do
    if incus exec "$N8N_CONTAINER" -- getent hosts archive.ubuntu.com >/dev/null 2>&1; then
        break
    fi
    sleep 2
done

if incus exec "$N8N_CONTAINER" -- test -x /usr/bin/node; then
    log "nodejs already installed, skipping"
else
    log "installing nodejs (>=22.22 required by n8n ${N8N_VERSION})"
    incus exec "$N8N_CONTAINER" -- bash -c '
        apt-get update -qq
        DEBIAN_FRONTEND=noninteractive apt-get install -y nodejs npm openssh-client openssl >/dev/null
        dpkg -s nodejs >/dev/null 2>&1
    '
    incus exec "$N8N_CONTAINER" -- node --version
fi

if incus exec "$N8N_CONTAINER" -- test -x /usr/local/bin/n8n; then
    CURRENT_VERSION="$(incus exec "$N8N_CONTAINER" -- /usr/local/bin/n8n --version 2>/dev/null || true)"
else
    CURRENT_VERSION=""
fi
if [ "$CURRENT_VERSION" = "$N8N_VERSION" ]; then
    log "n8n ${N8N_VERSION} already installed, skipping"
else
    log "installing n8n ${N8N_VERSION} (pinned, verified against its published digest)"
    incus exec "$N8N_CONTAINER" -- npm install -g "n8n@${N8N_VERSION}" --omit=dev
    incus exec "$N8N_CONTAINER" -- /usr/local/bin/n8n --version
fi

log "creating n8n user + data directory"
incus exec "$N8N_CONTAINER" -- bash -c '
    id n8n >/dev/null 2>&1 || useradd --system --create-home --home-dir /var/lib/n8n --shell /bin/bash n8n
    mkdir -p /var/lib/n8n/.ssh /var/lib/n8n/tls
    chown -R n8n:n8n /var/lib/n8n
    chmod 700 /var/lib/n8n/.ssh
'

CREDS_FILE="/root/n8n-credentials.env"
if incus exec "$N8N_CONTAINER" -- test -f "$CREDS_FILE"; then
    log "n8n encryption key already generated, reusing from $CREDS_FILE"
else
    log "generating n8n's credential encryption key (never the default)"
    ENCRYPTION_KEY="$(incus exec "$N8N_CONTAINER" -- bash -c "openssl rand -base64 32 | tr -d '=+/'" 2>/dev/null || incus exec "$N8N_CONTAINER" -- bash -c "head -c32 /dev/urandom | base64 | tr -d '=+/'")"
    TMP_CREDS="$(mktemp)"
    echo "N8N_ENCRYPTION_KEY=${ENCRYPTION_KEY}" > "$TMP_CREDS"
    incus file push "$TMP_CREDS" "$N8N_CONTAINER$CREDS_FILE"
    incus exec "$N8N_CONTAINER" -- chmod 600 "$CREDS_FILE"
    rm -f "$TMP_CREDS"
fi
N8N_ENCRYPTION_KEY="$(incus exec "$N8N_CONTAINER" -- bash -c "grep N8N_ENCRYPTION_KEY $CREDS_FILE | cut -d= -f2")"

if incus exec "$N8N_CONTAINER" -- test -f /var/lib/n8n/tls/n8n.crt; then
    log "n8n TLS cert already exists, skipping"
else
    # ssl_preread-based SNI routing in ingress needs a real TLS ClientHello
    # to inspect — n8n doesn't terminate TLS on its own by default, so
    # without this it would be plain HTTP and invisible to that routing
    # entirely. Same self-signed pattern as every other internal service.
    log "generating self-signed TLS cert for n8n"
    incus exec "$N8N_CONTAINER" -- openssl req -x509 -newkey rsa:4096 -nodes -days 3650 \
        -keyout /var/lib/n8n/tls/n8n.key -out /var/lib/n8n/tls/n8n.crt \
        -subj "/CN=${N8N_FQDN}" \
        -addext "subjectAltName=DNS:${N8N_FQDN},IP:${N8N_ADDRESS}"
    incus exec "$N8N_CONTAINER" -- bash -c 'chown n8n:n8n /var/lib/n8n/tls/n8n.* && chmod 640 /var/lib/n8n/tls/n8n.key'
fi

# Pre-provisions the instance owner from env vars instead of leaving the
# in-browser first-run setup screen as a manual step — documented,
# supported mechanism since n8n v2.17.0 (this repo pins ${N8N_VERSION}),
# confirmed against n8n's own official docs before relying on it. Only
# takes effect while no owner exists yet (the same one-time-bootstrap
# behavior GF_SECURITY_ADMIN_PASSWORD-style env vars have in every other
# tool that supports this pattern) — safe to leave permanently set in the
# unit rather than needing to strip it out after first boot.
N8N_ADMIN_CREDS_FILE="/root/n8n-admin-credentials.env"
if incus exec "$N8N_CONTAINER" -- test -f "$N8N_ADMIN_CREDS_FILE"; then
    log "n8n owner credentials already generated, reusing from $N8N_ADMIN_CREDS_FILE"
else
    log "generating n8n's owner account credentials (no default — n8n has none built in)"
    N8N_ADMIN_PASSWORD="$(incus exec "$N8N_CONTAINER" -- bash -c "openssl rand -base64 24 | tr -d '=+/'")"
    # Uses n8n's OWN bundled bcryptjs (not an external tool like htpasswd)
    # so the hash is guaranteed to be in exactly the format n8n's own
    # login code verifies against — no risk of a subtly incompatible
    # bcrypt variant (e.g. \$2y\$ vs \$2b\$) from a different generator.
    N8N_ADMIN_PASSWORD_HASH="$(incus exec "$N8N_CONTAINER" -- node -e "
        const bcrypt = require('/usr/local/lib/node_modules/n8n/node_modules/bcryptjs');
        process.stdout.write(bcrypt.hashSync(process.argv[1], 10));
    " "$N8N_ADMIN_PASSWORD")"
    TMP_N8N_CREDS="$(mktemp)"
    {
        echo "N8N_ADMIN_EMAIL=admin@${DOMAIN}"
        echo "N8N_ADMIN_PASSWORD=${N8N_ADMIN_PASSWORD}"
        echo "N8N_ADMIN_PASSWORD_HASH=${N8N_ADMIN_PASSWORD_HASH}"
    } > "$TMP_N8N_CREDS"
    incus file push "$TMP_N8N_CREDS" "$N8N_CONTAINER$N8N_ADMIN_CREDS_FILE"
    incus exec "$N8N_CONTAINER" -- chmod 600 "$N8N_ADMIN_CREDS_FILE"
    rm -f "$TMP_N8N_CREDS"
fi
N8N_ADMIN_EMAIL="$(incus exec "$N8N_CONTAINER" -- bash -c "grep N8N_ADMIN_EMAIL $N8N_ADMIN_CREDS_FILE | cut -d= -f2")"
N8N_ADMIN_PASSWORD_HASH="$(incus exec "$N8N_CONTAINER" -- bash -c "grep N8N_ADMIN_PASSWORD_HASH $N8N_ADMIN_CREDS_FILE | cut -d= -f2-")"

log "installing n8n systemd service"
SERVICE_FILE="$(mktemp)"
cat > "$SERVICE_FILE" <<EOF
[Unit]
Description=n8n workflow automation
After=network-online.target
Wants=network-online.target

[Service]
User=n8n
Group=n8n
WorkingDirectory=/var/lib/n8n
Environment=HOME=/var/lib/n8n
Environment=N8N_HOST=0.0.0.0
Environment=N8N_PORT=5678
Environment=N8N_PROTOCOL=https
Environment=N8N_SSL_KEY=/var/lib/n8n/tls/n8n.key
Environment=N8N_SSL_CERT=/var/lib/n8n/tls/n8n.crt
Environment=N8N_EDITOR_BASE_URL=https://${N8N_FQDN}
Environment=WEBHOOK_URL=https://${N8N_FQDN}/
Environment=N8N_ENCRYPTION_KEY=${N8N_ENCRYPTION_KEY}
Environment=N8N_USER_FOLDER=/var/lib/n8n
Environment=N8N_RUNNERS_ENABLED=true
Environment=DB_SQLITE_POOL_SIZE=1
Environment=N8N_INSTANCE_OWNER_MANAGED_BY_ENV=true
Environment=N8N_INSTANCE_OWNER_EMAIL=${N8N_ADMIN_EMAIL}
Environment=N8N_INSTANCE_OWNER_FIRST_NAME=Admin
Environment=N8N_INSTANCE_OWNER_LAST_NAME=User
Environment=N8N_INSTANCE_OWNER_PASSWORD_HASH=${N8N_ADMIN_PASSWORD_HASH}
ExecStart=/usr/local/bin/n8n start
Restart=on-failure
RestartSec=5

[Install]
WantedBy=multi-user.target
EOF
incus file push "$SERVICE_FILE" "$N8N_CONTAINER/etc/systemd/system/n8n.service"
rm -f "$SERVICE_FILE"
incus exec "$N8N_CONTAINER" -- systemctl daemon-reload
incus exec "$N8N_CONTAINER" -- systemctl enable n8n
incus exec "$N8N_CONTAINER" -- systemctl restart n8n

log "waiting for n8n API to respond"
for _ in $(seq 1 60); do
    if incus exec "$N8N_CONTAINER" -- curl -skf -o /dev/null "https://127.0.0.1:5678/healthz"; then
        break
    fi
    sleep 2
done
incus exec "$N8N_CONTAINER" -- curl -skf "https://127.0.0.1:5678/healthz"
echo

log "confirming the owner account was actually provisioned, not just that the flag was set"
# /healthz succeeding doesn't guarantee every REST route is warmed up yet
# — confirmed live, the very first check here hit /rest/settings a beat
# too early and got an empty body (JSON parse error), even though the
# owner actually had been created correctly. Retrying instead of a single
# one-shot check.
SETUP_STILL_NEEDED=""
for _ in $(seq 1 15); do
    SETUP_STILL_NEEDED="$(incus exec "$N8N_CONTAINER" -- curl -sk https://127.0.0.1:5678/rest/settings 2>/dev/null | python3 -c "import json,sys; print(json.load(sys.stdin)['data']['userManagement']['showSetupOnFirstLoad'])" 2>/dev/null || true)"
    [ -n "$SETUP_STILL_NEEDED" ] && break
    sleep 2
done
if [ -z "$SETUP_STILL_NEEDED" ]; then
    echo "could not read showSetupOnFirstLoad from /rest/settings after retrying — check n8n's own logs" >&2
    exit 1
fi
if [ "$SETUP_STILL_NEEDED" = "True" ]; then
    echo "n8n still reports showSetupOnFirstLoad=true after restart — owner env-var provisioning did not take effect as expected" >&2
    exit 1
fi
log "owner account confirmed provisioned (showSetupOnFirstLoad=false)"

log "provisioning n8n's SSH key for reaching this host (runs run-all.sh only, nothing else)"
if incus exec "$N8N_CONTAINER" -- test -f /var/lib/n8n/.ssh/id_ed25519; then
    log "n8n SSH key already exists, skipping generation"
else
    incus exec "$N8N_CONTAINER" -- bash -c '
        ssh-keygen -t ed25519 -N "" -f /var/lib/n8n/.ssh/id_ed25519 -C "n8n@n8n" -q
        chown n8n:n8n /var/lib/n8n/.ssh/id_ed25519 /var/lib/n8n/.ssh/id_ed25519.pub
        chmod 600 /var/lib/n8n/.ssh/id_ed25519
    '
fi

N8N_PUBKEY="$(incus exec "$N8N_CONTAINER" -- cat /var/lib/n8n/.ssh/id_ed25519.pub)"
DEPLOY_USER="${SUDO_USER:-$USER}"
DEPLOY_HOME="$(getent passwd "$DEPLOY_USER" | cut -d: -f6)"
DISPATCH_PATH="${DEPLOY_HOME}/secure-infra/scripts/services/registry/n8n-dispatch.sh"
FORCED_COMMAND="command=\"${DISPATCH_PATH}\",no-port-forwarding,no-X11-forwarding,no-agent-forwarding,no-pty"
AUTHORIZED_KEYS="${DEPLOY_HOME}/.ssh/authorized_keys"

# Unconditional remove-then-add, same idempotent pattern used for the ACL
# rules in incus/20-create-networks.sh — not a conditional skip, so a
# redeploy always picks up a changed dispatcher path or grammar instead of
# leaving a stale forced-command in place (this line changed once already:
# it used to point straight at run-all.sh before the promotion pipeline
# needed n8n to trigger more than one action).
# The tmp-file redirect has to happen INSIDE the sudo'd shell, not this
# (root, since the whole script runs under `sudo`) one — a redirect set
# up by the parent shell creates the file as root regardless of which
# user the piped command runs as, and `mv` preserves that root ownership
# onto the final file, silently breaking every future write by the
# deploy user (confirmed live: this exact bug, on this exact pattern,
# once runner/10-install.sh's own copy of it ran against an
# already-existing authorized_keys — this file, first written correctly
# since it didn't exist yet the very first time n8n's own section ran).
log "ensuring n8n's public key is in ${AUTHORIZED_KEYS} (forced-command: n8n-dispatch.sh only)"
if [ -f "$AUTHORIZED_KEYS" ]; then
    sudo -u "$DEPLOY_USER" bash -c "grep -vF 'n8n@n8n' '$AUTHORIZED_KEYS' > '${AUTHORIZED_KEYS}.tmp' || true; mv '${AUTHORIZED_KEYS}.tmp' '$AUTHORIZED_KEYS'"
fi
echo "${FORCED_COMMAND} ${N8N_PUBKEY}" | sudo -u "$DEPLOY_USER" tee -a "$AUTHORIZED_KEYS" >/dev/null

# --- PKI: swap n8n's bootstrap self-signed cert for one issued by Vault's
# own CA, short-lived and auto-renewed — same pattern as Harbor's (see
# scripts/services/registry/10-install.sh), a plain AppRole-authenticated
# script on a systemd timer rather than Vault Agent (avoids two
# independent `pki/issue` calls for cert vs key ending up as mismatched
# keypairs — see that script's comment for the full reasoning).
VAULT_ADDRESS="$(resolve_host_ip vault)"
VAULT_URL="https://${VAULT_ADDRESS}:8200"
VAULT_ROOT_TOKEN="$(incus exec vault -- python3 -c "import json; print(json.load(open('/root/vault-init-credentials.json'))['root_token'])")"

# Trust the internal CA on both this deploying host and n8n's own
# container, so calls that verify VAULT's identity below can drop -k —
# same reasoning and pattern as registry/10-install.sh's identical setup
# (Vault's cert is real and CA-trust is established once, before this
# ever runs, unlike n8n's own loopback health checks above, which stay
# -k since 127.0.0.1 never matches any cert's SAN regardless).
CA_CERT_PEM="$(curl -sk "${VAULT_URL}/v1/pki/ca/pem")"
# Validated before use — see registry/10-install.sh's identical check for
# why: Vault can return a JSON error body here instead of a cert (e.g.
# audit log disk full, which makes Vault fail every request closed), and
# that garbage would otherwise get silently written into a trust store.
echo "$CA_CERT_PEM" | openssl x509 -noout >/dev/null 2>&1 || { echo "failed to fetch a valid CA cert from vault (pki/ca/pem) — got: ${CA_CERT_PEM}" >&2; exit 1; }
trust_internal_ca "" "$CA_CERT_PEM"
trust_internal_ca "$N8N_CONTAINER" "$CA_CERT_PEM"

# Additive: n8n's credential encryption key already lives in-container
# (/root/n8n-credentials.env, 600, root-only) — also written to Vault for
# a single secrets inventory, same as Harbor's and DefectDojo's admin
# passwords. Doesn't change what n8n's own systemd unit reads.
N8N_KEY_KV_CODE="$(curl -s -o /dev/null -w '%{http_code}' "${VAULT_URL}/v1/secret/data/n8n/encryption-key" -H "X-Vault-Token: ${VAULT_ROOT_TOKEN}")"
if [ "$N8N_KEY_KV_CODE" != "200" ]; then
    log "writing n8n's encryption key into vault (secret/data/n8n/encryption-key)"
    python3 -c "
import json, ssl, urllib.request
# Real verification, not ssl.CERT_NONE: this host now trusts the
# internal CA (trust_internal_ca "" ... above).
ctx = ssl.create_default_context()
data = json.dumps({'data': {'encryption_key': '${N8N_ENCRYPTION_KEY}'}}).encode()
req = urllib.request.Request('${VAULT_URL}/v1/secret/data/n8n/encryption-key', data=data,
    headers={'X-Vault-Token': '${VAULT_ROOT_TOKEN}', 'Content-Type': 'application/json'}, method='POST')
urllib.request.urlopen(req, context=ctx, timeout=30)
"
fi

# Additive, same reasoning: the owner account's password already lives
# in-container (/root/n8n-admin-credentials.env, 600, root-only) — also
# written to Vault for a single secrets inventory, same as Harbor's and
# DefectDojo's admin passwords.
N8N_ADMIN_KV_CODE="$(curl -s -o /dev/null -w '%{http_code}' "${VAULT_URL}/v1/secret/data/n8n/admin-creds" -H "X-Vault-Token: ${VAULT_ROOT_TOKEN}")"
if [ "$N8N_ADMIN_KV_CODE" != "200" ]; then
    log "writing n8n's owner-account credentials into vault (secret/data/n8n/admin-creds)"
    N8N_ADMIN_PASSWORD="$(incus exec "$N8N_CONTAINER" -- bash -c "grep N8N_ADMIN_PASSWORD= $N8N_ADMIN_CREDS_FILE | cut -d= -f2")"
    python3 -c "
import json, ssl, urllib.request
ctx = ssl.create_default_context()
data = json.dumps({'data': {'username': '${N8N_ADMIN_EMAIL}', 'password': '${N8N_ADMIN_PASSWORD}'}}).encode()
req = urllib.request.Request('${VAULT_URL}/v1/secret/data/n8n/admin-creds', data=data,
    headers={'X-Vault-Token': '${VAULT_ROOT_TOKEN}', 'Content-Type': 'application/json'}, method='POST')
urllib.request.urlopen(req, context=ctx, timeout=30)
"
fi

log "ensuring vault policy + AppRole exist for n8n's PKI cert"
N8N_POLICY_JSON='{"policy": "path \"pki/issue/n8n\" {\n  capabilities = [\"create\", \"update\"]\n}"}'
curl -s -X PUT "${VAULT_URL}/v1/sys/policies/acl/n8n-pki-issue" \
    -H "X-Vault-Token: ${VAULT_ROOT_TOKEN}" -d "$N8N_POLICY_JSON" >/dev/null

curl -s -X POST "${VAULT_URL}/v1/auth/approle/role/n8n" \
    -H "X-Vault-Token: ${VAULT_ROOT_TOKEN}" \
    -d '{"token_policies": "n8n-pki-issue", "token_no_default_policy": true, "token_ttl": "1h", "token_max_ttl": "4h", "secret_id_num_uses": 0, "secret_id_ttl": 0}' \
    >/dev/null

curl -s -X POST "${VAULT_URL}/v1/pki/roles/n8n" \
    -H "X-Vault-Token: ${VAULT_ROOT_TOKEN}" \
    -d "{\"allowed_domains\": \"${N8N_FQDN}\", \"allow_subdomains\": false, \"allow_bare_domains\": true, \"max_ttl\": \"${VAULT_PKI_LEAF_TTL}\", \"ttl\": \"${VAULT_PKI_LEAF_TTL}\"}" \
    >/dev/null

N8N_ROLE_ID="$(curl -s "${VAULT_URL}/v1/auth/approle/role/n8n/role-id" -H "X-Vault-Token: ${VAULT_ROOT_TOKEN}" \
    | python3 -c 'import json,sys; print(json.load(sys.stdin)["data"]["role_id"])')"

log "provisioning n8n's Vault AppRole credentials for PKI issuance"
TMP_ROLE_ID="$(mktemp)"
printf '%s' "$N8N_ROLE_ID" > "$TMP_ROLE_ID"
incus file push "$TMP_ROLE_ID" "$N8N_CONTAINER/root/vault-role-id"
shred -u "$TMP_ROLE_ID" 2>/dev/null || rm -f "$TMP_ROLE_ID"
incus exec "$N8N_CONTAINER" -- chmod 600 /root/vault-role-id

# A secret_id file existing doesn't mean it's still valid -- if vault
# was destroyed and recreated (its data, including every previously
# issued secret_id, doesn't survive that), the file is a stale leftover
# that will fail to log in. Checking actual validity against the live
# vault, not just file existence, catches that case.
N8N_NEED_NEW_SECRET_ID=true
if incus exec "$N8N_CONTAINER" -- test -f /root/vault-secret-id; then
    N8N_EXISTING_SECRET_ID="$(incus exec "$N8N_CONTAINER" -- cat /root/vault-secret-id)"
    N8N_LOOKUP_CODE="$(curl -s -o /dev/null -w '%{http_code}' -X POST "${VAULT_URL}/v1/auth/approle/role/n8n/secret-id/lookup" \
        -H "X-Vault-Token: ${VAULT_ROOT_TOKEN}" -d "{\"secret_id\":\"${N8N_EXISTING_SECRET_ID}\"}")"
    [ "$N8N_LOOKUP_CODE" = "200" ] && N8N_NEED_NEW_SECRET_ID=false
fi

if [ "$N8N_NEED_NEW_SECRET_ID" = false ]; then
    log "n8n's existing vault secret_id is still valid, skipping generation"
else
    log "n8n's vault secret_id is missing or no longer valid (e.g. vault was rebuilt), generating a new one"
    N8N_SECRET_ID="$(curl -s -X POST "${VAULT_URL}/v1/auth/approle/role/n8n/secret-id" -H "X-Vault-Token: ${VAULT_ROOT_TOKEN}" \
        | python3 -c 'import json,sys; print(json.load(sys.stdin)["data"]["secret_id"])')"
    TMP_SECRET_ID="$(mktemp)"
    printf '%s' "$N8N_SECRET_ID" > "$TMP_SECRET_ID"
    incus file push "$TMP_SECRET_ID" "$N8N_CONTAINER/root/vault-secret-id"
    shred -u "$TMP_SECRET_ID" 2>/dev/null || rm -f "$TMP_SECRET_ID"
    incus exec "$N8N_CONTAINER" -- chmod 600 /root/vault-secret-id
fi

log "installing n8n's cert-renewal script + timer"
N8N_RENEW_SCRIPT="$(mktemp)"
cat > "$N8N_RENEW_SCRIPT" <<EOF
#!/usr/bin/env bash
set -euo pipefail
CERT_PATH=/var/lib/n8n/tls/n8n.crt
RENEW_BEFORE_SECONDS=\$(( ${VAULT_PKI_RENEW_BEFORE_DAYS} * 86400 ))

if openssl x509 -checkend "\$RENEW_BEFORE_SECONDS" -noout -in "\$CERT_PATH" 2>/dev/null; then
    echo "n8n-cert-renew: cert still valid for more than ${VAULT_PKI_RENEW_BEFORE_DAYS} days, nothing to do"
    exit 0
fi

echo "n8n-cert-renew: cert expiring within ${VAULT_PKI_RENEW_BEFORE_DAYS} days, renewing"
ROLE_ID="\$(cat /root/vault-role-id)"
SECRET_ID="\$(cat /root/vault-secret-id)"
VAULT_TOKEN="\$(curl -s -X POST "${VAULT_URL}/v1/auth/approle/login" \\
    -d "{\\"role_id\\":\\"\${ROLE_ID}\\",\\"secret_id\\":\\"\${SECRET_ID}\\"}" \\
    | jq -r .auth.client_token)"
[ -n "\$VAULT_TOKEN" ] && [ "\$VAULT_TOKEN" != "null" ] || { echo "n8n-cert-renew: vault auth failed" >&2; exit 1; }

CERT_JSON="\$(curl -s -X POST "${VAULT_URL}/v1/pki/issue/n8n" -H "X-Vault-Token: \${VAULT_TOKEN}" \\
    -d '{"common_name":"${N8N_FQDN}","ttl":"${VAULT_PKI_LEAF_TTL}"}')"
echo "\$CERT_JSON" | python3 -c 'import json,sys
d = json.load(sys.stdin)["data"]
print(d["certificate"])
print("\n".join(d["ca_chain"]))' > "\$CERT_PATH"
echo "\$CERT_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["data"]["private_key"])' > /var/lib/n8n/tls/n8n.key
chown n8n:n8n "\$CERT_PATH" /var/lib/n8n/tls/n8n.key
chmod 640 /var/lib/n8n/tls/n8n.key

systemctl restart n8n
echo "n8n-cert-renew: done"
EOF
incus file push "$N8N_RENEW_SCRIPT" "$N8N_CONTAINER/usr/local/bin/n8n-cert-renew.sh"
rm -f "$N8N_RENEW_SCRIPT"
incus exec "$N8N_CONTAINER" -- chmod 700 /usr/local/bin/n8n-cert-renew.sh
incus exec "$N8N_CONTAINER" -- bash -c "command -v jq >/dev/null || (apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y jq)"

N8N_RENEW_SERVICE="$(mktemp)"
cat > "$N8N_RENEW_SERVICE" <<'EOF'
[Unit]
Description=Renew n8n's PKI-issued TLS cert if it's close to expiry

[Service]
Type=oneshot
ExecStart=/usr/local/bin/n8n-cert-renew.sh
EOF
incus file push "$N8N_RENEW_SERVICE" "$N8N_CONTAINER/etc/systemd/system/n8n-cert-renew.service"
rm -f "$N8N_RENEW_SERVICE"

N8N_RENEW_TIMER="$(mktemp)"
cat > "$N8N_RENEW_TIMER" <<'EOF'
[Unit]
Description=Daily check of n8n's TLS cert expiry

[Timer]
OnCalendar=daily
Persistent=true

[Install]
WantedBy=timers.target
EOF
incus file push "$N8N_RENEW_TIMER" "$N8N_CONTAINER/etc/systemd/system/n8n-cert-renew.timer"
rm -f "$N8N_RENEW_TIMER"
incus exec "$N8N_CONTAINER" -- systemctl daemon-reload
incus exec "$N8N_CONTAINER" -- systemctl enable --now n8n-cert-renew.timer

CURRENT_ISSUER="$(incus exec "$N8N_CONTAINER" -- openssl x509 -noout -issuer -in /var/lib/n8n/tls/n8n.crt 2>/dev/null || true)"
if echo "$CURRENT_ISSUER" | grep -q "Internal CA"; then
    log "n8n's cert is already PKI-issued, skipping initial issuance"
else
    log "issuing n8n's first PKI cert (replacing the bootstrap self-signed one)"
    incus exec "$N8N_CONTAINER" -- rm -f /var/lib/n8n/tls/n8n.crt
    incus exec "$N8N_CONTAINER" -- /usr/local/bin/n8n-cert-renew.sh
fi

log "done. n8n API: ${N8N_URL}  (expose via ingress for the UI — see ingress/10-install.sh)"
log "n8n's TLS cert is now PKI-issued (${VAULT_PKI_LEAF_TTL} TTL), auto-renewed by n8n-cert-renew.timer"
log "owner account already provisioned (credentials in Vault at secret/data/n8n/admin-creds, and /root/n8n-admin-credentials.env inside '$N8N_CONTAINER', 600, root-only) — log in and build:"
log "  1) Schedule Trigger -> SSH node (host=$(host_lan_ip 2>/dev/null || echo '<nuc-lan-ip>'), user=${DEPLOY_USER}, key=/var/lib/n8n/.ssh/id_ed25519) -> command: run-all"
log "  2) Webhook Trigger (path: quarantine-scan, from Harbor's per-project webhook) -> SSH \"scan-quarantine <ref>\" -> SSH \"evaluate-promotion <ref>\" -> IF promote: SSH \"promote <ref>\", ELSE: SSH \"reject <ref>\" — see docs/DEPLOYMENT.md's Note on the quarantine->trusted promotion pipeline"
