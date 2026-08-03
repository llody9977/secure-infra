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
  tls_min_version = "tls12"
}

api_addr     = "https://${VAULT_ADDRESS}:8200"
# Vault always binds its internal Raft/cluster port at (listener port + 1)
# regardless of what this string says — confirmed live via ss -tlnp
# showing vault itself on 8201 even after this was briefly (mis-)set to
# :8202 by an unrelated sed edit. :8201 here is the correct, honest value
# matching the real bind; it's just the advertised address other Raft
# peers would use to reach this node, irrelevant with none configured in
# this single-node deployment. The SSO-redirect nginx sidecar
# (vault-sso-redirect section below) deliberately uses :8202 — a genuinely
# free port, chosen only after discovering this exact collision.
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

# vault status intentionally exits 2 when sealed (0 = unsealed, 2 = sealed,
# 1 = a real error) even though it still emits valid JSON either way —
# piping that through a JSON parser under `set -o pipefail` makes the
# pipeline itself report failure (2) regardless of whether the parse
# succeeded, which broke an earlier version of this check entirely (a
# `|| echo True` fallback ran *in addition to* the parser's own correct
# "True" output, producing the literal string "True\nTrue" — which never
# equals "True" in the comparison below, so the script silently skipped
# unsealing every time). Checking the exit code directly instead.
#
# Factored into a function, not just inlined once: Vault re-seals on
# every restart (no auto-unseal configured — see VAULT_KEY_SHARES/
# THRESHOLD's own reasoning), and the PKI section below restarts Vault
# after swapping in its own PKI-issued listener cert, so this needs to
# run again right after that restart too.
ensure_unsealed() {
    set +e
    vexec vault status >/dev/null 2>&1
    local status_exit=$?
    set -e

    if [ "$status_exit" -eq 2 ]; then
        log "vault is sealed, unsealing with the stored key(s)"
        local unseal_keys
        unseal_keys="$(incus exec "$VAULT_CONTAINER" -- python3 -c "
import json
d = json.load(open('$CREDS_FILE'))
for k in d['unseal_keys_hex'][:${VAULT_KEY_THRESHOLD}]:
    print(k)
")"
        while IFS= read -r key; do
            [ -n "$key" ] && vexec vault operator unseal "$key" >/dev/null
        done <<< "$unseal_keys"
    elif [ "$status_exit" -eq 0 ]; then
        log "vault already unsealed"
    else
        echo "unexpected 'vault status' exit code: $status_exit (expected 0 or 2)" >&2
        exit 1
    fi
}

log "checking vault seal status"
ensure_unsealed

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

# --- PKI: Vault becomes the internal CA. Everything from here down runs
# after KV/AppRole/audit are already up, using the same vroot (root
# token) helper as everything above.
log "enabling PKI secrets engine"
if vroot vault secrets list -format=json | python3 -c "import json,sys; sys.exit(0 if 'pki/' in json.load(sys.stdin) else 1)"; then
    log "pki engine already enabled, skipping"
else
    vroot vault secrets enable pki
    vroot vault secrets tune -max-lease-ttl=87600h pki
fi

log "ensuring root CA exists"
if vroot vault read pki/cert/ca >/dev/null 2>&1; then
    log "root CA already generated, skipping"
else
    vroot vault write -field=certificate pki/root/generate/internal \
        common_name="${DOMAIN} Internal CA" ttl="${VAULT_PKI_ROOT_CA_TTL}" >/dev/null
    vroot vault write pki/config/urls \
        issuing_certificates="${VAULT_URL}/v1/pki/ca" \
        crl_distribution_points="${VAULT_URL}/v1/pki/crl" >/dev/null
fi

# allow_ip_sans is not incidental: every script in this repo that talks
# to Vault from the HOST itself (not from inside a container) does so
# via VAULT_ADDRESS (resolve_host_ip vault — a raw IP), not the hostname
# — the host has no DNS resolution for *.${DOMAIN} at all (confirmed
# live: `getent hosts vault.${DOMAIN}` fails on the NUC itself, only
# containers resolve it via dns01). Without an IP SAN, curl correctly
# refuses to verify a connection to that IP even with the CA trusted —
# confirmed live: "SSL: no alternative certificate subject name matches
# target ipv4 address" the first time host-side calls dropped -k.
# Vault's own address is static in this deployment (fixed octet in
# config/dns/hosts.env), so this is a safe, permanent addition, not a
# workaround for something that changes.
log "ensuring vault-listener PKI role exists"
vroot vault write pki/roles/vault-listener \
    allowed_domains="${VAULT_FQDN}" allow_subdomains=false allow_bare_domains=true \
    allow_ip_sans=true \
    max_ttl="${VAULT_PKI_LEAF_TTL}" ttl="${VAULT_PKI_LEAF_TTL}" >/dev/null

# Vault's own listener cert is the one case that can't use the AppRole +
# Vault Agent pattern the way Harbor/n8n do (scripts/services/registry/
# and scripts/services/n8n/) — Vault renewing its own listener cert via a
# Vault Agent that itself has to authenticate *to Vault* is an awkward
# bootstrap loop for no real benefit in a single-node homelab. Instead:
# issue+install once here using the root token (never leaves this
# container), and a systemd timer re-runs the same issue-and-restart
# logic before the cert's TTL runs out.
# Checking the issuer, not the subject/CN: the self-signed bootstrap cert
# (generated above, before this PKI section existed) has the exact same
# CN as a PKI-issued one would (both "/CN=${VAULT_FQDN}") — a CN check
# alone would never actually detect the difference and this would always
# think it's "already migrated" even on the very first run. A self-signed
# cert's issuer equals its own subject; a PKI-issued one's issuer is the
# internal CA instead.
CURRENT_ISSUER="$(incus exec "$VAULT_CONTAINER" -- openssl x509 -noout -issuer -in /etc/vault.d/tls/vault.crt 2>/dev/null || true)"
if echo "$CURRENT_ISSUER" | grep -q "Internal CA"; then
    log "vault's own listener cert is already PKI-issued, skipping initial issuance (renewal timer handles the rest)"
else
    log "issuing Vault's own listener cert from its PKI (replacing the bootstrap self-signed one)"
    CERT_JSON="$(vroot vault write -format=json pki/issue/vault-listener common_name="${VAULT_FQDN}" ip_sans="${VAULT_ADDRESS}" ttl="${VAULT_PKI_LEAF_TTL}")"
    TMP_CRT="$(mktemp)"
    TMP_KEY="$(mktemp)"
    echo "$CERT_JSON" | python3 -c 'import json,sys
d = json.load(sys.stdin)["data"]
print(d["certificate"])
print("\n".join(d["ca_chain"]))' > "$TMP_CRT"
    echo "$CERT_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["data"]["private_key"])' > "$TMP_KEY"
    incus file push "$TMP_CRT" "$VAULT_CONTAINER/etc/vault.d/tls/vault.crt"
    incus file push "$TMP_KEY" "$VAULT_CONTAINER/etc/vault.d/tls/vault.key"
    shred -u "$TMP_CRT" "$TMP_KEY" 2>/dev/null || rm -f "$TMP_CRT" "$TMP_KEY"
    incus exec "$VAULT_CONTAINER" -- bash -c 'chown vault:vault /etc/vault.d/tls/vault.* && chmod 640 /etc/vault.d/tls/vault.key'

    log "restarting vault to pick up its new PKI-issued cert (will re-seal — unsealing again)"
    incus exec "$VAULT_CONTAINER" -- systemctl restart vault
    for _ in $(seq 1 30); do
        incus exec "$VAULT_CONTAINER" -- curl -sk -o /dev/null "https://127.0.0.1:8200/v1/sys/health?standbyok=true&sealedcode=200&uninitcode=200" && break
        sleep 2
    done
    ensure_unsealed
fi

log "installing vault's own cert-renewal timer (checks daily, renews ${VAULT_PKI_RENEW_BEFORE_DAYS} days before expiry)"
RENEW_SCRIPT="$(mktemp)"
cat > "$RENEW_SCRIPT" <<EOF
#!/usr/bin/env bash
set -euo pipefail
export VAULT_ADDR=https://127.0.0.1:8200
export VAULT_SKIP_VERIFY=true

CERT_PATH=/etc/vault.d/tls/vault.crt
RENEW_BEFORE_SECONDS=\$(( ${VAULT_PKI_RENEW_BEFORE_DAYS} * 86400 ))

if openssl x509 -checkend "\$RENEW_BEFORE_SECONDS" -noout -in "\$CERT_PATH"; then
    echo "vault-cert-renew: cert still valid for more than ${VAULT_PKI_RENEW_BEFORE_DAYS} days, nothing to do"
    exit 0
fi

echo "vault-cert-renew: cert expiring within ${VAULT_PKI_RENEW_BEFORE_DAYS} days, renewing"
export VAULT_TOKEN="\$(python3 -c "import json; print(json.load(open('/root/vault-init-credentials.json'))['root_token'])")"

CERT_JSON="\$(vault write -format=json pki/issue/vault-listener common_name="${VAULT_FQDN}" ip_sans="${VAULT_ADDRESS}" ttl="${VAULT_PKI_LEAF_TTL}")"
echo "\$CERT_JSON" | python3 -c 'import json,sys
d = json.load(sys.stdin)["data"]
print(d["certificate"])
print("\n".join(d["ca_chain"]))' > "\$CERT_PATH"
echo "\$CERT_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["data"]["private_key"])' > /etc/vault.d/tls/vault.key
chown vault:vault /etc/vault.d/tls/vault.crt /etc/vault.d/tls/vault.key
chmod 640 /etc/vault.d/tls/vault.key

systemctl restart vault
for _ in \$(seq 1 30); do
    curl -sk -o /dev/null "https://127.0.0.1:8200/v1/sys/health?standbyok=true&sealedcode=200&uninitcode=200" && break
    sleep 2
done

UNSEAL_KEYS="\$(python3 -c "
import json
d = json.load(open('/root/vault-init-credentials.json'))
for k in d['unseal_keys_hex'][:${VAULT_KEY_THRESHOLD}]:
    print(k)
")"
while IFS= read -r key; do
    [ -n "\$key" ] && vault operator unseal "\$key" >/dev/null
done <<< "\$UNSEAL_KEYS"
echo "vault-cert-renew: done"
EOF
incus file push "$RENEW_SCRIPT" "$VAULT_CONTAINER/usr/local/bin/vault-cert-renew.sh"
rm -f "$RENEW_SCRIPT"
incus exec "$VAULT_CONTAINER" -- chmod 700 /usr/local/bin/vault-cert-renew.sh

RENEW_SERVICE="$(mktemp)"
cat > "$RENEW_SERVICE" <<'EOF'
[Unit]
Description=Renew Vault's own PKI-issued listener cert if it's close to expiry

[Service]
Type=oneshot
ExecStart=/usr/local/bin/vault-cert-renew.sh
EOF
incus file push "$RENEW_SERVICE" "$VAULT_CONTAINER/etc/systemd/system/vault-cert-renew.service"
rm -f "$RENEW_SERVICE"

RENEW_TIMER="$(mktemp)"
cat > "$RENEW_TIMER" <<'EOF'
[Unit]
Description=Daily check of Vault's own listener cert expiry

[Timer]
OnCalendar=daily
Persistent=true

[Install]
WantedBy=timers.target
EOF
incus file push "$RENEW_TIMER" "$VAULT_CONTAINER/etc/systemd/system/vault-cert-renew.timer"
rm -f "$RENEW_TIMER"
incus exec "$VAULT_CONTAINER" -- systemctl daemon-reload
incus exec "$VAULT_CONTAINER" -- systemctl enable --now vault-cert-renew.timer

# --- SSO: wire Vault's own oidc auth method against Authentik, if
# idp/20-provision-oidc.sh has already run (additive, skipped harmlessly
# if not). Root-token/AppRole logins keep working unchanged — this is a
# second, independent auth method, not a replacement.
if vroot vault kv get -format=json secret/idp/vault-oidc >/dev/null 2>&1; then
    OIDC_CLIENT_ID="$(vroot vault kv get -format=json secret/idp/vault-oidc | python3 -c 'import json,sys; print(json.load(sys.stdin)["data"]["data"]["client_id"])')"
    OIDC_CLIENT_SECRET="$(vroot vault kv get -format=json secret/idp/vault-oidc | python3 -c 'import json,sys; print(json.load(sys.stdin)["data"]["data"]["client_secret"])')"

    CURRENT_OIDC_CLIENT_ID="$(vroot vault read -format=json auth/oidc/config 2>/dev/null | python3 -c 'import json,sys; print(json.load(sys.stdin)["data"].get("oidc_client_id",""))' 2>/dev/null || true)"
    if [ "$CURRENT_OIDC_CLIENT_ID" = "$OIDC_CLIENT_ID" ]; then
        log "vault's oidc auth is already wired to this client_id, skipping"
    else
        log "wiring vault's oidc auth against authentik (idp.${DOMAIN})"
        if vroot vault auth list -format=json | python3 -c "import json,sys; sys.exit(0 if 'oidc/' in json.load(sys.stdin) else 1)"; then
            log "oidc auth method already enabled, skipping enable"
        else
            vroot vault auth enable oidc
        fi

        # Vault's oidc backend has no insecure-skip-verify knob, so its
        # discovery CA has to be told explicitly to trust idp's cert —
        # idp's own cert is Vault-PKI-issued (see idp/10-install.sh), but
        # Vault doesn't automatically trust its OWN CA for outbound calls
        # like this one, so the cert is still passed explicitly here.
        IDP_CERT_PEM="$(incus exec idp -- bash -c 'echo | openssl s_client -connect localhost:9443 -servername '"idp.${DOMAIN}"' 2>/dev/null | openssl x509')"

        # NOT ':9443' on either URL below — confirmed live this breaks
        # the actual login flow: Authentik echoes back whatever host:port
        # THIS discovery request used into every URL it returns (issuer,
        # authorization_endpoint), and that's what the BROWSER gets
        # redirected to. Port 9443 was never exposed to the LAN (only
        # ingress's 443 is), so a browser sent a :9443 redirect can't
        # complete it — idp/10-install.sh gives idp its own port-443
        # listener specifically so the port-less form here reaches it
        # correctly from inside the zone too, matching what the browser
        # will use. Same reasoning for allowed_redirect_uris's own vault
        # URL below — that's the callback the BROWSER itself hits after
        # Authentik redirects back, and it goes through ingress's SNI
        # passthrough on 443 like every other service in this repo, not
        # Vault's internal 8200.
        vroot vault write auth/oidc/config \
            oidc_discovery_url="https://idp.${DOMAIN}/application/o/vault/" \
            oidc_discovery_ca_pem="$IDP_CERT_PEM" \
            oidc_client_id="$OIDC_CLIENT_ID" \
            oidc_client_secret="$OIDC_CLIENT_SECRET" \
            default_role="default"

        # oidc_scopes is not optional despite Authentik's discovery doc
        # advertising 'email'/'profile' as supported scopes regardless —
        # confirmed live: without requesting them explicitly here, the ID
        # token Authentik issues only carries the 'openid' scope's
        # claims, and Vault rejected the very first real login with
        # "claim 'email' not found in token" even though user_claim was
        # correctly set to 'email' all along.
        #
        # policies="sso-admin", not "default": the bare default policy is
        # self-management only (token lookup-self/renew-self/cubbyhole) —
        # confirmed live that logging in via SSO with it showed no
        # secrets, mounts, or anything else ("vault information is not
        # available"). NOT "root" either — that bypasses every ACL check
        # in Vault, a materially bigger blast radius than Harbor's own
        # SSO sysadmin grant (compromising this one login would mean
        # full Vault root, not just one app's projects) for no real
        # benefit over a broad-but-scoped policy that still covers
        # everything actually used day to day.
        SSO_ADMIN_POLICY_FILE="$(mktemp)"
        cat > "$SSO_ADMIN_POLICY_FILE" <<'HCLEOF'
path "secret/*" {
  capabilities = ["create", "read", "update", "delete", "list"]
}
path "pki/*" {
  capabilities = ["create", "read", "update", "delete", "list"]
}
path "auth/*" {
  capabilities = ["create", "read", "update", "delete", "list", "sudo"]
}
path "sys/mounts" {
  capabilities = ["read", "list"]
}
path "sys/mounts/*" {
  capabilities = ["read", "list"]
}
path "sys/policies/*" {
  capabilities = ["create", "read", "update", "delete", "list"]
}
path "sys/health" {
  capabilities = ["read"]
}
path "identity/*" {
  capabilities = ["create", "read", "update", "delete", "list"]
}
# Vault's own web UI calls these three unconditionally on every page
# load to figure out what to render — not object access, pure
# self-introspection ("what can I do", "what's this cluster's config").
# Missing them isn't a quieter degradation, it's a hard failure: Vault's
# UI surfaced this exact gap as "Resultant ACL check failed" right after
# a real login, confirmed via the audit log showing permission denied on
# read sys/internal/ui/resultant-acl, read sys/config/state/sanitized,
# and update sys/capabilities-self — every other AppRole in this repo
# never hits this because none of them use the UI at all.
path "sys/internal/ui/resultant-acl" {
  capabilities = ["read"]
}
path "sys/config/state/sanitized" {
  capabilities = ["read"]
}
path "sys/capabilities-self" {
  capabilities = ["update"]
}
HCLEOF
        incus file push "$SSO_ADMIN_POLICY_FILE" "$VAULT_CONTAINER/tmp/sso-admin-policy.hcl"
        rm -f "$SSO_ADMIN_POLICY_FILE"
        vroot vault policy write sso-admin /tmp/sso-admin-policy.hcl
        incus exec "$VAULT_CONTAINER" -- rm -f /tmp/sso-admin-policy.hcl

        # 1h (Vault's own suggested example value in its docs) turned out
        # to be a real annoyance in practice, not just a number picked in
        # the abstract: confirmed live, the user hit "your auth token
        # expired... you will need to re-authenticate" well within a
        # single normal session of poking around the UI. token_max_ttl is
        # left at 0 (mount default, ~32 days) so this is just the
        # per-login session length, not a hard ceiling — 12h comfortably
        # covers a full working day for a single-admin homelab without
        # being an effectively-unlimited token.
        vroot vault write auth/oidc/role/default \
            user_claim="email" \
            oidc_scopes="email,profile" \
            allowed_redirect_uris="https://${VAULT_FQDN}/ui/vault/auth/oidc/oidc/callback,http://localhost:8250/oidc/callback" \
            bound_audiences="$OIDC_CLIENT_ID" \
            policies="sso-admin" \
            token_no_default_policy=true \
            ttl="12h"

        log "vault's oidc auth is now wired to authentik — root token / AppRole logins still work unchanged"
    fi

    # Send the browser straight to Vault's OWN real login page with OIDC
    # already pre-selected (Vault's UI supports this via documented query
    # params: ?with=<mount>&role=<role>), rather than trying to complete
    # the OIDC handshake ourselves. This replaces an earlier, broken
    # design: Vault's OIDC login is a POPUP-based flow — clicking "Sign
    # in" opens a popup, the IdP redirects the popup back to Vault's own
    # /ui/vault/auth/oidc/oidc/callback route, and THAT route unconditionally
    # calls `window.opener.postMessage(...)` (confirmed by extracting and
    # reading Vault's actual shipped UI JS for this exact version) to hand
    # the result back to the tab that opened it, then closes itself. A
    # plain top-level redirect straight to the IdP (what this used to do)
    # means that callback page never runs inside a popup at all, so
    # `window.opener` is null and Vault's own JS crashes with "Cannot read
    # properties of null (reading 'postMessage')" — confirmed live, this
    # is exactly the error that surfaced. Reimplementing Vault's popup +
    # postMessage handshake and its entire session-persistence internals
    # (a specific localStorage key format keyed on an Ember-data-managed
    # cluster ID, none of it a documented or version-stable API) was
    # considered and deliberately rejected — real risk of silently
    # breaking on any future Vault upgrade, with no warning until it's
    # hit. This is the safer trade: one extra click on Vault's own real
    # page (which already has OIDC pre-selected, not a confusing method
    # chooser), and Vault's own already-correct popup code does everything
    # from there — zero custom login logic to maintain.
    #
    # Still needs an actual nginx in front of Vault (not just a bare
    # redirect rule on Vault's own listener, which doesn't support one):
    # nginx listens on a brand new port (8202) and proxies everything
    # except this one redirect straight through to Vault's real,
    # completely unchanged port 8200, so every existing AppRole login,
    # PKI issuance, and host-side script in this repo that talks to
    # vault:8200 directly keeps working with zero risk. Only ingress's own
    # SNI mapping for the browser-facing hostname needs to change (see
    # ingress/10-install.sh) — nothing else.
    if incus exec "$VAULT_CONTAINER" -- dpkg -s nginx-core >/dev/null 2>&1; then
        log "vault's sso-redirect nginx sidecar already installed, skipping"
    else
        log "installing vault's sso-redirect nginx sidecar"
        incus exec "$VAULT_CONTAINER" -- bash -c 'apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y nginx-core'
    fi

    VAULT_SSO_NGINX_CONF="$(mktemp)"
    cat > "$VAULT_SSO_NGINX_CONF" <<EOF
server {
    listen 8202 ssl;
    server_name ${VAULT_FQDN};
    ssl_certificate /etc/vault.d/tls/vault.crt;
    ssl_certificate_key /etc/vault.d/tls/vault.key;
    ssl_protocols TLSv1.2 TLSv1.3;

    location = / {
        return 302 https://\$http_host/ui/vault/auth?with=oidc&role=default;
    }

    location / {
        # Vault's cert has no SAN for 127.0.0.1, only ${VAULT_FQDN} and
        # its real IP — loopback-only traffic within this same
        # container, so skipping verification here carries no real
        # MITM exposure (same reasoning as every other loopback call
        # already in this repo).
        proxy_ssl_verify off;
        proxy_pass https://127.0.0.1:8200;
        proxy_set_header Host \$http_host;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto \$scheme;
        proxy_buffering off;
        proxy_read_timeout 90;
    }
}
EOF
    chmod 644 "$VAULT_SSO_NGINX_CONF"
    REMOTE_SSO_NGINX_CONF="$(incus exec "$VAULT_CONTAINER" -- cat /etc/nginx/conf.d/vault-sso-redirect.conf 2>/dev/null || true)"
    if [ "$REMOTE_SSO_NGINX_CONF" = "$(cat "$VAULT_SSO_NGINX_CONF")" ]; then
        log "vault's sso-redirect nginx config already in place, skipping reload"
    else
        incus file push "$VAULT_SSO_NGINX_CONF" "$VAULT_CONTAINER/etc/nginx/conf.d/vault-sso-redirect.conf"
        incus exec "$VAULT_CONTAINER" -- rm -f /etc/nginx/sites-enabled/default
        incus exec "$VAULT_CONTAINER" -- rm -rf /var/www/vault-sso-redirect
        incus exec "$VAULT_CONTAINER" -- nginx -t
        incus exec "$VAULT_CONTAINER" -- systemctl enable --now nginx
        incus exec "$VAULT_CONTAINER" -- systemctl reload nginx
        log "vault's sso-redirect sidecar is listening on 8202 — point ingress's vault mapping there (see ingress/10-install.sh)"
    fi
    rm -f "$VAULT_SSO_NGINX_CONF"
else
    log "no vault-oidc credential in vault yet (idp/20-provision-oidc.sh hasn't run) — skipping SSO wiring"
fi

log "done. Vault API: ${VAULT_URL}  UI: ${VAULT_URL}/ui"
log "root token + unseal key(s) are in ${CREDS_FILE} inside '$VAULT_CONTAINER' (600, root-only)"
log "vault's own listener cert is now PKI-issued (${VAULT_PKI_LEAF_TTL} TTL), auto-renewed by vault-cert-renew.timer"
log "see docs/DEPLOYMENT.md's Note on Vault before treating this as done — read it."
