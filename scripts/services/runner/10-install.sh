#!/usr/bin/env bash
# Stands up an ephemeral GitHub Actions self-hosted runner in cicd-trusted,
# registered against config/runner.env's repo. "Ephemeral" means: register,
# run exactly one job, deregister, repeat — a compromised or misconfigured
# job can't taint the next one. Registration tokens are minted on demand
# from a GitHub App (App ID + private key), never a static long-lived PAT.
#
# The App's private key itself lives in Vault (scripts/services/vault/),
# not as a standing file on this container's disk — the runner
# authenticates via a narrowly-scoped AppRole (read-only, exactly one KV
# path) and fetches the key fresh into tmpfs for each registration cycle,
# shredding it immediately after signing. Requires vault/10-install.sh to
# have already run. See docs/DEPLOYMENT.md's "Note on Vault" for why.
set -euo pipefail
exec </dev/null   # never block on stdin — some remote-exec transports don't inherit /dev/null reliably
cd "$(dirname "${BASH_SOURCE[0]}")"
source ../lib.sh
source ../../../config/common.env
source ../../../config/networks/zones.env
source ../../../config/dns/hosts.env
source ../../../config/runner.env

RUNNER_CONTAINER="runner"
RUNNER_ZONE="$(host_entry_for "$RUNNER_CONTAINER" | cut -d: -f1)"
RUNNER_ADDRESS="$(resolve_host_ip "$RUNNER_CONTAINER")"
REGISTRY_FQDN="registry.${DOMAIN}"
VAULT_ADDRESS="$(resolve_host_ip vault)"
VAULT_URL="https://${VAULT_ADDRESS}:8200"
VAULT_KV_PATH="secret/data/runner/github-app-key"
PRIVATE_KEY_SRC="$HOME/secure-infra-runner-key.pem"

if container_exists "$RUNNER_CONTAINER"; then
    log "container '$RUNNER_CONTAINER' already exists, skipping create"
else
    log "creating container '$RUNNER_CONTAINER' on '$RUNNER_ZONE' at $RUNNER_ADDRESS"
    incus init "$IMAGE" "$RUNNER_CONTAINER" --network "$RUNNER_ZONE"
    incus config device set "$RUNNER_CONTAINER" eth0 ipv4.address="$RUNNER_ADDRESS"
    # Runs Docker for job workloads — same requirement, and same reasoning,
    # as the registry container (see docs/DEPLOYMENT.md).
    incus config set "$RUNNER_CONTAINER" limits.cpu 4
    incus config set "$RUNNER_CONTAINER" limits.memory 8GiB
    incus config set "$RUNNER_CONTAINER" security.nesting true
    incus config set "$RUNNER_CONTAINER" security.privileged true
    incus start "$RUNNER_CONTAINER"
fi

log "waiting for network inside $RUNNER_CONTAINER"
for _ in $(seq 1 30); do
    if incus exec "$RUNNER_CONTAINER" -- getent hosts archive.ubuntu.com >/dev/null 2>&1; then
        break
    fi
    sleep 2
done

log "installing docker + base tools"
incus exec "$RUNNER_CONTAINER" -- bash -c '
    apt-get update -qq
    DEBIAN_FRONTEND=noninteractive apt-get install -y \
        docker.io docker-compose-v2 curl jq openssl git ca-certificates || true
    dpkg -s docker.io >/dev/null 2>&1 && dpkg -s jq >/dev/null 2>&1 && dpkg -s git >/dev/null 2>&1
'

if ! container_exists "registry"; then
    log "registry not yet deployed — skipping registry cert trust for now (re-run this script after registry/10-install.sh)"
else
    log "trusting the registry's cert so job steps can docker push/pull over TLS"
    TMP_CERT="$(mktemp)"
    incus file pull "registry/etc/harbor/ssl/${REGISTRY_FQDN}.crt" "$TMP_CERT"
    incus file push "$TMP_CERT" "$RUNNER_CONTAINER/usr/local/share/ca-certificates/registry-$(echo "$DOMAIN" | tr '.' '-').crt"
    rm -f "$TMP_CERT"
    incus exec "$RUNNER_CONTAINER" -- bash -c 'update-ca-certificates && systemctl restart docker'
fi

log "creating dedicated gha user (in the docker group, not root)"
incus exec "$RUNNER_CONTAINER" -- bash -c '
    id -u gha >/dev/null 2>&1 || useradd -m -s /bin/bash gha
    usermod -aG docker gha
'

if incus exec "$RUNNER_CONTAINER" -- test -d /home/gha/actions-runner; then
    log "runner already downloaded, skipping fetch"
else
    log "downloading actions/runner v${RUNNER_VERSION} and verifying its digest"
    incus exec "$RUNNER_CONTAINER" -- bash -c "
        set -e
        mkdir -p /home/gha/actions-runner
        cd /home/gha/actions-runner
        curl -fsSL -o /tmp/${RUNNER_TGZ} 'https://github.com/actions/runner/releases/download/v${RUNNER_VERSION}/${RUNNER_TGZ}'
        echo '${RUNNER_SHA256}  /tmp/${RUNNER_TGZ}' | sha256sum -c -
        tar -xzf /tmp/${RUNNER_TGZ}
        rm /tmp/${RUNNER_TGZ}
        ./bin/installdependencies.sh
        chown -R gha:gha /home/gha/actions-runner
    "
fi

VAULT_ROOT_TOKEN="$(incus exec vault -- python3 -c "import json; print(json.load(open('/root/vault-init-credentials.json'))['root_token'])")"

log "ensuring vault policy + AppRole exist for the runner's GitHub App key"
POLICY_JSON="$(python3 -c 'import json; print(json.dumps({"policy": "path \"'"$VAULT_KV_PATH"'\" {\n  capabilities = [\"read\"]\n}"}))')"
curl -sk -X PUT "${VAULT_URL}/v1/sys/policies/acl/runner-github-app-key-read" \
    -H "X-Vault-Token: ${VAULT_ROOT_TOKEN}" -d "$POLICY_JSON" >/dev/null

# Second, separate policy (not folded into the one above) so a CI job's
# read access to the push-quarantine robot credential is its own
# revokable grant, distinct from the GitHub App key's — same
# one-policy-per-purpose reasoning as every other Vault policy in this
# repo. Needed so a workflow running on this runner can push a built
# image to Harbor's quarantine project without a static credential ever
# living in GitHub itself.
REGISTRY_PUSH_KV_PATH="secret/data/registry/robot-push-quarantine"
REGISTRY_POLICY_JSON="$(python3 -c 'import json; print(json.dumps({"policy": "path \"'"$REGISTRY_PUSH_KV_PATH"'\" {\n  capabilities = [\"read\"]\n}"}))')"
curl -sk -X PUT "${VAULT_URL}/v1/sys/policies/acl/runner-registry-push-quarantine-read" \
    -H "X-Vault-Token: ${VAULT_ROOT_TOKEN}" -d "$REGISTRY_POLICY_JSON" >/dev/null

# Third, separate policy so the async, best-effort "post scan results to
# DefectDojo" GHCR-pipeline step (.github/scripts/record-to-defectdojo.sh,
# run as an ordinary job step on this runner, not through
# runner-dispatch.sh's SSH boundary -- it never needs root/incus access,
# only DefectDojo's own HTTPS API, reachable directly since this runner
# already sits in a zone the mgmt-acl rule already admits) can get a
# fresh DefectDojo API token without ever touching
# /root/defectdojo-admin-password on the NUC itself.
DEFECTDOJO_ADMIN_KV_PATH="secret/data/defectdojo/admin-creds"
DEFECTDOJO_POLICY_JSON="$(python3 -c 'import json; print(json.dumps({"policy": "path \"'"$DEFECTDOJO_ADMIN_KV_PATH"'\" {\n  capabilities = [\"read\"]\n}"}))')"
curl -sk -X PUT "${VAULT_URL}/v1/sys/policies/acl/runner-defectdojo-admin-read" \
    -H "X-Vault-Token: ${VAULT_ROOT_TOKEN}" -d "$DEFECTDOJO_POLICY_JSON" >/dev/null

curl -sk -X POST "${VAULT_URL}/v1/auth/approle/role/runner" \
    -H "X-Vault-Token: ${VAULT_ROOT_TOKEN}" \
    -d '{"token_policies": "runner-github-app-key-read,runner-registry-push-quarantine-read,runner-defectdojo-admin-read", "token_no_default_policy": true, "token_ttl": "1h", "token_max_ttl": "4h", "secret_id_num_uses": 0, "secret_id_ttl": 0}' \
    >/dev/null

ROLE_ID="$(curl -sk "${VAULT_URL}/v1/auth/approle/role/runner/role-id" -H "X-Vault-Token: ${VAULT_ROOT_TOKEN}" \
    | python3 -c 'import json,sys; print(json.load(sys.stdin)["data"]["role_id"])')"

log "checking whether the GitHub App key is already stored in vault"
KEY_HTTP_CODE="$(curl -sk -o /dev/null -w '%{http_code}' "${VAULT_URL}/v1/${VAULT_KV_PATH}" -H "X-Vault-Token: ${VAULT_ROOT_TOKEN}")"
if [ "$KEY_HTTP_CODE" = "200" ]; then
    log "already in vault, skipping upload"
else
    if [ ! -f "$PRIVATE_KEY_SRC" ]; then
        echo "Missing $PRIVATE_KEY_SRC — copy the GitHub App's private key here first:" >&2
        echo "  scp ~/Downloads/secure-infra-runner.*.private-key.pem <this-host>:secure-infra-runner-key.pem" >&2
        exit 1
    fi
    log "writing the GitHub App private key into vault (never committed to git, never touches the runner's own disk)"
    python3 -c "
import json, ssl, urllib.request
ctx = ssl.create_default_context()
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE
with open('${PRIVATE_KEY_SRC}') as f:
    key = f.read()
data = json.dumps({'data': {'private_key': key}}).encode()
req = urllib.request.Request('${VAULT_URL}/v1/${VAULT_KV_PATH}', data=data,
    headers={'X-Vault-Token': '${VAULT_ROOT_TOKEN}', 'Content-Type': 'application/json'}, method='POST')
urllib.request.urlopen(req, context=ctx, timeout=30)
"
    # Now that it's safely in vault, don't leave a plaintext copy sitting on
    # the host indefinitely.
    shred -u "$PRIVATE_KEY_SRC" 2>/dev/null || rm -f "$PRIVATE_KEY_SRC"
fi

log "provisioning the runner's Vault AppRole credentials (role_id + secret_id)"
TMP_ROLE_ID="$(mktemp)"
printf '%s' "$ROLE_ID" > "$TMP_ROLE_ID"
incus file push "$TMP_ROLE_ID" "$RUNNER_CONTAINER/home/gha/vault-role-id"
shred -u "$TMP_ROLE_ID" 2>/dev/null || rm -f "$TMP_ROLE_ID"
incus exec "$RUNNER_CONTAINER" -- bash -c 'chown gha:gha /home/gha/vault-role-id && chmod 600 /home/gha/vault-role-id'

# A secret_id file existing on the runner container doesn't mean it's
# still valid — if vault was destroyed and recreated (its own data,
# including every previously-issued secret_id, doesn't survive that),
# the file is a stale leftover that will fail to log in. Checking the
# secret_id's actual validity against the live vault instance, not just
# whether the file happens to exist, catches that case.
NEED_NEW_SECRET_ID=true
if incus exec "$RUNNER_CONTAINER" -- test -f /home/gha/vault-secret-id; then
    EXISTING_SECRET_ID="$(incus exec "$RUNNER_CONTAINER" -- cat /home/gha/vault-secret-id)"
    LOOKUP_CODE="$(curl -sk -o /dev/null -w '%{http_code}' -X POST "${VAULT_URL}/v1/auth/approle/role/runner/secret-id/lookup" \
        -H "X-Vault-Token: ${VAULT_ROOT_TOKEN}" -d "{\"secret_id\":\"${EXISTING_SECRET_ID}\"}")"
    [ "$LOOKUP_CODE" = "200" ] && NEED_NEW_SECRET_ID=false
fi

if [ "$NEED_NEW_SECRET_ID" = false ]; then
    log "runner's existing vault secret_id is still valid, skipping generation"
else
    log "runner's vault secret_id is missing or no longer valid (e.g. vault was rebuilt), generating a new one"
    SECRET_ID="$(curl -sk -X POST "${VAULT_URL}/v1/auth/approle/role/runner/secret-id" -H "X-Vault-Token: ${VAULT_ROOT_TOKEN}" \
        | python3 -c 'import json,sys; print(json.load(sys.stdin)["data"]["secret_id"])')"
    TMP_SECRET_ID="$(mktemp)"
    printf '%s' "$SECRET_ID" > "$TMP_SECRET_ID"
    incus file push "$TMP_SECRET_ID" "$RUNNER_CONTAINER/home/gha/vault-secret-id"
    shred -u "$TMP_SECRET_ID" 2>/dev/null || rm -f "$TMP_SECRET_ID"
    incus exec "$RUNNER_CONTAINER" -- bash -c 'chown gha:gha /home/gha/vault-secret-id && chmod 600 /home/gha/vault-secret-id'
fi

# Clean up any pre-Vault deployment's standing key file — the whole point
# of this migration is that it shouldn't exist anymore.
incus exec "$RUNNER_CONTAINER" -- bash -c 'test -f /home/gha/app-private-key.pem && shred -u /home/gha/app-private-key.pem || true'

log "writing the ephemeral register/run/deregister loop"
CYCLE_SCRIPT="$(mktemp)"
cat > "$CYCLE_SCRIPT" <<EOF
#!/usr/bin/env bash
set -uo pipefail
cd /home/gha/actions-runner

APP_ID="${GITHUB_APP_ID}"
INSTALLATION_ID="${GITHUB_APP_INSTALLATION_ID}"
OWNER="${GITHUB_OWNER}"
REPO="${GITHUB_REPO}"
VAULT_URL="${VAULT_URL}"
VAULT_KV_PATH="${VAULT_KV_PATH}"

b64() { openssl base64 -A | tr '+/' '-_' | tr -d '='; }

# Fetches the GitHub App private key fresh from Vault into tmpfs (never
# persistent disk) for exactly one signing operation, then shreds it. No
# standing copy of this key exists anywhere on this container between
# cycles — only the Vault AppRole credentials (role_id + secret_id) do,
# and those are individually revocable/rotatable in Vault without touching
# the underlying GitHub App key at all.
fetch_private_key() {
    local role_id secret_id vault_token key_path
    role_id="\$(cat /home/gha/vault-role-id)"
    secret_id="\$(cat /home/gha/vault-secret-id)"
    vault_token="\$(curl -sk -X POST "\${VAULT_URL}/v1/auth/approle/login" \\
        -d "{\\"role_id\\":\\"\${role_id}\\",\\"secret_id\\":\\"\${secret_id}\\"}" \\
        | jq -r .auth.client_token)"
    [ -n "\$vault_token" ] && [ "\$vault_token" != "null" ] || return 1

    key_path="/dev/shm/gha-app-key-\$\$.pem"
    curl -sk -H "X-Vault-Token: \${vault_token}" "\${VAULT_URL}/v1/\${VAULT_KV_PATH}" \\
        | jq -r .data.data.private_key > "\$key_path"
    [ -s "\$key_path" ] || { rm -f "\$key_path"; return 1; }
    chmod 600 "\$key_path"
    echo "\$key_path"
}

mint_registration_token() {
    local now iat exp header payload unsigned sig jwt installation_token private_key
    private_key="\$(fetch_private_key)" || return 1

    now=\$(date +%s)
    iat=\$((now - 60))
    exp=\$((now + 300))
    header='{"alg":"RS256","typ":"JWT"}'
    payload="{\\"iat\\":\${iat},\\"exp\\":\${exp},\\"iss\\":\${APP_ID}}"
    unsigned="\$(printf '%s' "\$header" | b64).\$(printf '%s' "\$payload" | b64)"
    sig="\$(printf '%s' "\$unsigned" | openssl dgst -sha256 -sign "\$private_key" | b64)"
    jwt="\${unsigned}.\${sig}"
    shred -u "\$private_key" 2>/dev/null || rm -f "\$private_key"

    installation_token="\$(curl -sf -X POST \\
        -H "Authorization: Bearer \${jwt}" \\
        -H "Accept: application/vnd.github+json" \\
        "https://api.github.com/app/installations/\${INSTALLATION_ID}/access_tokens" \\
        | jq -r .token)"
    [ -n "\$installation_token" ] && [ "\$installation_token" != "null" ] || return 1

    curl -sf -X POST \\
        -H "Authorization: Bearer \${installation_token}" \\
        -H "Accept: application/vnd.github+json" \\
        "https://api.github.com/repos/\${OWNER}/\${REPO}/actions/runners/registration-token" \\
        | jq -r .token
}

while true; do
    echo "[runner-cycle] minting registration token"
    REG_TOKEN="\$(mint_registration_token)"
    if [ -z "\$REG_TOKEN" ] || [ "\$REG_TOKEN" = "null" ]; then
        echo "[runner-cycle] failed to mint a registration token, retrying in 30s"
        sleep 30
        continue
    fi
    RUNNER_NAME="ephemeral-\$(od -An -N4 -tx4 /dev/urandom | tr -d ' ')"

    echo "[runner-cycle] registering as \${RUNNER_NAME}"
    ./config.sh --url "https://github.com/\${OWNER}/\${REPO}" \\
        --token "\$REG_TOKEN" \\
        --name "\$RUNNER_NAME" \\
        --labels "cicd-trusted" \\
        --ephemeral --unattended --replace

    echo "[runner-cycle] waiting for a job"
    ./run.sh || true

    echo "[runner-cycle] job cycle complete, re-registering"
    sleep 2
done
EOF
incus file push "$CYCLE_SCRIPT" "$RUNNER_CONTAINER/home/gha/runner-cycle.sh"
rm -f "$CYCLE_SCRIPT"
incus exec "$RUNNER_CONTAINER" -- bash -c 'chown gha:gha /home/gha/runner-cycle.sh && chmod 700 /home/gha/runner-cycle.sh'

log "provisioning the runner's SSH key for reaching this host (runs vendor-images imports only, nothing else)"
if incus exec "$RUNNER_CONTAINER" -- test -f /home/gha/.ssh/id_ed25519; then
    log "runner SSH key already exists, skipping generation"
else
    incus exec "$RUNNER_CONTAINER" -- bash -c '
        mkdir -p /home/gha/.ssh
        ssh-keygen -t ed25519 -N "" -f /home/gha/.ssh/id_ed25519 -C "gha@runner" -q
        chown -R gha:gha /home/gha/.ssh
        chmod 700 /home/gha/.ssh
        chmod 600 /home/gha/.ssh/id_ed25519
    '
fi

RUNNER_SSH_PUBKEY="$(incus exec "$RUNNER_CONTAINER" -- cat /home/gha/.ssh/id_ed25519.pub)"
DEPLOY_USER="${SUDO_USER:-$USER}"
DEPLOY_HOME="$(getent passwd "$DEPLOY_USER" | cut -d: -f6)"
DISPATCH_PATH="${DEPLOY_HOME}/secure-infra/scripts/services/registry/runner-dispatch.sh"
FORCED_COMMAND="command=\"${DISPATCH_PATH}\",no-port-forwarding,no-X11-forwarding,no-agent-forwarding,no-pty"
AUTHORIZED_KEYS="${DEPLOY_HOME}/.ssh/authorized_keys"

# Unconditional remove-then-add, same idempotent pattern n8n's own
# authorized_keys entry uses (scripts/services/n8n/10-install.sh) — a
# redeploy always picks up a changed dispatcher path or grammar instead
# of leaving a stale forced-command in place.
log "ensuring the runner's public key is in ${AUTHORIZED_KEYS} (forced-command: runner-dispatch.sh only)"
# The tmp-file redirect has to happen INSIDE the sudo'd shell, not this
# (root, since the whole script runs under `sudo`) one — a redirect set
# up by the parent shell creates the file as root regardless of which
# user the piped command runs as, and `mv` preserves that root
# ownership onto the final file, silently breaking every future write by
# the deploy user (confirmed live: this exact bug, copied from this same
# pattern, left n8n's authorized_keys entry owned by root the first time
# this ran against an already-existing file).
if [ -f "$AUTHORIZED_KEYS" ]; then
    sudo -u "$DEPLOY_USER" bash -c "grep -vF 'gha@runner' '$AUTHORIZED_KEYS' > '${AUTHORIZED_KEYS}.tmp' || true; mv '${AUTHORIZED_KEYS}.tmp' '$AUTHORIZED_KEYS'"
fi
echo "${FORCED_COMMAND} ${RUNNER_SSH_PUBKEY}" | sudo -u "$DEPLOY_USER" tee -a "$AUTHORIZED_KEYS" >/dev/null

log "installing the systemd service"
SERVICE_FILE="$(mktemp)"
cat > "$SERVICE_FILE" <<'EOF'
[Unit]
Description=Ephemeral GitHub Actions runner
After=network-online.target docker.service
Wants=network-online.target

[Service]
Type=simple
User=gha
WorkingDirectory=/home/gha/actions-runner
ExecStart=/home/gha/runner-cycle.sh
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
EOF
incus file push "$SERVICE_FILE" "$RUNNER_CONTAINER/etc/systemd/system/gha-runner.service"
rm -f "$SERVICE_FILE"
# `enable --now` alone doesn't restart an already-running service, so an
# edit to runner-cycle.sh (or this systemd unit) would silently keep the
# old process running in memory until the container next rebooted — hit
# this directly migrating the GitHub App key to Vault, where the running
# service kept using the pre-migration script until explicitly restarted.
incus exec "$RUNNER_CONTAINER" -- bash -c 'systemctl daemon-reload && systemctl enable gha-runner && systemctl restart gha-runner'

log "done. Check registration: incus exec $RUNNER_CONTAINER -- journalctl -u gha-runner -f"
