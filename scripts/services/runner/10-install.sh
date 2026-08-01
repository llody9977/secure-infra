#!/usr/bin/env bash
# Stands up an ephemeral GitHub Actions self-hosted runner in cicd-trusted,
# registered against config/runner.env's repo. "Ephemeral" means: register,
# run exactly one job, deregister, repeat — a compromised or misconfigured
# job can't taint the next one. Registration tokens are minted on demand
# from a GitHub App (App ID + private key), never a static long-lived PAT.
#
# The App's private key is NOT config — it's pushed directly from a file on
# this host (see docs/DEPLOYMENT.md for how it gets here) and never
# committed to git.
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
PRIVATE_KEY_SRC="$HOME/secure-pipeline-runner-key.pem"

if [ ! -f "$PRIVATE_KEY_SRC" ]; then
    echo "Missing $PRIVATE_KEY_SRC — copy the GitHub App's private key here first:" >&2
    echo "  scp ~/Downloads/secure-pipeline-runner.*.private-key.pem <this-host>:secure-pipeline-runner-key.pem" >&2
    exit 1
fi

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

log "trusting the registry's cert so job steps can docker push/pull over TLS"
TMP_CERT="$(mktemp)"
incus file pull "registry/etc/harbor/ssl/${REGISTRY_FQDN}.crt" "$TMP_CERT"
incus file push "$TMP_CERT" "$RUNNER_CONTAINER/usr/local/share/ca-certificates/registry-$(echo "$DOMAIN" | tr '.' '-').crt"
rm -f "$TMP_CERT"
incus exec "$RUNNER_CONTAINER" -- bash -c 'update-ca-certificates && systemctl restart docker'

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

log "pushing the GitHub App private key (never committed to git)"
incus file push "$PRIVATE_KEY_SRC" "$RUNNER_CONTAINER/home/gha/app-private-key.pem"
incus exec "$RUNNER_CONTAINER" -- bash -c 'chown gha:gha /home/gha/app-private-key.pem && chmod 600 /home/gha/app-private-key.pem'
# Now that it's safely inside the container (600, owned by gha, never
# committed to git), don't leave a second plaintext copy sitting on the
# host indefinitely.
shred -u "$PRIVATE_KEY_SRC" 2>/dev/null || rm -f "$PRIVATE_KEY_SRC"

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
PRIVATE_KEY="/home/gha/app-private-key.pem"

b64() { openssl base64 -A | tr '+/' '-_' | tr -d '='; }

mint_registration_token() {
    local now iat exp header payload unsigned sig jwt installation_token
    now=\$(date +%s)
    iat=\$((now - 60))
    exp=\$((now + 300))
    header='{"alg":"RS256","typ":"JWT"}'
    payload="{\\"iat\\":\${iat},\\"exp\\":\${exp},\\"iss\\":\${APP_ID}}"
    unsigned="\$(printf '%s' "\$header" | b64).\$(printf '%s' "\$payload" | b64)"
    sig="\$(printf '%s' "\$unsigned" | openssl dgst -sha256 -sign "\$PRIVATE_KEY" | b64)"
    jwt="\${unsigned}.\${sig}"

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
incus exec "$RUNNER_CONTAINER" -- bash -c 'systemctl daemon-reload && systemctl enable --now gha-runner'

log "done. Check registration: incus exec $RUNNER_CONTAINER -- journalctl -u gha-runner -f"
