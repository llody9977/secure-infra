#!/usr/bin/env bash
# Stands up DefectDojo in mgmt: the SSOT for vulnerability/inventory
# oversight across every scan this repo runs. A governance/oversight tool
# belongs alongside the other shared core services (DNS, and later
# CA/IdP/IGA) — not in app-internal, which is reserved for actually
# deployed applications, not pipeline tooling.
#
# Deployed via DefectDojo's own documented docker-compose method, pinned to
# a specific git tag *and* verified against the exact commit it resolves
# to (not just trusting the tag string) — same reasoning as every other
# pinned version in this repo. All secrets (Django secret key, credential
# encryption key, DB password, admin password) are freshly generated here,
# never the weak defaults baked into DefectDojo's own compose file.
set -euo pipefail
exec </dev/null   # never block on stdin — some remote-exec transports don't inherit /dev/null reliably
cd "$(dirname "${BASH_SOURCE[0]}")"
source ../lib.sh
source ../../../config/common.env
source ../../../config/networks/zones.env
source ../../../config/dns/hosts.env
source ../../../config/defectdojo.env
source ../../../config/vault.env

DEFECTDOJO_CONTAINER="defectdojo"
DEFECTDOJO_ZONE="$(host_entry_for "$DEFECTDOJO_CONTAINER" | cut -d: -f1)"
DEFECTDOJO_ADDRESS="$(resolve_host_ip "$DEFECTDOJO_CONTAINER")"
DEFECTDOJO_FQDN="defectdojo.${DOMAIN}"
REPO_URL="https://github.com/DefectDojo/django-DefectDojo.git"

if container_exists "$DEFECTDOJO_CONTAINER"; then
    log "container '$DEFECTDOJO_CONTAINER' already exists, skipping create"
else
    log "creating container '$DEFECTDOJO_CONTAINER' on '$DEFECTDOJO_ZONE' at $DEFECTDOJO_ADDRESS"
    incus init "$IMAGE" "$DEFECTDOJO_CONTAINER" --network "$DEFECTDOJO_ZONE"
    incus config device set "$DEFECTDOJO_CONTAINER" eth0 ipv4.address="$DEFECTDOJO_ADDRESS"
    # mysql + rabbitmq + django(uwsgi) + celerybeat + celeryworker + nginx,
    # plus a local docker-compose build — heavier than the single-process
    # services in this repo, comparable to the registry.
    incus config set "$DEFECTDOJO_CONTAINER" limits.cpu 6
    incus config set "$DEFECTDOJO_CONTAINER" limits.memory 12GiB
    incus config set "$DEFECTDOJO_CONTAINER" security.nesting true
    incus config set "$DEFECTDOJO_CONTAINER" security.privileged true
    incus start "$DEFECTDOJO_CONTAINER"
fi

log "waiting for network inside $DEFECTDOJO_CONTAINER"
for _ in $(seq 1 30); do
    if incus exec "$DEFECTDOJO_CONTAINER" -- getent hosts archive.ubuntu.com >/dev/null 2>&1; then
        break
    fi
    sleep 2
done

defectdojo_already_installed=false
if incus exec "$DEFECTDOJO_CONTAINER" -- test -d /opt/defectdojo; then
    defectdojo_already_installed=true
    log "defectdojo already installed in '$DEFECTDOJO_CONTAINER', skipping install"
fi

if [ "$defectdojo_already_installed" = true ]; then
    DD_ADMIN_PASSWORD="$(incus exec "$DEFECTDOJO_CONTAINER" -- cat /root/defectdojo-admin-password)"
else

log "installing docker + git + openssl"
incus exec "$DEFECTDOJO_CONTAINER" -- bash -c '
    apt-get update -qq
    DEBIAN_FRONTEND=noninteractive apt-get install -y docker.io docker-compose-v2 git openssl || true
    dpkg -s docker.io >/dev/null 2>&1 && dpkg -s git >/dev/null 2>&1
'

log "cloning DefectDojo ${DEFECTDOJO_VERSION} and verifying its commit"
incus exec "$DEFECTDOJO_CONTAINER" -- bash -c "
    set -e
    git clone --branch '${DEFECTDOJO_VERSION}' --depth 1 '${REPO_URL}' /opt/defectdojo
    cd /opt/defectdojo
    actual_commit=\"\$(git rev-parse HEAD)\"
    if [ \"\$actual_commit\" != '${DEFECTDOJO_COMMIT}' ]; then
        echo \"commit mismatch: expected ${DEFECTDOJO_COMMIT}, got \$actual_commit\" >&2
        exit 1
    fi
"

# DefectDojo 3.1.305's docker-compose.yml wires DD_DATABASE_URL, DD_SECRET_KEY,
# etc. into the initializer's environment block, but *not* DD_ADMIN_PASSWORD —
# confirmed by reading dojo/management/commands/complete_initialization.py's
# ensure_admin_secrets(): when DD_ADMIN_PASSWORD is unset in the process env
# it silently generates its own random 22-char password and only surfaces it
# in the initializer container's transient stdout log. Our .env sets
# DD_ADMIN_PASSWORD, but .env alone never reaches the container without an
# explicit `environment:` entry, so the admin password we generate and save
# to /root/defectdojo-admin-password was never the one actually in effect.
# Patched in-place (upstream compose file gap, not our config) so the
# initializer actually receives the password we generate and persist.
log "patching docker-compose.yml: wire DD_ADMIN_PASSWORD into initializer (upstream gap)"
incus exec "$DEFECTDOJO_CONTAINER" -- sed -i \
    '/DD_ADMIN_MAIL: "\${DD_ADMIN_USER:-admin@defectdojo.local}"/a\      DD_ADMIN_PASSWORD: "${DD_ADMIN_PASSWORD}"' \
    /opt/defectdojo/docker-compose.yml
incus exec "$DEFECTDOJO_CONTAINER" -- grep -q 'DD_ADMIN_PASSWORD: "\${DD_ADMIN_PASSWORD}"' /opt/defectdojo/docker-compose.yml

rand_secret() { incus exec "$DEFECTDOJO_CONTAINER" -- bash -c "openssl rand -base64 48 | tr -dc 'A-Za-z0-9' | head -c 32"; }

log "generating secrets (never the defaults shipped in DefectDojo's own compose file)"
DD_SECRET_KEY="$(rand_secret)"
DD_CREDENTIAL_AES_256_KEY="$(rand_secret)"
DD_DATABASE_PASSWORD="$(rand_secret)"
DD_ADMIN_PASSWORD="$(incus exec "$DEFECTDOJO_CONTAINER" -- bash -c "openssl rand -base64 24 | tr -d '=+/'")"

ENV_FILE="$(mktemp)"
cat > "$ENV_FILE" <<EOF
DD_ALLOWED_HOSTS=${DEFECTDOJO_FQDN},${DEFECTDOJO_ADDRESS},localhost
DD_SECRET_KEY=${DD_SECRET_KEY}
DD_CREDENTIAL_AES_256_KEY=${DD_CREDENTIAL_AES_256_KEY}
DD_DATABASE_PASSWORD=${DD_DATABASE_PASSWORD}
# DD_DATABASE_URL's default in docker-compose.yml is a literal hardcoded
# string ("postgresql://defectdojo:defectdojo@...") — it does NOT
# interpolate DD_DATABASE_PASSWORD into it. Setting DD_DATABASE_PASSWORD
# alone only reaches the postgres service itself (which references it
# directly); every other service (uwsgi, celery*, initializer) connects
# via DD_DATABASE_URL, so it has to be set explicitly here with the same
# password embedded, confirmed the hard way when postgres accepted the
# generated password directly but every other service's default URL still
# carried the literal "defectdojo:defectdojo" credentials.
DD_DATABASE_URL=postgresql://defectdojo:${DD_DATABASE_PASSWORD}@postgres:5432/defectdojo
DD_ADMIN_USER=admin
DD_ADMIN_PASSWORD=${DD_ADMIN_PASSWORD}
DD_ADMIN_FIRST_NAME=Admin
DD_ADMIN_LAST_NAME=User
DJANGO_VERSION=${DEFECTDOJO_VERSION}
NGINX_VERSION=${DEFECTDOJO_VERSION}
DEFECT_DOJO_OS=${DEFECTDOJO_OS}
EOF
incus file push "$ENV_FILE" "$DEFECTDOJO_CONTAINER/opt/defectdojo/.env"
rm -f "$ENV_FILE"

log "building images (compiles from the pinned source, not a pre-built tag — this takes a while)"
incus exec "$DEFECTDOJO_CONTAINER" -- bash -c 'cd /opt/defectdojo && docker compose build'

# A rebuild (e.g. switching DEFECTDOJO_OS) leaves the previous image's
# layers as unreferenced build cache — containerd keeps them on disk until
# pruned, and Trivy fs scans see them as if they were still live (found the
# hard way: switching to the alpine build initially made scanned findings
# go *up*, not down, until this prune ran — 5.2GB of stale debian-based
# layers were still sitting there). Safe to prune unconditionally here:
# nothing else on this container depends on old build cache surviving.
incus exec "$DEFECTDOJO_CONTAINER" -- docker builder prune -af >/dev/null
incus exec "$DEFECTDOJO_CONTAINER" -- docker image prune -af >/dev/null

log "starting DefectDojo (HTTPS override: self-signed cert generated by the nginx container)"
incus exec "$DEFECTDOJO_CONTAINER" -- bash -c \
    'cd /opt/defectdojo && docker compose -f docker-compose.yml -f docker-compose.override.https.yml up -d'

log "waiting for the one-shot initializer to finish setting up the DB/admin user"
for _ in $(seq 1 60); do
    state="$(incus exec "$DEFECTDOJO_CONTAINER" -- bash -c 'cd /opt/defectdojo && docker compose ps initializer --format "{{.State}}"' 2>/dev/null || true)"
    if [ "$state" = "exited" ]; then
        break
    fi
    sleep 5
done
exit_code="$(incus exec "$DEFECTDOJO_CONTAINER" -- bash -c 'cd /opt/defectdojo && docker inspect --format "{{.State.ExitCode}}" $(docker compose ps -a -q initializer)')"
if [ "$exit_code" != "0" ]; then
    echo "initializer exited with code $exit_code — check: incus exec $DEFECTDOJO_CONTAINER -- docker compose -f /opt/defectdojo/docker-compose.yml logs initializer" >&2
    exit 1
fi

TMP_PW_FILE="$(mktemp)"
echo "$DD_ADMIN_PASSWORD" > "$TMP_PW_FILE"
incus file push "$TMP_PW_FILE" "$DEFECTDOJO_CONTAINER/root/defectdojo-admin-password"
incus exec "$DEFECTDOJO_CONTAINER" -- chmod 600 /root/defectdojo-admin-password
rm -f "$TMP_PW_FILE"

fi  # end of "$defectdojo_already_installed" = false — fresh-install-only steps

# Additive: also into Vault for a single secrets inventory, same as
# Harbor's admin password (see registry/10-install.sh) — doesn't change
# how DefectDojo itself boots/authenticates, which still reads the
# in-container file.
VAULT_ADDRESS="$(resolve_host_ip vault)"
VAULT_URL="https://${VAULT_ADDRESS}:8200"
VAULT_ROOT_TOKEN="$(incus exec vault -- python3 -c "import json; print(json.load(open('/root/vault-init-credentials.json'))['root_token'])")"
DD_ADMIN_KV_CODE="$(curl -sk -o /dev/null -w '%{http_code}' "${VAULT_URL}/v1/secret/data/defectdojo/admin-creds" -H "X-Vault-Token: ${VAULT_ROOT_TOKEN}")"
if [ "$DD_ADMIN_KV_CODE" != "200" ]; then
    log "writing defectdojo's admin password into vault (secret/data/defectdojo/admin-creds)"
    python3 -c "
import json, ssl, urllib.request
ctx = ssl.create_default_context()
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE
data = json.dumps({'data': {'username': 'admin', 'password': '${DD_ADMIN_PASSWORD}'}}).encode()
req = urllib.request.Request('${VAULT_URL}/v1/secret/data/defectdojo/admin-creds', data=data,
    headers={'X-Vault-Token': '${VAULT_ROOT_TOKEN}', 'Content-Type': 'application/json'}, method='POST')
urllib.request.urlopen(req, context=ctx, timeout=30)
"
fi

log "done. UI: https://${DEFECTDOJO_FQDN}:8443 — admin password in /root/defectdojo-admin-password inside '$DEFECTDOJO_CONTAINER' (600, root-only, never committed)"
