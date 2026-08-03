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
source ../../../config/vendor_images.env

DEFECTDOJO_CONTAINER="defectdojo"
DEFECTDOJO_ZONE="$(host_entry_for "$DEFECTDOJO_CONTAINER" | cut -d: -f1)"
DEFECTDOJO_ADDRESS="$(resolve_host_ip "$DEFECTDOJO_CONTAINER")"
DEFECTDOJO_FQDN="defectdojo.${DOMAIN}"
# The name actually typed into a browser — "aspm", not the vendor/product
# name, same reasoning that made "registry" the LAN-facing name for
# Harbor and "idp" for Authentik. A second DNS A record for the exact
# same IP (config/dns/hosts.env), not a container rename: DEFECTDOJO_FQDN
# above stays "defectdojo.${DOMAIN}" for this script's own internal
# self-checks, since renaming the container itself would be a much
# bigger, riskier change than what was actually being asked for.
DEFECTDOJO_EXTERNAL_FQDN="aspm.${DOMAIN}"
REGISTRY_FQDN="registry.${DOMAIN}"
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
DD_ALLOWED_HOSTS=${DEFECTDOJO_FQDN},${DEFECTDOJO_EXTERNAL_FQDN},${DEFECTDOJO_ADDRESS},localhost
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

# DD_ALLOWED_HOSTS specifically (not the rest of .env — those are secrets
# that must never rotate on an idempotent re-run) needs to stay correct
# even on an already-installed instance: the fresh-install block above
# only ever writes .env once, so an already-running container never
# picked up DEFECTDOJO_EXTERNAL_FQDN when it was added after the fact —
# confirmed live, this is exactly what left aspm.${DOMAIN} 400ing with
# Django's own ALLOWED_HOSTS rejection after the rename, even though
# DNS/ingress routing was already correct. Only actually restarts
# anything when the value is genuinely out of date.
DESIRED_ALLOWED_HOSTS="DD_ALLOWED_HOSTS=${DEFECTDOJO_FQDN},${DEFECTDOJO_EXTERNAL_FQDN},${DEFECTDOJO_ADDRESS},localhost"
CURRENT_ALLOWED_HOSTS="$(incus exec "$DEFECTDOJO_CONTAINER" -- grep '^DD_ALLOWED_HOSTS=' /opt/defectdojo/.env 2>/dev/null || true)"
if [ "$CURRENT_ALLOWED_HOSTS" != "$DESIRED_ALLOWED_HOSTS" ]; then
    log "DD_ALLOWED_HOSTS out of date on '$DEFECTDOJO_CONTAINER' (was: ${CURRENT_ALLOWED_HOSTS:-unset}) — updating and recreating the app services"
    incus exec "$DEFECTDOJO_CONTAINER" -- sed -i "s|^DD_ALLOWED_HOSTS=.*|${DESIRED_ALLOWED_HOSTS}|" /opt/defectdojo/.env
    # `docker compose restart` restarts the same process with whatever
    # environment it was originally created with — it does NOT re-read
    # .env at all. Confirmed live: after a restart, `docker exec ... env`
    # on uwsgi still showed the OLD DD_ALLOWED_HOSTS value, and
    # aspm.${DOMAIN} kept 400ing. `up -d` recreates each container fresh
    # from the current .env, which is what's actually needed here.
    incus exec "$DEFECTDOJO_CONTAINER" -- bash -c \
        'cd /opt/defectdojo && docker compose -f docker-compose.yml -f docker-compose.override.https.yml up -d uwsgi nginx celerybeat celeryworker'
else
    log "DD_ALLOWED_HOSTS already up to date, skipping"
fi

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

# --- Vendor-images retrofit: route DefectDojo's own images through the
# same quarantine->trusted pipeline application images use, then run from
# `trusted` instead of pulling postgres/valkey directly or running the
# just-built django/nginx images straight off the local build. Checked
# against the RUNNING containers' actual images, not just compose file
# text (see registry/10-install.sh's identical fix for why: a prior run
# can rewrite the file and then fail before `up -d` runs, leaving the
# file and the running containers disagreeing).
DEFECTDOJO_IMAGE_COUNT=6  # nginx, uwsgi, celerybeat, celeryworker, postgres, valkey (initializer is one-shot, excluded)
RUNNING_FROM_TRUSTED="$(incus exec "$DEFECTDOJO_CONTAINER" -- bash -c "cd /opt/defectdojo && docker compose ps --format '{{.Image}}' | grep -c '${REGISTRY_FQDN}/trusted/' || true")"
log "checking whether defectdojo's containers are already running from trusted (${RUNNING_FROM_TRUSTED:-0}/${DEFECTDOJO_IMAGE_COUNT})"
if [ "${RUNNING_FROM_TRUSTED:-0}" -eq "$DEFECTDOJO_IMAGE_COUNT" ]; then
    log "defectdojo's containers already run from trusted, skipping vendor-images retrofit"
else
    log "importing and promoting defectdojo's sidecar images (postgres, valkey)"
    ../registry/import-and-promote-vendor-images.sh defectdojo

    # The django/uwsgi/celerybeat/celeryworker/initializer services all
    # share one built image; nginx is the other. Both are tagged locally
    # under DefectDojo's own upstream-style names — import-and-promote-
    # local-image.sh's own already_promoted() check means this is a no-op
    # (no rebuild, no re-promote attempt against trusted's immutable tags)
    # whenever this exact version has already been promoted before, which
    # is what lets a same-version re-run skip straight to the repoint below
    # without ever needing `docker compose build` again.
    log "importing and promoting defectdojo's own built images (django, nginx)"
    ../registry/import-and-promote-local-image.sh "$DEFECTDOJO_CONTAINER" \
        "defectdojo/defectdojo-django:${DEFECTDOJO_VERSION}" "defectdojo-django:${DEFECTDOJO_VERSION}"
    ../registry/import-and-promote-local-image.sh "$DEFECTDOJO_CONTAINER" \
        "defectdojo/defectdojo-nginx:${DEFECTDOJO_VERSION}" "defectdojo-nginx:${DEFECTDOJO_VERSION}"

    # Unlike Harbor's own repoint (registry/10-install.sh), defectdojo
    # cannot `docker login`/`docker compose pull` from registry.home.arap
    # at all — confirmed live ("context deadline exceeded"): mgmt-zone
    # containers have no path into cicd-trusted:443, only the ingress zone
    # does (see ingress/10-install.sh's ACL exception). So every image
    # trusted needs to end up here via export-trusted-image.sh (docker
    # save/load over `incus file`, not the network) BEFORE the repoint,
    # and `docker compose pull` is skipped entirely afterward — compose's
    # default pull_policy is "missing", so `up -d` uses what's already
    # tagged locally and never tries to reach the registry itself.
    log "fetching trusted images for defectdojo via the registry container (defectdojo itself has no network path to it)"
    ../registry/export-trusted-image.sh "defectdojo-django:${DEFECTDOJO_VERSION}" "$DEFECTDOJO_CONTAINER"
    ../registry/export-trusted-image.sh "defectdojo-nginx:${DEFECTDOJO_VERSION}" "$DEFECTDOJO_CONTAINER"
    for entry in $VENDOR_IMAGES; do
        entry_service="${entry%%:*}"
        [ "$entry_service" = "defectdojo" ] || continue
        rest="${entry#*:}"
        image_name="${rest%%:*}"
        upstream_ref="${rest#*:}"
        tag="${upstream_ref##*:}"
        ../registry/export-trusted-image.sh "${image_name}:${tag}" "$DEFECTDOJO_CONTAINER"
    done

    log "repointing defectdojo's compose file to reference trusted"
    incus exec "$DEFECTDOJO_CONTAINER" -- sed -i \
        -e "s|image: \"defectdojo/defectdojo-django:\${DJANGO_VERSION:-latest}\"|image: \"${REGISTRY_FQDN}/trusted/defectdojo-django:\${DJANGO_VERSION:-latest}\"|" \
        -e "s|image: \"defectdojo/defectdojo-nginx:\${NGINX_VERSION:-latest}\"|image: \"${REGISTRY_FQDN}/trusted/defectdojo-nginx:\${NGINX_VERSION:-latest}\"|" \
        /opt/defectdojo/docker-compose.yml

    for entry in $VENDOR_IMAGES; do
        entry_service="${entry%%:*}"
        [ "$entry_service" = "defectdojo" ] || continue
        rest="${entry#*:}"
        image_name="${rest%%:*}"
        upstream_ref="${rest#*:}"
        tag="${upstream_ref##*:}"
        incus exec "$DEFECTDOJO_CONTAINER" -- sed -i \
            "s|image: ${upstream_ref}\(@sha256:[a-f0-9]*\)\?|image: ${REGISTRY_FQDN}/trusted/${image_name}:${tag}|" \
            /opt/defectdojo/docker-compose.yml
    done

    log "recreating defectdojo's stack (images already local via the export step above, no pull needed or possible)"
    # Retries once on failure: docker compose recreating several services
    # at once can lose a rename-then-recreate race on a container name
    # (confirmed live -- "up -d" failed with "name ... already in use by
    # container <id>", where <id> was that exact service's own
    # just-renamed old container, not yet fully torn down when compose
    # tried to create the replacement under the original name). The old
    # container does finish being removed moments later regardless of
    # this command's own exit code, so simply re-running the identical,
    # idempotent command resolves it without needing to hand-diagnose or
    # manually clean up orphaned containers.
    incus exec "$DEFECTDOJO_CONTAINER" -- bash -c 'cd /opt/defectdojo && docker compose -f docker-compose.yml -f docker-compose.override.https.yml up -d' \
        || incus exec "$DEFECTDOJO_CONTAINER" -- bash -c 'cd /opt/defectdojo && docker compose -f docker-compose.yml -f docker-compose.override.https.yml up -d'

    log "waiting for defectdojo to come back up"
    for _ in $(seq 1 30); do
        code="$(incus exec "$DEFECTDOJO_CONTAINER" -- curl -sk -o /dev/null -w '%{http_code}' "https://${DEFECTDOJO_FQDN}/login" || true)"
        [ "$code" = "200" ] && break
        sleep 3
    done
fi

log "done. UI: https://${DEFECTDOJO_EXTERNAL_FQDN} (via ingress, LAN-reachable) — admin password in /root/defectdojo-admin-password inside '$DEFECTDOJO_CONTAINER' (600, root-only, never committed)"
