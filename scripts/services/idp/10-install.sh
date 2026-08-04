#!/usr/bin/env bash
# Stands up Authentik in mgmt: the identity provider for SSO across
# Harbor, DefectDojo, and Vault (n8n's forward-auth is separate — it needs
# ingress to stop treating n8n as pure L4 passthrough, tracked as its own
# follow-up). Deployed via Authentik's own documented docker-compose
# method (server/worker/postgresql/redis), pinned to a specific release
# tag — same reasoning as every other pinned version in this repo.
#
# TLS starts on Authentik's own auto-generated self-signed cert, same as
# every other service in this repo did on first boot (Harbor, Vault, n8n
# all started self-signed and got a Vault-PKI-issued cert as a distinct,
# separately-verified follow-up) — the exact mechanism for binding a
# custom cert to Authentik's own web listener needs confirming against
# the live instance's actual certificate-management API/UI rather than
# guessed blind, so that swap is deliberately a follow-up here too.
#
# All secrets (Django-style secret key, Postgres password, bootstrap
# password/token) are freshly generated here and written to Vault KV, same
# as every other service's admin/root credentials in this repo.
set -euo pipefail
exec </dev/null   # never block on stdin — some remote-exec transports don't inherit /dev/null reliably
cd "$(dirname "${BASH_SOURCE[0]}")"
source ../lib.sh
source ../../../config/common.env
source ../../../config/networks/zones.env
source ../../../config/dns/hosts.env
source ../../../config/idp.env
source ../../../config/vault.env
source ../../../config/vendor_images.env

IDP_CONTAINER="idp"
IDP_ZONE="$(host_entry_for "$IDP_CONTAINER" | cut -d: -f1)"
IDP_ADDRESS="$(resolve_host_ip "$IDP_CONTAINER")"
IDP_FQDN="idp.${DOMAIN}"
REGISTRY_FQDN="registry.${DOMAIN}"

if container_exists "$IDP_CONTAINER"; then
    log "container '$IDP_CONTAINER' already exists, skipping create"
else
    log "creating container '$IDP_CONTAINER' on '$IDP_ZONE' at $IDP_ADDRESS"
    incus init "$IMAGE" "$IDP_CONTAINER" --network "$IDP_ZONE"
    incus config device set "$IDP_CONTAINER" eth0 ipv4.address="$IDP_ADDRESS"
    # server + worker + postgresql + redis, comparable to DefectDojo/Harbor,
    # not the single-process services in this repo (n8n, Vault, dns01).
    incus config set "$IDP_CONTAINER" limits.cpu 4
    incus config set "$IDP_CONTAINER" limits.memory 6GiB
    incus config set "$IDP_CONTAINER" security.nesting true
    incus config set "$IDP_CONTAINER" security.privileged true
    incus start "$IDP_CONTAINER"
fi

log "waiting for network inside $IDP_CONTAINER"
for _ in $(seq 1 30); do
    if incus exec "$IDP_CONTAINER" -- getent hosts archive.ubuntu.com >/dev/null 2>&1; then
        break
    fi
    sleep 2
done

idp_already_installed=false
if incus exec "$IDP_CONTAINER" -- test -d /opt/idp; then
    idp_already_installed=true
    log "authentik already installed in '$IDP_CONTAINER', skipping install"
fi

if [ "$idp_already_installed" = true ]; then
    AUTHENTIK_BOOTSTRAP_PASSWORD="$(incus exec "$IDP_CONTAINER" -- cat /root/idp-bootstrap-password)"
    AUTHENTIK_BOOTSTRAP_TOKEN="$(incus exec "$IDP_CONTAINER" -- cat /root/idp-bootstrap-token)"
else

log "installing docker + openssl"
incus exec "$IDP_CONTAINER" -- bash -c '
    apt-get update -qq
    DEBIAN_FRONTEND=noninteractive apt-get install -y docker.io docker-compose-v2 openssl || true
    dpkg -s docker.io >/dev/null 2>&1
'

log "generating secrets (never the defaults shipped in authentik's own docs)"
rand_secret() { incus exec "$IDP_CONTAINER" -- bash -c "openssl rand -base64 48 | tr -dc 'A-Za-z0-9' | head -c 32"; }
AUTHENTIK_SECRET_KEY="$(rand_secret)"
AUTHENTIK_PG_PASSWORD="$(rand_secret)"
AUTHENTIK_BOOTSTRAP_PASSWORD="$(incus exec "$IDP_CONTAINER" -- bash -c "openssl rand -base64 24 | tr -d '=+/'")"
AUTHENTIK_BOOTSTRAP_TOKEN="$(incus exec "$IDP_CONTAINER" -- bash -c "openssl rand -hex 32")"

log "creating /opt/idp and writing docker-compose.yml + .env"
incus exec "$IDP_CONTAINER" -- mkdir -p /opt/idp

COMPOSE_FILE="$(mktemp)"
cat > "$COMPOSE_FILE" <<'EOF'
services:
  postgresql:
    image: ${POSTGRES_IMAGE}
    restart: unless-stopped
    healthcheck:
      test: ["CMD-SHELL", "pg_isready -d ${PG_DB:-authentik} -U ${PG_USER:-authentik}"]
      start_period: 20s
      interval: 30s
      retries: 5
      timeout: 5s
    volumes:
      - database:/var/lib/postgresql/data
    environment:
      # postgres:18's entrypoint fatally rejects the classic
      # /var/lib/postgresql/data mount unless PGDATA is set explicitly to
      # match it (otherwise it treats an already-populated volume there as
      # a stray leftover from the pre-18 default layout and refuses to
      # start) — confirmed live (container stuck in a restart loop,
      # "Error: in 18+, these Docker images are configured to store
      # database data in a format..."). DefectDojo's own working postgres
      # service (registry/10-install.sh via its own compose file) sets
      # this same var for the same reason.
      PGDATA: /var/lib/postgresql/data
      POSTGRES_PASSWORD: ${PG_PASS:?database password required}
      POSTGRES_USER: ${PG_USER:-authentik}
      POSTGRES_DB: ${PG_DB:-authentik}

  redis:
    image: ${REDIS_IMAGE}
    command: --save 60 1 --loglevel warning
    restart: unless-stopped
    healthcheck:
      test: ["CMD-SHELL", "valkey-cli ping | grep PONG"]
      start_period: 20s
      interval: 30s
      retries: 5
      timeout: 3s
    volumes:
      - redis:/data

  server:
    image: ${AUTHENTIK_IMAGE}:${AUTHENTIK_TAG}
    restart: unless-stopped
    command: server
    environment:
      AUTHENTIK_REDIS__HOST: redis
      AUTHENTIK_POSTGRESQL__HOST: postgresql
      AUTHENTIK_POSTGRESQL__USER: ${PG_USER:-authentik}
      AUTHENTIK_POSTGRESQL__NAME: ${PG_DB:-authentik}
      AUTHENTIK_POSTGRESQL__PASSWORD: ${PG_PASS}
    env_file:
      - .env
    volumes:
      - media:/media
      - certs:/certs
      - custom-templates:/templates
    ports:
      - "9000:9000"
      - "9443:9443"
      # 443:9443 is a real bug fix, not redundant with 9443:9443 above:
      # Authentik builds every URL it returns (issuer,
      # authorization_endpoint, ...) by echoing back whatever host:port
      # the REQUEST arrived on — it has no fixed "canonical external
      # hostname" setting (confirmed live: AUTHENTIK_HOST doesn't affect
      # this). Harbor/Vault's own server-side discovery fetch has to
      # reach idp somehow from inside the zone, and port 9443 is what
      # mgmt-acl opened for that — but Authentik then hands the BROWSER
      # back a :9443 URL too, and port 9443 was never exposed to the LAN
      # (only ingress's port 443 is), so the browser can't complete the
      # redirect at all — confirmed live, this is exactly what broke
      # Harbor's login button. Giving idp its own 443 listener (bypassing
      # ingress for intra-zone traffic, same pattern Harbor/Vault/n8n's
      # own internal listen ports already use) means BOTH the
      # server-side discovery call and the browser's redirect use the
      # exact same host:port, so Authentik echoes back something both
      # sides can actually reach.
      - "443:9443"
    depends_on:
      - postgresql
      - redis

  worker:
    image: ${AUTHENTIK_IMAGE}:${AUTHENTIK_TAG}
    restart: unless-stopped
    command: worker
    environment:
      AUTHENTIK_REDIS__HOST: redis
      AUTHENTIK_POSTGRESQL__HOST: postgresql
      AUTHENTIK_POSTGRESQL__USER: ${PG_USER:-authentik}
      AUTHENTIK_POSTGRESQL__NAME: ${PG_DB:-authentik}
      AUTHENTIK_POSTGRESQL__PASSWORD: ${PG_PASS}
    user: root
    env_file:
      - .env
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock
      - media:/media
      - certs:/certs
      - custom-templates:/templates
    depends_on:
      - postgresql
      - redis

volumes:
  database:
  redis:
  media:
  certs:
  custom-templates:
EOF
incus file push "$COMPOSE_FILE" "$IDP_CONTAINER/opt/idp/docker-compose.yml"
rm -f "$COMPOSE_FILE"

# Bootstrap defaults — straight from upstream, same exception every other
# service's first deploy already has (config/vendor_images.env's header
# comment): a fresh install can't pull from Harbor's `trusted` project
# before anything has ever been promoted there. The backfill+repoint
# section after idp is up (below) is what switches these to `trusted`
# once that's actually happened, matching Vault's and Harbor's own
# established pattern rather than trying to be correct in one shot here.
ENV_FILE="$(mktemp)"
cat > "$ENV_FILE" <<EOF
AUTHENTIK_IMAGE=${AUTHENTIK_IMAGE}
AUTHENTIK_TAG=${AUTHENTIK_VERSION}
POSTGRES_IMAGE=postgres:18.4-alpine
REDIS_IMAGE=valkey/valkey:9.1.0-alpine
PG_PASS=${AUTHENTIK_PG_PASSWORD}
AUTHENTIK_SECRET_KEY=${AUTHENTIK_SECRET_KEY}
AUTHENTIK_ERROR_REPORTING__ENABLED=false
AUTHENTIK_BOOTSTRAP_EMAIL=admin@${DOMAIN}
AUTHENTIK_BOOTSTRAP_PASSWORD=${AUTHENTIK_BOOTSTRAP_PASSWORD}
AUTHENTIK_BOOTSTRAP_TOKEN=${AUTHENTIK_BOOTSTRAP_TOKEN}
EOF
incus file push "$ENV_FILE" "$IDP_CONTAINER/opt/idp/.env"
rm -f "$ENV_FILE"

log "starting authentik (this pulls ${AUTHENTIK_IMAGE}:${AUTHENTIK_VERSION} plus postgres/valkey — takes a while on first run)"
incus exec "$IDP_CONTAINER" -- bash -c 'cd /opt/idp && docker compose up -d'

log "waiting for authentik's server to become healthy"
for _ in $(seq 1 60); do
    code="$(incus exec "$IDP_CONTAINER" -- curl -sk -o /dev/null -w '%{http_code}' https://localhost:9443/-/health/ready/ || true)"
    [ "$code" = "200" ] && break
    sleep 5
done
if [ "$code" != "200" ]; then
    echo "authentik did not become healthy — check: incus exec $IDP_CONTAINER -- docker compose -f /opt/idp/docker-compose.yml logs server" >&2
    exit 1
fi

TMP_PW_FILE="$(mktemp)"
echo "$AUTHENTIK_BOOTSTRAP_PASSWORD" > "$TMP_PW_FILE"
incus file push "$TMP_PW_FILE" "$IDP_CONTAINER/root/idp-bootstrap-password"
incus exec "$IDP_CONTAINER" -- chmod 600 /root/idp-bootstrap-password
rm -f "$TMP_PW_FILE"

TMP_TOKEN_FILE="$(mktemp)"
echo "$AUTHENTIK_BOOTSTRAP_TOKEN" > "$TMP_TOKEN_FILE"
incus file push "$TMP_TOKEN_FILE" "$IDP_CONTAINER/root/idp-bootstrap-token"
incus exec "$IDP_CONTAINER" -- chmod 600 /root/idp-bootstrap-token
rm -f "$TMP_TOKEN_FILE"

fi  # end of "$idp_already_installed" = false — fresh-install-only steps

# --- Backfill: import + promote idp's own 3 images (server, postgres,
# redis) into Harbor's `trusted` project, then repoint /opt/idp/.env to
# pull from there — same one-time pattern already used for Harbor's own
# v2.15.2 backfill and Vault's own image (see registry/10-install.sh and
# vault/10-install.sh). idp has no bootstrap exception of its own for the
# images themselves (Vault and Harbor both already exist by the time idp
# deploys) — but the scan step of import-and-promote-vendor-images.sh
# still hard-requires DefectDojo, which deploys AFTER idp in this round's
# dependency order (DefectDojo needs Harbor's trusted for its own
# sidecars). Same "not yet deployed, skip for now" guard as Harbor's and
# Vault's own equivalent backfills.
if ! container_exists "defectdojo"; then
    log "defectdojo not yet deployed — skipping authentik's own vendor-image backfill for now (re-run this script after defectdojo/10-install.sh)"
else
    log "importing and promoting authentik's own vendor images"
    # Not fatal on a non-zero exit: import-and-promote-vendor-images.sh
    # exits 1 whenever an image is rejected or errors, but that's a
    # correct outcome (a real CVE), not a bug -- see registry/10-
    # install.sh's own equivalent comment, where this was hit live on
    # Harbor's own bootstrap-version images. The repoint-check right
    # below already tolerates "not promoted yet" on its own.
    (cd ../registry && ./import-and-promote-vendor-images.sh idp) || log "some of authentik's own vendor images were rejected or errored (see above) -- not fatal, repoint will simply stay on the current image set for whatever didn't make it into trusted"

# Checked against the actual running containers' images, not the .env
# file's text — same reasoning as Harbor's and Vault's own equivalent
# checks: a prior run could rewrite the file and then fail before
# `docker compose up -d` ever ran, leaving the file saying "trusted"
# while the containers are still on the old images. Requires all 3,
# not just one — a partial repoint would otherwise look "done" and never
# finish.
IDP_IMAGE_COUNT="$(echo "$VENDOR_IMAGES" | grep -c '^idp:')"
IDP_RUNNING_FROM_TRUSTED="$(incus exec "$IDP_CONTAINER" -- bash -c "cd /opt/idp && docker compose ps --format '{{.Image}}' | grep -c '${REGISTRY_FQDN}/trusted/' || true")"
log "checking whether authentik's containers are already running from trusted (${IDP_RUNNING_FROM_TRUSTED:-0}/${IDP_IMAGE_COUNT})"
if [ "${IDP_RUNNING_FROM_TRUSTED:-0}" -eq "$IDP_IMAGE_COUNT" ]; then
    log "authentik's containers already run from trusted, skipping repoint"
else
    # A container not yet running from trusted doesn't mean trusted
    # actually HAS every image needed to repoint to -- confirmed live on
    # Harbor's own equivalent bug: self-promotion above can legitimately
    # reject/error (a real CVE, correct behavior) for some images, and
    # attempting the repoint anyway tries to pull references that don't
    # exist in trusted, tearing the running stack down for nothing.
    HARBOR_ADMIN_PASSWORD="$(incus exec registry -- cat /root/harbor-admin-password)"
    IDP_TRUSTED_COUNT=0
    for entry in $VENDOR_IMAGES; do
        entry_service="${entry%%:*}"
        [ "$entry_service" = "idp" ] || continue
        rest="${entry#*:}"
        image_name="${rest%%:*}"
        upstream_ref="${rest#*:}"
        tag="${upstream_ref##*:}"
        code="$(incus exec registry -- curl -sk -o /dev/null -w '%{http_code}' \
            -u "admin:${HARBOR_ADMIN_PASSWORD}" \
            "https://${REGISTRY_FQDN}/api/v2.0/projects/trusted/repositories/${image_name}/artifacts/${tag}")"
        [ "$code" = "200" ] && IDP_TRUSTED_COUNT=$((IDP_TRUSTED_COUNT + 1))
    done
    log "checking whether trusted actually has all of authentik's own images yet (${IDP_TRUSTED_COUNT}/${IDP_IMAGE_COUNT})"
    if [ "$IDP_TRUSTED_COUNT" -ne "$IDP_IMAGE_COUNT" ]; then
        log "trusted doesn't have all of authentik's own images yet — skipping repoint for now (re-run this script once every image has been promoted)"
    else
    log "repointing authentik's own .env to pull from trusted"

    # Tags derived from config/vendor_images.env itself (not hardcoded
    # here a second time) so there's exactly one place to update when any
    # of idp's 3 pinned versions change, matching Harbor's own equivalent
    # loop in registry/10-install.sh.
    SED_ARGS=()
    for entry in $VENDOR_IMAGES; do
        entry_service="${entry%%:*}"
        [ "$entry_service" = "idp" ] || continue
        rest="${entry#*:}"
        image_name="${rest%%:*}"
        upstream_ref="${rest#*:}"
        tag="${upstream_ref##*:}"
        case "$image_name" in
            authentik-server)
                SED_ARGS+=(-e "s|^AUTHENTIK_IMAGE=.*|AUTHENTIK_IMAGE=${REGISTRY_FQDN}/trusted/${image_name}|")
                SED_ARGS+=(-e "s|^AUTHENTIK_TAG=.*|AUTHENTIK_TAG=${tag}|")
                ;;
            authentik-postgres)
                SED_ARGS+=(-e "s|^POSTGRES_IMAGE=.*|POSTGRES_IMAGE=${REGISTRY_FQDN}/trusted/${image_name}:${tag}|")
                ;;
            authentik-redis)
                SED_ARGS+=(-e "s|^REDIS_IMAGE=.*|REDIS_IMAGE=${REGISTRY_FQDN}/trusted/${image_name}:${tag}|")
                ;;
        esac
    done
    incus exec "$IDP_CONTAINER" -- sed -i "${SED_ARGS[@]}" /opt/idp/.env

    # Not a direct docker login/pull from inside the idp container:
    # confirmed live (timeout connecting to registry.home.arap) that idp
    # sits in the mgmt zone same as vault/defectdojo, with the identical
    # network restriction already documented in export-trusted-image.sh's
    # own header comment. Fetching each of idp's 3 images individually via
    # the same incus-file-based export mechanism already built for
    # defectdojo/vault instead of a direct pull.
    log "fetching authentik's new images via export-trusted-image.sh (idp has no direct network path to harbor)"
    for entry in $VENDOR_IMAGES; do
        entry_service="${entry%%:*}"
        [ "$entry_service" = "idp" ] || continue
        rest="${entry#*:}"
        image_name="${rest%%:*}"
        upstream_ref="${rest#*:}"
        tag="${upstream_ref##*:}"
        (cd ../registry && ./export-trusted-image.sh "${image_name}:${tag}" "$IDP_CONTAINER")
    done
    incus exec "$IDP_CONTAINER" -- bash -c 'cd /opt/idp && docker compose up -d'

    log "waiting for authentik to come back up on the trusted images"
    for _ in $(seq 1 60); do
        code="$(incus exec "$IDP_CONTAINER" -- curl -sk -o /dev/null -w '%{http_code}' https://localhost:9443/-/health/ready/ || true)"
        [ "$code" = "200" ] && break
        sleep 5
    done
    fi
    fi
fi

# Additive: also into Vault for a single secrets inventory, same as every
# other service's admin credential in this repo (Harbor, DefectDojo).
# AUTHENTIK_BOOTSTRAP_TOKEN in particular is what Phase 3's OIDC-provider
# provisioning script authenticates with (Authentik's REST API, no manual
# owner-account setup needed, unlike n8n).
VAULT_ADDRESS="$(resolve_host_ip vault)"
VAULT_URL="https://${VAULT_ADDRESS}:8200"
VAULT_ROOT_TOKEN="$(incus exec vault -- python3 -c "import json; print(json.load(open('/root/vault-init-credentials.json'))['root_token'])")"
IDP_KV_CODE="$(curl -sk -o /dev/null -w '%{http_code}' "${VAULT_URL}/v1/secret/data/idp/admin-creds" -H "X-Vault-Token: ${VAULT_ROOT_TOKEN}")"
if [ "$IDP_KV_CODE" != "200" ]; then
    log "writing authentik's bootstrap credentials into vault (secret/data/idp/admin-creds)"
    python3 -c "
import json, ssl, urllib.request
ctx = ssl.create_default_context()
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE
data = json.dumps({'data': {'email': 'admin@${DOMAIN}', 'password': '${AUTHENTIK_BOOTSTRAP_PASSWORD}', 'token': '${AUTHENTIK_BOOTSTRAP_TOKEN}'}}).encode()
req = urllib.request.Request('${VAULT_URL}/v1/secret/data/idp/admin-creds', data=data,
    headers={'X-Vault-Token': '${VAULT_ROOT_TOKEN}', 'Content-Type': 'application/json'}, method='POST')
urllib.request.urlopen(req, context=ctx, timeout=30)
"
fi

# --- PKI: swap Authentik's own default self-signed cert (SAN "*") for one
# issued by Vault's own CA, same pattern as Harbor/n8n/Vault itself. This
# isn't just cosmetic — Vault's own oidc auth backend uses Go's stdlib TLS
# client, which (unlike curl -k) does real hostname verification and
# rejects a bare "*" SAN outright ("certificate is valid for *, not
# idp.home.arap") — confirmed live, this is what actually blocks Vault's
# SSO wiring below until this cert is swapped in.
#
# Unlike Harbor/n8n/Vault, the cert isn't read from a file on the
# container's disk — Authentik's own web listener binds whatever
# certificate is set as the default Brand's `web_certificate`, managed
# via its API (crypto/certificatekeypairs), confirmed against the live
# instance (GET .../core/brands/ shows `web_certificate: null` on the
# default brand today).
log "ensuring vault policy + AppRole exist for authentik's PKI cert"
IDP_POLICY_JSON='{"policy": "path \"pki/issue/idp\" {\n  capabilities = [\"create\", \"update\"]\n}"}'
curl -sk -X PUT "${VAULT_URL}/v1/sys/policies/acl/idp-pki-issue" \
    -H "X-Vault-Token: ${VAULT_ROOT_TOKEN}" -d "$IDP_POLICY_JSON" >/dev/null

curl -sk -X POST "${VAULT_URL}/v1/auth/approle/role/idp" \
    -H "X-Vault-Token: ${VAULT_ROOT_TOKEN}" \
    -d '{"token_policies": "idp-pki-issue", "token_no_default_policy": true, "token_ttl": "1h", "token_max_ttl": "4h", "secret_id_num_uses": 0, "secret_id_ttl": 0}' \
    >/dev/null

curl -sk -X POST "${VAULT_URL}/v1/pki/roles/idp" \
    -H "X-Vault-Token: ${VAULT_ROOT_TOKEN}" \
    -d "{\"allowed_domains\": \"${IDP_FQDN}\", \"allow_subdomains\": false, \"allow_bare_domains\": true, \"max_ttl\": \"${VAULT_PKI_LEAF_TTL}\", \"ttl\": \"${VAULT_PKI_LEAF_TTL}\"}" \
    >/dev/null

IDP_ROLE_ID="$(curl -sk "${VAULT_URL}/v1/auth/approle/role/idp/role-id" -H "X-Vault-Token: ${VAULT_ROOT_TOKEN}" \
    | python3 -c 'import json,sys; print(json.load(sys.stdin)["data"]["role_id"])')"

log "provisioning authentik's Vault AppRole credentials for PKI issuance"
TMP_ROLE_ID="$(mktemp)"
printf '%s' "$IDP_ROLE_ID" > "$TMP_ROLE_ID"
incus file push "$TMP_ROLE_ID" "$IDP_CONTAINER/root/vault-role-id"
shred -u "$TMP_ROLE_ID" 2>/dev/null || rm -f "$TMP_ROLE_ID"
incus exec "$IDP_CONTAINER" -- chmod 600 /root/vault-role-id

# A secret_id file existing doesn't mean it's still valid -- if vault
# was destroyed and recreated (its data, including every previously
# issued secret_id, doesn't survive that), the file is a stale leftover
# that will fail to log in. Checking actual validity against the live
# vault, not just file existence, catches that case.
IDP_NEED_NEW_SECRET_ID=true
if incus exec "$IDP_CONTAINER" -- test -f /root/vault-secret-id; then
    IDP_EXISTING_SECRET_ID="$(incus exec "$IDP_CONTAINER" -- cat /root/vault-secret-id)"
    IDP_LOOKUP_CODE="$(curl -sk -o /dev/null -w '%{http_code}' -X POST "${VAULT_URL}/v1/auth/approle/role/idp/secret-id/lookup" \
        -H "X-Vault-Token: ${VAULT_ROOT_TOKEN}" -d "{\"secret_id\":\"${IDP_EXISTING_SECRET_ID}\"}")"
    [ "$IDP_LOOKUP_CODE" = "200" ] && IDP_NEED_NEW_SECRET_ID=false
fi

if [ "$IDP_NEED_NEW_SECRET_ID" = false ]; then
    log "authentik's existing vault secret_id is still valid, skipping generation"
else
    log "authentik's vault secret_id is missing or no longer valid (e.g. vault was rebuilt), generating a new one"
    IDP_SECRET_ID="$(curl -sk -X POST "${VAULT_URL}/v1/auth/approle/role/idp/secret-id" -H "X-Vault-Token: ${VAULT_ROOT_TOKEN}" \
        | python3 -c 'import json,sys; print(json.load(sys.stdin)["data"]["secret_id"])')"
    TMP_SECRET_ID="$(mktemp)"
    printf '%s' "$IDP_SECRET_ID" > "$TMP_SECRET_ID"
    incus file push "$TMP_SECRET_ID" "$IDP_CONTAINER/root/vault-secret-id"
    shred -u "$TMP_SECRET_ID" 2>/dev/null || rm -f "$TMP_SECRET_ID"
    incus exec "$IDP_CONTAINER" -- chmod 600 /root/vault-secret-id
fi

log "installing authentik's cert-renewal script + timer"
IDP_RENEW_SCRIPT="$(mktemp)"
cat > "$IDP_RENEW_SCRIPT" <<EOF
#!/usr/bin/env bash
set -euo pipefail
KEYPAIR_NAME="idp-vault-pki"
BOOTSTRAP_TOKEN="\$(cat /root/idp-bootstrap-token)"
RENEW_BEFORE_SECONDS=\$(( ${VAULT_PKI_RENEW_BEFORE_DAYS} * 86400 ))

api() { curl -sk -H "Authorization: Bearer \${BOOTSTRAP_TOKEN}" -H "Content-Type: application/json" "\$@"; }

EXISTING_KP="\$(api "https://localhost:9443/api/v3/crypto/certificatekeypairs/?name=\${KEYPAIR_NAME}")"
EXISTING_KP_UUID="\$(echo "\$EXISTING_KP" | python3 -c 'import json,sys
r=json.load(sys.stdin)["results"]
print(r[0]["pk"] if r else "")')"

if [ -n "\$EXISTING_KP_UUID" ]; then
    EXPIRY="\$(echo "\$EXISTING_KP" | python3 -c 'import json,sys; print(json.load(sys.stdin)["results"][0].get("cert_expiry") or "")')"
    if [ -n "\$EXPIRY" ]; then
        EXPIRY_EPOCH="\$(date -d "\$EXPIRY" +%s 2>/dev/null || echo 0)"
        NOW_EPOCH="\$(date +%s)"
        if [ "\$EXPIRY_EPOCH" -gt "\$(( NOW_EPOCH + RENEW_BEFORE_SECONDS ))" ]; then
            echo "idp-cert-renew: cert still valid for more than ${VAULT_PKI_RENEW_BEFORE_DAYS} days, nothing to do"
            exit 0
        fi
    fi
fi

echo "idp-cert-renew: issuing/renewing cert"
ROLE_ID="\$(cat /root/vault-role-id)"
SECRET_ID="\$(cat /root/vault-secret-id)"
VAULT_TOKEN="\$(curl -sk -X POST "${VAULT_URL}/v1/auth/approle/login" \\
    -d "{\\"role_id\\":\\"\${ROLE_ID}\\",\\"secret_id\\":\\"\${SECRET_ID}\\"}" \\
    | jq -r .auth.client_token)"
[ -n "\$VAULT_TOKEN" ] && [ "\$VAULT_TOKEN" != "null" ] || { echo "idp-cert-renew: vault auth failed" >&2; exit 1; }

CERT_JSON="\$(curl -sk -X POST "${VAULT_URL}/v1/pki/issue/idp" -H "X-Vault-Token: \${VAULT_TOKEN}" \\
    -d '{"common_name":"${IDP_FQDN}","ttl":"${VAULT_PKI_LEAF_TTL}"}')"
CERT_PEM="\$(echo "\$CERT_JSON" | python3 -c 'import json,sys
d = json.load(sys.stdin)["data"]
print(d["certificate"])
print("\n".join(d["ca_chain"]))')"
KEY_PEM="\$(echo "\$CERT_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["data"]["private_key"])')"

PAYLOAD="\$(python3 -c "
import json
print(json.dumps({'name': '\${KEYPAIR_NAME}', 'certificate_data': '''\$CERT_PEM''', 'key_data': '''\$KEY_PEM'''}))
")"

if [ -n "\$EXISTING_KP_UUID" ]; then
    api -X PATCH "https://localhost:9443/api/v3/crypto/certificatekeypairs/\${EXISTING_KP_UUID}/" -d "\$PAYLOAD" >/dev/null
    echo "idp-cert-renew: updated existing keypair \${EXISTING_KP_UUID}"
else
    NEW_KP="\$(api -X POST "https://localhost:9443/api/v3/crypto/certificatekeypairs/" -d "\$PAYLOAD")"
    NEW_KP_UUID="\$(echo "\$NEW_KP" | python3 -c 'import json,sys; print(json.load(sys.stdin)["pk"])')"
    echo "idp-cert-renew: created keypair \${NEW_KP_UUID}"

    BRAND_UUID="\$(api "https://localhost:9443/api/v3/core/brands/?default=true" | python3 -c 'import json,sys; print(json.load(sys.stdin)["results"][0]["brand_uuid"])')"
    api -X PATCH "https://localhost:9443/api/v3/core/brands/\${BRAND_UUID}/" -d "{\"web_certificate\": \"\${NEW_KP_UUID}\"}" >/dev/null
    echo "idp-cert-renew: bound keypair to default brand \${BRAND_UUID}"
fi

# Authentik's embedded outpost binds the brand's web_certificate only at
# process start — confirmed live that neither the PATCH above nor a plain
# \`docker compose up -d\` actually swaps the served cert (up -d only
# recreates containers whose compose CONFIG changed, not ones where only
# database state changed underneath them). An explicit restart is the
# only thing that actually picks up the new binding.
cd /opt/idp && docker compose restart server worker
echo "idp-cert-renew: done"
EOF
incus file push "$IDP_RENEW_SCRIPT" "$IDP_CONTAINER/usr/local/bin/idp-cert-renew.sh"
rm -f "$IDP_RENEW_SCRIPT"
incus exec "$IDP_CONTAINER" -- chmod 700 /usr/local/bin/idp-cert-renew.sh
incus exec "$IDP_CONTAINER" -- bash -c "command -v jq >/dev/null || (apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y jq)"

IDP_RENEW_SERVICE="$(mktemp)"
cat > "$IDP_RENEW_SERVICE" <<'EOF'
[Unit]
Description=Renew Authentik's PKI-issued TLS cert if it's close to expiry

[Service]
Type=oneshot
ExecStart=/usr/local/bin/idp-cert-renew.sh
EOF
incus file push "$IDP_RENEW_SERVICE" "$IDP_CONTAINER/etc/systemd/system/idp-cert-renew.service"
rm -f "$IDP_RENEW_SERVICE"

IDP_RENEW_TIMER="$(mktemp)"
cat > "$IDP_RENEW_TIMER" <<'EOF'
[Unit]
Description=Daily check of Authentik's TLS cert expiry

[Timer]
OnCalendar=daily
Persistent=true

[Install]
WantedBy=timers.target
EOF
incus file push "$IDP_RENEW_TIMER" "$IDP_CONTAINER/etc/systemd/system/idp-cert-renew.timer"
rm -f "$IDP_RENEW_TIMER"
incus exec "$IDP_CONTAINER" -- systemctl daemon-reload
incus exec "$IDP_CONTAINER" -- systemctl enable --now idp-cert-renew.timer

log "checking whether authentik's web_certificate is already PKI-issued"
CURRENT_KP="$(incus exec "$IDP_CONTAINER" -- bash -c '
BOOTSTRAP_TOKEN=$(cat /root/idp-bootstrap-token)
curl -sk -H "Authorization: Bearer ${BOOTSTRAP_TOKEN}" "https://localhost:9443/api/v3/crypto/certificatekeypairs/?name=idp-vault-pki"
' | python3 -c 'import json,sys; r=json.load(sys.stdin)["results"]; print(r[0]["pk"] if r else "")')"
if [ -n "$CURRENT_KP" ]; then
    log "authentik's cert is already PKI-issued, skipping initial issuance"
else
    log "issuing authentik's first PKI cert (replacing the bootstrap self-signed one)"
    incus exec "$IDP_CONTAINER" -- /usr/local/bin/idp-cert-renew.sh
    log "waiting for authentik to come back up after the cert swap"
    for _ in $(seq 1 30); do
        code="$(incus exec "$IDP_CONTAINER" -- curl -sk -o /dev/null -w '%{http_code}' https://localhost:9443/-/health/ready/ || true)"
        [ "$code" = "200" ] && break
        sleep 3
    done
fi

log "provisioning harbor/defectdojo/vault OIDC applications in authentik (idempotent, safe to re-run)"
./20-provision-oidc.sh

# vault and harbor both deploy BEFORE idp in this repo's own bootstrap
# order (vault -> harbor -> backfill -> idp -> defectdojo), so on a clean
# destroy+recreate their own SSO wiring steps run before any OIDC
# credential exists in vault and correctly, gracefully skip themselves
# (see "no vault-oidc/harbor-oidc credential in vault yet" in each
# script). Re-running them here, now that 20-provision-oidc.sh has just
# written those credentials, closes that loop without needing a human to
# separately notice and re-trigger either deploy by hand -- both scripts
# are already fully idempotent (every other step finds its own prior work
# done and skips it), so this only ever performs the SSO wiring that was
# previously skipped, never repeats real work.
log "re-running vault's and harbor's own install scripts so they can pick up the oidc credentials just provisioned and complete their sso wiring"
(cd ../vault && ./10-install.sh)
(cd ../registry && ./10-install.sh)

log "done. UI: https://${IDP_FQDN}:9443 (akadmin / bootstrap password+token in Vault at secret/data/idp/admin-creds, and in /root/idp-bootstrap-{password,token} inside '$IDP_CONTAINER', 600, root-only, never committed)"
