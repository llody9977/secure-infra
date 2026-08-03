#!/usr/bin/env bash
# Pulls one image from Harbor's `trusted` project (using the pull-trusted
# robot) and delivers it to a container that cannot reach registry.home.arap
# itself — confirmed live that mgmt-zone containers (e.g. defectdojo) get
# "context deadline exceeded" against registry.home.arap:443, since
# cicd-trusted's ACL only allows the ingress zone in on 443 (see ingress/
# 10-install.sh). Pulls on the registry container (which always can reach
# itself), then moves the image over via `incus file` (docker save/load),
# never over the network — same technique import-local-image.sh already
# uses for the reverse direction (pushing INTO quarantine).
#
# The destination container ends up with the image tagged EXACTLY as
# registry.home.arap/trusted/<name>:<tag> — the same ref a repointed
# compose file references — so `docker compose up -d` there finds it
# already present locally and never attempts a pull of its own (compose's
# default pull_policy is "missing": only pull if absent locally).
set -euo pipefail
exec </dev/null
cd "$(dirname "${BASH_SOURCE[0]}")"
source ../lib.sh
source ../../../config/common.env
source ../../../config/networks/zones.env
source ../../../config/dns/hosts.env

TARGET_REF="${1:?usage: export-trusted-image.sh <name:tag> <dest-container>}"
DEST_CONTAINER="${2:?usage: export-trusted-image.sh <name:tag> <dest-container>}"

REGISTRY_CONTAINER="registry"
REGISTRY_FQDN="registry.${DOMAIN}"
TRUSTED_REF="${REGISTRY_FQDN}/trusted/${TARGET_REF}"

VAULT_ADDRESS="$(resolve_host_ip vault)"
VAULT_URL="https://${VAULT_ADDRESS}:8200"
VAULT_ROOT_TOKEN="$(incus exec vault -- python3 -c "import json; print(json.load(open('/root/vault-init-credentials.json'))['root_token'])")"

CREDS_JSON="$(curl -sk "${VAULT_URL}/v1/secret/data/registry/robot-pull-trusted" -H "X-Vault-Token: ${VAULT_ROOT_TOKEN}")"
ROBOT_NAME="$(echo "$CREDS_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["data"]["data"]["name"])')"
ROBOT_SECRET="$(echo "$CREDS_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["data"]["data"]["secret"])')"

# Docker's own registry-TLS trust is entirely separate from the OS trust
# store trust_internal_ca() manages — confirmed live: plain `curl` against
# registry.home.arap from inside this very container already succeeds
# (system trust store is fine, set up earlier), but `docker pull` against
# the exact same host still fails with "x509: certificate signed by
# unknown authority", since Docker only ever consults
# /etc/docker/certs.d/<host>/ca.crt for a given registry host, never the
# system bundle. This was never caught until this script actually ran for
# real against a fresh container.
CA_CERT_PEM="$(curl -sk "${VAULT_URL}/v1/pki/ca/pem")"
echo "$CA_CERT_PEM" | openssl x509 -noout >/dev/null 2>&1 || { echo "export-trusted-image.sh: not a valid certificate from vault: ${CA_CERT_PEM}" >&2; exit 1; }
incus exec "$REGISTRY_CONTAINER" -- mkdir -p "/etc/docker/certs.d/${REGISTRY_FQDN}"
CURRENT_DOCKER_CA="$(incus exec "$REGISTRY_CONTAINER" -- cat "/etc/docker/certs.d/${REGISTRY_FQDN}/ca.crt" 2>/dev/null || true)"
if [ "$CURRENT_DOCKER_CA" != "$CA_CERT_PEM" ]; then
    TMP_DOCKER_CA="$(mktemp)"
    echo "$CA_CERT_PEM" > "$TMP_DOCKER_CA"
    chmod 644 "$TMP_DOCKER_CA"
    incus file push "$TMP_DOCKER_CA" "${REGISTRY_CONTAINER}/etc/docker/certs.d/${REGISTRY_FQDN}/ca.crt"
    rm -f "$TMP_DOCKER_CA"

    # Confirmed live: dockerd doesn't pick up a certs.d file added while
    # already running — a `docker pull` right after writing it still fails
    # with the exact same "unknown authority" error until the daemon
    # itself is restarted. Only done here, inside this one-time-per-cert
    # branch, since restarting docker on this container also stops (and
    # needs a `docker compose up -d` to bring back) Harbor's own compose
    # stack, which runs as docker containers on this same host — a real
    # multi-second disruption to Harbor itself, not something to pay on
    # every steady-state run of this script.
    log "restarting docker on ${REGISTRY_CONTAINER} so it picks up the new cert, then bringing harbor's own stack back up"
    incus exec "$REGISTRY_CONTAINER" -- systemctl restart docker
    incus exec "$REGISTRY_CONTAINER" -- bash -c "cd /opt/harbor && docker compose up -d"
    log "waiting for harbor to report healthy again"
    for _ in $(seq 1 30); do
        if incus exec "$REGISTRY_CONTAINER" -- curl -sk -o /dev/null "https://127.0.0.1/api/v2.0/systeminfo"; then
            break
        fi
        sleep 2
    done
fi

log "pulling ${TRUSTED_REF} on ${REGISTRY_CONTAINER}"
incus exec "$REGISTRY_CONTAINER" -- docker logout "$REGISTRY_FQDN" >/dev/null 2>&1 || true
echo "$ROBOT_SECRET" | incus exec "$REGISTRY_CONTAINER" -- docker login "$REGISTRY_FQDN" -u "$ROBOT_NAME" --password-stdin
incus exec "$REGISTRY_CONTAINER" -- docker pull "$TRUSTED_REF"

TAR_NAME="trusted-image-export-$$.tar"
HOST_TMP="$(mktemp -d)"

log "moving ${TRUSTED_REF} from ${REGISTRY_CONTAINER} to ${DEST_CONTAINER} (incus file, not the network)"
incus exec "$REGISTRY_CONTAINER" -- docker save -o "/tmp/${TAR_NAME}" "$TRUSTED_REF"
incus file pull "${REGISTRY_CONTAINER}/tmp/${TAR_NAME}" "${HOST_TMP}/${TAR_NAME}"
incus exec "$REGISTRY_CONTAINER" -- rm -f "/tmp/${TAR_NAME}"
incus file push "${HOST_TMP}/${TAR_NAME}" "${DEST_CONTAINER}/tmp/${TAR_NAME}"
rm -rf "$HOST_TMP"

incus exec "$DEST_CONTAINER" -- docker load -i "/tmp/${TAR_NAME}"
incus exec "$DEST_CONTAINER" -- rm -f "/tmp/${TAR_NAME}"

log "done. ${DEST_CONTAINER} now has ${TRUSTED_REF} locally"
