#!/usr/bin/env bash
# Tags an already-built local image (built via `docker compose build` on
# some OTHER container, e.g. defectdojo — unlike import-vendor-image.sh,
# which pulls from a real upstream registry) and pushes it into Harbor's
# quarantine project using the push-quarantine robot. Same entry point
# into the pipeline as import-vendor-image.sh, just for images this repo
# builds from source instead of pulling pre-built.
#
# Cannot push directly from SOURCE_CONTAINER: confirmed live that mgmt-zone
# containers (e.g. defectdojo) can't reach registry.home.arap:443 at all
# ("context deadline exceeded") — cicd-trusted's ACL only allows the
# ingress zone in on 443, matching the exact reason 26-scan-quarantine-
# image.sh already runs `trivy image` from inside the registry container
# rather than from wherever the image logically "belongs". So the built
# image is moved over here (docker save/load via `incus file`, not the
# network) and pushed from the registry container itself, same as every
# other Harbor write this repo does.
set -euo pipefail
exec </dev/null
cd "$(dirname "${BASH_SOURCE[0]}")"
source ../lib.sh
source ../../../config/common.env
source ../../../config/networks/zones.env
source ../../../config/dns/hosts.env

SOURCE_CONTAINER="${1:?usage: import-local-image.sh <source-container> <local-ref> <target-name:tag>}"
LOCAL_REF="${2:?usage: import-local-image.sh <source-container> <local-ref> <target-name:tag>}"
TARGET_REF="${3:?usage: import-local-image.sh <source-container> <local-ref> <target-name:tag>}"

REGISTRY_CONTAINER="registry"
REGISTRY_FQDN="registry.${DOMAIN}"
QUARANTINE_PROJECT="quarantine"

VAULT_ADDRESS="$(resolve_host_ip vault)"
VAULT_URL="https://${VAULT_ADDRESS}:8200"
VAULT_ROOT_TOKEN="$(incus exec vault -- python3 -c "import json; print(json.load(open('/root/vault-init-credentials.json'))['root_token'])")"

CREDS_JSON="$(curl -sk "${VAULT_URL}/v1/secret/data/registry/robot-push-quarantine" -H "X-Vault-Token: ${VAULT_ROOT_TOKEN}")"
ROBOT_NAME="$(echo "$CREDS_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["data"]["data"]["name"])')"
ROBOT_SECRET="$(echo "$CREDS_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["data"]["data"]["secret"])')"

TAR_NAME="vendor-image-transfer-$$.tar"
HOST_TMP="$(mktemp -d)"

log "saving ${SOURCE_CONTAINER}'s local ${LOCAL_REF} to a tar and moving it to ${REGISTRY_CONTAINER}"
incus exec "$SOURCE_CONTAINER" -- docker save -o "/tmp/${TAR_NAME}" "$LOCAL_REF"
incus file pull "${SOURCE_CONTAINER}/tmp/${TAR_NAME}" "${HOST_TMP}/${TAR_NAME}"
incus exec "$SOURCE_CONTAINER" -- rm -f "/tmp/${TAR_NAME}"
incus file push "${HOST_TMP}/${TAR_NAME}" "${REGISTRY_CONTAINER}/tmp/${TAR_NAME}"
rm -rf "$HOST_TMP"

log "loading and tagging as ${QUARANTINE_PROJECT}/${TARGET_REF} and pushing"
incus exec "$REGISTRY_CONTAINER" -- docker load -i "/tmp/${TAR_NAME}"
incus exec "$REGISTRY_CONTAINER" -- rm -f "/tmp/${TAR_NAME}"
incus exec "$REGISTRY_CONTAINER" -- docker tag "$LOCAL_REF" "${REGISTRY_FQDN}/${QUARANTINE_PROJECT}/${TARGET_REF}"
incus exec "$REGISTRY_CONTAINER" -- docker logout "$REGISTRY_FQDN" >/dev/null 2>&1 || true
echo "$ROBOT_SECRET" | incus exec "$REGISTRY_CONTAINER" -- docker login "$REGISTRY_FQDN" -u "$ROBOT_NAME" --password-stdin
incus exec "$REGISTRY_CONTAINER" -- docker push "${REGISTRY_FQDN}/${QUARANTINE_PROJECT}/${TARGET_REF}"
incus exec "$REGISTRY_CONTAINER" -- docker rmi "$LOCAL_REF" "${REGISTRY_FQDN}/${QUARANTINE_PROJECT}/${TARGET_REF}" >/dev/null 2>&1 || true

log "done. ${SOURCE_CONTAINER}:${LOCAL_REF} -> ${QUARANTINE_PROJECT}/${TARGET_REF}"
