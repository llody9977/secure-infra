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

# docker pull + docker save + docker load (tried first) turned out
# fundamentally unreliable for some upstream images — confirmed live
# (import-vendor-image.sh hit the identical failure mode): docker's own
# containerd-snapshotter content store can end up treating a pulled
# image as permanently "index-shaped" regardless of --platform, and
# every docker-native export/import path built on top of that store
# (docker save, docker load) then silently produces or loads a tar
# that's missing the actual config/layer blob content — surfacing much
# later as "content digest ... not found" when something finally tries
# to run the image. skopeo moves the image as a real OCI archive
# instead, with no docker daemon/content-store involvement at all on
# either end, sidestepping this whole class of problem — exactly what
# fixed the equivalent bug in import-vendor-image.sh. This also means
# docker's own separate registry-TLS trust dance (the old comment here
# about /etc/docker/certs.d) is no longer needed in this script at all:
# skopeo verifies against the registry container's regular OS trust
# store, which trust_internal_ca() already populates.
incus exec "$REGISTRY_CONTAINER" -- command -v skopeo >/dev/null 2>&1 || incus exec "$REGISTRY_CONTAINER" -- bash -c 'apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y skopeo'
incus exec "$DEST_CONTAINER" -- command -v skopeo >/dev/null 2>&1 || incus exec "$DEST_CONTAINER" -- bash -c 'apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y skopeo'

TAR_NAME="trusted-image-export-$$.tar"
HOST_TMP="$(mktemp -d)"

log "copying ${TRUSTED_REF} out of harbor as an OCI archive, on ${REGISTRY_CONTAINER}"
incus exec "$REGISTRY_CONTAINER" -- skopeo copy \
    --src-creds "${ROBOT_NAME}:${ROBOT_SECRET}" \
    "docker://${TRUSTED_REF}" "oci-archive:/tmp/${TAR_NAME}:${TARGET_REF}"

log "moving ${TRUSTED_REF} from ${REGISTRY_CONTAINER} to ${DEST_CONTAINER} (incus file, not the network)"
incus file pull "${REGISTRY_CONTAINER}/tmp/${TAR_NAME}" "${HOST_TMP}/${TAR_NAME}"
incus exec "$REGISTRY_CONTAINER" -- rm -f "/tmp/${TAR_NAME}"
incus file push "${HOST_TMP}/${TAR_NAME}" "${DEST_CONTAINER}/tmp/${TAR_NAME}"
rm -rf "$HOST_TMP"

log "loading ${TRUSTED_REF} into ${DEST_CONTAINER}'s own docker daemon"
incus exec "$DEST_CONTAINER" -- skopeo copy "oci-archive:/tmp/${TAR_NAME}:${TARGET_REF}" "docker-daemon:${TRUSTED_REF}"
incus exec "$DEST_CONTAINER" -- rm -f "/tmp/${TAR_NAME}"

log "done. ${DEST_CONTAINER} now has ${TRUSTED_REF} locally"
