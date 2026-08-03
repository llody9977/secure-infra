#!/usr/bin/env bash
# Pulls a single image directly from its real upstream, tags it, and
# pushes it into Harbor's quarantine project using the push-quarantine
# robot — the entry point for routing infrastructure images (not just
# application images) through the same quarantine->trusted pipeline this
# repo already built. Runs on the registry container itself (already has
# docker, and already trusts its own cert). This script only does the
# import; scanning/evaluation/promotion happens via the existing,
# unmodified pipeline afterward (26-scan-quarantine-image.sh,
# 30-evaluate-promotion.sh, promote-image.sh/reject-image.sh) — see
# import-and-promote-vendor-images.sh, which chains all of this.
set -euo pipefail
exec </dev/null
cd "$(dirname "${BASH_SOURCE[0]}")"
source ../lib.sh
source ../../../config/common.env
source ../../../config/networks/zones.env
source ../../../config/dns/hosts.env

UPSTREAM_REF="${1:?usage: import-vendor-image.sh <upstream-ref> <target-name:tag>}"
TARGET_REF="${2:?usage: import-vendor-image.sh <upstream-ref> <target-name:tag>}"

REGISTRY_CONTAINER="registry"
REGISTRY_FQDN="registry.${DOMAIN}"
QUARANTINE_PROJECT="quarantine"

VAULT_ADDRESS="$(resolve_host_ip vault)"
VAULT_URL="https://${VAULT_ADDRESS}:8200"
VAULT_ROOT_TOKEN="$(incus exec vault -- python3 -c "import json; print(json.load(open('/root/vault-init-credentials.json'))['root_token'])")"

CREDS_JSON="$(curl -sk "${VAULT_URL}/v1/secret/data/registry/robot-push-quarantine" -H "X-Vault-Token: ${VAULT_ROOT_TOKEN}")"
ROBOT_NAME="$(echo "$CREDS_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["data"]["data"]["name"])')"
ROBOT_SECRET="$(echo "$CREDS_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["data"]["data"]["secret"])')"

log "pulling ${UPSTREAM_REF} directly from upstream"
# Explicit --platform, not just "docker pull <ref>": for a genuinely
# multi-arch upstream image (postgres:18.4-alpine is a real manifest
# list, unlike single-arch images like valkey's own tags here), docker's
# containerd-snapshotter image store keeps the pulled reference as a
# multi-platform index rather than reducing it to this host's own
# platform. Tagging and pushing that index then fails outright ("image
# ... was found but does not provide any platform") — confirmed live.
# Pinning the platform to this host's own architecture at pull time
# avoids ever having an index locally to push in the first place.
# Derived from the container's own docker daemon, not hardcoded, so this
# keeps working if this repo is ever deployed on a different arch host.
#
# Removing any already-cached local copy first, not just adding
# --platform to the pull: confirmed live that "docker pull --platform
# ... <ref>" against a reference docker already has cached (e.g. from an
# earlier run of this exact script, before this fix existed) reports
# "Status: Image is up to date" and leaves the existing multi-platform
# index completely untouched — the platform flag only takes effect on a
# pull that actually fetches something. Removing first guarantees this
# script is idempotent even against its own past runs' stale state.
PULL_PLATFORM="linux/$(incus exec "$REGISTRY_CONTAINER" -- docker version --format '{{.Server.Arch}}')"
incus exec "$REGISTRY_CONTAINER" -- docker rmi "$UPSTREAM_REF" >/dev/null 2>&1 || true
incus exec "$REGISTRY_CONTAINER" -- docker pull --platform "$PULL_PLATFORM" "$UPSTREAM_REF"

log "tagging as ${QUARANTINE_PROJECT}/${TARGET_REF} and pushing"
incus exec "$REGISTRY_CONTAINER" -- docker tag "$UPSTREAM_REF" "${REGISTRY_FQDN}/${QUARANTINE_PROJECT}/${TARGET_REF}"
incus exec "$REGISTRY_CONTAINER" -- docker logout "$REGISTRY_FQDN" >/dev/null 2>&1 || true
echo "$ROBOT_SECRET" | incus exec "$REGISTRY_CONTAINER" -- docker login "$REGISTRY_FQDN" -u "$ROBOT_NAME" --password-stdin
incus exec "$REGISTRY_CONTAINER" -- docker push "${REGISTRY_FQDN}/${QUARANTINE_PROJECT}/${TARGET_REF}"

log "done. ${UPSTREAM_REF} -> ${QUARANTINE_PROJECT}/${TARGET_REF}"
