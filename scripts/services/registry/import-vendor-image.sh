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
incus exec "$REGISTRY_CONTAINER" -- docker pull "$UPSTREAM_REF"

log "tagging as ${QUARANTINE_PROJECT}/${TARGET_REF} and pushing"
incus exec "$REGISTRY_CONTAINER" -- docker tag "$UPSTREAM_REF" "${REGISTRY_FQDN}/${QUARANTINE_PROJECT}/${TARGET_REF}"
incus exec "$REGISTRY_CONTAINER" -- docker logout "$REGISTRY_FQDN" >/dev/null 2>&1 || true
echo "$ROBOT_SECRET" | incus exec "$REGISTRY_CONTAINER" -- docker login "$REGISTRY_FQDN" -u "$ROBOT_NAME" --password-stdin
incus exec "$REGISTRY_CONTAINER" -- docker push "${REGISTRY_FQDN}/${QUARANTINE_PROJECT}/${TARGET_REF}"

log "done. ${UPSTREAM_REF} -> ${QUARANTINE_PROJECT}/${TARGET_REF}"
