#!/usr/bin/env bash
# Rejects a quarantine image: deletes the artifact from quarantine.
# 30-evaluate-promotion.py has already written the rejection reason to
# DefectDojo (product metadata promotion_decision/promotion_reason) before
# this runs — this script only performs the registry-side cleanup. Called
# by n8n-dispatch.sh once 30-evaluate-promotion.py prints REJECT.
set -euo pipefail
exec </dev/null
cd "$(dirname "${BASH_SOURCE[0]}")"
source ../lib.sh
source ../../../config/common.env
source ../../../config/networks/zones.env
source ../../../config/dns/hosts.env

REF="${1:?usage: reject-image.sh <repo:tag>}"
REPO="${REF%%:*}"
TAG="${REF#*:}"

REGISTRY_CONTAINER="registry"
REGISTRY_FQDN="registry.${DOMAIN}"
QUARANTINE_PROJECT="quarantine"

VAULT_ADDRESS="$(resolve_host_ip vault)"
VAULT_URL="https://${VAULT_ADDRESS}:8200"

# The 'promote' robot already has pull+delete on quarantine (it needs
# delete for its own cleanup-after-promotion step) — reusing that same
# scoped identity here instead of Harbor's full admin account, which this
# script previously used just to delete one rejected artifact. Same
# registry-promote-read Vault policy/AppRole as promote-image.sh.
#
# Resolved via getent, not plain $HOME — see promote-image.sh's identical
# comment: this runs both directly as the deploying user and transitively
# under `sudo`, which resets HOME to /root.
DEPLOY_USER="${SUDO_USER:-$USER}"
DEPLOY_HOME="$(getent passwd "$DEPLOY_USER" | cut -d: -f6)"
ROLE_ID="$(cat "${DEPLOY_HOME}/.vault-registry-promote-role-id")"
SECRET_ID="$(cat "${DEPLOY_HOME}/.vault-registry-promote-secret-id")"
VAULT_TOKEN="$(curl -sk -X POST "${VAULT_URL}/v1/auth/approle/login" \
    -d "{\"role_id\":\"${ROLE_ID}\",\"secret_id\":\"${SECRET_ID}\"}" \
    | python3 -c 'import json,sys; print(json.load(sys.stdin)["auth"]["client_token"])')"
[ -n "$VAULT_TOKEN" ] && [ "$VAULT_TOKEN" != "null" ] || { echo "reject-image.sh: vault auth failed" >&2; exit 1; }

ROBOT_JSON="$(curl -sk "${VAULT_URL}/v1/secret/data/registry/robot-promote" -H "X-Vault-Token: ${VAULT_TOKEN}")"
ROBOT_NAME="$(echo "$ROBOT_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["data"]["data"]["name"])')"
ROBOT_SECRET="$(echo "$ROBOT_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["data"]["data"]["secret"])')"

log "deleting rejected image ${QUARANTINE_PROJECT}/${REPO}:${TAG}"
incus exec "$REGISTRY_CONTAINER" -- curl -sk -f -u "${ROBOT_NAME}:${ROBOT_SECRET}" \
    -X DELETE "https://${REGISTRY_FQDN}/api/v2.0/projects/${QUARANTINE_PROJECT}/repositories/${REPO}/artifacts/${TAG}"

log "done. ${REPO}:${TAG} rejected and removed from quarantine — see DefectDojo product '${REPO}' for the reason."
