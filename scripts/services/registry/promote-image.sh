#!/usr/bin/env bash
# Promotes a quarantine image to trusted: copies quarantine/<repo:tag> ->
# trusted/<repo:tag> via Harbor's artifact-copy API using the `promote`
# robot's Vault-stored credentials (never the admin account -- this is the
# one identity scoped to exactly this action), then cosign-signs the
# promoted digest and attests an SBOM for it (Vault Transit-backed key --
# see registry/10-install.sh's "Vault Transit: cosign's signing key"
# section), then deletes the quarantine copy so there's exactly one place
# the "real" artifact lives.
#
# The Harbor project move alone ("trusted" vs "quarantine") used to be the
# only signal that an image had cleared the scan/evaluate gate -- a weak
# control on its own, since the digest is byte-identical in both projects;
# nothing but Harbor's own access control stopped a consumer from being
# tricked by anything that could write into the trusted namespace. The
# cosign signature + SBOM attestation is what "approved" actually means
# from here on -- every consumer independently verifies it (see
# export-trusted-image.sh and registry/10-install.sh's own Harbor
# repoint), rather than trusting Harbor's project structure on faith.
#
# Called by n8n-dispatch.sh once 30-evaluate-promotion.py prints PROMOTE.
set -euo pipefail
exec </dev/null
cd "$(dirname "${BASH_SOURCE[0]}")"
source ../lib.sh
source ../../../config/common.env
source ../../../config/networks/zones.env
source ../../../config/dns/hosts.env

REF="${1:?usage: promote-image.sh <repo:tag>}"
REPO="${REF%%:*}"
TAG="${REF#*:}"

REGISTRY_CONTAINER="registry"
REGISTRY_FQDN="registry.${DOMAIN}"
QUARANTINE_PROJECT="quarantine"
TRUSTED_PROJECT="trusted"

VAULT_ADDRESS="$(resolve_host_ip vault)"
VAULT_URL="https://${VAULT_ADDRESS}:8200"

# AppRole-scoped read (registry-promote-read: exactly secret/data/registry/
# robot-promote, nothing else), not the root token -- this used to fetch
# the root token directly, the one place in this repo that did; fixed to
# match every other Vault consumer's least-privilege pattern. See
# registry/10-install.sh's "Least-privilege Vault access for promote-
# image.sh/reject-image.sh" section for how this role/policy is provisioned.
#
# Resolved via getent, not plain $HOME: this script is invoked both
# directly as the deploying user (n8n-dispatch.sh) and transitively under
# `sudo ./10-install.sh` (the vendor-images retrofit) -- sudo resets HOME
# to /root, which doesn't have these files (confirmed live: "No such file
# or directory" reading /root/.vault-registry-promote-role-id when this
# ran under sudo). registry/10-install.sh's own DEPLOY_USER/DEPLOY_HOME
# resolution uses the same SUDO_USER fallback for the same reason.
DEPLOY_USER="${SUDO_USER:-$USER}"
DEPLOY_HOME="$(getent passwd "$DEPLOY_USER" | cut -d: -f6)"
ROLE_ID="$(cat "${DEPLOY_HOME}/.vault-registry-promote-role-id")"
SECRET_ID="$(cat "${DEPLOY_HOME}/.vault-registry-promote-secret-id")"
VAULT_TOKEN="$(curl -sk -X POST "${VAULT_URL}/v1/auth/approle/login" \
    -d "{\"role_id\":\"${ROLE_ID}\",\"secret_id\":\"${SECRET_ID}\"}" \
    | python3 -c 'import json,sys; print(json.load(sys.stdin)["auth"]["client_token"])')"
[ -n "$VAULT_TOKEN" ] && [ "$VAULT_TOKEN" != "null" ] || { echo "promote-image.sh: vault auth failed" >&2; exit 1; }

ROBOT_JSON="$(curl -sk "${VAULT_URL}/v1/secret/data/registry/robot-promote" -H "X-Vault-Token: ${VAULT_TOKEN}")"
ROBOT_NAME="$(echo "$ROBOT_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["data"]["data"]["name"])')"
ROBOT_SECRET="$(echo "$ROBOT_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["data"]["data"]["secret"])')"

log "copying ${QUARANTINE_PROJECT}/${REPO}:${TAG} -> ${TRUSTED_PROJECT}/${REPO}:${TAG}"
incus exec "$REGISTRY_CONTAINER" -- curl -sk -f -u "${ROBOT_NAME}:${ROBOT_SECRET}" \
    -X POST "https://${REGISTRY_FQDN}/api/v2.0/projects/${TRUSTED_PROJECT}/repositories/${REPO}/artifacts?from=${QUARANTINE_PROJECT}/${REPO}:${TAG}"

log "resolving the digest of what's now in trusted"
DIGEST="$(incus exec "$REGISTRY_CONTAINER" -- curl -sk -u "${ROBOT_NAME}:${ROBOT_SECRET}" \
    "https://${REGISTRY_FQDN}/api/v2.0/projects/${TRUSTED_PROJECT}/repositories/${REPO}/artifacts/${TAG}" \
    | python3 -c 'import json,sys; print(json.load(sys.stdin)["digest"])')"
[ -n "$DIGEST" ] || { echo "promote-image.sh: failed to resolve digest for ${TRUSTED_PROJECT}/${REPO}:${TAG}" >&2; exit 1; }
TRUSTED_REF="${REGISTRY_FQDN}/${TRUSTED_PROJECT}/${REPO}@${DIGEST}"

./sign-and-attest-image.sh "$TRUSTED_REF"

log "deleting ${QUARANTINE_PROJECT}/${REPO}:${TAG} (promoted copy now lives in ${TRUSTED_PROJECT} only)"
incus exec "$REGISTRY_CONTAINER" -- curl -sk -f -u "${ROBOT_NAME}:${ROBOT_SECRET}" \
    -X DELETE "https://${REGISTRY_FQDN}/api/v2.0/projects/${QUARANTINE_PROJECT}/repositories/${REPO}/artifacts/${TAG}"

log "done. ${REPO}:${TAG} is now in trusted, signed and SBOM-attested."
