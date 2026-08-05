#!/usr/bin/env bash
# Signs a trusted-project image digest with cosign and attests an SBOM
# for it (syft, SPDX-JSON) -- the actual mechanism behind "approved" in
# this repo's promotion pipeline (see promote-image.sh's own header
# comment for why project membership alone isn't enough). Extracted out
# of promote-image.sh into its own script so both the normal promotion
# flow AND backfill-signatures.sh (for anything already sitting in
# trusted that predates this system existing) can call the exact same
# logic instead of maintaining it twice.
#
# Runs entirely inside the registry container: that's the one place with
# cosign+syft installed and confirmed direct network reachability to both
# Vault (mgmt's 8200 ACL rule allows every zone in) and Harbor (this
# container IS Harbor).
set -euo pipefail
exec </dev/null
cd "$(dirname "${BASH_SOURCE[0]}")"
source ../lib.sh
source ../../../config/common.env
source ../../../config/networks/zones.env
source ../../../config/dns/hosts.env

TRUSTED_REF="${1:?usage: sign-and-attest-image.sh <registry-fqdn>/trusted/<name>@<digest>}"

REGISTRY_CONTAINER="registry"
REGISTRY_FQDN="registry.${DOMAIN}"
COSIGN_KEY_NAME="cosign-registry-promote"

VAULT_ADDRESS="$(resolve_host_ip vault)"
VAULT_URL="https://${VAULT_ADDRESS}:8200"

# Same registry-promote-read AppRole promote-image.sh itself uses (host-
# side, least-privilege read on exactly secret/data/registry/robot-
# promote) -- this needs push rights into trusted to attach the
# signature/attestation, and "promote" is already the one robot scoped
# for that. Resolved via getent, not plain $HOME, for the same reason
# promote-image.sh does: this can run under `sudo ./10-install.sh`.
DEPLOY_USER="${SUDO_USER:-$USER}"
DEPLOY_HOME="$(getent passwd "$DEPLOY_USER" | cut -d: -f6)"
ROLE_ID="$(cat "${DEPLOY_HOME}/.vault-registry-promote-role-id")"
SECRET_ID="$(cat "${DEPLOY_HOME}/.vault-registry-promote-secret-id")"
VAULT_TOKEN="$(curl -sk -X POST "${VAULT_URL}/v1/auth/approle/login" \
    -d "{\"role_id\":\"${ROLE_ID}\",\"secret_id\":\"${SECRET_ID}\"}" \
    | python3 -c 'import json,sys; print(json.load(sys.stdin)["auth"]["client_token"])')"
[ -n "$VAULT_TOKEN" ] && [ "$VAULT_TOKEN" != "null" ] || { echo "sign-and-attest-image.sh: vault auth failed" >&2; exit 1; }

ROBOT_JSON="$(curl -sk "${VAULT_URL}/v1/secret/data/registry/robot-promote" -H "X-Vault-Token: ${VAULT_TOKEN}")"
ROBOT_NAME="$(echo "$ROBOT_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["data"]["data"]["name"])')"
ROBOT_SECRET="$(echo "$ROBOT_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["data"]["data"]["secret"])')"

# Runs inside the registry container: the sign AppRole's role_id/secret_id
# live there already (provisioned by registry/10-install.sh), so the
# login happens there too -- same "read files, log in, get a fresh
# token" pattern used by every other AppRole consumer in this repo, just
# executed via incus exec instead of directly on the host.
log "signing ${TRUSTED_REF} with cosign (vault transit key: ${COSIGN_KEY_NAME})"
incus exec "$REGISTRY_CONTAINER" -- env \
    VAULT_ADDR="$VAULT_URL" \
    ROBOT_NAME="$ROBOT_NAME" ROBOT_SECRET="$ROBOT_SECRET" \
    REGISTRY_FQDN="$REGISTRY_FQDN" TRUSTED_REF="$TRUSTED_REF" \
    COSIGN_KEY_NAME="$COSIGN_KEY_NAME" \
    bash -c '
        set -euo pipefail
        ROLE_ID=$(cat /root/vault-cosign-sign-role-id)
        SECRET_ID=$(cat /root/vault-cosign-sign-secret-id)
        SIGN_TOKEN=$(curl -s -X POST "${VAULT_ADDR}/v1/auth/approle/login" \
            -d "{\"role_id\":\"${ROLE_ID}\",\"secret_id\":\"${SECRET_ID}\"}" \
            | grep -oP "\"client_token\":\"\K[^\"]*")
        [ -n "$SIGN_TOKEN" ] || { echo "cosign sign: vault auth failed" >&2; exit 1; }
        export VAULT_TOKEN="$SIGN_TOKEN"

        echo "$ROBOT_SECRET" | cosign login "$REGISTRY_FQDN" -u "$ROBOT_NAME" --password-stdin

        cosign sign --key "hashivault://${COSIGN_KEY_NAME}" --yes "$TRUSTED_REF"

        echo "generating sbom with syft"
        syft "registry:${TRUSTED_REF}" -o spdx-json > /tmp/sbom.spdx.json

        cosign attest --predicate /tmp/sbom.spdx.json --type spdxjson --key "hashivault://${COSIGN_KEY_NAME}" --yes "$TRUSTED_REF"
        rm -f /tmp/sbom.spdx.json
    '

log "done. ${TRUSTED_REF} is signed and SBOM-attested."
