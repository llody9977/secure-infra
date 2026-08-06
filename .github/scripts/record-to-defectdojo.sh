#!/usr/bin/env bash
# Posts a trivy scan report into DefectDojo purely for dashboard/history
# value -- this is the async, non-blocking half of the GHCR pipeline's
# promote/reject design (see 30-evaluate-promotion.py's own module
# docstring): the actual gate already ran inline against the raw trivy
# JSON before this script is ever called, so nothing here can affect
# whether an image got promoted. Meant to be run as an ordinary job step
# on the self-hosted runner (`runs-on: [self-hosted, cicd-trusted]`) --
# it only ever talks to DefectDojo's own HTTPS API and Vault's, never
# incus/root on the NUC, so it doesn't cross runner-dispatch.sh's SSH
# boundary at all. The calling workflow step is expected to set
# `continue-on-error: true` -- a DefectDojo outage must never fail the
# pipeline (the same lesson already learned once with the local LLM).
set -euo pipefail

IMAGE_NAME="${1:?usage: record-to-defectdojo.sh <image-name> <trivy-json> <epss-csv> <kev-json>}"
TRIVY_JSON="${2:?usage: record-to-defectdojo.sh <image-name> <trivy-json> <epss-csv> <kev-json>}"
EPSS_CSV="${3:?usage: record-to-defectdojo.sh <image-name> <trivy-json> <epss-csv> <kev-json>}"
KEV_JSON="${4:?usage: record-to-defectdojo.sh <image-name> <trivy-json> <epss-csv> <kev-json>}"

# Resolve to absolute paths before cd-ing to the repo root below.
TRIVY_JSON="$(cd "$(dirname "$TRIVY_JSON")" && pwd)/$(basename "$TRIVY_JSON")"
EPSS_CSV="$(cd "$(dirname "$EPSS_CSV")" && pwd)/$(basename "$EPSS_CSV")"
KEV_JSON="$(cd "$(dirname "$KEV_JSON")" && pwd)/$(basename "$KEV_JSON")"

cd "$(dirname "${BASH_SOURCE[0]}")/../.."
source scripts/services/lib.sh
source config/common.env
source config/networks/zones.env
source config/dns/hosts.env
source config/scanning.env
source config/app_criticality.env

DEFECTDOJO_ADDRESS="$(resolve_host_ip defectdojo)"
DD_URL="https://${DEFECTDOJO_ADDRESS}:8443"

ROLE_ID="$(cat /home/gha/vault-role-id)"
SECRET_ID="$(cat /home/gha/vault-secret-id)"
VAULT_ADDRESS="$(resolve_host_ip vault)"
VAULT_TOKEN="$(curl -sk -X POST "https://${VAULT_ADDRESS}:8200/v1/auth/approle/login" \
    -d "{\"role_id\":\"${ROLE_ID}\",\"secret_id\":\"${SECRET_ID}\"}" \
    | python3 -c 'import json,sys; print(json.load(sys.stdin)["auth"]["client_token"])')"

DD_ADMIN_JSON="$(curl -sk "https://${VAULT_ADDRESS}:8200/v1/secret/data/defectdojo/admin-creds" \
    -H "X-Vault-Token: ${VAULT_TOKEN}")"
DD_USERNAME="$(echo "$DD_ADMIN_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["data"]["data"]["username"])')"
DD_PASSWORD="$(echo "$DD_ADMIN_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["data"]["data"]["password"])')"

DD_TOKEN="$(curl -sk -X POST "${DD_URL}/api/v2/api-token-auth/" \
    -H 'Content-Type: application/json' \
    -d "{\"username\":\"${DD_USERNAME}\",\"password\":\"${DD_PASSWORD}\"}" \
    | python3 -c 'import json,sys; print(json.load(sys.stdin)["token"])')"

log "importing '${IMAGE_NAME}' scan results into DefectDojo (dashboard-only, not gating anything)"
curl -sk -X POST "${DD_URL}/api/v2/reimport-scan/" \
    -H "Authorization: Token ${DD_TOKEN}" \
    -F "scan_type=Trivy Scan" \
    -F "file=@${TRIVY_JSON}" \
    -F "product_name=${IMAGE_NAME}" \
    -F "engagement_name=${DD_QUARANTINE_ENGAGEMENT_NAME}" \
    -F "test_title=ghcr-pipeline-${IMAGE_NAME}" \
    -F "product_type_name=${DD_APP_PRODUCT_TYPE_NAME}" \
    -F "auto_create_context=true" \
    -F "close_old_findings=true" \
    -F "minimum_severity=Info" \
    -F "active=true" \
    -F "verified=false" | grep -q '"test_id"'

CRITICALITY_LINE=""
for entry in $APP_CRITICALITY; do
    if [ "${entry%%:*}" = "$IMAGE_NAME" ]; then
        CRITICALITY_LINE="$entry"
        break
    fi
done
CRITICALITY_LINE="${CRITICALITY_LINE:-${IMAGE_NAME}:medium:false}"
CRITICALITY="$(echo "$CRITICALITY_LINE" | cut -d: -f2)"

ASSET_METADATA_FILE="$(mktemp)"
echo "${IMAGE_NAME}:${CRITICALITY}:ghcr-pipeline-image:ghcr" > "$ASSET_METADATA_FILE"

python3 scripts/services/scanning/enrich_findings.py \
    --dd-url "$DD_URL" \
    --dd-token "$DD_TOKEN" \
    --epss-csv "$EPSS_CSV" \
    --kev-json "$KEV_JSON" \
    --asset-metadata-file "$ASSET_METADATA_FILE"

rm -f "$ASSET_METADATA_FILE"
log "done. '${IMAGE_NAME}' recorded in DefectDojo."
