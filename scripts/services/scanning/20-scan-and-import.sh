#!/usr/bin/env bash
# Runs a Trivy filesystem scan inside every SCAN_TARGETS container and
# imports the results into DefectDojo (config/defectdojo.env) as one product
# per container, re-imported into the same engagement every run so DefectDojo
# tracks new/resolved findings over time instead of piling up duplicate
# engagements.
#
# Runs from the NUC host itself, not from inside any container: the host
# sits on the same bridge as every zone (including mgmt, where DefectDojo
# lives) so it already reaches DefectDojo's API with no new ACL exception,
# the same way host -> dns01:53 has worked since the network was created.
#
# The DefectDojo API token is fetched fresh every run via the admin
# credentials already stored in /root/defectdojo-admin-password inside the
# defectdojo container (600, root-only) — no separate long-lived API token
# is stored anywhere, matching the ephemeral-credential pattern used for the
# GitHub Actions runner.
set -euo pipefail
exec </dev/null
cd "$(dirname "${BASH_SOURCE[0]}")"
source ../lib.sh
source ../../../config/common.env
source ../../../config/networks/zones.env
source ../../../config/dns/hosts.env
source ../../../config/scanning.env

DEFECTDOJO_CONTAINER="defectdojo"
DEFECTDOJO_ADDRESS="$(resolve_host_ip "$DEFECTDOJO_CONTAINER")"
DEFECTDOJO_URL="https://${DEFECTDOJO_ADDRESS}:8443"

log "fetching a fresh DefectDojo API token"
ADMIN_PASSWORD="$(incus exec "$DEFECTDOJO_CONTAINER" -- cat /root/defectdojo-admin-password)"
TOKEN_RESPONSE="$(curl -sk -X POST "${DEFECTDOJO_URL}/api/v2/api-token-auth/" \
    -H 'Content-Type: application/json' \
    -d "{\"username\":\"admin\",\"password\":\"${ADMIN_PASSWORD}\"}")"
DD_TOKEN="$(echo "$TOKEN_RESPONSE" | grep -oP '"token":"\K[^"]*')"
if [ -z "$DD_TOKEN" ]; then
    echo "failed to obtain DefectDojo API token: $TOKEN_RESPONSE" >&2
    exit 1
fi

fail=0
for target in $SCAN_TARGETS; do
    if ! container_exists "$target"; then
        echo "scan target '$target' does not exist as a container, skipping" >&2
        continue
    fi

    log "scanning '$target' filesystem with trivy"
    REPORT_IN_CONTAINER="/tmp/trivy-${target}.json"
    if ! incus exec "$target" -- trivy fs --format json --output "$REPORT_IN_CONTAINER" --quiet /; then
        echo "trivy scan failed for '$target'" >&2
        fail=1
        continue
    fi

    # DefectDojo's import-scan endpoint validates the upload by filename
    # extension, not content-type — a plain mktemp() name (no suffix) gets
    # rejected with "File extension ... is not allowed" even though the
    # content is valid JSON.
    REPORT_LOCAL="$(mktemp --suffix=.json)"
    incus file pull "${target}${REPORT_IN_CONTAINER}" "$REPORT_LOCAL"
    incus exec "$target" -- rm -f "$REPORT_IN_CONTAINER"

    log "importing '$target' scan into DefectDojo (product='$target')"
    IMPORT_RESPONSE="$(curl -sk -X POST "${DEFECTDOJO_URL}/api/v2/import-scan/" \
        -H "Authorization: Token ${DD_TOKEN}" \
        -F "scan_type=Trivy Scan" \
        -F "file=@${REPORT_LOCAL}" \
        -F "product_name=${target}" \
        -F "engagement_name=${DD_ENGAGEMENT_NAME}" \
        -F "product_type_name=${DD_PRODUCT_TYPE_NAME}" \
        -F "auto_create_context=true" \
        -F "close_old_findings=true" \
        -F "minimum_severity=Info" \
        -F "active=true" \
        -F "verified=false")"
    rm -f "$REPORT_LOCAL"

    if echo "$IMPORT_RESPONSE" | grep -q '"test_id"'; then
        finding_count="$(echo "$IMPORT_RESPONSE" | python3 -c \
            'import json,sys; print(json.load(sys.stdin)["statistics"]["after"]["total"]["total"])' 2>/dev/null || echo "?")"
        log "'$target' imported OK ($finding_count findings)"
    else
        echo "import failed for '$target': $IMPORT_RESPONSE" >&2
        fail=1
    fi
done

if [ "$fail" -ne 0 ]; then
    exit 1
fi

log "done. review findings at ${DEFECTDOJO_URL}/product"
