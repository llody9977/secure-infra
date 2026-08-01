#!/usr/bin/env bash
# Scans every Docker image actually running inside Docker-hosting containers
# (Harbor's own stack in `registry`, DefectDojo's own stack in `defectdojo`,
# whatever `runner` has pulled for CI jobs) directly via `trivy image`,
# instead of relying on trivy fs's view into Docker's own internal
# containerd/overlay2 storage — see "Note on false-positive/risk-acceptance
# persistence and scan-noise sources" in docs/DEPLOYMENT.md for why that
# approach duplicates findings across stale layers and can't be blanket-
# excluded without losing real coverage.
#
# Harbor's own registry-integrated Trivy scanner is already configured and
# set as default (confirmed via /api/v2.0/scanners) — but it only applies
# to images actually pushed to Harbor's registry, which is empty right now
# (nothing has gone through the build->scan->push pipeline yet). `trivy
# image` against the local Docker daemon is the right mechanism for images
# that live only locally (Harbor's own vendor images, DefectDojo's
# self-built ones) — Harbor's native scanning becomes the relevant
# mechanism once real application images start flowing through the
# registry, and doesn't need anything from this script to work.
#
# Each image gets its own DefectDojo Test (test_title), not a shared one —
# reimport-scan without a distinct test_title per image would otherwise
# "auto-detect the latest test" in the engagement and reimport different
# images' scans into the *same* test, mixing up their findings.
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
for target in $DOCKER_IMAGE_SCAN_TARGETS; do
    if ! container_exists "$target"; then
        echo "target '$target' does not exist as a container, skipping" >&2
        continue
    fi

    IMAGES="$(incus exec "$target" -- docker images --format '{{.Repository}}:{{.Tag}}|{{.ID}}' 2>/dev/null || true)"
    if [ -z "$IMAGES" ]; then
        log "no docker images on '$target', skipping"
        continue
    fi

    # Reading from FD 3, not stdin (FD 0): `incus exec` inside this loop
    # body has its own stdin, and if that's left as the loop's own input
    # stream, it can consume bytes meant for the next `read` — confirmed
    # this is exactly what happened on the first real run (registry has 11
    # images, defectdojo has 4, but the loop silently stopped after
    # exactly 1 each, with no error).
    while IFS='|' read -r ref image_id <&3; do
        [ -n "$ref" ] || continue
        # Untagged/dangling images show as "<none>:<none>" (e.g. postgres,
        # valkey pulled by digest, not tag) — scan by image ID instead,
        # still a valid, meaningful artifact for trivy.
        if [[ "$ref" == *"<none>"* ]]; then
            scan_ref="$image_id"
            test_title="${target}-${image_id}"
        else
            scan_ref="$ref"
            test_title="${target}-${ref}"
        fi

        log "scanning '$target' image '$scan_ref' with trivy image"
        REPORT_NAME="trivy-image-$(echo "$test_title" | tr -c 'a-zA-Z0-9_.-' '_').json"
        REPORT_IN_CONTAINER="/tmp/${REPORT_NAME}"
        if ! incus exec "$target" -- trivy image --format json --output "$REPORT_IN_CONTAINER" --quiet "$scan_ref"; then
            echo "trivy image scan failed for '$target'/'$scan_ref'" >&2
            fail=1
            continue
        fi

        REPORT_LOCAL="$(mktemp --suffix=.json)"
        incus file pull "${target}${REPORT_IN_CONTAINER}" "$REPORT_LOCAL"
        incus exec "$target" -- rm -f "$REPORT_IN_CONTAINER"

        log "reimporting '$target'/'$scan_ref' into DefectDojo (product='$target', test='$test_title')"
        IMPORT_RESPONSE="$(curl -sk -X POST "${DEFECTDOJO_URL}/api/v2/reimport-scan/" \
            -H "Authorization: Token ${DD_TOKEN}" \
            -F "scan_type=Trivy Scan" \
            -F "file=@${REPORT_LOCAL}" \
            -F "product_name=${target}" \
            -F "engagement_name=${DD_IMAGE_ENGAGEMENT_NAME}" \
            -F "test_title=${test_title}" \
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
            log "'$target'/'$scan_ref' imported OK ($finding_count findings)"
        else
            echo "import failed for '$target'/'$scan_ref': $IMPORT_RESPONSE" >&2
            fail=1
        fi
    done 3<<< "$IMAGES"
done

if [ "$fail" -ne 0 ]; then
    exit 1
fi

log "done. review findings at ${DEFECTDOJO_URL}/product"
