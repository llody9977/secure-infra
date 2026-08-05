#!/usr/bin/env bash
# Triggers Harbor's own native scan (its bundled Trivy adapter) on a
# single artifact and blocks until it completes. Extracted out of
# 26-scan-quarantine-image.sh so backfill-scans.sh (for artifacts already
# in `trusted` that predate this repo routing scans through Harbor's own
# API) can reuse the exact same trigger+poll logic instead of maintaining
# it twice.
set -euo pipefail
exec </dev/null
cd "$(dirname "${BASH_SOURCE[0]}")"
source ../lib.sh
source ../../../config/common.env
source ../../../config/networks/zones.env
source ../../../config/dns/hosts.env

PROJECT="${1:?usage: trigger-harbor-scan.sh <project> <repo> <tag>}"
REPO="${2:?usage: trigger-harbor-scan.sh <project> <repo> <tag>}"
TAG="${3:?usage: trigger-harbor-scan.sh <project> <repo> <tag>}"

REGISTRY_CONTAINER="registry"
REGISTRY_FQDN="registry.${DOMAIN}"
HARBOR_ADMIN_PASSWORD="$(incus exec "$REGISTRY_CONTAINER" -- cat /root/harbor-admin-password)"

log "triggering harbor's own native scan on ${PROJECT}/${REPO}:${TAG}"
incus exec "$REGISTRY_CONTAINER" -- curl -sk -f -u "admin:${HARBOR_ADMIN_PASSWORD}" \
    -X POST "https://${REGISTRY_FQDN}/api/v2.0/projects/${PROJECT}/repositories/${REPO}/artifacts/${TAG}/scan" \
    -H 'Content-Type: application/json' -d '{}'

log "waiting for harbor's scan to complete"
SCAN_STATUS=""
for _ in $(seq 1 60); do
    SCAN_STATUS="$(incus exec "$REGISTRY_CONTAINER" -- curl -sk -u "admin:${HARBOR_ADMIN_PASSWORD}" \
        "https://${REGISTRY_FQDN}/api/v2.0/projects/${PROJECT}/repositories/${REPO}/artifacts/${TAG}?with_scan_overview=true" \
        | python3 -c '
import json,sys
try:
    d = json.load(sys.stdin)
    overview = d.get("scan_overview") or {}
    status = ""
    for v in overview.values():
        status = v.get("scan_status", "")
        break
    print(status)
except Exception:
    print("")
' 2>/dev/null || true)"
    [ "$SCAN_STATUS" = "Success" ] && break
    if [ "$SCAN_STATUS" = "Error" ]; then
        echo "harbor's own scan errored for ${PROJECT}/${REPO}:${TAG}" >&2
        exit 1
    fi
    sleep 5
done
if [ "$SCAN_STATUS" != "Success" ]; then
    echo "harbor's scan did not complete in time for ${PROJECT}/${REPO}:${TAG} (last status: '${SCAN_STATUS}')" >&2
    exit 1
fi

log "done. ${PROJECT}/${REPO}:${TAG} scanned successfully by harbor's own scanner"
