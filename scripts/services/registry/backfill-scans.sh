#!/usr/bin/env bash
# One-time (but safely re-runnable) migration: triggers Harbor's own
# native scan on every artifact already sitting in `trusted` that
# predates 26-scan-quarantine-image.sh routing scans through Harbor's own
# API instead of a separate trivy CLI call -- those artifacts were
# promoted and evaluated correctly at the time (via the old direct-trivy
# path), but Harbor's own scan state was never touched, so Harbor's UI
# still shows "Not Scanned" for them. Idempotent: an artifact whose
# scan_overview already shows scan_status=Success is skipped, so
# re-running this (every deploy, via registry/10-install.sh) only ever
# scans what's actually missing a scan, never repeats real work.
#
# This is purely for Harbor's own UI accuracy -- it does not re-run
# promotion evaluation (these artifacts already cleared that gate once)
# and does not touch DefectDojo at all, unlike
# 26-scan-quarantine-image.sh's own use of trigger-harbor-scan.sh.
#
# Deliberately NOT `set -e`: one artifact's failure shouldn't abort the
# whole batch, matching backfill-signatures.sh's own reasoning. Every
# outcome is counted and reported, never silently dropped.
set -uo pipefail
exec </dev/null
cd "$(dirname "${BASH_SOURCE[0]}")"
source ../lib.sh
source ../../../config/common.env
source ../../../config/networks/zones.env
source ../../../config/dns/hosts.env

REGISTRY_CONTAINER="registry"
REGISTRY_FQDN="registry.${DOMAIN}"
TRUSTED_PROJECT="trusted"
HARBOR_ADMIN_PASSWORD="$(incus exec "$REGISTRY_CONTAINER" -- cat /root/harbor-admin-password)"

scanned=0
already_scanned=0
errored=0

REPOS_JSON="$(incus exec "$REGISTRY_CONTAINER" -- curl -sk -u "admin:${HARBOR_ADMIN_PASSWORD}" \
    "https://${REGISTRY_FQDN}/api/v2.0/projects/${TRUSTED_PROJECT}/repositories?page_size=100")"
REPO_NAMES="$(echo "$REPOS_JSON" | python3 -c "
import json,sys
for r in json.load(sys.stdin):
    print(r['name'].split('/', 1)[1])
")"

for repo_name in $REPO_NAMES; do
    ARTIFACTS_JSON="$(incus exec "$REGISTRY_CONTAINER" -- curl -sk -u "admin:${HARBOR_ADMIN_PASSWORD}" \
        "https://${REGISTRY_FQDN}/api/v2.0/projects/${TRUSTED_PROJECT}/repositories/${repo_name}/artifacts?with_scan_overview=true&with_tag=true&page_size=100")"

    ARTIFACT_COUNT="$(echo "$ARTIFACTS_JSON" | python3 -c 'import json,sys; print(len(json.load(sys.stdin)))')"
    for i in $(seq 0 $((ARTIFACT_COUNT - 1))); do
        SCAN_STATUS="$(echo "$ARTIFACTS_JSON" | python3 -c "
import json,sys
a = json.load(sys.stdin)[$i]
overview = a.get('scan_overview') or {}
status = ''
for v in overview.values():
    status = v.get('scan_status', '')
    break
print(status)
")"
        TAG_NAME="$(echo "$ARTIFACTS_JSON" | python3 -c "
import json,sys
tags = json.load(sys.stdin)[$i].get('tags') or []
print(tags[0]['name'] if tags else '')
")"
        [ -n "$TAG_NAME" ] || continue

        if [ "$SCAN_STATUS" = "Success" ]; then
            log "${repo_name}:${TAG_NAME} already scanned by harbor, skipping"
            already_scanned=$((already_scanned + 1))
            continue
        fi

        log "${repo_name}:${TAG_NAME} has no harbor-native scan yet -- backfilling"
        if ./trigger-harbor-scan.sh "$TRUSTED_PROJECT" "$repo_name" "$TAG_NAME"; then
            scanned=$((scanned + 1))
        else
            echo "scan failed for ${TRUSTED_PROJECT}/${repo_name}:${TAG_NAME}" >&2
            errored=$((errored + 1))
        fi
    done
done

log "done. trusted: ${scanned} scanned, ${already_scanned} already scanned, ${errored} errored"
[ "$errored" -eq 0 ]
