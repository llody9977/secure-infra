#!/usr/bin/env bash
# Enriches every finding already imported into DefectDojo with residual-risk
# signal Trivy's own scan doesn't provide: EPSS score/percentile (FIRST.org's
# probability of exploitation in the next 30 days), CISA KEV status and
# known-ransomware use (CISA's authoritative catalog), and a best-effort
# reachability tag (is the vulnerable package's code actually loaded by a
# running process right now, or just sitting on disk unused). Also tags each
# scanned asset (DefectDojo Product) with a business criticality rating and
# role/zone metadata from config/scanning.env's ASSET_METADATA, so severity
# can be judged in the context of what the component actually is.
#
# Run this after 20-scan-and-import.sh, whenever findings should be
# re-enriched (EPSS/KEV data changes daily — this is not a one-time step).
#
# See docs/DEPLOYMENT.md's "Note on residual-risk enrichment" for the full
# rationale, including reachability's real limits (this is a coarse
# binary/package-level proxy, not call-graph reachability).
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
DD_URL="https://${DEFECTDOJO_ADDRESS}:8443"

log "fetching a fresh DefectDojo API token"
ADMIN_PASSWORD="$(incus exec "$DEFECTDOJO_CONTAINER" -- cat /root/defectdojo-admin-password)"
TOKEN_RESPONSE="$(curl -sk --max-time 30 -X POST "${DD_URL}/api/v2/api-token-auth/" \
    -H 'Content-Type: application/json' \
    -d "{\"username\":\"admin\",\"password\":\"${ADMIN_PASSWORD}\"}")"
DD_TOKEN="$(echo "$TOKEN_RESPONSE" | grep -oP '"token":"\K[^"]*')"
if [ -z "$DD_TOKEN" ]; then
    echo "failed to obtain DefectDojo API token: $TOKEN_RESPONSE" >&2
    exit 1
fi

log "downloading EPSS scores (FIRST.org, daily) and the CISA KEV catalog"
EPSS_CSV="$(mktemp --suffix=.csv.gz)"
KEV_JSON="$(mktemp --suffix=.json)"
curl -sL --max-time 60 https://epss.cyentia.com/epss_scores-current.csv.gz -o "$EPSS_CSV"
curl -s --max-time 60 https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json -o "$KEV_JSON"

log "detecting runtime-loaded packages per container (best-effort reachability signal)"
REACHABLE_ARGS=()
REACHABLE_FILES=()
for target in $SCAN_TARGETS; do
    if ! container_exists "$target"; then
        echo "scan target '$target' does not exist as a container, skipping" >&2
        continue
    fi
    incus file push detect-reachable-packages.sh "${target}/tmp/detect-reachable-packages.sh"
    PACKAGES_FILE="$(mktemp)"
    incus exec "$target" -- bash /tmp/detect-reachable-packages.sh > "$PACKAGES_FILE"
    incus exec "$target" -- rm -f /tmp/detect-reachable-packages.sh
    REACHABLE_ARGS+=(--reachable "$target" "$PACKAGES_FILE")
    REACHABLE_FILES+=("$PACKAGES_FILE")
    log "  '$target': $(wc -l < "$PACKAGES_FILE") packages currently loaded"
done

# ASSET_METADATA is hostname:criticality:role — append each host's actual
# zone (from config/dns/hosts.env, the same source of truth as everywhere
# else in this repo) rather than hardcoding it a second time.
ASSET_METADATA_FILE="$(mktemp)"
for entry in $ASSET_METADATA; do
    name="${entry%%:*}"
    rest="${entry#*:}"
    zone="$(host_entry_for "$name" | cut -d: -f1)"
    echo "${name}:${rest}:${zone}" >> "$ASSET_METADATA_FILE"
done

log "enriching findings with EPSS + KEV + ransomware + reachability, tagging assets with criticality"
python3 enrich_findings.py \
    --dd-url "$DD_URL" \
    --dd-token "$DD_TOKEN" \
    --epss-csv "$EPSS_CSV" \
    --kev-json "$KEV_JSON" \
    --asset-metadata-file "$ASSET_METADATA_FILE" \
    "${REACHABLE_ARGS[@]}"

rm -f "$EPSS_CSV" "$KEV_JSON" "$ASSET_METADATA_FILE" "${REACHABLE_FILES[@]}"
log "done"
