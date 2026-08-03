#!/usr/bin/env bash
# Scans a Harbor quarantine artifact by reference and imports the result
# into DefectDojo as its own product, then enriches it with the same
# EPSS/KEV pipeline used everywhere else in this repo. First stage of the
# quarantine->trusted promotion pipeline — see docs/DEPLOYMENT.md's "Note
# on the quarantine->trusted promotion pipeline". Run 30-evaluate-promotion.py
# next; this script only scans and enriches, it makes no promote/reject
# decision itself.
#
# Runs `trivy image` from *inside* the registry container, not the host:
# cicd-trusted's ACL only allows the ingress zone in on 443 (nothing else
# has a standing exception into that zone), so every Harbor API/registry
# operation this repo performs runs via `incus exec` (Incus's own control
# channel, not subject to network ACLs at all) — matching how
# registry/10-install.sh already manages Harbor's projects/robots. No local
# Docker daemon is needed either: `trivy image` can scan any OCI registry
# reference directly given credentials.
set -euo pipefail
exec </dev/null
cd "$(dirname "${BASH_SOURCE[0]}")"
source ../lib.sh
source ../../../config/common.env
source ../../../config/networks/zones.env
source ../../../config/dns/hosts.env
source ../../../config/scanning.env
source ../../../config/app_criticality.env

REF="${1:?usage: 26-scan-quarantine-image.sh <repo:tag>}"
REPO="${REF%%:*}"
TAG="${REF#*:}"

REGISTRY_CONTAINER="registry"
REGISTRY_FQDN="registry.${DOMAIN}"
QUARANTINE_PROJECT="quarantine"

DEFECTDOJO_CONTAINER="defectdojo"
DEFECTDOJO_ADDRESS="$(resolve_host_ip "$DEFECTDOJO_CONTAINER")"
DEFECTDOJO_URL="https://${DEFECTDOJO_ADDRESS}:8443"

HARBOR_ADMIN_PASSWORD="$(incus exec "$REGISTRY_CONTAINER" -- cat /root/harbor-admin-password)"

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

log "scanning ${QUARANTINE_PROJECT}/${REPO}:${TAG} with trivy image"
REPORT_NAME="trivy-quarantine-$(echo "${REPO}-${TAG}" | tr -c 'a-zA-Z0-9_.-' '_').json"
REPORT_IN_CONTAINER="/tmp/${REPORT_NAME}"
# --image-src remote, not trivy's own default priority order (docker,
# containerd, podman, remote): this script's whole design point is
# scanning Harbor's own registry copy by reference, not whatever might
# happen to already be cached in the registry container's local docker
# daemon under a matching name. Confirmed live: a stale local docker tag
# left over from an earlier debugging attempt (registry.home.arap/
# quarantine/defectdojo-postgres:18.4-alpine, tagged via plain docker
# pull/tag before this repo switched to skopeo for vendor-image imports)
# silently shadowed the real, correctly-pushed Harbor image — trivy's
# "docker" backend matched it first and fed trivy a broken local
# representation, throwing an utterly misleading "not found in tar"
# error that looked like image corruption but had nothing to do with
# Harbor's actual (perfectly valid) copy at all.
incus exec "$REGISTRY_CONTAINER" -- env TRIVY_USERNAME=admin TRIVY_PASSWORD="$HARBOR_ADMIN_PASSWORD" \
    trivy image --insecure --image-src remote --format json --output "$REPORT_IN_CONTAINER" --quiet \
    "${REGISTRY_FQDN}/${QUARANTINE_PROJECT}/${REPO}:${TAG}"

REPORT_LOCAL="$(mktemp --suffix=.json)"
incus file pull "${REGISTRY_CONTAINER}${REPORT_IN_CONTAINER}" "$REPORT_LOCAL"
incus exec "$REGISTRY_CONTAINER" -- rm -f "$REPORT_IN_CONTAINER"

TEST_TITLE="quarantine-${REPO}-${TAG}"
log "importing into DefectDojo (product='${REPO}', test='${TEST_TITLE}')"
IMPORT_RESPONSE="$(curl -sk -X POST "${DEFECTDOJO_URL}/api/v2/reimport-scan/" \
    -H "Authorization: Token ${DD_TOKEN}" \
    -F "scan_type=Trivy Scan" \
    -F "file=@${REPORT_LOCAL}" \
    -F "product_name=${REPO}" \
    -F "engagement_name=${DD_QUARANTINE_ENGAGEMENT_NAME}" \
    -F "test_title=${TEST_TITLE}" \
    -F "product_type_name=${DD_APP_PRODUCT_TYPE_NAME}" \
    -F "auto_create_context=true" \
    -F "close_old_findings=true" \
    -F "minimum_severity=Info" \
    -F "active=true" \
    -F "verified=false")"
rm -f "$REPORT_LOCAL"

if ! echo "$IMPORT_RESPONSE" | grep -q '"test_id"'; then
    echo "import failed for ${QUARANTINE_PROJECT}/${REPO}:${TAG}: $IMPORT_RESPONSE" >&2
    exit 1
fi

log "enriching '${REPO}' with EPSS + KEV + ransomware signal"
EPSS_CSV="$(mktemp --suffix=.csv.gz)"
KEV_JSON="$(mktemp --suffix=.json)"
curl -sL --max-time 60 https://epss.cyentia.com/epss_scores-current.csv.gz -o "$EPSS_CSV"
curl -s --max-time 60 https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json -o "$KEV_JSON"

# app_criticality.env is app-name:criticality:internet_facing —
# enrich_findings.py's asset-metadata format is name:criticality:role:zone
# and knows nothing about internet_facing (deliberately left unmodified —
# it's a shared script every scan stage relies on). criticality still flows
# through it so the product gets tagged/business_criticality-set the same
# way every other asset in this repo is; 30-evaluate-promotion.py reads
# config/app_criticality.env directly for the real internet_facing boolean.
CRITICALITY_LINE=""
for entry in $APP_CRITICALITY; do
    name="${entry%%:*}"
    if [ "$name" = "$REPO" ]; then
        CRITICALITY_LINE="$entry"
        break
    fi
done
if [ -z "$CRITICALITY_LINE" ]; then
    echo "WARNING: '${REPO}' not in config/app_criticality.env, defaulting to medium:false" >&2
    CRITICALITY_LINE="${REPO}:medium:false"
fi
CRITICALITY="$(echo "$CRITICALITY_LINE" | cut -d: -f2)"

ASSET_METADATA_FILE="$(mktemp)"
echo "${REPO}:${CRITICALITY}:quarantine-image:quarantine" > "$ASSET_METADATA_FILE"

python3 ../scanning/enrich_findings.py \
    --dd-url "$DEFECTDOJO_URL" \
    --dd-token "$DD_TOKEN" \
    --epss-csv "$EPSS_CSV" \
    --kev-json "$KEV_JSON" \
    --asset-metadata-file "$ASSET_METADATA_FILE"

rm -f "$EPSS_CSV" "$KEV_JSON" "$ASSET_METADATA_FILE"
log "done. '${REPO}:${TAG}' scanned and enriched — run 30-evaluate-promotion.py ${REPO}:${TAG} next"
