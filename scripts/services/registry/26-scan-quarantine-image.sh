#!/usr/bin/env bash
# Scans a Harbor quarantine artifact by reference and imports the result
# into DefectDojo as its own product, then enriches it with the same
# EPSS/KEV pipeline used everywhere else in this repo. First stage of the
# quarantine->trusted promotion pipeline — see docs/DEPLOYMENT.md's "Note
# on the quarantine->trusted promotion pipeline". Run 30-evaluate-promotion.py
# next; this script only scans and enriches, it makes no promote/reject
# decision itself.
#
# Triggers Harbor's OWN native scan (its bundled Trivy adapter) via the
# Harbor API rather than running a separate `trivy image` CLI call --
# means Harbor's UI shows accurate "Scanned"/vulnerability-count status
# for images this pipeline actually processed (previously always showed
# "Not Scanned", since our own external trivy run never touched Harbor's
# own scan state at all), and there is only ever one real scan per image,
# not two independent ones. Harbor's own report comes back in its own
# normalized JSON schema (id/package/version/severity/...), not raw Trivy
# format, so it's translated into Trivy's own report shape below before
# handing it to DefectDojo -- this keeps every downstream step (DefectDojo
# import, EPSS/KEV enrichment, 30-evaluate-promotion.py) completely
# unchanged; only where the report comes from is different.
#
# Runs via `incus exec` inside the registry container throughout, not
# from the host: cicd-trusted's ACL only allows the ingress zone in on
# 443 (nothing else has a standing exception into that zone), so every
# Harbor API operation this repo performs runs this way — matching how
# registry/10-install.sh already manages Harbor's projects/robots.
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

log "triggering harbor's own native scan on ${QUARANTINE_PROJECT}/${REPO}:${TAG}"
incus exec "$REGISTRY_CONTAINER" -- curl -sk -f -u "admin:${HARBOR_ADMIN_PASSWORD}" \
    -X POST "https://${REGISTRY_FQDN}/api/v2.0/projects/${QUARANTINE_PROJECT}/repositories/${REPO}/artifacts/${TAG}/scan" \
    -H 'Content-Type: application/json' -d '{}'

log "waiting for harbor's scan to complete"
SCAN_STATUS=""
for _ in $(seq 1 60); do
    SCAN_STATUS="$(incus exec "$REGISTRY_CONTAINER" -- curl -sk -u "admin:${HARBOR_ADMIN_PASSWORD}" \
        "https://${REGISTRY_FQDN}/api/v2.0/projects/${QUARANTINE_PROJECT}/repositories/${REPO}/artifacts/${TAG}?with_scan_overview=true" \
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
        echo "harbor's own scan errored for ${REPO}:${TAG}" >&2
        exit 1
    fi
    sleep 5
done
if [ "$SCAN_STATUS" != "Success" ]; then
    echo "harbor's scan did not complete in time for ${REPO}:${TAG} (last status: '${SCAN_STATUS}')" >&2
    exit 1
fi

log "fetching harbor's scan report and translating it into trivy-compatible json for defectdojo"
REPORT_NAME="trivy-quarantine-$(echo "${REPO}-${TAG}" | tr -c 'a-zA-Z0-9_.-' '_').json"
REPORT_IN_CONTAINER="/tmp/${REPORT_NAME}"
ARTIFACT_REF="${REGISTRY_FQDN}/${QUARANTINE_PROJECT}/${REPO}:${TAG}"
incus exec "$REGISTRY_CONTAINER" -- env \
    HARBOR_ADMIN_PASSWORD="$HARBOR_ADMIN_PASSWORD" REGISTRY_FQDN="$REGISTRY_FQDN" \
    QUARANTINE_PROJECT="$QUARANTINE_PROJECT" REPO="$REPO" TAG="$TAG" \
    ARTIFACT_REF="$ARTIFACT_REF" REPORT_IN_CONTAINER="$REPORT_IN_CONTAINER" \
    bash -c '
        set -euo pipefail
        curl -sk -f -u "admin:${HARBOR_ADMIN_PASSWORD}" \
            -H "Accept: application/json" \
            "https://${REGISTRY_FQDN}/api/v2.0/projects/${QUARANTINE_PROJECT}/repositories/${REPO}/artifacts/${TAG}/additions/vulnerabilities" \
            -o /tmp/harbor-report-raw.json
        python3 -c "
import json, os
d = json.load(open(\"/tmp/harbor-report-raw.json\"))
key = next(iter(d))
report = d[key]
vulns = report.get(\"vulnerabilities\") or []
trivy_vulns = []
for v in vulns:
    entry = {
        \"VulnerabilityID\": v.get(\"id\", \"\"),
        \"PkgName\": v.get(\"package\", \"\"),
        \"InstalledVersion\": v.get(\"version\", \"\"),
        \"FixedVersion\": v.get(\"fix_version\", \"\"),
        \"Severity\": (v.get(\"severity\") or \"UNKNOWN\").upper(),
        \"Description\": v.get(\"description\", \"\"),
        \"References\": v.get(\"links\") or [],
        \"CweIDs\": v.get(\"cwe_ids\") or [],
    }
    vendor_cvss = (v.get(\"vendor_attributes\") or {}).get(\"CVSS\")
    if vendor_cvss:
        entry[\"CVSS\"] = vendor_cvss
    trivy_vulns.append(entry)
trivy_report = {
    \"SchemaVersion\": 2,
    \"ArtifactName\": os.environ[\"ARTIFACT_REF\"],
    \"Results\": [{
        \"Target\": os.environ[\"REPO\"] + \":\" + os.environ[\"TAG\"],
        \"Class\": \"os-pkgs\",
        \"Vulnerabilities\": trivy_vulns,
    }],
}
json.dump(trivy_report, open(os.environ[\"REPORT_IN_CONTAINER\"], \"w\"))
"
        rm -f /tmp/harbor-report-raw.json
    '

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
