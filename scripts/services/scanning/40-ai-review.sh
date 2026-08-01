#!/usr/bin/env bash
# Runs AI-assisted triage (40-ai-review.py) over every active finding.
# Requires an LLM provider to be configured — see
# scripts/services/scanning/ai_review_provider.py (defaults to Anthropic's
# API via ANTHROPIC_API_KEY; export it before running this, or edit that
# file's review_finding() to call a different provider). Without it, this
# exits with a clear error rather than silently doing nothing.
#
# Run after 30-enrich-findings.sh — the review needs its EPSS/KEV/
# reachability/asset-criticality context to be useful. See
# docs/DEPLOYMENT.md's "Note on AI-assisted finding triage" for the
# autonomy policy (suggest-only for almost everything; auto-marks false
# positive only when an identical finding was already risk-accepted by a
# human elsewhere).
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

if [ -z "${ANTHROPIC_API_KEY:-}" ]; then
    echo "ANTHROPIC_API_KEY is not set — see ai_review_provider.py to configure a provider." >&2
    exit 1
fi

PW_FILE="$(mktemp)"
incus exec "$DEFECTDOJO_CONTAINER" -- cat /root/defectdojo-admin-password > "$PW_FILE"

ASSET_METADATA_FILE="$(mktemp)"
for entry in $ASSET_METADATA; do
    name="${entry%%:*}"
    rest="${entry#*:}"
    zone="$(host_entry_for "$name" | cut -d: -f1)"
    echo "${name}:${rest}:${zone}" >> "$ASSET_METADATA_FILE"
done

python3 40-ai-review.py \
    --dd-url "$DD_URL" \
    --admin-password-file "$PW_FILE" \
    --asset-metadata-file "$ASSET_METADATA_FILE" \
    "$@"

rm -f "$PW_FILE" "$ASSET_METADATA_FILE"
log "done"
