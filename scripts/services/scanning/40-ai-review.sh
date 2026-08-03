#!/usr/bin/env bash
# Runs AI-assisted triage (40-ai-review.py) over every active finding,
# using the local LLM (scripts/services/llm/) by default — no external API
# calls or per-token cost. Set AI_REVIEW_PROVIDER=anthropic (+
# ANTHROPIC_API_KEY) to use a hosted model instead; see
# ai_review_provider.py for the pluggable interface.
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
source ../../../config/llm.env

DEFECTDOJO_CONTAINER="defectdojo"
DEFECTDOJO_ADDRESS="$(resolve_host_ip "$DEFECTDOJO_CONTAINER")"
DD_URL="https://${DEFECTDOJO_ADDRESS}:8443"

export AI_REVIEW_PROVIDER="${AI_REVIEW_PROVIDER:-ollama}"
if [ "$AI_REVIEW_PROVIDER" = "ollama" ]; then
    export OLLAMA_URL="https://$(resolve_host_ip llm):11435"
    export OLLAMA_MODEL
elif [ "$AI_REVIEW_PROVIDER" = "anthropic" ] && [ -z "${ANTHROPIC_API_KEY:-}" ]; then
    echo "AI_REVIEW_PROVIDER=anthropic but ANTHROPIC_API_KEY is not set." >&2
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
