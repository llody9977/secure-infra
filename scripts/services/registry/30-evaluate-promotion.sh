#!/usr/bin/env bash
# Wraps 30-evaluate-promotion.py: resolves DefectDojo's admin password and
# the AI review's local-LLM endpoint the same way 40-ai-review.sh already
# does, then hands off the promote/reject decision. Run after
# 26-scan-quarantine-image.sh. Prints exactly PROMOTE or REJECT as the last
# line of stdout for the caller (n8n-dispatch.sh) to act on.
set -euo pipefail
exec </dev/null
cd "$(dirname "${BASH_SOURCE[0]}")"
source ../lib.sh
source ../../../config/common.env
source ../../../config/networks/zones.env
source ../../../config/dns/hosts.env
source ../../../config/scanning.env
source ../../../config/llm.env
source ../../../config/app_criticality.env

REF="${1:?usage: 30-evaluate-promotion.sh <repo:tag>}"
REPO="${REF%%:*}"

DEFECTDOJO_CONTAINER="defectdojo"
DEFECTDOJO_ADDRESS="$(resolve_host_ip "$DEFECTDOJO_CONTAINER")"
DD_URL="https://${DEFECTDOJO_ADDRESS}:8443"

export AI_REVIEW_PROVIDER="${AI_REVIEW_PROVIDER:-ollama}"
if [ "$AI_REVIEW_PROVIDER" = "ollama" ]; then
    export OLLAMA_URL="http://$(resolve_host_ip llm):11434"
    export OLLAMA_MODEL
elif [ "$AI_REVIEW_PROVIDER" = "anthropic" ] && [ -z "${ANTHROPIC_API_KEY:-}" ]; then
    echo "AI_REVIEW_PROVIDER=anthropic but ANTHROPIC_API_KEY is not set." >&2
    exit 1
fi

PW_FILE="$(mktemp)"
incus exec "$DEFECTDOJO_CONTAINER" -- cat /root/defectdojo-admin-password > "$PW_FILE"

# APP_CRITICALITY is a multi-line shell string (config/app_criticality.env)
# — flatten it to one clean "name:criticality:internet_facing" line per
# entry, same technique 30-enrich-findings.sh uses for ASSET_METADATA.
CRITICALITY_FILE="$(mktemp)"
for entry in $APP_CRITICALITY; do
    echo "$entry" >> "$CRITICALITY_FILE"
done

python3 30-evaluate-promotion.py \
    --dd-url "$DD_URL" \
    --admin-password-file "$PW_FILE" \
    --app-criticality-file "$CRITICALITY_FILE" \
    --epss-low "$PROMOTION_EPSS_LOW" \
    --epss-hard-reject "$PROMOTION_EPSS_HARD_REJECT" \
    "$REPO"

rm -f "$PW_FILE" "$CRITICALITY_FILE"
