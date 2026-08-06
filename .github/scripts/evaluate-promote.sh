#!/usr/bin/env bash
# Flattens config/app_criticality.env and calls 30-evaluate-promotion.py
# in inline (--trivy-json) mode, printing PROMOTE/REJECT as the last
# line of stdout. Shared by every GHCR pipeline workflow (pulled vendor
# images and locally-built images alike) so the criticality-flattening
# step and the exact evaluate-promotion.py invocation only exist in one
# place -- duplicating it per-workflow is exactly the kind of drift risk
# 30-evaluate-promotion.py's own dual-mode design was built to avoid.
set -euo pipefail

IMAGE_NAME="${1:?usage: evaluate-promote.sh <image-name> <trivy-json> <epss-csv> <kev-json>}"
TRIVY_JSON="${2:?usage: evaluate-promote.sh <image-name> <trivy-json> <epss-csv> <kev-json>}"
EPSS_CSV="${3:?usage: evaluate-promote.sh <image-name> <trivy-json> <epss-csv> <kev-json>}"
KEV_JSON="${4:?usage: evaluate-promote.sh <image-name> <trivy-json> <epss-csv> <kev-json>}"

# Resolve to absolute paths BEFORE cd-ing to the repo root below -- these
# are given relative to the caller's own cwd, which this script does not
# otherwise assume anything about.
TRIVY_JSON="$(cd "$(dirname "$TRIVY_JSON")" && pwd)/$(basename "$TRIVY_JSON")"
EPSS_CSV="$(cd "$(dirname "$EPSS_CSV")" && pwd)/$(basename "$EPSS_CSV")"
KEV_JSON="$(cd "$(dirname "$KEV_JSON")" && pwd)/$(basename "$KEV_JSON")"

cd "$(dirname "${BASH_SOURCE[0]}")/../.."

EPSS_LOW="$(grep -oP 'PROMOTION_EPSS_LOW="\K[^"]+' config/scanning.env)"
EPSS_HARD_REJECT="$(grep -oP 'PROMOTION_EPSS_HARD_REJECT="\K[^"]+' config/scanning.env)"

source config/app_criticality.env
CRITICALITY_FILE="$(mktemp)"
for entry in $APP_CRITICALITY; do
    echo "$entry" >> "$CRITICALITY_FILE"
done

python3 scripts/services/registry/30-evaluate-promotion.py \
    --trivy-json "$TRIVY_JSON" \
    --epss-csv "$EPSS_CSV" \
    --kev-json "$KEV_JSON" \
    --app-criticality-file "$CRITICALITY_FILE" \
    --epss-low "$EPSS_LOW" \
    --epss-hard-reject "$EPSS_HARD_REJECT" \
    "$IMAGE_NAME" | tail -1

rm -f "$CRITICALITY_FILE"
