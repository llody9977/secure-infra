#!/usr/bin/env bash
# For every image listed in config/vendor_images.env under <service>,
# imports it into quarantine (import-vendor-image.sh) then walks the
# EXISTING, unmodified pipeline — scan+enrich (26-scan-quarantine-image.sh),
# evaluate (30-evaluate-promotion.sh), then promote-image.sh or
# reject-image.sh depending on the decision. No new scanning or decision
# logic here — this is 100% reuse of what already exists for application
# images, just pointed at infrastructure's own vendor images.
#
# Deliberately NOT `set -e`: one image's failure (a bad pull, a scan
# error, an AI-review timeout under the known LLM load issue — see
# docs/DEPLOYMENT.md's "Note on the local LLM") shouldn't abort the whole
# batch and leave the remaining images unimported. Every outcome —
# promoted, rejected, or errored — is counted and reported; nothing is
# silently dropped.
set -uo pipefail
exec </dev/null
cd "$(dirname "${BASH_SOURCE[0]}")"
source ../lib.sh
source ../../../config/vendor_images.env

SERVICE="${1:?usage: import-and-promote-vendor-images.sh <service>}"

promoted=0
rejected=0
errored=0

for entry in $VENDOR_IMAGES; do
    entry_service="${entry%%:*}"
    [ "$entry_service" = "$SERVICE" ] || continue

    rest="${entry#*:}"
    image_name="${rest%%:*}"
    upstream_ref="${rest#*:}"
    tag="${upstream_ref##*:}"
    target_ref="${image_name}:${tag}"

    log "=== ${image_name} (${upstream_ref}) ==="

    if ! ./import-vendor-image.sh "$upstream_ref" "$target_ref"; then
        echo "import failed for ${upstream_ref}" >&2
        errored=$((errored + 1))
        continue
    fi

    if ! ./26-scan-quarantine-image.sh "$target_ref"; then
        echo "scan failed for ${target_ref}" >&2
        errored=$((errored + 1))
        continue
    fi

    decision="$(./30-evaluate-promotion.sh "$target_ref" | tail -1)"
    case "$decision" in
        PROMOTE)
            if ./promote-image.sh "$target_ref"; then
                promoted=$((promoted + 1))
            else
                echo "promote failed for ${target_ref}" >&2
                errored=$((errored + 1))
            fi
            ;;
        REJECT)
            ./reject-image.sh "$target_ref" || true
            rejected=$((rejected + 1))
            ;;
        *)
            echo "unexpected evaluate-promotion output for ${target_ref}: '${decision}'" >&2
            errored=$((errored + 1))
            ;;
    esac
done

log "done. ${SERVICE}: ${promoted} promoted, ${rejected} rejected, ${errored} errored"
if [ "$rejected" -gt 0 ] || [ "$errored" -gt 0 ]; then
    exit 1
fi
