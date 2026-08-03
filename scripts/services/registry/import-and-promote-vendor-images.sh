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
source ../../../config/common.env
source ../../../config/vendor_images.env

SERVICE="${1:?usage: import-and-promote-vendor-images.sh <service>}"

REGISTRY_CONTAINER="registry"
REGISTRY_FQDN="registry.${DOMAIN}"
HARBOR_ADMIN_PASSWORD="$(incus exec "$REGISTRY_CONTAINER" -- cat /root/harbor-admin-password)"

# trusted's tags are immutable — re-promoting an image already there would
# fail outright, not just be redundant. Skipping ahead of time (rather
# than letting promote-image.sh's own artifact-copy call fail) is what
# makes this script safe to run again on every registry/10-install.sh run
# without re-doing work or erroring on an upgrade that hasn't actually
# changed a given image's version.
already_promoted() {
    local image_name="$1" tag="$2"
    local code
    code="$(incus exec "$REGISTRY_CONTAINER" -- curl -sk -o /dev/null -w '%{http_code}' \
        -u "admin:${HARBOR_ADMIN_PASSWORD}" \
        "https://${REGISTRY_FQDN}/api/v2.0/projects/trusted/repositories/${image_name}/artifacts/${tag}")"
    [ "$code" = "200" ]
}

promoted=0
rejected=0
errored=0
skipped=0

for entry in $VENDOR_IMAGES; do
    entry_service="${entry%%:*}"
    [ "$entry_service" = "$SERVICE" ] || continue

    rest="${entry#*:}"
    image_name="${rest%%:*}"
    upstream_ref="${rest#*:}"
    tag="${upstream_ref##*:}"
    target_ref="${image_name}:${tag}"

    log "=== ${image_name} (${upstream_ref}) ==="

    if already_promoted "$image_name" "$tag"; then
        log "${target_ref} already in trusted, skipping"
        skipped=$((skipped + 1))
        continue
    fi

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

log "done. ${SERVICE}: ${promoted} promoted, ${rejected} rejected, ${errored} errored, ${skipped} already promoted"
if [ "$rejected" -gt 0 ] || [ "$errored" -gt 0 ]; then
    exit 1
fi
