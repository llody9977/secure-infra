#!/usr/bin/env bash
# Same idea as import-and-promote-vendor-images.sh, but for ONE image
# already built locally on some other container (e.g. defectdojo's own
# `docker compose build` output) rather than a whole service's manifest
# of upstream-pulled images. Checks trusted first (tags there are
# immutable, so a same-version rebuild must skip re-promoting, not fail)
# — this is what lets defectdojo/10-install.sh skip its own rebuild
# entirely when nothing has changed since the last promoted version.
set -uo pipefail
exec </dev/null
cd "$(dirname "${BASH_SOURCE[0]}")"
source ../lib.sh
source ../../../config/common.env

SOURCE_CONTAINER="${1:?usage: import-and-promote-local-image.sh <source-container> <local-ref> <target-name:tag>}"
LOCAL_REF="${2:?usage: import-and-promote-local-image.sh <source-container> <local-ref> <target-name:tag>}"
TARGET_REF="${3:?usage: import-and-promote-local-image.sh <source-container> <local-ref> <target-name:tag>}"
IMAGE_NAME="${TARGET_REF%%:*}"
TAG="${TARGET_REF#*:}"

REGISTRY_CONTAINER="registry"
REGISTRY_FQDN="registry.${DOMAIN}"
HARBOR_ADMIN_PASSWORD="$(incus exec "$REGISTRY_CONTAINER" -- cat /root/harbor-admin-password)"

already_promoted() {
    local code
    code="$(incus exec "$REGISTRY_CONTAINER" -- curl -sk -o /dev/null -w '%{http_code}' \
        -u "admin:${HARBOR_ADMIN_PASSWORD}" \
        "https://${REGISTRY_FQDN}/api/v2.0/projects/trusted/repositories/${IMAGE_NAME}/artifacts/${TAG}")"
    [ "$code" = "200" ]
}

if already_promoted; then
    log "${TARGET_REF} already in trusted, skipping"
    echo "SKIPPED"
    exit 0
fi

if ! ./import-local-image.sh "$SOURCE_CONTAINER" "$LOCAL_REF" "$TARGET_REF"; then
    echo "import failed for ${LOCAL_REF}" >&2
    echo "ERRORED"
    exit 1
fi

if ! ./26-scan-quarantine-image.sh "$TARGET_REF"; then
    echo "scan failed for ${TARGET_REF}" >&2
    echo "ERRORED"
    exit 1
fi

decision="$(./30-evaluate-promotion.sh "$TARGET_REF" | tail -1)"
case "$decision" in
    PROMOTE)
        if ./promote-image.sh "$TARGET_REF"; then
            echo "PROMOTED"
        else
            echo "promote failed for ${TARGET_REF}" >&2
            echo "ERRORED"
            exit 1
        fi
        ;;
    REJECT)
        ./reject-image.sh "$TARGET_REF" || true
        echo "REJECTED"
        exit 1
        ;;
    *)
        echo "unexpected evaluate-promotion output for ${TARGET_REF}: '${decision}'" >&2
        echo "ERRORED"
        exit 1
        ;;
esac
