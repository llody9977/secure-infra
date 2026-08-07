#!/usr/bin/env bash
# Refuses to publish a locally-built image that bundles this pipeline's
# own scanning/signing tooling (trivy, cosign, syft, skopeo). These
# tools are installed on the CI runner to build/scan/sign the image,
# never as something the image itself should ship -- baking them in
# would bloat the image and make the tool's own CVEs part of the
# image's own scan surface.
#
# Only relevant to images built locally via `docker compose build`
# (defectdojo-django, defectdojo-nginx). Vendor images pulled via
# `skopeo copy` (see _scan-sign-publish.yml) are structurally exempt --
# a pure registry-to-registry byte copy never runs a local docker build,
# so there's no build step that could introduce these tools.
set -euo pipefail

IMAGE_REF="${1:?usage: verify-no-scan-tools-baked-in.sh <local-image-ref>}"

CID="$(docker create "$IMAGE_REF")"
trap 'docker rm "$CID" >/dev/null 2>&1 || true' EXIT

MATCHES="$(docker export "$CID" | tar -tv 2>/dev/null \
    | grep -iE '(^|/)(trivy|cosign|syft|skopeo)(-[a-z0-9_]+)?$' || true)"

if [ -n "$MATCHES" ]; then
    echo "::error::${IMAGE_REF} bundles scanning/signing tooling -- refusing to publish:"
    echo "$MATCHES"
    exit 1
fi

echo "${IMAGE_REF}: clean, no bundled scanning/signing tooling"
