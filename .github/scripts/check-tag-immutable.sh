#!/usr/bin/env bash
# GHCR has no built-in tag-immutability rule (unlike Harbor's explicit
# immutabletagrules on `trusted`). Enforces the same guarantee at the
# workflow level instead: refuse to push a tag that already exists in
# GHCR under a DIFFERENT digest -- mirrors
# import-and-promote-vendor-images.sh's own already_promoted() check.
# A tag pointing at the same digest that's about to be pushed is fine
# (idempotent re-run, not a real change) and exits 0 with no push
# needed; a genuinely new tag (doesn't exist yet) also exits 0. Only a
# tag that exists AND resolves to a different digest is a real
# immutability violation and exits 1.
#
# Tag remains informational only in this design -- the real
# immutability guarantee for consumers is always pulling/verifying by
# digest, not by tag (see docs/DEPLOYMENT.md's cryptographic
# attestation note). This check exists to catch accidental tag reuse
# early, in CI, not as the sole enforcement mechanism.
set -euo pipefail

IMAGE_TAG_REF="${1:?usage: check-tag-immutable.sh <ghcr-ref>:<tag> <new-digest>}"
NEW_DIGEST="${2:?usage: check-tag-immutable.sh <ghcr-ref>:<tag> <new-digest>}"

EXISTING_DIGEST="$(skopeo inspect --format '{{.Digest}}' "docker://${IMAGE_TAG_REF}" 2>/dev/null || true)"

if [ -z "$EXISTING_DIGEST" ]; then
    echo "tag ${IMAGE_TAG_REF} does not exist yet -- OK to push"
    exit 0
fi

if [ "$EXISTING_DIGEST" = "$NEW_DIGEST" ]; then
    echo "tag ${IMAGE_TAG_REF} already points at ${NEW_DIGEST} -- idempotent, OK"
    exit 0
fi

echo "REFUSING: tag ${IMAGE_TAG_REF} already exists at digest ${EXISTING_DIGEST}, which differs from the new digest ${NEW_DIGEST}. Tags are treated as immutable in this pipeline -- bump the version/tag instead of overwriting." >&2
exit 1
