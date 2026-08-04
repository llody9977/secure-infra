#!/usr/bin/env bash
# Pulls a single image directly from its real upstream, tags it, and
# pushes it into Harbor's quarantine project using the push-quarantine
# robot — the entry point for routing infrastructure images (not just
# application images) through the same quarantine->trusted pipeline this
# repo already built. Runs on the registry container itself (already has
# docker, and already trusts its own cert). This script only does the
# import; scanning/evaluation/promotion happens via the existing,
# unmodified pipeline afterward (26-scan-quarantine-image.sh,
# 30-evaluate-promotion.sh, promote-image.sh/reject-image.sh) — see
# import-and-promote-vendor-images.sh, which chains all of this.
set -euo pipefail
exec </dev/null
cd "$(dirname "${BASH_SOURCE[0]}")"
source ../lib.sh
source ../../../config/common.env
source ../../../config/networks/zones.env
source ../../../config/dns/hosts.env
source ../../../config/vendor_image_digests.env

UPSTREAM_REF="${1:?usage: import-vendor-image.sh <upstream-ref> <target-name:tag>}"
TARGET_REF="${2:?usage: import-vendor-image.sh <upstream-ref> <target-name:tag>}"

# A tag alone is mutable -- if upstream ever re-pushed different content
# under an already-pinned tag, a plain tag-based pull would silently
# accept it. Pulling by digest instead is self-verifying: skopeo resolves
# the exact content-addressed bytes, and fails outright on a mismatch
# rather than accepting whatever the tag happens to point at right now.
# Digest REPLACES the tag in the actual pull reference, not alongside it
# -- confirmed live that skopeo's docker:// transport rejects a reference
# carrying both ("Docker references with both a tag and digest are
# currently not supported"), so `name:tag@digest` is not valid here even
# though it's valid Docker/OCI reference syntax in general; `name@digest`
# alone is what skopeo actually accepts, and is just as self-verifying.
# Looked up by TARGET_REF (this pipeline's own stable image-name:tag),
# not UPSTREAM_REF, since that's the same key config/vendor_image_digests.env
# is keyed on. Not fatal if unpinned yet -- a version bump in
# vendor_images.env with no matching digest entry falls back to a plain
# tag pull with a clear warning, so bumping a version doesn't hard-block
# on resolving its digest by hand first.
PINNED_DIGEST=""
for entry in $VENDOR_IMAGE_DIGESTS; do
    entry_name_tag="${entry%%:sha256:*}"
    [ "$entry_name_tag" = "$TARGET_REF" ] || continue
    PINNED_DIGEST="sha256:${entry#*:sha256:}"
    break
done
if [ -n "$PINNED_DIGEST" ]; then
    UPSTREAM_REF="${UPSTREAM_REF%:*}@${PINNED_DIGEST}"
else
    echo "WARNING: '${TARGET_REF}' has no pinned digest in config/vendor_image_digests.env -- pulling by tag alone (see that file's own header for the lockfile-style workflow to close this)" >&2
fi

REGISTRY_CONTAINER="registry"
REGISTRY_FQDN="registry.${DOMAIN}"
QUARANTINE_PROJECT="quarantine"

VAULT_ADDRESS="$(resolve_host_ip vault)"
VAULT_URL="https://${VAULT_ADDRESS}:8200"
VAULT_ROOT_TOKEN="$(incus exec vault -- python3 -c "import json; print(json.load(open('/root/vault-init-credentials.json'))['root_token'])")"

CREDS_JSON="$(curl -sk "${VAULT_URL}/v1/secret/data/registry/robot-push-quarantine" -H "X-Vault-Token: ${VAULT_ROOT_TOKEN}")"
ROBOT_NAME="$(echo "$CREDS_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["data"]["data"]["name"])')"
ROBOT_SECRET="$(echo "$CREDS_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["data"]["data"]["secret"])')"

# docker pull+tag+push (tried first, simpler) turned out unreliable for
# a genuinely multi-arch upstream image (postgres:18.4-alpine is a real
# OCI image index; valkey's own tags here effectively aren't) — even
# pulling by a specific single-platform digest and pushing with an
# explicit --platform flag still failed ("does not provide the specified
# platform"), confirmed live across several attempts. Docker's own
# containerd-snapshotter content store keeps tracking a manifest's
# parent index even when referenced individually, and that provenance
# link is what breaks the push, not anything about the pull step itself.
# skopeo copies between registries directly over each one's HTTP API,
# with no local docker daemon/content-store round-trip at all — asking
# it to override the platform makes it fetch and push exactly one
# concrete manifest, sidestepping this whole class of problem. Confirmed
# working live where every docker-based approach failed.
incus exec "$REGISTRY_CONTAINER" -- command -v skopeo >/dev/null 2>&1 || incus exec "$REGISTRY_CONTAINER" -- bash -c 'apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y skopeo'
PULL_PLATFORM="$(incus exec "$REGISTRY_CONTAINER" -- docker version --format '{{.Server.Arch}}')"

log "copying ${UPSTREAM_REF} -> ${QUARANTINE_PROJECT}/${TARGET_REF} via skopeo (platform: linux/${PULL_PLATFORM})"
incus exec "$REGISTRY_CONTAINER" -- skopeo copy \
    --dest-tls-verify=false \
    --override-os linux --override-arch "$PULL_PLATFORM" \
    --dest-creds "${ROBOT_NAME}:${ROBOT_SECRET}" \
    "docker://${UPSTREAM_REF}" "docker://${REGISTRY_FQDN}/${QUARANTINE_PROJECT}/${TARGET_REF}"

log "done. ${UPSTREAM_REF} -> ${QUARANTINE_PROJECT}/${TARGET_REF}"
