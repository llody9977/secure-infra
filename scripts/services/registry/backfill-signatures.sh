#!/usr/bin/env bash
# One-time (but safely re-runnable) migration: signs+SBOM-attests every
# artifact already sitting in Harbor's `trusted` project that predates
# cosign signing existing in this pipeline -- vault, and everything
# promoted before registry/10-install.sh started provisioning the Vault
# Transit signing key. Idempotent: an artifact that already has a cosign
# accessory attached is skipped, so re-running this (every deploy, via
# registry/10-install.sh) only ever signs what's actually missing a
# signature, never repeats real work.
#
# Exists because export-trusted-image.sh and registry/10-install.sh's own
# Harbor repoint now cosign-verify before ever loading an image anywhere
# (see promote-image.sh's own header comment for why project membership
# alone stopped being enough) -- an already-approved image that predates
# this system would otherwise fail that verification forever, with no
# script anywhere that could fix it short of a full destroy+recreate.
# Wired into registry/10-install.sh so this self-heals on every future
# deploy, not just something that has to be remembered and run by hand.
#
# Deliberately NOT `set -e`: one artifact's failure shouldn't abort the
# whole batch, matching import-and-promote-vendor-images.sh's own
# reasoning. Every outcome is counted and reported, never silently
# dropped.
set -uo pipefail
exec </dev/null
cd "$(dirname "${BASH_SOURCE[0]}")"
source ../lib.sh
source ../../../config/common.env
source ../../../config/networks/zones.env
source ../../../config/dns/hosts.env

REGISTRY_CONTAINER="registry"
REGISTRY_FQDN="registry.${DOMAIN}"
TRUSTED_PROJECT="trusted"
HARBOR_ADMIN_PASSWORD="$(incus exec "$REGISTRY_CONTAINER" -- cat /root/harbor-admin-password)"

signed=0
already_signed=0
errored=0

REPOS_JSON="$(incus exec "$REGISTRY_CONTAINER" -- curl -sk -u "admin:${HARBOR_ADMIN_PASSWORD}" \
    "https://${REGISTRY_FQDN}/api/v2.0/projects/${TRUSTED_PROJECT}/repositories?page_size=100")"
REPO_NAMES="$(echo "$REPOS_JSON" | python3 -c "
import json,sys
for r in json.load(sys.stdin):
    print(r['name'].split('/', 1)[1])
")"

for repo_name in $REPO_NAMES; do
    ARTIFACTS_JSON="$(incus exec "$REGISTRY_CONTAINER" -- curl -sk -u "admin:${HARBOR_ADMIN_PASSWORD}" \
        "https://${REGISTRY_FQDN}/api/v2.0/projects/${TRUSTED_PROJECT}/repositories/${repo_name}/artifacts?with_accessory=true&with_tag=true&page_size=100")"

    ARTIFACT_COUNT="$(echo "$ARTIFACTS_JSON" | python3 -c 'import json,sys; print(len(json.load(sys.stdin)))')"
    for i in $(seq 0 $((ARTIFACT_COUNT - 1))); do
        DIGEST="$(echo "$ARTIFACTS_JSON" | python3 -c "import json,sys; print(json.load(sys.stdin)[$i]['digest'])")"
        HAS_ACCESSORY="$(echo "$ARTIFACTS_JSON" | python3 -c "import json,sys; a=json.load(sys.stdin)[$i].get('accessories'); print('yes' if a else 'no')")"
        TAG_NAME="$(echo "$ARTIFACTS_JSON" | python3 -c "
import json,sys
tags = json.load(sys.stdin)[$i].get('tags') or []
print(tags[0]['name'] if tags else '')
")"
        [ -n "$TAG_NAME" ] || continue

        if [ "$HAS_ACCESSORY" = "yes" ]; then
            log "${repo_name}:${TAG_NAME} already signed, skipping"
            already_signed=$((already_signed + 1))
            continue
        fi

        log "${repo_name}:${TAG_NAME} has no cosign signature yet -- backfilling"
        TRUSTED_REF="${REGISTRY_FQDN}/${TRUSTED_PROJECT}/${repo_name}@${DIGEST}"
        if ./sign-and-attest-image.sh "$TRUSTED_REF"; then
            signed=$((signed + 1))
        else
            echo "signing failed for ${TRUSTED_REF}" >&2
            errored=$((errored + 1))
        fi
    done
done

log "done. trusted: ${signed} signed, ${already_signed} already signed, ${errored} errored"
[ "$errored" -eq 0 ]
