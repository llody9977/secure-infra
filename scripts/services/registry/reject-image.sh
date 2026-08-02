#!/usr/bin/env bash
# Rejects a quarantine image: deletes the artifact from quarantine.
# 30-evaluate-promotion.py has already written the rejection reason to
# DefectDojo (product metadata promotion_decision/promotion_reason) before
# this runs — this script only performs the registry-side cleanup. Called
# by n8n-dispatch.sh once 30-evaluate-promotion.py prints REJECT.
set -euo pipefail
exec </dev/null
cd "$(dirname "${BASH_SOURCE[0]}")"
source ../lib.sh
source ../../../config/common.env
source ../../../config/networks/zones.env
source ../../../config/dns/hosts.env

REF="${1:?usage: reject-image.sh <repo:tag>}"
REPO="${REF%%:*}"
TAG="${REF#*:}"

REGISTRY_CONTAINER="registry"
REGISTRY_FQDN="registry.${DOMAIN}"
QUARANTINE_PROJECT="quarantine"

HARBOR_ADMIN_PASSWORD="$(incus exec "$REGISTRY_CONTAINER" -- cat /root/harbor-admin-password)"

log "deleting rejected image ${QUARANTINE_PROJECT}/${REPO}:${TAG}"
incus exec "$REGISTRY_CONTAINER" -- curl -sk -f -u "admin:${HARBOR_ADMIN_PASSWORD}" \
    -X DELETE "https://${REGISTRY_FQDN}/api/v2.0/projects/${QUARANTINE_PROJECT}/repositories/${REPO}/artifacts/${TAG}"

log "done. ${REPO}:${TAG} rejected and removed from quarantine — see DefectDojo product '${REPO}' for the reason."
