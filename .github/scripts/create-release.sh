#!/usr/bin/env bash
# Creates a GitHub Release documenting one promoted image -- the
# per-image "what is this, what did it scan as, is it signed" record
# that GHCR's own package page doesn't provide. Pattern modeled
# directly on llody9977/artifactgate's own image-promotion.yml release
# step: digest-pinned pull command, a ready-to-run cosign verify
# command, the upstream source reference, and the trivy report + SBOM
# attached as release assets, with a link back to the run that
# produced it.
#
# Idempotent, not additive: a release's content is a function of an
# immutable digest, so if the tag (<image-name>-<tag>) already exists,
# there is nothing to update -- re-running this against an unchanged
# version is a no-op, not an error.
set -euo pipefail

IMAGE_NAME="${1:?usage: create-release.sh <image-name> <tag> <source-ref> <digest> <trivy-report> <sbom> [epss-csv] [kev-json]}"
TAG="${2:?usage: create-release.sh <image-name> <tag> <source-ref> <digest> <trivy-report> <sbom> [epss-csv] [kev-json]}"
SOURCE_REF="${3:?usage: create-release.sh <image-name> <tag> <source-ref> <digest> <trivy-report> <sbom> [epss-csv] [kev-json]}"
DIGEST="${4:?usage: create-release.sh <image-name> <tag> <source-ref> <digest> <trivy-report> <sbom> [epss-csv] [kev-json]}"
TRIVY_REPORT="${5:?usage: create-release.sh <image-name> <tag> <source-ref> <digest> <trivy-report> <sbom> [epss-csv] [kev-json]}"
SBOM="${6:?usage: create-release.sh <image-name> <tag> <source-ref> <digest> <trivy-report> <sbom> [epss-csv] [kev-json]}"
EPSS_CSV="${7:-}"
KEV_JSON="${8:-}"

# Resolve to absolute paths before cd-ing to the repo root below.
[ -f "$TRIVY_REPORT" ] && TRIVY_REPORT="$(cd "$(dirname "$TRIVY_REPORT")" && pwd)/$(basename "$TRIVY_REPORT")"
[ -f "$SBOM" ] && SBOM="$(cd "$(dirname "$SBOM")" && pwd)/$(basename "$SBOM")"
[ -n "$EPSS_CSV" ] && [ -f "$EPSS_CSV" ] && EPSS_CSV="$(cd "$(dirname "$EPSS_CSV")" && pwd)/$(basename "$EPSS_CSV")"
[ -n "$KEV_JSON" ] && [ -f "$KEV_JSON" ] && KEV_JSON="$(cd "$(dirname "$KEV_JSON")" && pwd)/$(basename "$KEV_JSON")"

cd "$(dirname "${BASH_SOURCE[0]}")/../.."
source config/cosign.env
source config/scanning.env

RELEASE_TAG="${IMAGE_NAME}-${TAG}"
GHCR_REF="ghcr.io/${GITHUB_REPOSITORY}/${IMAGE_NAME}"
RUN_URL="${GITHUB_SERVER_URL}/${GITHUB_REPOSITORY}/actions/runs/${GITHUB_RUN_ID}"

# What this image actually IS -- distinct from what happened to it
# (scan/sign/attest, below). Matters most for DefectDojo: it publishes 4
# separate images under names that don't make the distinction obvious on
# their own (django vs nginx are its own built application; postgres/
# valkey are unmodified sidecars) -- someone landing on one release
# without this would have to go dig up which is which.
image_description() {
    case "$1" in
        vault)
            echo "HashiCorp Vault -- the secrets/PKI backbone for this stack. Issues TLS certs to every other service, stores every credential, and backs machine-to-machine auth via AppRole. Pulled directly from HashiCorp's own upstream image, unmodified." ;;
        defectdojo-django)
            echo "DefectDojo's Django + Celery application image -- the web app, API, and background workers for this stack's vulnerability-management SSOT. Built from source against DefectDojo's own upstream Dockerfile (Alpine variant), not a stock image." ;;
        defectdojo-nginx)
            echo "DefectDojo's nginx image -- serves static assets and reverse-proxies to the uwsgi app server. Built from source alongside defectdojo-django, from the same DefectDojo release tag." ;;
        defectdojo-postgres)
            echo "PostgreSQL -- DefectDojo's database. Pulled directly from the official postgres image, unmodified; scanned and re-published here so every image this stack runs (including unmodified sidecars) goes through the same promotion gate." ;;
        defectdojo-valkey)
            echo "Valkey (Redis-compatible) -- DefectDojo's cache/message-broker. Pulled directly from the official valkey image, unmodified; scanned and re-published here so every image this stack runs goes through the same promotion gate." ;;
        authentik-server)
            echo "Authentik -- the SSO identity provider for this stack, serving OIDC logins for Vault and DefectDojo. Pulled directly from goauthentik's own upstream image, unmodified." ;;
        authentik-postgres)
            echo "PostgreSQL -- Authentik's database. Pulled directly from the official postgres image, unmodified; scanned and re-published here so every image this stack runs goes through the same promotion gate." ;;
        authentik-redis)
            echo "Valkey (Redis-compatible) -- Authentik's cache/message-broker. Pulled directly from the official valkey image, unmodified; scanned and re-published here so every image this stack runs goes through the same promotion gate." ;;
        *)
            echo "" ;;
    esac
}
IMAGE_DESCRIPTION="$(image_description "$IMAGE_NAME")"

if gh release view "$RELEASE_TAG" --repo "$GITHUB_REPOSITORY" >/dev/null 2>&1; then
    echo "release ${RELEASE_TAG} already exists -- content is pinned to an immutable digest, nothing to update"
    exit 0
fi

VULN_TABLE_FILE="$(mktemp)"
if [ -f "$TRIVY_REPORT" ]; then
    python3 "$(dirname "${BASH_SOURCE[0]}")/format-vuln-table.py" \
        "$TRIVY_REPORT" "$EPSS_CSV" "$KEV_JSON" "$PROMOTION_EPSS_LOW" > "$VULN_TABLE_FILE"
else
    echo "_No trivy report available._" > "$VULN_TABLE_FILE"
fi

NOTES_FILE="$(mktemp)"
cat > "$NOTES_FILE" <<NOTES
## ${IMAGE_NAME} ${TAG} -- Promoted

${IMAGE_DESCRIPTION}

Scanned with Trivy, evaluated against this repo's KEV/EPSS/ransomware
policy (see \`scripts/services/registry/30-evaluate-promotion.py\`),
keylessly signed via Sigstore, and SBOM-attested.

$(cat "$VULN_TABLE_FILE")

### Pull (digest-pinned)
\`\`\`
docker pull ${GHCR_REF}@${DIGEST}
\`\`\`
Or by tag:
\`\`\`
docker pull ${GHCR_REF}:${TAG}
\`\`\`

### Verify
\`\`\`
cosign verify \\
  --certificate-oidc-issuer ${COSIGN_OIDC_ISSUER} \\
  --certificate-identity-regexp '${COSIGN_IDENTITY_REGEXP}' \\
  ${GHCR_REF}@${DIGEST}
\`\`\`

### Source
${SOURCE_REF}

Full scan report: [this run](${RUN_URL})
NOTES

ASSETS=()
[ -f "$TRIVY_REPORT" ] && ASSETS+=("$TRIVY_REPORT")
[ -f "$SBOM" ] && ASSETS+=("$SBOM")

gh release create "$RELEASE_TAG" \
    --repo "$GITHUB_REPOSITORY" \
    --title "${IMAGE_NAME} ${TAG} (Promoted)" \
    --notes-file "$NOTES_FILE" \
    "${ASSETS[@]}"

rm -f "$NOTES_FILE" "$VULN_TABLE_FILE"
echo "created release ${RELEASE_TAG}"
