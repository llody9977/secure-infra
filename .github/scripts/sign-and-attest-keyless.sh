#!/usr/bin/env bash
# Keyless (Sigstore) equivalent of scripts/services/registry/
# sign-and-attest-image.sh: signs an image digest with cosign and
# attests an SBOM (syft, SPDX-JSON) for it. Same syft/cosign shape as
# the Vault-Transit version, just no --key flag -- cosign's keyless
# flow picks up the ambient GitHub Actions OIDC token automatically
# (requires the calling job to have `permissions: id-token: write`),
# gets a short-lived cert from Fulcio, and records the signature in
# Rekor's public transparency log.
#
# Must run strictly after the promote/reject decision, never before --
# see _scan-sign-publish.yml's own ordering invariant.
set -euo pipefail

IMAGE_REF="${1:?usage: sign-and-attest-keyless.sh <ghcr-ref>@<digest>}"

export COSIGN_YES=1

echo "signing ${IMAGE_REF} (keyless)"
cosign sign "$IMAGE_REF"

echo "generating sbom with syft"
SBOM_FILE="$(mktemp --suffix=.spdx.json)"
syft "registry:${IMAGE_REF}" -o spdx-json > "$SBOM_FILE"

echo "attesting sbom (keyless)"
cosign attest --predicate "$SBOM_FILE" --type spdxjson "$IMAGE_REF"
rm -f "$SBOM_FILE"

echo "done. ${IMAGE_REF} is signed and SBOM-attested (keyless)."
