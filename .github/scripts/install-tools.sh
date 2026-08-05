#!/usr/bin/env bash
# Installs pinned, sha256-verified cosign + syft on a GitHub-hosted
# runner. Same versions/hashes as scripts/services/lib.sh's
# install_cosign_syft() (which does the equivalent for the registry
# container) -- kept identical rather than using a marketplace action,
# so both places verifying/producing a signature+SBOM are pinned the
# same rigorous way.
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/../.."
source config/cosign.env
source config/scanning.env

if command -v trivy >/dev/null 2>&1; then
    echo "trivy already installed, skipping"
else
    echo "installing trivy ${TRIVY_VERSION}"
    curl -fsSL "https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/trivy_${TRIVY_VERSION}_Linux-64bit.tar.gz" -o /tmp/trivy.tgz
    echo "${TRIVY_SHA256}  /tmp/trivy.tgz" | sha256sum -c -
    sudo tar -xzf /tmp/trivy.tgz -C /usr/local/bin trivy
    rm -f /tmp/trivy.tgz
fi

if command -v skopeo >/dev/null 2>&1; then
    echo "skopeo already installed, skipping"
else
    echo "installing skopeo (apt)"
    sudo apt-get update -qq && sudo apt-get install -y -qq skopeo
fi

if command -v cosign >/dev/null 2>&1; then
    echo "cosign already installed, skipping"
else
    echo "installing cosign ${COSIGN_VERSION}"
    curl -sL -o /tmp/cosign-linux-amd64 "https://github.com/sigstore/cosign/releases/download/${COSIGN_VERSION}/cosign-linux-amd64"
    echo "${COSIGN_SHA256}  /tmp/cosign-linux-amd64" | sha256sum -c -
    sudo install -m 755 /tmp/cosign-linux-amd64 /usr/local/bin/cosign
    rm -f /tmp/cosign-linux-amd64
fi

if command -v syft >/dev/null 2>&1; then
    echo "syft already installed, skipping"
else
    echo "installing syft ${SYFT_VERSION}"
    curl -sL -o /tmp/syft.tar.gz "https://github.com/anchore/syft/releases/download/v${SYFT_VERSION}/syft_${SYFT_VERSION}_linux_amd64.tar.gz"
    echo "${SYFT_SHA256}  /tmp/syft.tar.gz" | sha256sum -c -
    tar -xzf /tmp/syft.tar.gz -C /tmp syft
    sudo install -m 755 /tmp/syft /usr/local/bin/syft
    rm -f /tmp/syft.tar.gz /tmp/syft
fi

trivy --version
skopeo --version
cosign version
syft version
