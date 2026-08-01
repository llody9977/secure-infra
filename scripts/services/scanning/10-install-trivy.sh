#!/usr/bin/env bash
# Installs Trivy inside every container listed in SCAN_TARGETS
# (config/scanning.env), so 20-scan-and-import.sh can run a self-contained
# `trivy fs /` filesystem scan from inside each one. Pinned release +
# published checksum, verified after download — same reasoning as every
# other pinned binary in this repo (Harbor, actions/runner).
set -euo pipefail
exec </dev/null
cd "$(dirname "${BASH_SOURCE[0]}")"
source ../lib.sh
source ../../../config/scanning.env

TRIVY_URL="https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/trivy_${TRIVY_VERSION}_Linux-64bit.tar.gz"

for target in $SCAN_TARGETS; do
    if ! container_exists "$target"; then
        echo "scan target '$target' does not exist as a container, skipping" >&2
        continue
    fi

    # trivy --version prints "Version:" twice (binary version, then the
    # vulnerability DB's own version under "Vulnerability DB:") — take only
    # the first match or a stale DB version number falsely compares equal.
    installed_version="$(incus exec "$target" -- trivy --version 2>/dev/null | grep -oP 'Version: \K\S+' | head -1 || true)"
    if [ "$installed_version" = "$TRIVY_VERSION" ]; then
        log "trivy $TRIVY_VERSION already installed in '$target', skipping"
        continue
    fi

    log "installing trivy $TRIVY_VERSION in '$target'"
    incus exec "$target" -- bash -c "
        set -e
        curl -fsSL '$TRIVY_URL' -o /tmp/trivy.tgz
        echo '$TRIVY_SHA256  /tmp/trivy.tgz' | sha256sum -c -
        tar -xzf /tmp/trivy.tgz -C /usr/local/bin trivy
        rm -f /tmp/trivy.tgz
    "
    incus exec "$target" -- trivy --version
done

log "done"
