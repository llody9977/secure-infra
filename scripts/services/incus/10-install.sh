#!/usr/bin/env bash
# Installs and minimally initializes Incus on Ubuntu 26.04.
# Idempotent: safe to re-run.
set -euo pipefail
exec </dev/null   # never block on stdin — some remote-exec transports don't inherit /dev/null reliably
cd "$(dirname "${BASH_SOURCE[0]}")"
source ../lib.sh

require_root_or_sudo

if command -v incus >/dev/null 2>&1; then
    log "incus already installed ($(incus version | head -1))"
else
    log "installing incus"
    sudo apt-get update -qq
    sudo apt-get install -y incus incus-client
fi

# `incus info` succeeds once the daemon is reachable, even before storage/
# networking exist — check for an actual storage pool instead.
if incus storage list --format csv 2>/dev/null | grep -q .; then
    log "incus already initialized (storage pool present)"
else
    log "running incus admin init --minimal"
    sudo incus admin init --minimal
fi

# The minimal init attaches a flat "incusbr0" bridge to the default profile.
# We don't want an unmanaged flat network sitting alongside the zoned
# networks created in 20-create-networks.sh, so strip it from the profile.
if incus profile device remove default eth0 2>/dev/null; then
    log "removed default flat network device from the 'default' profile"
else
    log "default profile has no eth0 device (already removed or never created)"
fi

# When invoked via sudo, $USER resolves to root — use the invoking user instead.
TARGET_USER="${SUDO_USER:-$USER}"
if ! id -nG "$TARGET_USER" | grep -qw incus-admin; then
    sudo usermod -aG incus-admin "$TARGET_USER"
    log "added $TARGET_USER to incus-admin group — log out/in (or 'newgrp incus-admin') for it to take effect"
fi

log "done"
