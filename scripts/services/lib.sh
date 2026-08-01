#!/usr/bin/env bash
# Shared helpers for provisioning scripts. Sourced, not executed directly.

log() {
    echo "[$(basename "${0:-provision}")] $*"
}

require_root_or_sudo() {
    if [ "$(id -u)" -ne 0 ] && ! command -v sudo >/dev/null 2>&1; then
        echo "This script needs root or sudo." >&2
        exit 1
    fi
}

network_exists() {
    incus network show "$1" >/dev/null 2>&1
}

acl_exists() {
    incus network acl show "$1" >/dev/null 2>&1
}

container_exists() {
    incus info "$1" >/dev/null 2>&1
}
