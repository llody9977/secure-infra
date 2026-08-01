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

# --- zone/host address helpers (operate on $ZONES from config/networks/zones.env) ---

# Look up a zone's network CIDR by name, e.g. zone_cidr_for mgmt -> 10.0.0.0/16
zone_cidr_for() {
    local zone="$1" entry
    for entry in $ZONES; do
        if [ "${entry%%:*}" = "$zone" ]; then
            echo "${entry#*:}"
            return 0
        fi
    done
    echo "unknown zone '$zone' (not in config/networks/zones.env)" >&2
    return 1
}

# network CIDR -> bridge gateway address, e.g. 10.0.0.0/16 -> 10.0.0.1/16
zone_gateway() {
    local cidr="$1" net prefix base
    net="${cidr%/*}"; prefix="${cidr#*/}"; base="${net%.*}"
    echo "${base}.1/${prefix}"
}

# network CIDR + host octet -> plain host IP, e.g. 10.0.0.0/16 + 53 -> 10.0.0.53
host_ip() {
    local cidr="$1" octet="$2" net base
    net="${cidr%/*}"; base="${net%.*}"
    echo "${base}.${octet}"
}

# every zone's network CIDR, one per line — used to build ACL/allow-list
# sources without assuming they share a common supernet
all_zone_cidrs() {
    local entry
    for entry in $ZONES; do
        echo "${entry#*:}"
    done
}

# Look up a host's "zone:octet" by hostname from $HOSTS (config/dns/hosts.env)
host_entry_for() {
    local name="$1" entry
    for entry in $HOSTS; do
        if [ "${entry%%:*}" = "$name" ]; then
            echo "${entry#*:}"
            return 0
        fi
    done
    echo "unknown host '$name' (not in config/dns/hosts.env)" >&2
    return 1
}

# Resolve a hostname straight to its static IP, e.g. resolve_host_ip dns01
# -> 10.0.0.53. Requires $ZONES and $HOSTS already sourced.
resolve_host_ip() {
    local name="$1" entry zone octet cidr
    entry="$(host_entry_for "$name")" || return 1
    zone="${entry%%:*}"
    octet="${entry#*:}"
    cidr="$(zone_cidr_for "$zone")" || return 1
    host_ip "$cidr" "$octet"
}

# Best-effort detection of the host's own primary LAN-facing address — used
# for split-horizon DNS answers and LAN-facing proxy device binds, both of
# which need to bind/answer with an address actually reachable from outside
# the Incus zones (not a zone bridge address, not 0.0.0.0).
host_lan_ip() {
    ip -4 route get 1.1.1.1 2>/dev/null | grep -oP 'src \K\S+'
}
