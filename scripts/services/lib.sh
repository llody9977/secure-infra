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

# Installs the internal CA cert into a system trust store — either the
# deploying host's own (pass "") or a specific container's (pass its
# name, uses incus exec). Idempotent: compares content directly rather
# than via `diff <(...)`, which doesn't work across the incus exec
# boundary (confirmed live elsewhere in this repo — a /dev/fd/N path from
# process substitution is meaningless inside a container's own
# namespace, so that comparison always "fails" and forces an unnecessary
# restart every run).
#
# Deliberately scoped to calls that verify VAULT's identity specifically
# (Vault is the one thing every other script calls out to that's
# guaranteed to already have a real PKI-issued cert by the time it's
# called, regardless of bootstrap-vs-idempotent-rerun state — Vault is
# deployed and PKI-swapped once, before anything else runs). NOT used to
# drop -k on Harbor/idp's own self-referential API calls: those run
# during that exact service's OWN bootstrap, when its cert may still be
# the self-signed placeholder, and unlike Vault there's no guarantee
# which state a given re-run finds it in — self-referential same-
# container traffic also has no real MITM exposure to defend against,
# so the complexity isn't worth it there.
trust_internal_ca() {
    local container="$1" cert_pem="$2"
    local target_path="/usr/local/share/ca-certificates/home-arap-internal-ca.crt"
    # Confirmed live: a caller can pass through a Vault JSON error body
    # instead of a real cert (e.g. {"errors":["internal error"]} when
    # Vault's audit-log disk was full — Vault fails every request
    # closed, even public unauthenticated ones, without its audit trail)
    # — this used to get written straight into a trust store, silently
    # breaking every verified curl call using it. Validated here too,
    # not just at each call site, since this is the actual point that
    # writes to a trust store.
    echo "$cert_pem" | openssl x509 -noout >/dev/null 2>&1 || { echo "trust_internal_ca: not a valid certificate: ${cert_pem}" >&2; return 1; }
    if [ -n "$container" ]; then
        local current
        current="$(incus exec "$container" -- cat "$target_path" 2>/dev/null || true)"
        [ "$current" = "$cert_pem" ] && return 0
        local tmp
        tmp="$(mktemp)"
        echo "$cert_pem" > "$tmp"
        chmod 644 "$tmp"
        incus file push "$tmp" "${container}${target_path}"
        rm -f "$tmp"
        incus exec "$container" -- update-ca-certificates >/dev/null
        # Docker caches its trust roots at daemon startup and does not
        # pick up a newly-trusted CA on its own (same requirement already
        # documented for the self-signed-cert case in registry's own
        # install script) -- confirmed live: a fresh rebuild where a
        # service's listener cert got swapped from self-signed to a
        # Vault-PKI-issued one AFTER this function ran left that
        # container's docker still only trusting the old self-signed
        # cert, failing every push/pull with "certificate signed by
        # unknown authority" even though the CA was correctly in the
        # container's own OS trust store. Restart only if docker is
        # actually installed here -- this helper is also called for
        # containers that don't run it.
        if incus exec "$container" -- dpkg -s docker.io >/dev/null 2>&1; then
            incus exec "$container" -- systemctl restart docker
        fi
    else
        if [ -f "$target_path" ] && [ "$(cat "$target_path")" = "$cert_pem" ]; then
            return 0
        fi
        echo "$cert_pem" > "$target_path"
        update-ca-certificates >/dev/null
    fi
}
