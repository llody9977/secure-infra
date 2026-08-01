#!/usr/bin/env bash
# Creates one Incus network per trust zone and applies default-deny ACLs.
# Only explicit allow: every zone -> mgmt zone on port 53 (DNS).
# All other cross-zone traffic is added explicitly in later phases as real
# services (registry, deploy targets, etc.) come online.
set -euo pipefail
exec </dev/null   # never block on stdin — some remote-exec transports don't inherit /dev/null reliably
cd "$(dirname "${BASH_SOURCE[0]}")"
source ../lib.sh
source ../../../config/networks/zones.env

for entry in $ZONES; do
    zone="${entry%%:*}"
    cidr="${entry#*:}"
    gw="$(zone_gateway "$cidr")"

    if network_exists "$zone"; then
        log "network '$zone' already exists, skipping create"
    else
        log "creating network '$zone' (gateway $gw)"
        incus network create "$zone" \
            ipv4.address="$gw" \
            ipv4.nat=true \
            ipv6.address=none
    fi

    acl="${zone}-acl"
    if acl_exists "$acl"; then
        log "acl '$acl' already exists, skipping create"
    else
        log "creating acl '$acl'"
        incus network acl create "$acl"
    fi

    incus network set "$zone" security.acls="$acl"
    incus network set "$zone" security.acls.default.ingress.action=drop
    incus network set "$zone" security.acls.default.egress.action=allow
done

# Explicit allow: DNS (udp+tcp/53) reachable by every zone, into mgmt only.
# Source list is every zone's actual CIDR (from zones.env), not an assumed
# shared supernet — works even if zones don't share a common /8.
all_cidrs="$(all_zone_cidrs | paste -sd, -)"
mgmt_acl="mgmt-acl"
if ! incus network acl rule list "$mgmt_acl" 2>/dev/null | grep -q "DNS from all zones (udp)"; then
    incus network acl rule add "$mgmt_acl" ingress \
        action=allow protocol=udp destination_port=53 source="$all_cidrs" \
        description="DNS from all zones (udp)"
fi
if ! incus network acl rule list "$mgmt_acl" 2>/dev/null | grep -q "DNS from all zones (tcp)"; then
    incus network acl rule add "$mgmt_acl" ingress \
        action=allow protocol=tcp destination_port=53 source="$all_cidrs" \
        description="DNS from all zones (tcp)"
fi

log "zones and default-deny ACLs in place"
incus network list
