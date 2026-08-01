#!/usr/bin/env bash
# Creates one Incus network per trust zone and applies default-deny ACLs.
# Only explicit allow: every zone -> mgmt zone on port 53 (DNS).
# All other cross-zone traffic is added explicitly in later phases as real
# services (registry, deploy targets, etc.) come online.
set -euo pipefail
exec </dev/null   # never block on stdin — some remote-exec transports don't inherit /dev/null reliably
cd "$(dirname "${BASH_SOURCE[0]}")"
source ../lib.sh
source ../../../config/common.env
source ../../../config/networks/zones.env
source ../../../config/dns/hosts.env

# Every zone's own dnsmasq forwards $DOMAIN queries to dns01 specifically,
# while still handling DHCP/other-domain resolution itself — this is what
# makes plain "dig registry.$DOMAIN" work from any container's default
# resolver, not just explicit "dig @<dns01-ip>" queries. dns01 doesn't need
# to exist yet; this is computed from config, not queried live.
dns_entry="$(host_entry_for dns01)"
dns_zone_name="${dns_entry%%:*}"
dns_octet="${dns_entry#*:}"
dns_cidr="$(zone_cidr_for "$dns_zone_name")"
dns_address="$(host_ip "$dns_cidr" "$dns_octet")"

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
    incus network set "$zone" raw.dnsmasq "server=/${DOMAIN}/${dns_address}"
done

# Explicit allow: DNS (udp+tcp/53) reachable by every zone, into mgmt only.
# Source list is every zone's actual CIDR (from zones.env), not an assumed
# shared supernet — works even if zones don't share a common /8.
#
# Remove-then-add on every run rather than "add if missing": a description
# match doesn't mean the source list is still correct — a zone added after
# the rule first existed (e.g. "ingress") would silently be left out
# forever otherwise. This keeps it self-correcting instead of create-once.
all_cidrs="$(all_zone_cidrs | paste -sd, -)"
mgmt_acl="mgmt-acl"
incus network acl rule remove "$mgmt_acl" ingress protocol=udp destination_port=53 --force 2>/dev/null || true
incus network acl rule remove "$mgmt_acl" ingress protocol=tcp destination_port=53 --force 2>/dev/null || true
incus network acl rule add "$mgmt_acl" ingress \
    action=allow protocol=udp destination_port=53 source="$all_cidrs" \
    description="DNS from all zones (udp)"
incus network acl rule add "$mgmt_acl" ingress \
    action=allow protocol=tcp destination_port=53 source="$all_cidrs" \
    description="DNS from all zones (tcp)"

log "zones and default-deny ACLs in place"
incus network list
