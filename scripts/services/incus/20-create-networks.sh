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
dns_address="$(resolve_host_ip dns01)"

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

# Explicit allow: DefectDojo's UI/API (tcp/8443), reachable by every zone,
# into mgmt only — same shared-core-service pattern as DNS above.
# DefectDojo is the vulnerability/inventory SSOT every scan pipeline reports
# into (see scripts/services/scanning/), the same way every zone already
# needs dns01. Discovered missing the hard way: scanning orchestration run
# from the NUC host itself timed out at the network layer reaching
# defectdojo:8443, since only port 53 had ever been opened into mgmt.
incus network acl rule remove "$mgmt_acl" ingress protocol=tcp destination_port=8443 --force 2>/dev/null || true
incus network acl rule add "$mgmt_acl" ingress \
    action=allow protocol=tcp destination_port=8443 source="$all_cidrs" \
    description="DefectDojo UI/API from all zones"

# Explicit allow: Vault's API (tcp/8200), reachable by every zone, into
# mgmt only — same shared-core-service pattern. Every service that fetches
# a secret at runtime (see scripts/services/vault/) needs this, the same
# way every zone already needs dns01 and defectdojo.
incus network acl rule remove "$mgmt_acl" ingress protocol=tcp destination_port=8200 --force 2>/dev/null || true
incus network acl rule add "$mgmt_acl" ingress \
    action=allow protocol=tcp destination_port=8200 source="$all_cidrs" \
    description="Vault API from all zones"

# Explicit allow: Vault's SSO-redirect nginx sidecar (tcp/8202,
# vault/10-install.sh) — a separate port from Vault's own 8200 above,
# deliberately not replacing it: this is what lets ingress route browser
# traffic through the auto-redirect-to-SSO page while every existing
# AppRole/PKI/host-side script keeps using Vault's real 8200 directly,
# completely unaffected.
incus network acl rule remove "$mgmt_acl" ingress protocol=tcp destination_port=8202 --force 2>/dev/null || true
incus network acl rule add "$mgmt_acl" ingress \
    action=allow protocol=tcp destination_port=8202 source="$all_cidrs" \
    description="Vault SSO-redirect sidecar from all zones"

# Explicit allow: the local LLM's API (tcp/11435 — nginx TLS sidecar in
# front of Ollama, which has no TLS of its own; llm/10-install.sh binds
# the real Ollama process to loopback only), reachable by every zone,
# into mgmt only — same shared-core-service pattern. The scanning
# pipeline's AI-review step (scripts/services/scanning/) calls this from
# the host, which already reaches mgmt the same way it reaches dns01.
incus network acl rule remove "$mgmt_acl" ingress protocol=tcp destination_port=11434 --force 2>/dev/null || true
incus network acl rule remove "$mgmt_acl" ingress protocol=tcp destination_port=11435 --force 2>/dev/null || true
incus network acl rule add "$mgmt_acl" ingress \
    action=allow protocol=tcp destination_port=11435 source="$all_cidrs" \
    description="Local LLM API (TLS sidecar) from all zones"

# Explicit allow: n8n's API/UI (tcp/5678), reachable by every zone, into
# mgmt only — same shared-core-service pattern. n8n itself reaches out to
# this NUC host over SSH (egress is unrestricted by default, no rule
# needed for that direction) to run the scan pipeline; this rule is for
# reaching n8n's own UI/webhooks from elsewhere, same as every other
# service here.
incus network acl rule remove "$mgmt_acl" ingress protocol=tcp destination_port=5678 --force 2>/dev/null || true
incus network acl rule add "$mgmt_acl" ingress \
    action=allow protocol=tcp destination_port=5678 source="$all_cidrs" \
    description="n8n API/UI from all zones"

# Explicit allow: Authentik's API/UI (tcp/9443), reachable by every zone,
# into mgmt only — same shared-core-service pattern. Harbor/DefectDojo/
# Vault all need to reach this for OIDC discovery/token exchange once
# wired up (scripts/services/idp/), the same way every zone already
# needs dns01.
incus network acl rule remove "$mgmt_acl" ingress protocol=tcp destination_port=9443 --force 2>/dev/null || true
incus network acl rule add "$mgmt_acl" ingress \
    action=allow protocol=tcp destination_port=9443 source="$all_cidrs" \
    description="Authentik IdP API/UI from all zones"

# Explicit allow: Authentik's OWN port-443 listener (idp/10-install.sh
# maps 443->9443 on that container, alongside the 9443 above), reachable
# by every zone, into mgmt. Not redundant with the 9443 rule above — this
# is what fixes a real bug: Authentik echoes back whatever host:port a
# request arrived on into every URL it returns (issuer,
# authorization_endpoint, ...), so a server-side OIDC discovery call made
# on :9443 gets Authentik to hand the BROWSER a :9443 redirect too — and
# port 9443 was never exposed to the LAN (only ingress's port 443 is),
# so the browser can't complete it. Reaching idp on port 443 instead
# means the discovery call and the browser's own redirect echo back the
# exact same host:port, which both sides can actually reach. Confirmed
# live: this is exactly what broke Harbor's OIDC login button.
incus network acl rule remove "$mgmt_acl" ingress protocol=tcp destination_port=443 --force 2>/dev/null || true
incus network acl rule add "$mgmt_acl" ingress \
    action=allow protocol=tcp destination_port=443 source="$all_cidrs" \
    description="Authentik IdP OIDC discovery (matches browser-facing port) from all zones"

log "zones and default-deny ACLs in place"
incus network list
