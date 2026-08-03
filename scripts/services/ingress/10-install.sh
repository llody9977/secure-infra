#!/usr/bin/env bash
# Stands up the ingress container: the ONLY thing in this whole architecture
# with a foot on the physical LAN (via Incus proxy devices forwarding the
# host's ports 443 and 53 into this container). Two small single-purpose
# services, not one: nginx does plain TCP passthrough for 443 (no TLS
# termination — clients see the real backend cert unchanged), routing to
# one of several backends by SNI hostname (ssl_preread) so every exposed
# service shares the single port 443 chokepoint instead of consuming a new
# host port each — and a local dnsmasq answers DNS for the LAN.
#
# DNS needs its own resolver here rather than just relaying to dns01,
# because of a real constraint: dns01 always answers with a host's true
# internal IP, which is unreachable from the LAN for anything not fronted
# by ingress. A LAN client needs a *different* answer for those hostnames
# (this container's LAN address instead). A BIND-view split keyed on client
# source was tried and doesn't work — Incus's inter-zone NAT rewrites the
# source to the destination zone's own gateway IP before it reaches named,
# so source-based view matching can't tell ingress-relayed traffic apart
# from anything else. Overriding by query *name* here, one hop earlier,
# sidesteps that entirely.
#
# Each service exposed through here that needs a new internal zone reachable
# gets its own narrow, explicit ACL exception there (added here, not a
# blanket "ingress can reach everything" rule).
set -euo pipefail
exec </dev/null   # never block on stdin — some remote-exec transports don't inherit /dev/null reliably
cd "$(dirname "${BASH_SOURCE[0]}")"
source ../lib.sh
source ../../../config/common.env
source ../../../config/networks/zones.env
source ../../../config/dns/hosts.env
source ../../../config/dns/lan-exposed.env

INGRESS_CONTAINER="ingress"
INGRESS_ZONE="$(host_entry_for "$INGRESS_CONTAINER" | cut -d: -f1)"
INGRESS_CIDR="$(zone_cidr_for "$INGRESS_ZONE")"
INGRESS_ADDRESS="$(resolve_host_ip "$INGRESS_CONTAINER")"
DNS_ADDRESS="$(resolve_host_ip dns01)"
REGISTRY_ADDRESS="$(resolve_host_ip registry)"
DEFECTDOJO_ADDRESS="$(resolve_host_ip defectdojo)"
VAULT_ADDRESS="$(resolve_host_ip vault)"
N8N_ADDRESS="$(resolve_host_ip n8n)"
IDP_ADDRESS="$(resolve_host_ip idp)"
LLM_ADDRESS="$(resolve_host_ip llm)"
HOST_LAN_IP="$(host_lan_ip)"

if container_exists "$INGRESS_CONTAINER"; then
    log "container '$INGRESS_CONTAINER' already exists, skipping create"
else
    log "creating container '$INGRESS_CONTAINER' on '$INGRESS_ZONE' at $INGRESS_ADDRESS"
    incus init "$IMAGE" "$INGRESS_CONTAINER" --network "$INGRESS_ZONE"
    incus config device set "$INGRESS_CONTAINER" eth0 ipv4.address="$INGRESS_ADDRESS"
    incus start "$INGRESS_CONTAINER"
fi

log "waiting for network inside $INGRESS_CONTAINER"
for _ in $(seq 1 30); do
    if incus exec "$INGRESS_CONTAINER" -- getent hosts archive.ubuntu.com >/dev/null 2>&1; then
        break
    fi
    sleep 2
done

log "installing nginx (443 passthrough) and dnsmasq (LAN DNS)"
incus exec "$INGRESS_CONTAINER" -- bash -c \
    'apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y nginx-core libnginx-mod-stream dnsmasq'

# systemd-resolved's stub listener binds 127.0.0.53/54:53 by default, which
# would conflict with dnsmasq binding port 53 (a wildcard bind conflicts
# with any existing specific-address bind on the same port; even binding
# 127.0.0.1 specifically can collide since systemd-resolved's own stub also
# sits on a 127.0.0.0/8 address). This container doesn't need the stub —
# repoint resolv.conf at systemd-resolved's direct (non-stub) upstream file
# instead, which keeps normal resolution working without occupying port 53.
log "freeing port 53 inside the container: disabling systemd-resolved's stub listener"
incus exec "$INGRESS_CONTAINER" -- bash -c '
    set -e
    systemctl stop systemd-resolved
    systemctl disable systemd-resolved
    if ! grep -q "^DNSStubListener=no" /etc/systemd/resolved.conf; then
        sed -i "s/^#\?DNSStubListener=.*/DNSStubListener=no/" /etc/systemd/resolved.conf
        grep -q "^DNSStubListener=no" /etc/systemd/resolved.conf || echo "DNSStubListener=no" >> /etc/systemd/resolved.conf
    fi
    rm -f /etc/resolv.conf
    printf "nameserver %s\nnameserver 1.1.1.1\n" "'"${DNS_ADDRESS}"'" > /etc/resolv.conf
'

log "configuring nginx stream proxy: single LAN:443, routed by SNI -> registry (${REGISTRY_ADDRESS}:443) / aspm/defectdojo (${DEFECTDOJO_ADDRESS}:8443) / vault (${VAULT_ADDRESS}:8202) / n8n (${N8N_ADDRESS}:5678) / idp (${IDP_ADDRESS}:9443) / llm (${LLM_ADDRESS}:11435)"
incus exec "$INGRESS_CONTAINER" -- bash -c "cat > /etc/nginx/nginx.conf" <<EOF
user www-data;
worker_processes auto;
pid /run/nginx.pid;
include /etc/nginx/modules-enabled/*.conf;

events {
    worker_connections 1024;
}

# Plain TCP passthrough, not an HTTP reverse proxy: no cert is terminated
# or re-issued here, so clients see each backend's real cert unchanged.
# ssl_preread inspects the TLS ClientHello's SNI without terminating the
# handshake, so one port 443 can front multiple backends by hostname
# instead of consuming a new host port per exposed service. Add one more
# map entry + upstream block per additional exposed service — the upstream
# addresses are raw IP:port, not hostnames, so this doesn't depend on this
# container's own DNS resolution at all.
stream {
    map \$ssl_preread_server_name \$backend {
        registry.${DOMAIN}    registry;
        aspm.${DOMAIN}        defectdojo;
        vault.${DOMAIN}       vault;
        n8n.${DOMAIN}         n8n;
        idp.${DOMAIN}         idp;
        llm.${DOMAIN}         llm;
        default               registry;
    }

    upstream registry {
        server ${REGISTRY_ADDRESS}:443;
    }

    upstream defectdojo {
        server ${DEFECTDOJO_ADDRESS}:8443;
    }

    upstream vault {
        # 8202, not Vault's own 8200 — routes browser traffic through the
        # SSO-redirect nginx sidecar (vault/10-install.sh) instead of
        # Vault's real listener directly. Every non-browser consumer
        # (AppRole logins, PKI issuance, every host-side script in this
        # repo) still talks to vault:8200 directly, intra-zone, bypassing
        # ingress entirely as always — this only changes what a LAN
        # browser gets routed to.
        server ${VAULT_ADDRESS}:8202;
    }

    upstream n8n {
        server ${N8N_ADDRESS}:5678;
    }

    upstream idp {
        server ${IDP_ADDRESS}:9443;
    }

    upstream llm {
        # 11435, not Ollama's own 11434 — routes through the TLS-
        # terminating nginx sidecar (llm/10-install.sh) in front of it,
        # since Ollama itself has no TLS support at all and is bound to
        # loopback-only on that container. API-only (no web UI ships with
        # Ollama) — this just gives it the same clean
        # https://llm.${DOMAIN} pattern every other service already has,
        # instead of a raw IP:port a human has to remember separately.
        server ${LLM_ADDRESS}:11435;
    }

    server {
        listen 443;
        ssl_preread on;
        proxy_pass \$backend;
    }
}
EOF

incus exec "$INGRESS_CONTAINER" -- nginx -t
incus exec "$INGRESS_CONTAINER" -- systemctl restart nginx
incus exec "$INGRESS_CONTAINER" -- systemctl enable nginx

log "configuring dnsmasq: override LAN_EXPOSED hosts to ${HOST_LAN_IP}, forward the rest of ${DOMAIN} to dns01"
DNSMASQ_CONF="$(mktemp)"
{
    echo "no-resolv"
    echo "no-hosts"
    echo "bind-interfaces"
    echo "listen-address=127.0.0.1"
    echo "port=53"
    echo
    echo "# anything under \$DOMAIN not overridden below still gets the real answer"
    echo "server=/${DOMAIN}/${DNS_ADDRESS}"
    echo
    echo "# everything else"
    echo "server=1.1.1.1"
    echo "server=9.9.9.9"
    echo
    echo "# hosts a LAN client can only reach via this container (config/dns/lan-exposed.env)"
    for hostname in $LAN_EXPOSED; do
        echo "address=/${hostname}.${DOMAIN}/${HOST_LAN_IP}"
    done
} > "$DNSMASQ_CONF"
incus file push "$DNSMASQ_CONF" "$INGRESS_CONTAINER/etc/dnsmasq.conf"
rm -f "$DNSMASQ_CONF"

incus exec "$INGRESS_CONTAINER" -- systemctl restart dnsmasq
incus exec "$INGRESS_CONTAINER" -- systemctl enable dnsmasq

# Bind to the host's actual LAN address, not the 0.0.0.0 wildcard: every
# Incus zone's own dnsmasq already listens on port 53 on its own bridge IP
# (10.0.0.1:53, 10.1.0.1:53, ...), and a wildcard bind conflicts with any
# existing specific-address bind on the same port — confirmed on this NUC
# (proxy device add failed with "address already in use" until this was
# scoped to the LAN IP specifically).
log "exposing the container's 443 and 53 on the host's LAN address ($HOST_LAN_IP)"
add_lan_proxy() {
    local name="$1" listen="$2" connect="$3"
    if [ "$(incus config device get "$INGRESS_CONTAINER" "$name" listen 2>/dev/null)" = "$listen" ]; then
        log "$name already correctly configured, skipping"
        return
    fi
    incus config device remove "$INGRESS_CONTAINER" "$name" 2>/dev/null || true
    incus config device add "$INGRESS_CONTAINER" "$name" proxy listen="$listen" connect="$connect"
}
# A single lan-https device covers every SNI-routed backend on 443 now —
# defectdojo no longer needs its own host port (lan-defectdojo, from before
# SNI routing existed, is removed below if present).
incus config device remove "$INGRESS_CONTAINER" lan-defectdojo 2>/dev/null || true
add_lan_proxy lan-https "tcp:${HOST_LAN_IP}:443" tcp:127.0.0.1:443
add_lan_proxy lan-dns-tcp "tcp:${HOST_LAN_IP}:53" tcp:127.0.0.1:53
add_lan_proxy lan-dns-udp "udp:${HOST_LAN_IP}:53" udp:127.0.0.1:53

# Narrow, explicit exception: ingress -> cicd-trusted on 443 only. This is
# the one seam in the whole zone model that lets LAN traffic reach an
# internal zone, and it's scoped to exactly the one port/target needed.
# (No equivalent rule needed for DNS or DefectDojo: mgmt-acl already allows
# every zone in config/networks/zones.env — including ingress — to reach
# dns01 on 53 and defectdojo on 8443.)
log "adding ACL exception: ingress zone -> cicd-trusted:443"
if ! incus network acl show cicd-trusted-acl | grep -q "ingress zone -> registry"; then
    incus network acl rule add cicd-trusted-acl ingress \
        action=allow protocol=tcp destination_port=443 source="$INGRESS_CIDR" \
        description="ingress zone -> registry"
fi

log "done. https://registry.${DOMAIN}, https://aspm.${DOMAIN}, https://vault.${DOMAIN}, https://n8n.${DOMAIN}, https://idp.${DOMAIN}, https://llm.${DOMAIN} (all on 443, routed by SNI), and DNS for ${DOMAIN} all reachable from the LAN via this host's IP."
