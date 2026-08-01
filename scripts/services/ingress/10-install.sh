#!/usr/bin/env bash
# Stands up the ingress container: the ONLY thing in this whole architecture
# with a foot on the physical LAN (via Incus proxy devices forwarding the
# host's ports 443 and 53 into this container). It does one job —
# TCP/UDP-passthrough proxy LAN traffic to specific internal services — so
# that no other zone ever needs to be reachable from outside the NUC. Each
# service it fronts that needs a *new* internal zone reachable gets its own
# narrow, explicit ACL exception there (added here, not a blanket
# "ingress can reach everything" rule) — DNS needed none, since mgmt-acl
# already allows every zone to reach dns01 on port 53.
set -euo pipefail
exec </dev/null   # never block on stdin — some remote-exec transports don't inherit /dev/null reliably
cd "$(dirname "${BASH_SOURCE[0]}")"
source ../lib.sh
source ../../../config/common.env
source ../../../config/networks/zones.env
source ../../../config/dns/hosts.env

INGRESS_CONTAINER="ingress"
INGRESS_ZONE="$(host_entry_for "$INGRESS_CONTAINER" | cut -d: -f1)"
INGRESS_CIDR="$(zone_cidr_for "$INGRESS_ZONE")"
INGRESS_ADDRESS="$(resolve_host_ip "$INGRESS_CONTAINER")"
DNS_ADDRESS="$(resolve_host_ip dns01)"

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

log "installing nginx (stream module for TCP passthrough — no TLS termination here, clients see the real backend cert end to end)"
incus exec "$INGRESS_CONTAINER" -- bash -c \
    'apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y nginx-core libnginx-mod-stream'

# systemd-resolved's stub listener binds 127.0.0.53/54:53 by default, which
# blocks nginx from binding the wildcard 0.0.0.0:53 it needs for the DNS
# passthrough below (a wildcard bind conflicts with any existing specific
# bind on the same port). This container doesn't need the stub — repoint
# resolv.conf at systemd-resolved's direct (non-stub) upstream file instead,
# which keeps normal resolution working without occupying port 53.
log "freeing port 53 inside the container: disabling systemd-resolved's stub listener"
incus exec "$INGRESS_CONTAINER" -- bash -c '
    set -e
    if ! grep -q "^DNSStubListener=no" /etc/systemd/resolved.conf; then
        sed -i "s/^#\?DNSStubListener=.*/DNSStubListener=no/" /etc/systemd/resolved.conf
        grep -q "^DNSStubListener=no" /etc/systemd/resolved.conf || echo "DNSStubListener=no" >> /etc/systemd/resolved.conf
    fi
    ln -sf /run/systemd/resolve/resolv.conf /etc/resolv.conf
    systemctl restart systemd-resolved
'

log "configuring nginx stream proxy: LAN:443 -> registry.${DOMAIN}:443, LAN:53 -> dns01"
incus exec "$INGRESS_CONTAINER" -- bash -c "cat > /etc/nginx/nginx.conf" <<EOF
user www-data;
worker_processes auto;
pid /run/nginx.pid;
include /etc/nginx/modules-enabled/*.conf;

events {
    worker_connections 1024;
}

# Plain TCP/UDP passthrough, not an HTTP reverse proxy: no cert is
# terminated or re-issued here, so there's exactly one cert to manage (the
# backend's) and clients see it directly, unchanged. Add one more
# \`server {}\` block per additional exposed service, each with its own
# upstream.
stream {
    server {
        listen 443;
        proxy_pass registry.${DOMAIN}:443;
    }
    server {
        listen 53;
        proxy_pass ${DNS_ADDRESS}:53;
    }
    server {
        listen 53 udp;
        proxy_pass ${DNS_ADDRESS}:53;
    }
}
EOF

incus exec "$INGRESS_CONTAINER" -- nginx -t
incus exec "$INGRESS_CONTAINER" -- systemctl restart nginx
incus exec "$INGRESS_CONTAINER" -- systemctl enable nginx

# Bind to the host's actual LAN address, not the 0.0.0.0 wildcard: every
# Incus zone's own dnsmasq already listens on port 53 on its own bridge IP
# (10.0.0.1:53, 10.1.0.1:53, ...), and a wildcard bind conflicts with any
# existing specific-address bind on the same port — confirmed on this NUC
# (proxy device add failed with "address already in use" until this was
# scoped to the LAN IP specifically).
HOST_LAN_IP="$(ip -4 route get 1.1.1.1 | grep -oP 'src \K\S+')"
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
add_lan_proxy lan-https "tcp:${HOST_LAN_IP}:443" tcp:127.0.0.1:443
add_lan_proxy lan-dns-tcp "tcp:${HOST_LAN_IP}:53" tcp:127.0.0.1:53
add_lan_proxy lan-dns-udp "udp:${HOST_LAN_IP}:53" udp:127.0.0.1:53

# Narrow, explicit exception: ingress -> cicd-trusted on 443 only. This is
# the one seam in the whole zone model that lets LAN traffic reach an
# internal zone, and it's scoped to exactly the one port/target needed.
# (No equivalent rule needed for DNS: mgmt-acl already allows every zone in
# config/networks/zones.env — including ingress — to reach dns01 on 53.)
log "adding ACL exception: ingress zone -> cicd-trusted:443"
if ! incus network acl show cicd-trusted-acl | grep -q "ingress zone -> registry"; then
    incus network acl rule add cicd-trusted-acl ingress \
        action=allow protocol=tcp destination_port=443 source="$INGRESS_CIDR" \
        description="ingress zone -> registry"
fi

log "done. https://registry.${DOMAIN} and DNS for ${DOMAIN} both reachable from the LAN via this host's IP."
