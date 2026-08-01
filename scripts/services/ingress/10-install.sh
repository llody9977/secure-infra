#!/usr/bin/env bash
# Stands up the ingress container: the ONLY thing in this whole architecture
# with a foot on the physical LAN (via an Incus proxy device forwarding the
# host's port 443 into this container). It does one job — TCP-passthrough
# proxy LAN traffic to specific internal services — so that no other zone
# ever needs to be reachable from outside the NUC. Each service it fronts
# gets its own narrow, explicit ACL exception on the *target* zone's ACL
# (added here, not a blanket "ingress can reach everything" rule).
set -euo pipefail
exec </dev/null   # never block on stdin — some remote-exec transports don't inherit /dev/null reliably
cd "$(dirname "${BASH_SOURCE[0]}")"
source ../lib.sh
source ../../../config/common.env
source ../../../config/networks/zones.env
source ../../../config/dns/hosts.env

INGRESS_CONTAINER="ingress"
ing_entry="$(host_entry_for "$INGRESS_CONTAINER")"
INGRESS_ZONE="${ing_entry%%:*}"
INGRESS_OCTET="${ing_entry#*:}"
INGRESS_CIDR="$(zone_cidr_for "$INGRESS_ZONE")"
INGRESS_ADDRESS="$(host_ip "$INGRESS_CIDR" "$INGRESS_OCTET")"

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

log "configuring nginx stream proxy: LAN:443 -> registry.${DOMAIN}:443"
incus exec "$INGRESS_CONTAINER" -- bash -c "cat > /etc/nginx/nginx.conf" <<EOF
user www-data;
worker_processes auto;
pid /run/nginx.pid;
include /etc/nginx/modules-enabled/*.conf;

events {
    worker_connections 1024;
}

# Plain TCP passthrough, not an HTTP reverse proxy: no cert is terminated or
# re-issued here, so there's exactly one cert to manage (the backend's) and
# clients see it directly, unchanged. Add one more \`server {}\` block per
# additional exposed service, each with its own upstream.
stream {
    server {
        listen 443;
        proxy_pass registry.${DOMAIN}:443;
    }
}
EOF

incus exec "$INGRESS_CONTAINER" -- nginx -t
incus exec "$INGRESS_CONTAINER" -- systemctl restart nginx
incus exec "$INGRESS_CONTAINER" -- systemctl enable nginx

log "exposing the container's 443 on the host's physical interface"
if ! incus config device show "$INGRESS_CONTAINER" | grep -q "^lan-https:"; then
    incus config device add "$INGRESS_CONTAINER" lan-https proxy \
        listen=tcp:0.0.0.0:443 connect=tcp:127.0.0.1:443
else
    log "lan-https proxy device already present, skipping"
fi

# Narrow, explicit exception: ingress -> cicd-trusted on 443 only. This is
# the one seam in the whole zone model that lets LAN traffic reach an
# internal zone, and it's scoped to exactly the one port/target needed.
log "adding ACL exception: ingress zone -> cicd-trusted:443"
if ! incus network acl show cicd-trusted-acl | grep -q "ingress zone -> registry"; then
    incus network acl rule add cicd-trusted-acl ingress \
        action=allow protocol=tcp destination_port=443 source="$INGRESS_CIDR" \
        description="ingress zone -> registry"
fi

log "done. Reachable at https://registry.${DOMAIN} from anything that can resolve it to this host's LAN IP."
