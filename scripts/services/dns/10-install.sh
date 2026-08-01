#!/usr/bin/env bash
# Stands up the authoritative DNS server for the whole lab (home.arap) as an
# Incus container inside the mgmt zone, alongside where CA/IdP/IGA will live.
set -euo pipefail
exec </dev/null   # never block on stdin — some remote-exec transports don't inherit /dev/null reliably
cd "$(dirname "${BASH_SOURCE[0]}")"
source ../lib.sh
source ../../../config/networks/zones.env

IMAGE="images:ubuntu/26.04"

if container_exists "$DNS_CONTAINER"; then
    log "container '$DNS_CONTAINER' already exists, skipping create"
else
    log "creating container '$DNS_CONTAINER' on network '$DNS_ZONE' at $DNS_ADDRESS"
    incus init "$IMAGE" "$DNS_CONTAINER" --network "$DNS_ZONE"
    incus config device set "$DNS_CONTAINER" eth0 ipv4.address="$DNS_ADDRESS"
    # Nested LXC-in-VM environments (e.g. Multipass on Apple Silicon) hit a
    # known AppArmor signal-mediation bug that hangs systemd boot inside the
    # container. Harmless on bare metal; only bypasses AppArmor confinement
    # for this one container, not host-wide.
    incus config set "$DNS_CONTAINER" raw.lxc "lxc.apparmor.profile=unconfined"
    incus start "$DNS_CONTAINER"
fi

log "waiting for network inside $DNS_CONTAINER"
for _ in $(seq 1 30); do
    if incus exec "$DNS_CONTAINER" -- getent hosts archive.ubuntu.com >/dev/null 2>&1; then
        break
    fi
    sleep 2
done

log "installing bind9"
incus exec "$DNS_CONTAINER" -- bash -c \
    'apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y bind9 bind9utils'

log "pushing zone config"
incus file push ../../../config/dns/named.conf.local "$DNS_CONTAINER/etc/bind/named.conf.local"
incus file push ../../../config/dns/named.conf.options "$DNS_CONTAINER/etc/bind/named.conf.options"
incus file push ../../../config/dns/db.home.arap "$DNS_CONTAINER/etc/bind/db.home.arap"

log "validating zone file"
incus exec "$DNS_CONTAINER" -- named-checkzone "$DOMAIN" /etc/bind/db.home.arap

# The bind9 package's own postinst already creates the enablement symlink
# for named.service (bind9.service is just an alias unit) — `systemctl
# enable bind9` on top of that fails with "Refusing to operate on linked
# unit file". Restart is all that's needed here.
log "restarting bind9"
incus exec "$DNS_CONTAINER" -- systemctl restart bind9

log "done. $DOMAIN resolvable at $DNS_ADDRESS from any zone (ACL only opens port 53)"
