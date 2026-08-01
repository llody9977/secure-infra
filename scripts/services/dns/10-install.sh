#!/usr/bin/env bash
# Stands up the authoritative DNS server for $DOMAIN as an Incus container
# inside its configured zone (config/dns/hosts.env), alongside where
# CA/IdP/IGA will live. All BIND9 config is generated from
# config/common.env + config/networks/zones.env + config/dns/hosts.env —
# retargeting this repo to a different domain/subnet plan means editing
# those three files, not this script.
#
# Answers the real internal IP for every host, always — including hosts
# fronted by ingress. LAN clients relayed through ingress need a *different*
# answer (the host's LAN address, not the unreachable internal one), but
# that override happens inside ingress's own resolver
# (scripts/services/ingress/10-install.sh), not here. A BIND-view-based
# split by client source was tried and doesn't work: Incus's inter-zone NAT
# rewrites the source address to the destination zone's own gateway IP
# before it reaches named, so query-source-based view matching can't tell
# ingress-relayed traffic apart from anything else.
set -euo pipefail
exec </dev/null   # never block on stdin — some remote-exec transports don't inherit /dev/null reliably
cd "$(dirname "${BASH_SOURCE[0]}")"
source ../lib.sh
source ../../../config/common.env
source ../../../config/networks/zones.env
source ../../../config/dns/hosts.env

DNS_CONTAINER="dns01"
DNS_ZONE="$(host_entry_for "$DNS_CONTAINER" | cut -d: -f1)"
DNS_ADDRESS="$(resolve_host_ip "$DNS_CONTAINER")"

BUILD_DIR="$(mktemp -d)"
trap 'rm -rf "$BUILD_DIR"' EXIT

generate_named_conf_local() {
    cat > "$BUILD_DIR/named.conf.local" <<EOF
zone "$DOMAIN" {
    type master;
    file "/etc/bind/db.zone";
    allow-transfer { none; };
};
EOF
}

generate_named_conf_options() {
    local acl_block=""
    local cidr
    while IFS= read -r cidr; do
        acl_block="${acl_block}    ${cidr};
"
    done < <(all_zone_cidrs)

    cat > "$BUILD_DIR/named.conf.options" <<EOF
acl internal-zones {
${acl_block}};

options {
    directory "/var/cache/bind";

    recursion yes;
    allow-recursion { internal-zones; };
    allow-query { internal-zones; };
    allow-query-cache { internal-zones; };

    forwarders {
        1.1.1.1;
        9.9.9.9;
    };

    dnssec-validation auto;
    listen-on { any; };
    listen-on-v6 { none; };
};
EOF
}

generate_zone_file() {
    local serial
    serial="$(date +%Y%m%d)01"
    {
        echo "\$TTL    3600"
        echo "@       IN      SOA     ${DNS_CONTAINER}.${DOMAIN}. admin.${DOMAIN}. ("
        echo "                        ${serial} ; serial (YYYYMMDDNN, auto-generated)"
        echo "                        3600       ; refresh"
        echo "                        900        ; retry"
        echo "                        604800     ; expire"
        echo "                        3600 )     ; negative cache TTL"
        echo "@       IN      NS      ${DNS_CONTAINER}.${DOMAIN}."
        echo

        local entry hostname rest zone octet cidr ip last_zone=""
        for entry in $HOSTS; do
            hostname="${entry%%:*}"
            rest="${entry#*:}"
            zone="${rest%%:*}"
            octet="${rest#*:}"
            cidr="$(zone_cidr_for "$zone")"
            ip="$(host_ip "$cidr" "$octet")"
            if [ "$zone" != "$last_zone" ]; then
                echo "; --- ${zone} zone (${cidr}) ---"
                last_zone="$zone"
            fi
            printf '%-15s IN      A       %s\n' "$hostname" "$ip"
        done
    } > "$BUILD_DIR/db.zone"
}

log "generating BIND config for domain '$DOMAIN'"
generate_named_conf_local
generate_named_conf_options
generate_zone_file

if container_exists "$DNS_CONTAINER"; then
    log "container '$DNS_CONTAINER' already exists, skipping create"
else
    log "creating container '$DNS_CONTAINER' on network '$DNS_ZONE' at $DNS_ADDRESS"
    incus init "$IMAGE" "$DNS_CONTAINER" --network "$DNS_ZONE"
    incus config device set "$DNS_CONTAINER" eth0 ipv4.address="$DNS_ADDRESS"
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

log "pushing generated zone config"
incus file push "$BUILD_DIR/named.conf.local" "$DNS_CONTAINER/etc/bind/named.conf.local"
incus file push "$BUILD_DIR/named.conf.options" "$DNS_CONTAINER/etc/bind/named.conf.options"
incus file push "$BUILD_DIR/db.zone" "$DNS_CONTAINER/etc/bind/db.zone"

# Restore the package's default named.conf and clean up files left over from
# an earlier split-horizon-views experiment that didn't work out (BIND view
# matching can't see through Incus's inter-zone NAT) — harmless if these
# were never created.
cat > "$BUILD_DIR/named.conf" <<'DEFAULT_EOF'
include "/etc/bind/named.conf.options";
include "/etc/bind/named.conf.local";
include "/etc/bind/named.conf.root-hints";
DEFAULT_EOF
incus file push "$BUILD_DIR/named.conf" "$DNS_CONTAINER/etc/bind/named.conf"
incus exec "$DNS_CONTAINER" -- rm -f /etc/bind/db.zone.internal /etc/bind/db.zone.external

log "validating zone file"
incus exec "$DNS_CONTAINER" -- named-checkzone "$DOMAIN" /etc/bind/db.zone

# The bind9 package's own postinst already creates the enablement symlink
# for named.service (bind9.service is just an alias unit) — `systemctl
# enable bind9` on top of that fails with "Refusing to operate on linked
# unit file". Restart is all that's needed here.
log "restarting bind9"
incus exec "$DNS_CONTAINER" -- systemctl restart bind9

log "done. $DOMAIN resolvable at $DNS_ADDRESS from any zone (ACL only opens port 53)"
