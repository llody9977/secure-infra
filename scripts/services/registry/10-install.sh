#!/usr/bin/env bash
# Stands up the single Harbor registry (with Trivy scanning) inside
# cicd-trusted. This is the ONLY registry in the architecture: nothing is
# ever pushed here until it has already passed the CI gate (build, scan,
# then push — never push-then-promote), so "present in the registry" means
# "approved". config/dns/hosts.env places it; nothing here should need
# editing to retarget to a different domain/subnet plan.
set -euo pipefail
exec </dev/null   # never block on stdin — some remote-exec transports don't inherit /dev/null reliably
cd "$(dirname "${BASH_SOURCE[0]}")"
source ../lib.sh
source ../../../config/common.env
source ../../../config/networks/zones.env
source ../../../config/dns/hosts.env

# Pin to a specific release + its published digest (verified before
# extracting) rather than trusting whatever "latest" resolves to later.
HARBOR_VERSION="v2.15.2"
HARBOR_TGZ="harbor-online-installer-${HARBOR_VERSION}.tgz"
HARBOR_SHA256="88f6a7436b31890e8e472972a7433d36b7d6a36de9adeb86337fdc9fe7fb5fa3"
HARBOR_URL="https://github.com/goharbor/harbor/releases/download/${HARBOR_VERSION}/${HARBOR_TGZ}"

REGISTRY_CONTAINER="registry"
REGISTRY_PROJECT="trusted"
reg_entry="$(host_entry_for "$REGISTRY_CONTAINER")"
REGISTRY_ZONE="${reg_entry%%:*}"
REGISTRY_OCTET="${reg_entry#*:}"
REGISTRY_CIDR="$(zone_cidr_for "$REGISTRY_ZONE")"
REGISTRY_ADDRESS="$(host_ip "$REGISTRY_CIDR" "$REGISTRY_OCTET")"
REGISTRY_FQDN="registry.${DOMAIN}"

if container_exists "$REGISTRY_CONTAINER"; then
    log "container '$REGISTRY_CONTAINER' already exists, skipping create"
else
    log "creating container '$REGISTRY_CONTAINER' on '$REGISTRY_ZONE' at $REGISTRY_ADDRESS"
    incus init "$IMAGE" "$REGISTRY_CONTAINER" --network "$REGISTRY_ZONE"
    incus config device set "$REGISTRY_CONTAINER" eth0 ipv4.address="$REGISTRY_ADDRESS"
    # Harbor (core + portal + registry + db + redis + jobservice + trivy)
    # is heavier than the other single-process services in this repo.
    incus config set "$REGISTRY_CONTAINER" limits.cpu 4
    incus config set "$REGISTRY_CONTAINER" limits.memory 8GiB
    # Docker-in-Incus needs both of these: security.nesting alone isn't
    # enough because securityfs entries (which Docker's AppArmor checks
    # read) are owned by real host root — an unprivileged container's
    # UID-mapped root can never satisfy that, regardless of nesting.
    # Confirmed on this NUC: without security.privileged, `docker compose
    # up` fails with "Could not check if docker-default AppArmor profile
    # was loaded: permission denied". Only containers that run Docker
    # themselves (registry, later runner) need this — not every container.
    incus config set "$REGISTRY_CONTAINER" security.nesting true
    incus config set "$REGISTRY_CONTAINER" security.privileged true
    incus start "$REGISTRY_CONTAINER"
fi

log "waiting for network inside $REGISTRY_CONTAINER"
for _ in $(seq 1 30); do
    if incus exec "$REGISTRY_CONTAINER" -- getent hosts archive.ubuntu.com >/dev/null 2>&1; then
        break
    fi
    sleep 2
done

harbor_already_installed=false
if incus exec "$REGISTRY_CONTAINER" -- test -d /opt/harbor; then
    harbor_already_installed=true
    log "harbor already installed in '$REGISTRY_CONTAINER', skipping install (re-run install.sh manually to upgrade)"
fi

if [ "$harbor_already_installed" = false ]; then
    log "installing docker + openssl"
    # apt's own postinst triggers (specifically the apparmor package
    # reloading its whole profile set) can return non-zero even when every
    # package installed correctly — verify with dpkg afterward instead of
    # trusting apt's exit code directly.
    incus exec "$REGISTRY_CONTAINER" -- bash -c '
        apt-get update -qq
        DEBIAN_FRONTEND=noninteractive apt-get install -y docker.io docker-compose-v2 openssl || true
        dpkg -s docker.io >/dev/null 2>&1 && dpkg -s docker-compose-v2 >/dev/null 2>&1 && dpkg -s openssl >/dev/null 2>&1
    '

    # Self-signed for now — there's no CA container yet (a later mgmt-zone
    # service). Swap this for a CA-issued cert once that exists; nothing
    # else in this script needs to change, just these two files. Any other
    # container that needs to push/pull over TLS (e.g. the future runner)
    # needs this same cert trusted the same way — see docs/DEPLOYMENT.md.
    log "generating self-signed TLS cert for $REGISTRY_FQDN"
    incus exec "$REGISTRY_CONTAINER" -- bash -c "
        set -e
        mkdir -p /etc/harbor/ssl
        openssl req -x509 -newkey rsa:4096 -sha256 -days 825 -nodes \
          -keyout /etc/harbor/ssl/${REGISTRY_FQDN}.key \
          -out /etc/harbor/ssl/${REGISTRY_FQDN}.crt \
          -subj '/CN=${REGISTRY_FQDN}' \
          -addext 'subjectAltName=DNS:${REGISTRY_FQDN}'
    "

    # Docker's containerd image-store snapshotter (the default now) does
    # not reliably pick up /etc/docker/certs.d/<host>/ca.crt — confirmed on
    # this NUC: docker login succeeded via that path, but docker push's
    # separate oauth-token fetch still rejected the cert as unknown
    # authority. Installing it into the system trust store is what actually
    # works, verified end to end (push, immutable-tag rejection both
    # tested). Needs a docker restart to take effect.
    log "trusting the self-signed cert system-wide and restarting docker"
    incus exec "$REGISTRY_CONTAINER" -- bash -c "
        set -e
        cp /etc/harbor/ssl/${REGISTRY_FQDN}.crt /usr/local/share/ca-certificates/registry-\$(echo ${DOMAIN} | tr '.' '-').crt
        update-ca-certificates
        systemctl restart docker
    "

    log "downloading harbor $HARBOR_VERSION and verifying its digest"
    incus exec "$REGISTRY_CONTAINER" -- bash -c "
        set -e
        curl -fsSL -o /tmp/${HARBOR_TGZ} '${HARBOR_URL}'
        echo '${HARBOR_SHA256}  /tmp/${HARBOR_TGZ}' | sha256sum -c -
        tar -xzf /tmp/${HARBOR_TGZ} -C /opt
        rm /tmp/${HARBOR_TGZ}
    "

    HARBOR_ADMIN_PASSWORD="$(openssl rand -base64 24 | tr -d '=+/')"
    log "configuring harbor.yml"
    incus exec "$REGISTRY_CONTAINER" -- bash -c "
        set -e
        cp /opt/harbor/harbor.yml.tmpl /opt/harbor/harbor.yml
        sed -i \
          -e 's/^hostname: .*/hostname: ${REGISTRY_FQDN}/' \
          -e \"s#certificate: .*#certificate: /etc/harbor/ssl/${REGISTRY_FQDN}.crt#\" \
          -e \"s#private_key: .*#private_key: /etc/harbor/ssl/${REGISTRY_FQDN}.key#\" \
          -e 's/^harbor_admin_password: .*/harbor_admin_password: ${HARBOR_ADMIN_PASSWORD}/' \
          /opt/harbor/harbor.yml
    "

    # Password never touches the repo or this machine's disk outside the
    # container — written directly into the container, root-only.
    TMP_PW_FILE="$(mktemp)"
    echo "$HARBOR_ADMIN_PASSWORD" > "$TMP_PW_FILE"
    incus file push "$TMP_PW_FILE" "$REGISTRY_CONTAINER/root/harbor-admin-password"
    incus exec "$REGISTRY_CONTAINER" -- chmod 600 /root/harbor-admin-password
    rm -f "$TMP_PW_FILE"

    log "running harbor installer (with Trivy scanner) — this takes a few minutes"
    incus exec "$REGISTRY_CONTAINER" -- bash -c "cd /opt/harbor && ./install.sh --with-trivy"
fi

HARBOR_ADMIN_PASSWORD="$(incus exec "$REGISTRY_CONTAINER" -- cat /root/harbor-admin-password)"

log "waiting for harbor API"
for _ in $(seq 1 30); do
    code="$(incus exec "$REGISTRY_CONTAINER" -- curl -sk -o /dev/null -w '%{http_code}' \
        -u "admin:${HARBOR_ADMIN_PASSWORD}" "https://${REGISTRY_FQDN}/api/v2.0/systeminfo" || true)"
    [ "$code" = "200" ] && break
    sleep 3
done

log "ensuring project '$REGISTRY_PROJECT' exists with an immutable-tag rule"
incus exec "$REGISTRY_CONTAINER" -- bash -c "
    set -e
    PW='${HARBOR_ADMIN_PASSWORD}'
    if ! curl -sk -u \"admin:\$PW\" \"https://${REGISTRY_FQDN}/api/v2.0/projects?name=${REGISTRY_PROJECT}\" | grep -q project_id; then
        curl -sk -f -u \"admin:\$PW\" -X POST \"https://${REGISTRY_FQDN}/api/v2.0/projects\" \
          -H 'Content-Type: application/json' \
          -d '{\"project_name\": \"${REGISTRY_PROJECT}\", \"metadata\": {\"public\": \"false\"}}'
    fi
    PROJECT_ID=\$(curl -sk -u \"admin:\$PW\" \"https://${REGISTRY_FQDN}/api/v2.0/projects?name=${REGISTRY_PROJECT}\" \
        | python3 -c 'import sys,json; print(json.load(sys.stdin)[0][\"project_id\"])')
    if ! curl -sk -u \"admin:\$PW\" \"https://${REGISTRY_FQDN}/api/v2.0/projects/\$PROJECT_ID/immutabletagrules\" | grep -q immutable_template; then
        curl -sk -f -u \"admin:\$PW\" -X POST \"https://${REGISTRY_FQDN}/api/v2.0/projects/\$PROJECT_ID/immutabletagrules\" \
          -H 'Content-Type: application/json' \
          -d '{\"disabled\": false, \"priority\": 0, \"template\": \"immutable_template\", \"tag_selectors\": [{\"kind\": \"doublestar\", \"decoration\": \"matches\", \"pattern\": \"**\"}], \"scope_selectors\": {\"repository\": [{\"kind\": \"doublestar\", \"decoration\": \"repoMatches\", \"pattern\": \"**\"}]}}'
    fi
"

log "done. Harbor UI: https://${REGISTRY_FQDN} — admin password in /root/harbor-admin-password inside '$REGISTRY_CONTAINER' (600, root-only, never committed)"
