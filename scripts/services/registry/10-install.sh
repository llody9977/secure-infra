#!/usr/bin/env bash
# Stands up the single Harbor registry (with Trivy scanning) inside
# cicd-trusted, split into two projects that express a push-then-promote
# model within ONE Harbor instance rather than running two separate
# registries (considered and rejected as unnecessary cost/complexity for
# isolation Harbor's own project-scoped RBAC already gives you):
#   - `quarantine` — where freshly-built images land first. Mutable.
#   - `trusted`    — only ever receives images copied in by the promotion
#     pipeline (scripts/services/registry/promote-image.sh) after the
#     scanning/enrichment/risk-evaluation steps clear them. Immutable tags,
#     "prevent vulnerable images from running" enabled as a backstop.
# "Present in trusted" means "approved" — nothing is ever pushed there
# directly. config/dns/hosts.env places this container; nothing here
# should need editing to retarget to a different domain/subnet plan.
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
QUARANTINE_PROJECT="quarantine"
REGISTRY_ZONE="$(host_entry_for "$REGISTRY_CONTAINER" | cut -d: -f1)"
REGISTRY_ADDRESS="$(resolve_host_ip "$REGISTRY_CONTAINER")"
REGISTRY_FQDN="registry.${DOMAIN}"
N8N_FQDN="n8n.${DOMAIN}"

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

log "ensuring project '$QUARANTINE_PROJECT' exists (mutable — candidate images pending promotion)"
incus exec "$REGISTRY_CONTAINER" -- bash -c "
    set -e
    PW='${HARBOR_ADMIN_PASSWORD}'
    if ! curl -sk -u \"admin:\$PW\" \"https://${REGISTRY_FQDN}/api/v2.0/projects?name=${QUARANTINE_PROJECT}\" | grep -q project_id; then
        curl -sk -f -u \"admin:\$PW\" -X POST \"https://${REGISTRY_FQDN}/api/v2.0/projects\" \
          -H 'Content-Type: application/json' \
          -d '{\"project_name\": \"${QUARANTINE_PROJECT}\", \"metadata\": {\"public\": \"false\"}}'
    fi
"

log "enabling 'prevent vulnerable images from running' on '$REGISTRY_PROJECT' (defense-in-depth backstop)"
incus exec "$REGISTRY_CONTAINER" -- bash -c "
    set -e
    PW='${HARBOR_ADMIN_PASSWORD}'
    PROJECT_ID=\$(curl -sk -u \"admin:\$PW\" \"https://${REGISTRY_FQDN}/api/v2.0/projects?name=${REGISTRY_PROJECT}\" \
        | python3 -c 'import sys,json; print(json.load(sys.stdin)[0][\"project_id\"])')
    curl -sk -f -u \"admin:\$PW\" -X PUT \"https://${REGISTRY_FQDN}/api/v2.0/projects/\$PROJECT_ID\" \
      -H 'Content-Type: application/json' \
      -d '{\"metadata\": {\"prevent_vul\": \"true\", \"severity\": \"critical\"}}'
"

# --- RBAC: three robot accounts, each scoped to exactly one capability, so
# "only approved images can be used" is enforced by Harbor itself (a
# workload authenticating as pull-trusted literally cannot see quarantine),
# not just by convention. Secrets are generated once by Harbor and never
# retrievable again, so each is pushed straight into Vault (mirrors the
# AppRole-per-consumer pattern used for the runner's GitHub App key) —
# never written to disk on the NUC or committed to the repo. Idempotency is
# keyed on "is the secret already in Vault", not "does the robot already
# exist in Harbor": if a prior run created the Harbor robot but crashed
# before the secret reached Vault, that secret is gone forever, so the
# stale robot is deleted and recreated fresh rather than left orphaned.
VAULT_ADDRESS="$(resolve_host_ip vault)"
VAULT_URL="https://${VAULT_ADDRESS}:8200"
VAULT_ROOT_TOKEN="$(incus exec vault -- python3 -c "import json; print(json.load(open('/root/vault-init-credentials.json'))['root_token'])")"

create_or_reuse_robot() {
    local robot_name="$1" permissions_json="$2"
    local vault_kv_path="secret/data/registry/robot-${robot_name}"

    local http_code
    http_code="$(curl -sk -o /dev/null -w '%{http_code}' "${VAULT_URL}/v1/${vault_kv_path}" -H "X-Vault-Token: ${VAULT_ROOT_TOKEN}")"
    if [ "$http_code" = "200" ]; then
        log "robot '$robot_name' secret already in vault, skipping"
        return
    fi

    log "creating harbor robot '$robot_name'"
    incus exec "$REGISTRY_CONTAINER" -- bash -c "
        set -e
        PW='${HARBOR_ADMIN_PASSWORD}'
        # Harbor's own \`q=name%3D...\` filter matches against the full
        # robot\$-prefixed name (project-level ones are further prefixed
        # \"robot\$<project>+<name>\"), not the short name given at
        # creation — confirmed against the live API that a query for the
        # short name alone returns nothing even when the robot exists.
        # Listing everything and matching client-side avoids relying on
        # that filter's exact matching semantics.
        EXISTING_ID=\$(curl -sk -u \"admin:\$PW\" \"https://${REGISTRY_FQDN}/api/v2.0/robots\" \
            | python3 -c 'import json,sys
robots = json.load(sys.stdin)
name = \"${robot_name}\"
for r in robots:
    short = r[\"name\"].split(\"+\")[-1].removeprefix(\"robot\$\")
    if short == name:
        print(r[\"id\"]); break')
        if [ -n \"\$EXISTING_ID\" ]; then
            curl -sk -u \"admin:\$PW\" -X DELETE \"https://${REGISTRY_FQDN}/api/v2.0/robots/\$EXISTING_ID\" >/dev/null
        fi
        curl -sk -f -u \"admin:\$PW\" -X POST \"https://${REGISTRY_FQDN}/api/v2.0/robots\" \
          -H 'Content-Type: application/json' \
          -d '${permissions_json}' \
          -o /tmp/robot-${robot_name}.json
    "
    ROBOT_SECRET="$(incus exec "$REGISTRY_CONTAINER" -- python3 -c "import json; print(json.load(open('/tmp/robot-${robot_name}.json'))['secret'])")"
    ROBOT_FULL_NAME="$(incus exec "$REGISTRY_CONTAINER" -- python3 -c "import json; print(json.load(open('/tmp/robot-${robot_name}.json'))['name'])")"
    incus exec "$REGISTRY_CONTAINER" -- rm -f "/tmp/robot-${robot_name}.json"

    log "writing robot '$robot_name' secret into vault (${vault_kv_path})"
    python3 -c "
import json, ssl, urllib.request
ctx = ssl.create_default_context()
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE
data = json.dumps({'data': {'name': '${ROBOT_FULL_NAME}', 'secret': '${ROBOT_SECRET}'}}).encode()
req = urllib.request.Request('${VAULT_URL}/v1/${vault_kv_path}', data=data,
    headers={'X-Vault-Token': '${VAULT_ROOT_TOKEN}', 'Content-Type': 'application/json'}, method='POST')
urllib.request.urlopen(req, context=ctx, timeout=30)
"
}

create_or_reuse_robot "push-quarantine" "$(python3 -c '
import json
print(json.dumps({
    "name": "push-quarantine", "duration": -1, "level": "project",
    "permissions": [{
        "kind": "project", "namespace": "'"${QUARANTINE_PROJECT}"'",
        "access": [
            {"resource": "repository", "action": "push"},
            {"resource": "repository", "action": "pull"},
            {"resource": "tag", "action": "create"},
            {"resource": "artifact", "action": "read"},
        ],
    }],
}))
')"

# "promote" must be a system-level robot, not project-level: Harbor's
# project-level robots are confined to exactly one project namespace by
# design (confirmed against the live API — a project-level robot with two
# project entries in `permissions` is rejected outright with "bad request
# permission"; the identical payload succeeds once `level` is "system").
# System-level is the only way to express "pull from one project, push to
# another" in a single robot account.
#
# Also needs artifact:create on the destination project specifically —
# Harbor's artifact-copy endpoint (what promote-image.sh calls) is a
# distinct code path from a normal `docker push`, and confirmed by testing
# directly against the live API that repository:push/pull + tag:create
# alone gets FORBIDDEN on this endpoint even though those are exactly what
# a real `docker push` needs (verified with push-quarantine's robot).
create_or_reuse_robot "promote" "$(python3 -c '
import json
print(json.dumps({
    "name": "promote", "duration": -1, "level": "system",
    "permissions": [
        {"kind": "project", "namespace": "'"${QUARANTINE_PROJECT}"'",
         "access": [{"resource": "repository", "action": "pull"}, {"resource": "artifact", "action": "read"},
                    {"resource": "artifact", "action": "delete"}]},
        {"kind": "project", "namespace": "'"${REGISTRY_PROJECT}"'",
         "access": [{"resource": "repository", "action": "push"}, {"resource": "repository", "action": "pull"},
                    {"resource": "tag", "action": "create"}, {"resource": "artifact", "action": "read"},
                    {"resource": "artifact", "action": "create"}]},
    ],
}))
')"

create_or_reuse_robot "pull-trusted" "$(python3 -c '
import json
print(json.dumps({
    "name": "pull-trusted", "duration": -1, "level": "project",
    "permissions": [{
        "kind": "project", "namespace": "'"${REGISTRY_PROJECT}"'",
        "access": [{"resource": "repository", "action": "pull"}, {"resource": "artifact", "action": "read"}],
    }],
}))
')"

log "ensuring quarantine's scan-completed webhook targets n8n"
incus exec "$REGISTRY_CONTAINER" -- bash -c "
    set -e
    PW='${HARBOR_ADMIN_PASSWORD}'
    QUARANTINE_ID=\$(curl -sk -u \"admin:\$PW\" \"https://${REGISTRY_FQDN}/api/v2.0/projects?name=${QUARANTINE_PROJECT}\" \
        | python3 -c 'import sys,json; print(json.load(sys.stdin)[0][\"project_id\"])')
    if ! curl -sk -u \"admin:\$PW\" \"https://${REGISTRY_FQDN}/api/v2.0/projects/\$QUARANTINE_ID/webhook/policies\" | grep -q quarantine-scan; then
        curl -sk -f -u \"admin:\$PW\" -X POST \"https://${REGISTRY_FQDN}/api/v2.0/projects/\$QUARANTINE_ID/webhook/policies\" \
          -H 'Content-Type: application/json' \
          -d '{\"name\": \"quarantine-scan\", \"enabled\": true, \"event_types\": [\"SCANNING_COMPLETED\", \"SCANNING_FAILED\"], \"targets\": [{\"type\": \"http\", \"address\": \"https://${N8N_FQDN}/webhook/quarantine-scan\", \"skip_cert_verify\": true}]}'
    fi
"

log "done. Harbor UI: https://${REGISTRY_FQDN} — admin password in /root/harbor-admin-password inside '$REGISTRY_CONTAINER' (600, root-only, never committed)"
log "robot credentials (push-quarantine, promote, pull-trusted) are in Vault at secret/data/registry/robot-<name> — never on disk here"
