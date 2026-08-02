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
source ../../../config/vault.env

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

# Harbor auto-creates a public "library" project on install — doesn't fit
# this repo's quarantine/trusted-only model at all (a third, public,
# unintended project would just be confusing), so remove it. Only if
# still empty: if something's actually been pushed there, that's a sign
# of a real, unexpected usage pattern worth looking at by hand rather than
# silently deleting content.
log "removing harbor's default public 'library' project, if still empty"
incus exec "$REGISTRY_CONTAINER" -- bash -c "
    set -e
    PW='${HARBOR_ADMIN_PASSWORD}'
    LIBRARY=\$(curl -sk -u \"admin:\$PW\" \"https://${REGISTRY_FQDN}/api/v2.0/projects?name=library\")
    if [ \"\$(echo \"\$LIBRARY\" | python3 -c 'import json,sys; d=json.load(sys.stdin); print(len(d))')\" = \"0\" ]; then
        exit 0
    fi
    LIBRARY_ID=\$(echo \"\$LIBRARY\" | python3 -c 'import json,sys; print(json.load(sys.stdin)[0][\"project_id\"])')
    REPO_COUNT=\$(echo \"\$LIBRARY\" | python3 -c 'import json,sys; print(json.load(sys.stdin)[0][\"repo_count\"])')
    if [ \"\$REPO_COUNT\" = \"0\" ]; then
        curl -sk -f -u \"admin:\$PW\" -X DELETE \"https://${REGISTRY_FQDN}/api/v2.0/projects/\$LIBRARY_ID\"
    else
        echo \"WARNING: harbor's 'library' project has \$REPO_COUNT repositories — not auto-deleting, check it by hand\" >&2
    fi
"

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

# Harbor's admin password already lives in-container (/root/harbor-admin-
# password, 600, root-only) — this is purely additive, for a single Vault-
# wide secrets inventory rather than credentials scattered across N
# containers' own root filesystems with no central audit trail. Doesn't
# change how Harbor itself boots/authenticates.
HARBOR_ADMIN_KV_CODE="$(curl -sk -o /dev/null -w '%{http_code}' "${VAULT_URL}/v1/secret/data/registry/admin-creds" -H "X-Vault-Token: ${VAULT_ROOT_TOKEN}")"
if [ "$HARBOR_ADMIN_KV_CODE" != "200" ]; then
    log "writing harbor's admin password into vault (secret/data/registry/admin-creds)"
    python3 -c "
import json, ssl, urllib.request
ctx = ssl.create_default_context()
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE
data = json.dumps({'data': {'username': 'admin', 'password': '${HARBOR_ADMIN_PASSWORD}'}}).encode()
req = urllib.request.Request('${VAULT_URL}/v1/secret/data/registry/admin-creds', data=data,
    headers={'X-Vault-Token': '${VAULT_ROOT_TOKEN}', 'Content-Type': 'application/json'}, method='POST')
urllib.request.urlopen(req, context=ctx, timeout=30)
"
fi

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

# --- Least-privilege Vault access for promote-image.sh/reject-image.sh,
# which run on the HOST itself (triggered via n8n's SSH dispatcher), not
# inside a container. They previously fetched Vault's root token directly
# — the only place in this repo that did, since every other consumer uses
# a policy-scoped AppRole. Fixed here: a read-only policy on exactly
# secret/data/registry/robot-promote, and an AppRole provisioned onto the
# host (not a container) for the deploying user, same
# policy->AppRole->role_id/secret_id pattern as everywhere else. No role
# for robot-pull-trusted yet — nothing consumes it (no app deployments
# exist), so no AppRole to provision until something actually needs it.
DEPLOY_USER="${SUDO_USER:-$USER}"
DEPLOY_HOME="$(getent passwd "$DEPLOY_USER" | cut -d: -f6)"

log "ensuring vault policy + AppRole exist for promote-image.sh/reject-image.sh"
PROMOTE_POLICY_JSON='{"policy": "path \"secret/data/registry/robot-promote\" {\n  capabilities = [\"read\"]\n}"}'
curl -sk -X PUT "${VAULT_URL}/v1/sys/policies/acl/registry-promote-read" \
    -H "X-Vault-Token: ${VAULT_ROOT_TOKEN}" -d "$PROMOTE_POLICY_JSON" >/dev/null

curl -sk -X POST "${VAULT_URL}/v1/auth/approle/role/registry-promote" \
    -H "X-Vault-Token: ${VAULT_ROOT_TOKEN}" \
    -d '{"token_policies": "registry-promote-read", "token_no_default_policy": true, "token_ttl": "1h", "token_max_ttl": "4h", "secret_id_num_uses": 0, "secret_id_ttl": 0}' \
    >/dev/null

PROMOTE_ROLE_ID="$(curl -sk "${VAULT_URL}/v1/auth/approle/role/registry-promote/role-id" -H "X-Vault-Token: ${VAULT_ROOT_TOKEN}" \
    | python3 -c 'import json,sys; print(json.load(sys.stdin)["data"]["role_id"])')"

ROLE_ID_FILE="${DEPLOY_HOME}/.vault-registry-promote-role-id"
SECRET_ID_FILE="${DEPLOY_HOME}/.vault-registry-promote-secret-id"

printf '%s' "$PROMOTE_ROLE_ID" | sudo -u "$DEPLOY_USER" tee "$ROLE_ID_FILE" >/dev/null
sudo -u "$DEPLOY_USER" chmod 600 "$ROLE_ID_FILE"

if [ -f "$SECRET_ID_FILE" ]; then
    log "registry-promote already has a vault secret_id, skipping generation"
else
    PROMOTE_SECRET_ID="$(curl -sk -X POST "${VAULT_URL}/v1/auth/approle/role/registry-promote/secret-id" -H "X-Vault-Token: ${VAULT_ROOT_TOKEN}" \
        | python3 -c 'import json,sys; print(json.load(sys.stdin)["data"]["secret_id"])')"
    printf '%s' "$PROMOTE_SECRET_ID" | sudo -u "$DEPLOY_USER" tee "$SECRET_ID_FILE" >/dev/null
    sudo -u "$DEPLOY_USER" chmod 600 "$SECRET_ID_FILE"
fi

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

# --- PKI: swap Harbor's bootstrap self-signed cert for one issued by
# Vault's own CA (see scripts/services/vault/10-install.sh's PKI section),
# short-lived and auto-renewed the same way Vault renews its own. Uses a
# plain AppRole-authenticated script on a systemd timer, not Vault Agent —
# considered and set aside: Agent's `template` stanza would need two
# separate templates (cert file, key file) each independently calling
# `secret "pki/issue/harbor" ...`, and each call to that endpoint issues a
# brand-new cert+key pair — the cert template and key template would end
# up as two DIFFERENT keypairs that don't match each other. Avoiding that
# mismatch cleanly means one atomic issuance written to both files at
# once, which is simpler to just script directly (matching every other
# renewal mechanism already in this repo) than to solve inside Agent's
# templating language.
log "ensuring vault policy + AppRole exist for harbor's PKI cert"
HARBOR_POLICY_JSON='{"policy": "path \"pki/issue/harbor\" {\n  capabilities = [\"create\", \"update\"]\n}"}'
curl -sk -X PUT "${VAULT_URL}/v1/sys/policies/acl/harbor-pki-issue" \
    -H "X-Vault-Token: ${VAULT_ROOT_TOKEN}" -d "$HARBOR_POLICY_JSON" >/dev/null

curl -sk -X POST "${VAULT_URL}/v1/auth/approle/role/harbor" \
    -H "X-Vault-Token: ${VAULT_ROOT_TOKEN}" \
    -d '{"token_policies": "harbor-pki-issue", "token_no_default_policy": true, "token_ttl": "1h", "token_max_ttl": "4h", "secret_id_num_uses": 0, "secret_id_ttl": 0}' \
    >/dev/null

curl -sk -X POST "${VAULT_URL}/v1/pki/roles/harbor" \
    -H "X-Vault-Token: ${VAULT_ROOT_TOKEN}" \
    -d "{\"allowed_domains\": \"${REGISTRY_FQDN}\", \"allow_subdomains\": false, \"allow_bare_domains\": true, \"max_ttl\": \"${VAULT_PKI_LEAF_TTL}\", \"ttl\": \"${VAULT_PKI_LEAF_TTL}\"}" \
    >/dev/null

HARBOR_ROLE_ID="$(curl -sk "${VAULT_URL}/v1/auth/approle/role/harbor/role-id" -H "X-Vault-Token: ${VAULT_ROOT_TOKEN}" \
    | python3 -c 'import json,sys; print(json.load(sys.stdin)["data"]["role_id"])')"

log "provisioning harbor's Vault AppRole credentials for PKI issuance"
TMP_ROLE_ID="$(mktemp)"
printf '%s' "$HARBOR_ROLE_ID" > "$TMP_ROLE_ID"
incus file push "$TMP_ROLE_ID" "$REGISTRY_CONTAINER/root/vault-role-id"
shred -u "$TMP_ROLE_ID" 2>/dev/null || rm -f "$TMP_ROLE_ID"
incus exec "$REGISTRY_CONTAINER" -- chmod 600 /root/vault-role-id

if incus exec "$REGISTRY_CONTAINER" -- test -f /root/vault-secret-id; then
    log "harbor already has a vault secret_id, skipping generation"
else
    HARBOR_SECRET_ID="$(curl -sk -X POST "${VAULT_URL}/v1/auth/approle/role/harbor/secret-id" -H "X-Vault-Token: ${VAULT_ROOT_TOKEN}" \
        | python3 -c 'import json,sys; print(json.load(sys.stdin)["data"]["secret_id"])')"
    TMP_SECRET_ID="$(mktemp)"
    printf '%s' "$HARBOR_SECRET_ID" > "$TMP_SECRET_ID"
    incus file push "$TMP_SECRET_ID" "$REGISTRY_CONTAINER/root/vault-secret-id"
    shred -u "$TMP_SECRET_ID" 2>/dev/null || rm -f "$TMP_SECRET_ID"
    incus exec "$REGISTRY_CONTAINER" -- chmod 600 /root/vault-secret-id
fi

log "installing harbor's cert-renewal script + timer"
HARBOR_RENEW_SCRIPT="$(mktemp)"
cat > "$HARBOR_RENEW_SCRIPT" <<EOF
#!/usr/bin/env bash
set -euo pipefail
CERT_PATH=/etc/harbor/ssl/${REGISTRY_FQDN}.crt
RENEW_BEFORE_SECONDS=\$(( ${VAULT_PKI_RENEW_BEFORE_DAYS} * 86400 ))

if openssl x509 -checkend "\$RENEW_BEFORE_SECONDS" -noout -in "\$CERT_PATH" 2>/dev/null; then
    echo "harbor-cert-renew: cert still valid for more than ${VAULT_PKI_RENEW_BEFORE_DAYS} days, nothing to do"
    exit 0
fi

echo "harbor-cert-renew: cert expiring within ${VAULT_PKI_RENEW_BEFORE_DAYS} days, renewing"
ROLE_ID="\$(cat /root/vault-role-id)"
SECRET_ID="\$(cat /root/vault-secret-id)"
VAULT_TOKEN="\$(curl -sk -X POST "${VAULT_URL}/v1/auth/approle/login" \\
    -d "{\\"role_id\\":\\"\${ROLE_ID}\\",\\"secret_id\\":\\"\${SECRET_ID}\\"}" \\
    | jq -r .auth.client_token)"
[ -n "\$VAULT_TOKEN" ] && [ "\$VAULT_TOKEN" != "null" ] || { echo "harbor-cert-renew: vault auth failed" >&2; exit 1; }

CERT_JSON="\$(curl -sk -X POST "${VAULT_URL}/v1/pki/issue/harbor" -H "X-Vault-Token: \${VAULT_TOKEN}" \\
    -d '{"common_name":"${REGISTRY_FQDN}","ttl":"${VAULT_PKI_LEAF_TTL}"}')"
echo "\$CERT_JSON" | python3 -c 'import json,sys
d = json.load(sys.stdin)["data"]
print(d["certificate"])
print("\n".join(d["ca_chain"]))' > "\$CERT_PATH"
echo "\$CERT_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["data"]["private_key"])' > /etc/harbor/ssl/${REGISTRY_FQDN}.key
chmod 640 /etc/harbor/ssl/${REGISTRY_FQDN}.key

# NOT "systemctl restart docker" — confirmed against the live deployment
# that restarting the docker daemon does not bring Harbor's own
# containers back up on its own (they exited and stayed down, "Exited
# (128)", until docker compose was told to reconcile state again). Harbor
# reads its TLS files at container start, so its own compose stack needs
# an explicit "up -d" to actually pick up the new cert.
cd /opt/harbor && docker compose up -d
echo "harbor-cert-renew: done"
EOF
incus file push "$HARBOR_RENEW_SCRIPT" "$REGISTRY_CONTAINER/usr/local/bin/harbor-cert-renew.sh"
rm -f "$HARBOR_RENEW_SCRIPT"
incus exec "$REGISTRY_CONTAINER" -- chmod 700 /usr/local/bin/harbor-cert-renew.sh
incus exec "$REGISTRY_CONTAINER" -- bash -c "command -v jq >/dev/null || (apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y jq)"

HARBOR_RENEW_SERVICE="$(mktemp)"
cat > "$HARBOR_RENEW_SERVICE" <<'EOF'
[Unit]
Description=Renew Harbor's PKI-issued TLS cert if it's close to expiry

[Service]
Type=oneshot
ExecStart=/usr/local/bin/harbor-cert-renew.sh
EOF
incus file push "$HARBOR_RENEW_SERVICE" "$REGISTRY_CONTAINER/etc/systemd/system/harbor-cert-renew.service"
rm -f "$HARBOR_RENEW_SERVICE"

HARBOR_RENEW_TIMER="$(mktemp)"
cat > "$HARBOR_RENEW_TIMER" <<'EOF'
[Unit]
Description=Daily check of Harbor's TLS cert expiry

[Timer]
OnCalendar=daily
Persistent=true

[Install]
WantedBy=timers.target
EOF
incus file push "$HARBOR_RENEW_TIMER" "$REGISTRY_CONTAINER/etc/systemd/system/harbor-cert-renew.timer"
rm -f "$HARBOR_RENEW_TIMER"
incus exec "$REGISTRY_CONTAINER" -- systemctl daemon-reload
incus exec "$REGISTRY_CONTAINER" -- systemctl enable --now harbor-cert-renew.timer

# First real issuance happens now rather than waiting for the daily timer
# — same "already PKI-issued?" check as Vault's own cert (issuer, not CN:
# the bootstrap self-signed cert has the identical CN, so a CN check would
# never detect the difference).
CURRENT_ISSUER="$(incus exec "$REGISTRY_CONTAINER" -- openssl x509 -noout -issuer -in "/etc/harbor/ssl/${REGISTRY_FQDN}.crt" 2>/dev/null || true)"
if echo "$CURRENT_ISSUER" | grep -q "Internal CA"; then
    log "harbor's cert is already PKI-issued, skipping initial issuance"
else
    log "issuing harbor's first PKI cert (replacing the bootstrap self-signed one)"
    # The renewal script's own "still valid?" check would otherwise skip
    # a cert that's merely self-signed-but-not-yet-expired (825 days) —
    # removing the file first is what actually forces this one issuance;
    # calling the script against the still-present self-signed cert would
    # just no-op.
    incus exec "$REGISTRY_CONTAINER" -- rm -f "/etc/harbor/ssl/${REGISTRY_FQDN}.crt"
    incus exec "$REGISTRY_CONTAINER" -- /usr/local/bin/harbor-cert-renew.sh
fi

log "done. Harbor UI: https://${REGISTRY_FQDN} — admin password in /root/harbor-admin-password inside '$REGISTRY_CONTAINER' (600, root-only, never committed)"
log "robot credentials (push-quarantine, promote, pull-trusted) are in Vault at secret/data/registry/robot-<name> — never on disk here"
log "harbor's TLS cert is now PKI-issued (${VAULT_PKI_LEAF_TTL} TTL), auto-renewed by harbor-cert-renew.timer"
