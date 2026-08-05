#!/usr/bin/env bash
# Stands up the single Harbor registry (with Trivy scanning) inside
# cicd-trusted, split into two projects that express a push-then-promote
# model within ONE Harbor instance rather than running two separate
# registries (considered and rejected as unnecessary cost/complexity for
# isolation Harbor's own project-scoped RBAC already gives you):
#   - `quarantine` — where freshly-built images land first. Mutable.
#   - `trusted`    — only ever receives images copied in by the promotion
#     pipeline (scripts/services/registry/promote-image.sh) after the
#     scanning/enrichment/risk-evaluation steps clear them. Immutable tags.
#     Harbor's own "prevent vulnerable images from running" project policy
#     is deliberately NOT enabled here: it blocks on raw CVE severity alone
#     (any Critical present = blocked), which conflicts with and duplicates
#     30-evaluate-promotion.py's actual gate (KEV/EPSS-based, not raw
#     severity) — confirmed live that it 412'd pulls of images our own
#     pipeline had already correctly promoted, since nearly every base
#     image carries some unpatched-but-unexploited Critical CVE.
# "Present in trusted" alone is NOT what "approved" means -- nothing is
# ever pushed there directly (RBAC restricts that to the `promote` robot
# only), but project membership by itself is still a weak control: the
# digest is byte-identical to whatever sat in quarantine, so a consumer
# trusting "this Harbor project name" is trusting Harbor's own access
# control, not any independently-checkable proof. What actually proves
# "approved" is the cosign signature + SBOM attestation promote-image.sh
# writes at promotion time (Vault Transit-backed key, see this file's own
# "Vault Transit: cosign's signing key" section below) -- every consumer
# of a trusted image verifies that signature before ever loading it
# (export-trusted-image.sh, and this file's own Harbor repoint), rather
# than trusting the project structure on faith.
# config/dns/hosts.env places this container; nothing here
# should need editing to retarget to a different domain/subnet plan.
set -euo pipefail
exec </dev/null   # never block on stdin — some remote-exec transports don't inherit /dev/null reliably
cd "$(dirname "${BASH_SOURCE[0]}")"
source ../lib.sh
source ../../../config/common.env
source ../../../config/networks/zones.env
source ../../../config/dns/hosts.env
source ../../../config/vault.env
source ../../../config/vendor_images.env

# Pin to a specific release + its published digest (verified before
# extracting) rather than trusting whatever "latest" resolves to later.
HARBOR_VERSION="v2.14.4"
HARBOR_TGZ="harbor-online-installer-${HARBOR_VERSION}.tgz"
HARBOR_SHA256="bf35a27f216e2753b2472b2502081af1252e29405edecbec8dbd88a60c3b87c1"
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
# Harbor's own self-referential API calls below (this one and the rest
# of this file that hit $REGISTRY_FQDN) deliberately keep `-k`, unlike
# the Vault-targeting calls above: they run during Harbor's OWN bootstrap
# sequence, where the same code path executes both on a genuinely fresh
# install (Harbor's cert is still the self-signed placeholder — can
# never verify, CA trust or not) and on every later idempotent re-run
# (Harbor's cert is PKI-issued by then). Making -k conditional on which
# state a given run finds itself in isn't worth the fragility for calls
# that are inherently low-risk anyway — a container calling its own
# externally-facing hostname, resolved to itself, isn't a path anything
# outside that same container could plausibly intercept.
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

# Explicitly forced to false (not just "never enabled") because an
# earlier version of this script did turn it on, and a live deployment
# that already has it set needs this to actively undo it, not merely
# skip re-setting it.
log "ensuring 'prevent vulnerable images from running' stays OFF on '$REGISTRY_PROJECT' (superseded by 30-evaluate-promotion.py's KEV/EPSS gate)"
incus exec "$REGISTRY_CONTAINER" -- bash -c "
    set -e
    PW='${HARBOR_ADMIN_PASSWORD}'
    PROJECT_ID=\$(curl -sk -u \"admin:\$PW\" \"https://${REGISTRY_FQDN}/api/v2.0/projects?name=${REGISTRY_PROJECT}\" \
        | python3 -c 'import sys,json; print(json.load(sys.stdin)[0][\"project_id\"])')
    curl -sk -f -u \"admin:\$PW\" -X PUT \"https://${REGISTRY_FQDN}/api/v2.0/projects/\$PROJECT_ID\" \
      -H 'Content-Type: application/json' \
      -d '{\"metadata\": {\"prevent_vul\": \"false\"}}'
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

# Trust the internal CA on both this deploying host and the registry
# container itself, so calls that verify VAULT's identity specifically
# can drop -k below — Vault is the one thing every script here calls out
# to that's guaranteed to already have a real PKI-issued cert regardless
# of bootstrap-vs-idempotent-rerun state (it's deployed and PKI-swapped
# once, before anything else runs), unlike Harbor's own self-referential
# calls further down, which deliberately keep -k (see their own comments).
# The CA fetch itself has to stay -k: this is the one unavoidable
# bootstrap step that establishes trust from nothing, using Vault's own
# public, unauthenticated pki/ca/pem endpoint.
CA_CERT_PEM="$(curl -sk "${VAULT_URL}/v1/pki/ca/pem")"
# Confirmed live: Vault can return a JSON error body here instead of a
# cert (this exact endpoint 500'd with {"errors":["internal error"]}
# when the audit log's disk was full — Vault fails every request
# closed, even public unauthenticated ones, if it can't write its audit
# trail) — and that garbage was blindly written into the host's AND this
# container's system trust store by trust_internal_ca below, silently
# breaking every verified curl call using it until caught by hand.
# Validating the response is an actual certificate before trusting it
# anywhere turns that into a clear failure here instead.
echo "$CA_CERT_PEM" | openssl x509 -noout >/dev/null 2>&1 || { echo "failed to fetch a valid CA cert from vault (pki/ca/pem) — got: ${CA_CERT_PEM}" >&2; exit 1; }
trust_internal_ca "" "$CA_CERT_PEM"
trust_internal_ca "$REGISTRY_CONTAINER" "$CA_CERT_PEM"

# From here down, every call to VAULT_URL (host-side, or from inside
# $REGISTRY_CONTAINER — e.g. harbor-cert-renew.sh's own Vault calls) uses
# plain `curl -s`, not `-k`: both sides now trust the CA that issues
# Vault's cert, and Vault's own cert is real by the time anything else in
# this repo runs (it's PKI-swapped once, during its own bootstrap, before
# other services are deployed). Harbor's OWN self-referential API calls
# below (creating projects/robots against $REGISTRY_FQDN) deliberately
# stay `-k` — see their own reasoning where they first appear.

# Harbor's admin password already lives in-container (/root/harbor-admin-
# password, 600, root-only) — this is purely additive, for a single Vault-
# wide secrets inventory rather than credentials scattered across N
# containers' own root filesystems with no central audit trail. Doesn't
# change how Harbor itself boots/authenticates.
HARBOR_ADMIN_KV_CODE="$(curl -s -o /dev/null -w '%{http_code}' "${VAULT_URL}/v1/secret/data/registry/admin-creds" -H "X-Vault-Token: ${VAULT_ROOT_TOKEN}")"
if [ "$HARBOR_ADMIN_KV_CODE" != "200" ]; then
    log "writing harbor's admin password into vault (secret/data/registry/admin-creds)"
    python3 -c "
import json, ssl, urllib.request
# Real verification, not ssl.CERT_NONE: this host now trusts the
# internal CA (trust_internal_ca "" ... above), and
# ssl.create_default_context() picks up the system trust store
# automatically, so Vault's cert verifies properly here.
ctx = ssl.create_default_context()
data = json.dumps({'data': {'username': 'admin', 'password': '${HARBOR_ADMIN_PASSWORD}'}}).encode()
req = urllib.request.Request('${VAULT_URL}/v1/secret/data/registry/admin-creds', data=data,
    headers={'X-Vault-Token': '${VAULT_ROOT_TOKEN}', 'Content-Type': 'application/json'}, method='POST')
urllib.request.urlopen(req, context=ctx, timeout=30)
"
fi

create_or_reuse_robot() {
    local robot_name="$1" permissions_json="$2"
    local vault_kv_path="secret/data/registry/robot-${robot_name}"

    # A secret already sitting in Vault used to be the ONLY thing this
    # checked -- confirmed a real gap fixing this for push-quarantine's
    # scan permission: a robot's DESIRED permissions changing (e.g. a new
    # action added here) silently never took effect on a re-run, since
    # this returned before ever comparing against what Harbor actually
    # granted. Canonicalized (sorted, order-independent) comparison
    # against the robot's live permissions from Harbor's own API, not
    # just "does a secret exist" -- only skips the delete+recreate when
    # they genuinely match.
    local existing_permissions_canon
    existing_permissions_canon="$(incus exec "$REGISTRY_CONTAINER" -- bash -c "
        PW='${HARBOR_ADMIN_PASSWORD}'
        curl -sk -u \"admin:\$PW\" \"https://${REGISTRY_FQDN}/api/v2.0/robots\" \
            | python3 -c 'import json,sys
robots = json.load(sys.stdin)
name = \"${robot_name}\"
perms = None
for r in robots:
    short = r[\"name\"].split(\"+\")[-1].removeprefix(\"robot\$\")
    if short == name:
        perms = r.get(\"permissions\") or []
        break
if perms is None:
    print(\"\")
else:
    canon = sorted(
        (p[\"kind\"], p[\"namespace\"], tuple(sorted((a[\"resource\"], a[\"action\"]) for a in p[\"access\"])))
        for p in perms
    )
    print(json.dumps(canon))'
    ")"
    local desired_permissions_canon
    desired_permissions_canon="$(echo "$permissions_json" | python3 -c 'import json,sys
d = json.load(sys.stdin)
canon = sorted(
    (p["kind"], p["namespace"], tuple(sorted((a["resource"], a["action"]) for a in p["access"])))
    for p in d["permissions"]
)
print(json.dumps(canon))')"

    local http_code
    http_code="$(curl -s -o /dev/null -w '%{http_code}' "${VAULT_URL}/v1/${vault_kv_path}" -H "X-Vault-Token: ${VAULT_ROOT_TOKEN}")"
    if [ "$http_code" = "200" ] && [ "$existing_permissions_canon" = "$desired_permissions_canon" ]; then
        log "robot '$robot_name' secret already in vault and permissions unchanged, skipping"
        return
    fi

    log "creating/updating harbor robot '$robot_name'"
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
# Real verification, not ssl.CERT_NONE: this host now trusts the
# internal CA (trust_internal_ca "" ... above), and
# ssl.create_default_context() picks up the system trust store
# automatically, so Vault's cert verifies properly here.
ctx = ssl.create_default_context()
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
curl -s -X PUT "${VAULT_URL}/v1/sys/policies/acl/registry-promote-read" \
    -H "X-Vault-Token: ${VAULT_ROOT_TOKEN}" -d "$PROMOTE_POLICY_JSON" >/dev/null

curl -s -X POST "${VAULT_URL}/v1/auth/approle/role/registry-promote" \
    -H "X-Vault-Token: ${VAULT_ROOT_TOKEN}" \
    -d '{"token_policies": "registry-promote-read", "token_no_default_policy": true, "token_ttl": "1h", "token_max_ttl": "4h", "secret_id_num_uses": 0, "secret_id_ttl": 0}' \
    >/dev/null

PROMOTE_ROLE_ID="$(curl -s "${VAULT_URL}/v1/auth/approle/role/registry-promote/role-id" -H "X-Vault-Token: ${VAULT_ROOT_TOKEN}" \
    | python3 -c 'import json,sys; print(json.load(sys.stdin)["data"]["role_id"])')"

ROLE_ID_FILE="${DEPLOY_HOME}/.vault-registry-promote-role-id"
SECRET_ID_FILE="${DEPLOY_HOME}/.vault-registry-promote-secret-id"

printf '%s' "$PROMOTE_ROLE_ID" | sudo -u "$DEPLOY_USER" tee "$ROLE_ID_FILE" >/dev/null
sudo -u "$DEPLOY_USER" chmod 600 "$ROLE_ID_FILE"

# A secret_id file existing doesn't mean it's still valid -- if vault
# was destroyed and recreated (its data, including every previously
# issued secret_id, doesn't survive that), the file is a stale leftover
# that will fail to log in. Checking actual validity against the live
# vault, not just file existence, catches that case.
PROMOTE_NEED_NEW_SECRET_ID=true
if [ -f "$SECRET_ID_FILE" ]; then
    PROMOTE_EXISTING_SECRET_ID="$(cat "$SECRET_ID_FILE")"
    PROMOTE_LOOKUP_CODE="$(curl -s -o /dev/null -w '%{http_code}' -X POST "${VAULT_URL}/v1/auth/approle/role/registry-promote/secret-id/lookup" \
        -H "X-Vault-Token: ${VAULT_ROOT_TOKEN}" -d "{\"secret_id\":\"${PROMOTE_EXISTING_SECRET_ID}\"}")"
    [ "$PROMOTE_LOOKUP_CODE" = "200" ] && PROMOTE_NEED_NEW_SECRET_ID=false
fi

if [ "$PROMOTE_NEED_NEW_SECRET_ID" = false ]; then
    log "registry-promote's existing vault secret_id is still valid, skipping generation"
else
    log "registry-promote's vault secret_id is missing or no longer valid (e.g. vault was rebuilt), generating a new one"
    PROMOTE_SECRET_ID="$(curl -s -X POST "${VAULT_URL}/v1/auth/approle/role/registry-promote/secret-id" -H "X-Vault-Token: ${VAULT_ROOT_TOKEN}" \
        | python3 -c 'import json,sys; print(json.load(sys.stdin)["data"]["secret_id"])')"
    printf '%s' "$PROMOTE_SECRET_ID" | sudo -u "$DEPLOY_USER" tee "$SECRET_ID_FILE" >/dev/null
    sudo -u "$DEPLOY_USER" chmod 600 "$SECRET_ID_FILE"
fi

# --- Vault Transit: cosign's signing key for the promotion pipeline.
# This becomes the actual cryptographic root of "approved" from here on.
# Harbor project membership (quarantine vs trusted) used to be the ONLY
# signal that an image had cleared the scan/evaluate gate -- a weak
# control on its own, since the digest is identical in both projects; a
# consumer trusting "this Harbor project name" is trusting Harbor's own
# access control, not any independently-checkable proof. Transit's
# asymmetric keys never expose private key material over the API at all
# -- cosign's own hashivault:// KMS provider signs by calling
# transit/sign/<key> and has Vault perform the signing operation itself,
# so the key never leaves Vault, matching this repo's existing PKI root
# CA (also Vault-held, never exported).
#
# A full destroy+recreate of vault wipes this key along with everything
# else -- deliberately not a problem to solve: a full rebuild also wipes
# Harbor (and therefore every existing signature/attestation) and every
# consuming container gets a fresh pull, so there is no old signed
# artifact anywhere that would need to keep verifying under an old key.
# Each rebuild's own promotions get signed fresh under whatever key that
# rebuild's Vault generates -- self-consistent by construction, same
# reasoning already accepted for Vault's PKI root CA being regenerated
# on every rebuild too.
log "ensuring vault's transit secrets engine + cosign signing key exist"
if curl -s "${VAULT_URL}/v1/sys/mounts" -H "X-Vault-Token: ${VAULT_ROOT_TOKEN}" | grep -q '"transit/"'; then
    log "vault's transit secrets engine already enabled, skipping"
else
    log "enabling vault's transit secrets engine"
    curl -s -X POST "${VAULT_URL}/v1/sys/mounts/transit" -H "X-Vault-Token: ${VAULT_ROOT_TOKEN}" \
        -d '{"type": "transit"}' >/dev/null
fi

COSIGN_KEY_NAME="cosign-registry-promote"
COSIGN_KEY_CODE="$(curl -s -o /dev/null -w '%{http_code}' "${VAULT_URL}/v1/transit/keys/${COSIGN_KEY_NAME}" -H "X-Vault-Token: ${VAULT_ROOT_TOKEN}")"
if [ "$COSIGN_KEY_CODE" = "200" ]; then
    log "cosign signing key '${COSIGN_KEY_NAME}' already exists, skipping"
else
    log "creating cosign signing key '${COSIGN_KEY_NAME}' (ecdsa-p256)"
    curl -s -X POST "${VAULT_URL}/v1/transit/keys/${COSIGN_KEY_NAME}" -H "X-Vault-Token: ${VAULT_ROOT_TOKEN}" \
        -d '{"type": "ecdsa-p256"}' >/dev/null
fi

# Two distinct AppRoles, not one -- least privilege in the same spirit as
# every other AppRole in this repo: a verifier (anything loading a
# "trusted" image into a container's docker daemon) only ever needs to
# read the PUBLIC half of this key, never sign capability. Both roles'
# credentials live inside THIS container (not the host, unlike registry-
# promote above) because the actual `cosign sign`/`cosign verify`
# invocations run here -- this is the one container with cosign+syft
# installed and direct network reachability to both Vault (mgmt's 8200
# rule allows every zone in) and Harbor (this container IS Harbor).
log "ensuring vault policies + AppRoles exist for cosign signing and verification"
# A trailing wildcard on the sign path, not an exact match -- confirmed
# live that cosign's hashivault provider actually calls
# transit/sign/<key>/<hash-algorithm> (e.g. .../sha2-256), not bare
# transit/sign/<key>. Vault policies are exact-path matches unless
# wildcarded, so the exact-path version 403'd every real signing attempt
# despite the key and AppRole both being otherwise correctly set up --
# only surfaced by actually running cosign sign against a live artifact,
# not by anything that merely checks the key/policy/AppRole exist.
SIGN_POLICY_JSON="$(python3 -c "
import json
print(json.dumps({'policy': f'''
path \"transit/sign/${COSIGN_KEY_NAME}/*\" {{
  capabilities = [\"update\"]
}}
path \"transit/keys/${COSIGN_KEY_NAME}\" {{
  capabilities = [\"read\"]
}}
'''}))
")"
curl -s -X PUT "${VAULT_URL}/v1/sys/policies/acl/registry-cosign-sign" \
    -H "X-Vault-Token: ${VAULT_ROOT_TOKEN}" -d "$SIGN_POLICY_JSON" >/dev/null

# Needs transit/verify/<key>/*, not just read on transit/keys/<key> --
# confirmed live that cosign's hashivault provider verifies via Vault's
# own server-side transit/verify/<key>/<hash-algorithm> endpoint (Vault
# does the actual signature check, not a locally-fetched public key), so
# read-only access to the key's metadata alone 403's every real verify
# attempt with a misleadingly generic "accepted signatures do not match
# threshold, Found: 0, Expected 1" rather than an obvious permission
# error. `update` on transit/verify/* still can't sign anything -- Vault
# Transit's verify endpoint only ever checks a signature against the
# key, it has no path to producing one, so this stays genuinely
# read-only in effect even though the capability name is "update".
VERIFY_POLICY_JSON="$(python3 -c "
import json
print(json.dumps({'policy': f'''
path \"transit/verify/${COSIGN_KEY_NAME}/*\" {{
  capabilities = [\"update\"]
}}
path \"transit/keys/${COSIGN_KEY_NAME}\" {{
  capabilities = [\"read\"]
}}
'''}))
")"
curl -s -X PUT "${VAULT_URL}/v1/sys/policies/acl/registry-cosign-verify" \
    -H "X-Vault-Token: ${VAULT_ROOT_TOKEN}" -d "$VERIFY_POLICY_JSON" >/dev/null

curl -s -X POST "${VAULT_URL}/v1/auth/approle/role/registry-cosign-sign" \
    -H "X-Vault-Token: ${VAULT_ROOT_TOKEN}" \
    -d '{"token_policies": "registry-cosign-sign", "token_no_default_policy": true, "token_ttl": "1h", "token_max_ttl": "4h", "secret_id_num_uses": 0, "secret_id_ttl": 0}' \
    >/dev/null
curl -s -X POST "${VAULT_URL}/v1/auth/approle/role/registry-cosign-verify" \
    -H "X-Vault-Token: ${VAULT_ROOT_TOKEN}" \
    -d '{"token_policies": "registry-cosign-verify", "token_no_default_policy": true, "token_ttl": "1h", "token_max_ttl": "4h", "secret_id_num_uses": 0, "secret_id_ttl": 0}' \
    >/dev/null

provision_cosign_approle_creds() {
    local role="$1" role_id_path="$2" secret_id_path="$3"
    local role_id
    role_id="$(curl -s "${VAULT_URL}/v1/auth/approle/role/${role}/role-id" -H "X-Vault-Token: ${VAULT_ROOT_TOKEN}" \
        | python3 -c 'import json,sys; print(json.load(sys.stdin)["data"]["role_id"])')"
    local tmp_role_id
    tmp_role_id="$(mktemp)"
    printf '%s' "$role_id" > "$tmp_role_id"
    incus file push "$tmp_role_id" "${REGISTRY_CONTAINER}${role_id_path}"
    shred -u "$tmp_role_id" 2>/dev/null || rm -f "$tmp_role_id"
    incus exec "$REGISTRY_CONTAINER" -- chmod 600 "$role_id_path"

    # Same "file existing doesn't mean it's still valid" check as every
    # other AppRole in this repo -- a rebuilt vault wipes previously
    # issued secret_ids even though a leftover file survives.
    local need_new_secret_id=true
    if incus exec "$REGISTRY_CONTAINER" -- test -f "$secret_id_path"; then
        local existing_secret_id lookup_code
        existing_secret_id="$(incus exec "$REGISTRY_CONTAINER" -- cat "$secret_id_path")"
        lookup_code="$(curl -s -o /dev/null -w '%{http_code}' -X POST "${VAULT_URL}/v1/auth/approle/role/${role}/secret-id/lookup" \
            -H "X-Vault-Token: ${VAULT_ROOT_TOKEN}" -d "{\"secret_id\":\"${existing_secret_id}\"}")"
        [ "$lookup_code" = "200" ] && need_new_secret_id=false
    fi

    if [ "$need_new_secret_id" = false ]; then
        log "${role}'s existing vault secret_id is still valid, skipping generation"
    else
        log "${role}'s vault secret_id is missing or no longer valid (e.g. vault was rebuilt), generating a new one"
        local secret_id tmp_secret_id
        secret_id="$(curl -s -X POST "${VAULT_URL}/v1/auth/approle/role/${role}/secret-id" -H "X-Vault-Token: ${VAULT_ROOT_TOKEN}" \
            | python3 -c 'import json,sys; print(json.load(sys.stdin)["data"]["secret_id"])')"
        tmp_secret_id="$(mktemp)"
        printf '%s' "$secret_id" > "$tmp_secret_id"
        incus file push "$tmp_secret_id" "${REGISTRY_CONTAINER}${secret_id_path}"
        shred -u "$tmp_secret_id" 2>/dev/null || rm -f "$tmp_secret_id"
        incus exec "$REGISTRY_CONTAINER" -- chmod 600 "$secret_id_path"
    fi
}

provision_cosign_approle_creds registry-cosign-sign /root/vault-cosign-sign-role-id /root/vault-cosign-sign-secret-id
provision_cosign_approle_creds registry-cosign-verify /root/vault-cosign-verify-role-id /root/vault-cosign-verify-secret-id

log "ensuring cosign + syft are installed in '$REGISTRY_CONTAINER'"
install_cosign_syft "$REGISTRY_CONTAINER"

# Self-healing, not a one-off: anything already sitting in `trusted` that
# predates this signing system (e.g. vault, promoted long before the
# Transit key/AppRoles above existed) would otherwise fail cosign
# verification forever, with no script anywhere that could fix it short
# of a full destroy+recreate. Running this on every deploy means it does
# too -- idempotent (skips anything already signed), so this only ever
# signs what's actually missing a signature. Not fatal: matches every
# other vendor-image step's "one item's failure shouldn't abort the
# whole install" reasoning.
log "backfilling cosign signatures for anything already in trusted that predates this system"
./backfill-signatures.sh || log "some of trusted's images couldn't be signed (see above) -- not fatal, they'll just keep failing cosign verification until this is re-run successfully"

# Same reasoning as the signature backfill above, for a different gap:
# anything promoted before 26-scan-quarantine-image.sh started routing
# scans through Harbor's own API (rather than a separate trivy CLI call)
# was correctly scanned and evaluated at the time, but Harbor's own scan
# state was never touched, so Harbor's UI still shows "Not Scanned" for
# it. Purely a UI-accuracy backfill -- doesn't touch DefectDojo or
# re-run promotion evaluation, since these artifacts already cleared
# that gate once.
log "backfilling harbor-native scans for anything already in trusted that predates this system"
./backfill-scans.sh || log "some of trusted's images couldn't be scanned (see above) -- not fatal, harbor's UI will just keep showing 'Not Scanned' for them until this is re-run successfully"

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
curl -s -X PUT "${VAULT_URL}/v1/sys/policies/acl/harbor-pki-issue" \
    -H "X-Vault-Token: ${VAULT_ROOT_TOKEN}" -d "$HARBOR_POLICY_JSON" >/dev/null

curl -s -X POST "${VAULT_URL}/v1/auth/approle/role/harbor" \
    -H "X-Vault-Token: ${VAULT_ROOT_TOKEN}" \
    -d '{"token_policies": "harbor-pki-issue", "token_no_default_policy": true, "token_ttl": "1h", "token_max_ttl": "4h", "secret_id_num_uses": 0, "secret_id_ttl": 0}' \
    >/dev/null

curl -s -X POST "${VAULT_URL}/v1/pki/roles/harbor" \
    -H "X-Vault-Token: ${VAULT_ROOT_TOKEN}" \
    -d "{\"allowed_domains\": \"${REGISTRY_FQDN}\", \"allow_subdomains\": false, \"allow_bare_domains\": true, \"max_ttl\": \"${VAULT_PKI_LEAF_TTL}\", \"ttl\": \"${VAULT_PKI_LEAF_TTL}\"}" \
    >/dev/null

HARBOR_ROLE_ID="$(curl -s "${VAULT_URL}/v1/auth/approle/role/harbor/role-id" -H "X-Vault-Token: ${VAULT_ROOT_TOKEN}" \
    | python3 -c 'import json,sys; print(json.load(sys.stdin)["data"]["role_id"])')"

log "provisioning harbor's Vault AppRole credentials for PKI issuance"
TMP_ROLE_ID="$(mktemp)"
printf '%s' "$HARBOR_ROLE_ID" > "$TMP_ROLE_ID"
incus file push "$TMP_ROLE_ID" "$REGISTRY_CONTAINER/root/vault-role-id"
shred -u "$TMP_ROLE_ID" 2>/dev/null || rm -f "$TMP_ROLE_ID"
incus exec "$REGISTRY_CONTAINER" -- chmod 600 /root/vault-role-id

# A secret_id file existing doesn't mean it's still valid -- if vault
# was destroyed and recreated (its data, including every previously
# issued secret_id, doesn't survive that), the file is a stale leftover
# that will fail to log in. Checking actual validity against the live
# vault, not just file existence, catches that case.
HARBOR_NEED_NEW_SECRET_ID=true
if incus exec "$REGISTRY_CONTAINER" -- test -f /root/vault-secret-id; then
    HARBOR_EXISTING_SECRET_ID="$(incus exec "$REGISTRY_CONTAINER" -- cat /root/vault-secret-id)"
    HARBOR_LOOKUP_CODE="$(curl -s -o /dev/null -w '%{http_code}' -X POST "${VAULT_URL}/v1/auth/approle/role/harbor/secret-id/lookup" \
        -H "X-Vault-Token: ${VAULT_ROOT_TOKEN}" -d "{\"secret_id\":\"${HARBOR_EXISTING_SECRET_ID}\"}")"
    [ "$HARBOR_LOOKUP_CODE" = "200" ] && HARBOR_NEED_NEW_SECRET_ID=false
fi

if [ "$HARBOR_NEED_NEW_SECRET_ID" = false ]; then
    log "harbor's existing vault secret_id is still valid, skipping generation"
else
    log "harbor's vault secret_id is missing or no longer valid (e.g. vault was rebuilt), generating a new one"
    HARBOR_SECRET_ID="$(curl -s -X POST "${VAULT_URL}/v1/auth/approle/role/harbor/secret-id" -H "X-Vault-Token: ${VAULT_ROOT_TOKEN}" \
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
# NOT /etc/harbor/ssl — confirmed live (harbor's actual TLS listener
# stuck on its original ~2-year self-signed cert the whole time despite
# this renewal script "successfully" running against a different file):
# /etc/harbor/ssl is only ever read ONCE, by Harbor's own ./install.sh at
# initial bootstrap (it copies harbor.yml's referenced cert into
# /data/secret/cert/ at that point and never looks at it again). The
# 'proxy' (nginx) service — the one actually terminating external TLS —
# reads /data/secret/cert/server.{crt,key} directly (bind-mounted as
# /etc/cert in its own compose service definition), for the life of the
# deployment. That's the file that actually needs renewing.
CERT_PATH=/data/secret/cert/server.crt
KEY_PATH=/data/secret/cert/server.key
RENEW_BEFORE_SECONDS=\$(( ${VAULT_PKI_RENEW_BEFORE_DAYS} * 86400 ))

if openssl x509 -checkend "\$RENEW_BEFORE_SECONDS" -noout -in "\$CERT_PATH" 2>/dev/null; then
    echo "harbor-cert-renew: cert still valid for more than ${VAULT_PKI_RENEW_BEFORE_DAYS} days, nothing to do"
    exit 0
fi

echo "harbor-cert-renew: cert expiring within ${VAULT_PKI_RENEW_BEFORE_DAYS} days, renewing"
ROLE_ID="\$(cat /root/vault-role-id)"
SECRET_ID="\$(cat /root/vault-secret-id)"
VAULT_TOKEN="\$(curl -s -X POST "${VAULT_URL}/v1/auth/approle/login" \\
    -d "{\\"role_id\\":\\"\${ROLE_ID}\\",\\"secret_id\\":\\"\${SECRET_ID}\\"}" \\
    | jq -r .auth.client_token)"
[ -n "\$VAULT_TOKEN" ] && [ "\$VAULT_TOKEN" != "null" ] || { echo "harbor-cert-renew: vault auth failed" >&2; exit 1; }

CERT_JSON="\$(curl -s -X POST "${VAULT_URL}/v1/pki/issue/harbor" -H "X-Vault-Token: \${VAULT_TOKEN}" \\
    -d '{"common_name":"${REGISTRY_FQDN}","ttl":"${VAULT_PKI_LEAF_TTL}"}')"
echo "\$CERT_JSON" | python3 -c 'import json,sys
d = json.load(sys.stdin)["data"]
print(d["certificate"])
print("\n".join(d["ca_chain"]))' > "\$CERT_PATH"
echo "\$CERT_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["data"]["private_key"])' > "\$KEY_PATH"
# Matches the ownership/mode Harbor's own prepare step already used for
# these exact files (uid/gid 10000 — Harbor's internal non-root
# container user, confirmed via \`ls -la\` on the live deployment) — the
# 'proxy' container can't read root-owned files regardless of the
# standard permission bits, since this bind mount doesn't remap UIDs.
chown 10000:10000 "\$CERT_PATH" "\$KEY_PATH"
chmod 600 "\$CERT_PATH" "\$KEY_PATH"

# NOT "docker compose up -d" — these are bind-mounted files, not baked
# into any image, so changing them isn't a compose CONFIG change and
# \`up -d\` wouldn't recreate/restart anything. An explicit restart of
# just the service that actually reads them is what picks up the new
# cert (same lesson as idp's own cert-renewal script, and NOT
# "systemctl restart docker" either — confirmed earlier in this repo's
# history that restarting the docker daemon doesn't bring Harbor's own
# containers back up on its own).
cd /opt/harbor && docker compose restart proxy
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
# — checked against /data/secret/cert/server.crt (what's actually served),
# not /etc/harbor/ssl (bootstrap-only, never consulted again — see the
# renewal script's own comment for how this was confirmed live). Issuer,
# not CN: the bootstrap self-signed cert has the identical CN, so a CN
# check would never detect the difference.
CURRENT_ISSUER="$(incus exec "$REGISTRY_CONTAINER" -- openssl x509 -noout -issuer -in /data/secret/cert/server.crt 2>/dev/null || true)"
if echo "$CURRENT_ISSUER" | grep -q "Internal CA"; then
    log "harbor's cert is already PKI-issued, skipping initial issuance"
else
    log "issuing harbor's first PKI cert (replacing the bootstrap self-signed one)"
    # The renewal script's own "still valid?" check would otherwise skip
    # a cert that's merely self-signed-but-not-yet-expired (825 days) —
    # removing the file first is what actually forces this one issuance;
    # calling the script against the still-present self-signed cert would
    # just no-op.
    incus exec "$REGISTRY_CONTAINER" -- rm -f /data/secret/cert/server.crt
    incus exec "$REGISTRY_CONTAINER" -- /usr/local/bin/harbor-cert-renew.sh
fi

# --- Repoint Harbor's own compose file to pull its images from `trusted`
# instead of directly from goharbor's upstream, now that they've actually
# been imported and promoted there. Until this runs, `trusted` was
# populated but nothing consumed it — this is what closes the loop.
# Harbor's very first bootstrap still has to pull from upstream directly
# (this exact `trusted` project didn't exist yet at that point) — this
# only ever runs afterward. Both steps below are idempotent, so re-running
# this whole script (including for a future HARBOR_VERSION bump) is safe:
# the new version's images get imported+promoted using the still-running
# OLD Harbor's own registry, scanning and approving the images for its
# own replacement, before Harbor itself ever touches them directly.
# The scan step of import-and-promote-vendor-images.sh hard-requires
# DefectDojo (26-scan-quarantine-image.sh fetches an API token from it) —
# but in this repo's own dependency order, DefectDojo deploys AFTER
# Harbor (it needs Harbor's own `trusted` project for its sidecars).
# Confirmed live: running this against a genuinely fresh DefectDojo-less
# bootstrap errors every single image ("Instance not found"), and since
# nothing would actually land in `trusted`, attempting the repoint below
# anyway would rewrite harbor's own compose file to pull images that
# don't exist there yet, tearing Harbor itself down. Skipping the whole
# self-promote+repoint dance until DefectDojo exists — same "not yet
# deployed, skip for now" pattern already used for vault's own vendor-
# image backfill. Re-running this script once DefectDojo is up completes
# it, same as any other re-run.
if ! container_exists "defectdojo"; then
    log "defectdojo not yet deployed — skipping harbor's own vendor-image self-promotion for now (re-run this script after defectdojo/10-install.sh)"
else
    log "importing and promoting harbor's own vendor images"
    # Not fatal on a non-zero exit here: import-and-promote-vendor-
    # images.sh exits 1 whenever ANY image gets rejected or errors, but a
    # rejection is a CORRECT outcome, not a bug -- confirmed live on the
    # v2.14.4 bootstrap version, where genuine CVEs (e.g. CVE-2024-6119
    # in OpenSSL) correctly rejected several images. Aborting the whole
    # script here would skip the repoint-check logic right below, which
    # is already explicitly designed to tolerate "not everything made it
    # into trusted yet" (see its own comment) -- Harbor itself is already
    # up and running directly from upstream regardless of whether this
    # self-promotion succeeds, so this step failing shouldn't be treated
    # as this whole script failing.
    ./import-and-promote-vendor-images.sh harbor || log "some of harbor's own vendor images were rejected or errored (see above) -- not fatal, repoint will simply stay on the current image set for whatever didn't make it into trusted"

    # Checked against the RUNNING containers' actual images, not the compose
    # file's text — confirmed live that these can disagree: a prior run can
    # rewrite the compose file (sed, below) and then fail before `docker
    # compose up -d` ever runs (e.g. the pull itself failing), leaving the
    # file saying "trusted" while the containers are still on the old images.
    # Grepping the file alone would then wrongly skip the repoint forever.
    # Requires ALL of harbor's own images to be running from trusted, not
    # just one — a partial match would otherwise let a half-finished repoint
    # look "done" and never get completed.
    HARBOR_IMAGE_COUNT="$(echo "$VENDOR_IMAGES" | grep -c '^harbor:')"
    RUNNING_FROM_TRUSTED="$(incus exec "$REGISTRY_CONTAINER" -- bash -c "cd /opt/harbor && docker compose ps --format '{{.Image}}' | grep -c '${REGISTRY_FQDN}/trusted/' || true")"
    log "checking whether harbor's containers are already running from trusted (${RUNNING_FROM_TRUSTED:-0}/${HARBOR_IMAGE_COUNT})"
    if [ "${RUNNING_FROM_TRUSTED:-0}" -eq "$HARBOR_IMAGE_COUNT" ]; then
        log "harbor's containers already run from trusted, skipping repoint"
    else
        # A container not yet running from trusted doesn't mean trusted
        # actually HAS everything needed to repoint to -- confirmed live:
        # self-promotion above only rejected/errored on a bootstrap
        # version with real CVEs (correct behavior, see the comment on
        # that step), leaving `trusted` with 0 of harbor's own images.
        # Attempting the repoint anyway rewrote the compose file and
        # tried to pull references that don't exist in trusted at all,
        # tearing Harbor's own running stack down ("Interrupted" on every
        # other service) for nothing. Checking Harbor's own API for each
        # image first — only actually repointing once every single one
        # genuinely exists in trusted, matching the exact same
        # already_promoted() check import-and-promote-vendor-images.sh
        # already does before ever attempting a promotion.
        HARBOR_TRUSTED_COUNT=0
        for entry in $VENDOR_IMAGES; do
            entry_service="${entry%%:*}"
            [ "$entry_service" = "harbor" ] || continue
            rest="${entry#*:}"
            image_name="${rest%%:*}"
            upstream_ref="${rest#*:}"
            tag="${upstream_ref##*:}"
            code="$(incus exec "$REGISTRY_CONTAINER" -- curl -sk -o /dev/null -w '%{http_code}' \
                -u "admin:${HARBOR_ADMIN_PASSWORD}" \
                "https://${REGISTRY_FQDN}/api/v2.0/projects/trusted/repositories/${image_name}/artifacts/${tag}")"
            [ "$code" = "200" ] && HARBOR_TRUSTED_COUNT=$((HARBOR_TRUSTED_COUNT + 1))
        done
        log "checking whether trusted actually has all of harbor's own images yet (${HARBOR_TRUSTED_COUNT}/${HARBOR_IMAGE_COUNT})"
        if [ "$HARBOR_TRUSTED_COUNT" -ne "$HARBOR_IMAGE_COUNT" ]; then
            log "trusted doesn't have all of harbor's own images yet — skipping repoint for now (re-run this script once every image has been promoted, e.g. after upgrading past whatever caused a rejection above)"
        else
        PULL_TRUSTED_JSON="$(curl -s "${VAULT_URL}/v1/secret/data/registry/robot-pull-trusted" -H "X-Vault-Token: ${VAULT_ROOT_TOKEN}")"
        PULL_TRUSTED_NAME="$(echo "$PULL_TRUSTED_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["data"]["data"]["name"])')"
        PULL_TRUSTED_SECRET="$(echo "$PULL_TRUSTED_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["data"]["data"]["secret"])')"

        # Same reasoning as export-trusted-image.sh's own verification step:
        # being in `trusted` is no longer proof on its own, since the digest
        # is identical to whatever sat in quarantine -- the cosign
        # signature + SBOM attestation promote-image.sh wrote at promotion
        # time is what actually proves it. Harbor doesn't go through
        # export-trusted-image.sh for its OWN repoint (it's the same
        # container, no mgmt-zone restriction to route around), so this
        # verification has to happen here directly instead. Verifying
        # BEFORE the compose file gets rewritten at all -- a failure here
        # aborts the whole script rather than leaving the compose file
        # pointed at an image that never got checked.
        log "verifying cosign signature + sbom attestation for every one of harbor's own images before repointing to any of them"
        for entry in $VENDOR_IMAGES; do
            entry_service="${entry%%:*}"
            [ "$entry_service" = "harbor" ] || continue
            rest="${entry#*:}"
            image_name="${rest%%:*}"
            upstream_ref="${rest#*:}"
            tag="${upstream_ref##*:}"
            VERIFY_REF="${REGISTRY_FQDN}/trusted/${image_name}:${tag}"
            incus exec "$REGISTRY_CONTAINER" -- env \
                VAULT_ADDR="$VAULT_URL" \
                PULL_TRUSTED_NAME="$PULL_TRUSTED_NAME" PULL_TRUSTED_SECRET="$PULL_TRUSTED_SECRET" \
                REGISTRY_FQDN="$REGISTRY_FQDN" VERIFY_REF="$VERIFY_REF" \
                COSIGN_KEY_NAME="$COSIGN_KEY_NAME" \
                bash -c '
                    set -euo pipefail
                    ROLE_ID=$(cat /root/vault-cosign-verify-role-id)
                    SECRET_ID=$(cat /root/vault-cosign-verify-secret-id)
                    VERIFY_TOKEN=$(curl -s -X POST "${VAULT_ADDR}/v1/auth/approle/login" \
                        -d "{\"role_id\":\"${ROLE_ID}\",\"secret_id\":\"${SECRET_ID}\"}" \
                        | grep -oP "\"client_token\":\"\K[^\"]*")
                    [ -n "$VERIFY_TOKEN" ] || { echo "cosign verify: vault auth failed" >&2; exit 1; }
                    export VAULT_TOKEN="$VERIFY_TOKEN"
                    echo "$PULL_TRUSTED_SECRET" | cosign login "$REGISTRY_FQDN" -u "$PULL_TRUSTED_NAME" --password-stdin
                    cosign verify --key "hashivault://${COSIGN_KEY_NAME}" "$VERIFY_REF"
                    cosign verify-attestation --type spdxjson --key "hashivault://${COSIGN_KEY_NAME}" "$VERIFY_REF" >/dev/null
                '
        done

        log "repointing harbor's own compose file to pull from trusted"
        SED_ARGS=()
        for entry in $VENDOR_IMAGES; do
            entry_service="${entry%%:*}"
            [ "$entry_service" = "harbor" ] || continue
            rest="${entry#*:}"
            image_name="${rest%%:*}"
            upstream_ref="${rest#*:}"
            tag="${upstream_ref##*:}"
            SED_ARGS+=(-e "s|image: ${upstream_ref}|image: ${REGISTRY_FQDN}/trusted/${image_name}:${tag}|")
        done
        incus exec "$REGISTRY_CONTAINER" -- sed -i "${SED_ARGS[@]}" /opt/harbor/docker-compose.yml

        log "logging in as pull-trusted and pulling the new images (while harbor's own registry is still up to serve them)"
        incus exec "$REGISTRY_CONTAINER" -- docker logout "$REGISTRY_FQDN" >/dev/null 2>&1 || true
        echo "$PULL_TRUSTED_SECRET" | incus exec "$REGISTRY_CONTAINER" -- docker login "$REGISTRY_FQDN" -u "$PULL_TRUSTED_NAME" --password-stdin
        # Pull BEFORE recreating anything — confirmed the hard way that
        # `docker compose down` first tears down Harbor's own registry/nginx
        # (which are themselves two of the images being repointed), so there's
        # nothing left running at registry.home.arap to serve the very pull
        # this same command then tries to make. Pulling first, while the OLD
        # stack is still up and self-serving, avoids that chicken-and-egg
        # entirely — `docker compose up -d` then just recreates whatever
        # changed using the already-local images, no re-pull needed.
        incus exec "$REGISTRY_CONTAINER" -- bash -c 'cd /opt/harbor && docker compose pull'
        incus exec "$REGISTRY_CONTAINER" -- bash -c 'cd /opt/harbor && docker compose up -d'

        log "waiting for harbor API to come back up"
        for _ in $(seq 1 30); do
            code="$(incus exec "$REGISTRY_CONTAINER" -- curl -sk -o /dev/null -w '%{http_code}' \
                -u "admin:${HARBOR_ADMIN_PASSWORD}" "https://${REGISTRY_FQDN}/api/v2.0/systeminfo" || true)"
            [ "$code" = "200" ] && break
            sleep 3
        done
        fi
    fi
fi

# --- Trust the internal CA so harbor-core can verify OTHER Vault-PKI-
# issued certs it calls out to (idp, for OIDC) — separate from harbor's
# OWN cert, which Vault already issues directly (see the PKI section
# above). Two distinct trust stores, confirmed live: updating the
# REGISTRY LXC CONTAINER's own `update-ca-certificates` does nothing for
# harbor-core specifically, since it's a nested docker container with its
# own filesystem — Harbor's actual documented mechanism is
# `common/config/shared/trust-certificates/`, bind-mounted into
# harbor-core as `/harbor_cust_cert` and read at container start (not
# live-reloaded, hence the restart below).
log "ensuring harbor-core trusts the internal CA (for verifying idp's cert during OIDC)"
# CA_CERT_PEM already fetched near the top of this script (host/registry
# system trust store setup) — reused here, not re-fetched.
# Compared as plain strings, not `diff <(...)` — process substitution's
# /dev/fd/N path is meaningless across the incus exec boundary (it's a
# descriptor in THIS process's namespace, not the container's), so that
# comparison always "failed" and forced an unnecessary restart on every
# single run — confirmed live.
REMOTE_CA_CERT_PEM="$(incus exec "$REGISTRY_CONTAINER" -- cat /opt/harbor/common/config/shared/trust-certificates/home-arap-internal-ca.crt 2>/dev/null || true)"
if [ "$REMOTE_CA_CERT_PEM" = "$CA_CERT_PEM" ]; then
    log "harbor-core already trusts the internal CA, skipping"
else
    TMP_CA="$(mktemp)"
    echo "$CA_CERT_PEM" > "$TMP_CA"
    # mktemp defaults to 600 — world-unreadable, which harbor-core (running
    # as its own non-root uid, not root, and not remapped by this bind
    # mount) can't read regardless of who owns it. Confirmed live: this
    # exact gap took Harbor down (harbor-core crash-looped on "Permission
    # denied" reading this file) the first time this ran. 644 matches what
    # a plain `cp`/editor would have produced instead.
    chmod 644 "$TMP_CA"
    incus file push "$TMP_CA" "$REGISTRY_CONTAINER/opt/harbor/common/config/shared/trust-certificates/home-arap-internal-ca.crt"
    rm -f "$TMP_CA"
    incus exec "$REGISTRY_CONTAINER" -- bash -c 'cd /opt/harbor && docker compose restart core'
    log "waiting for harbor-core to come back up after the trust-store update"
    for _ in $(seq 1 30); do
        code="$(incus exec "$REGISTRY_CONTAINER" -- curl -sk -o /dev/null -w '%{http_code}' \
            -u "admin:${HARBOR_ADMIN_PASSWORD}" "https://${REGISTRY_FQDN}/api/v2.0/systeminfo" || true)"
        [ "$code" = "200" ] && break
        sleep 3
    done
fi

# --- SSO: wire Harbor's OIDC auth against Authentik, if the idp/20-
# provision-oidc.sh step has already run (it may not have, on a NUC that
# hasn't deployed idp yet — this is additive and skipped harmlessly if
# the credential isn't there). Local admin login stays reachable as
# break-glass even with auth_mode=oidc_auth — Harbor doesn't let you fully
# disable it anyway, and it's worth keeping deliberately for a
# single-admin homelab.
HARBOR_OIDC_CODE="$(curl -s -o /dev/null -w '%{http_code}' "${VAULT_URL}/v1/secret/data/idp/harbor-oidc" -H "X-Vault-Token: ${VAULT_ROOT_TOKEN}")"
if [ "$HARBOR_OIDC_CODE" = "200" ]; then
    # `|| true`-guarded: a transient non-JSON response (e.g. Harbor still
    # settling right after the core restart above) would otherwise abort
    # this whole script on an unhandled JSON parse error — confirmed live.
    # An empty result here just means "treat as not yet wired", which
    # re-applies the same config again — harmless either way.
    CURRENT_AUTH_MODE="$(incus exec "$REGISTRY_CONTAINER" -- curl -sk -u "admin:${HARBOR_ADMIN_PASSWORD}" \
        "https://${REGISTRY_FQDN}/api/v2.0/configurations" \
        | python3 -c 'import json,sys
try:
    print(json.load(sys.stdin)["auth_mode"]["value"])
except Exception:
    print("")' 2>/dev/null || true)"
    if [ "$CURRENT_AUTH_MODE" = "oidc_auth" ]; then
        log "harbor's auth_mode is already oidc_auth, skipping SSO wiring"
    else
        log "wiring harbor's SSO against authentik (idp.${DOMAIN})"
        OIDC_JSON="$(curl -s "${VAULT_URL}/v1/secret/data/idp/harbor-oidc" -H "X-Vault-Token: ${VAULT_ROOT_TOKEN}")"
        OIDC_CLIENT_ID="$(echo "$OIDC_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["data"]["data"]["client_id"])')"
        OIDC_CLIENT_SECRET="$(echo "$OIDC_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["data"]["data"]["client_secret"])')"
        OIDC_CONFIG_JSON="$(python3 -c "
import json
print(json.dumps({
    'auth_mode': 'oidc_auth',
    'oidc_name': 'authentik',
    # NOT ':9443' — confirmed live this breaks the actual login button:
    # Authentik echoes back whatever host:port THIS discovery request
    # used into every URL it returns (issuer, authorization_endpoint),
    # and Harbor hands the BROWSER that exact authorization_endpoint to
    # redirect to. Port 9443 was never exposed to the LAN (only ingress's
    # 443 is), so a browser sent there can't complete the login at all.
    # idp/10-install.sh gives idp its own port-443 listener specifically
    # so this port-less form reaches it correctly from inside the zone
    # too, echoing back something the browser can also reach.
    'oidc_endpoint': 'https://idp.${DOMAIN}/application/o/harbor/',
    'oidc_client_id': '${OIDC_CLIENT_ID}',
    'oidc_client_secret': '${OIDC_CLIENT_SECRET}',
    'oidc_scope': 'openid,profile,email',
    # Verified: harbor-core now trusts the internal CA (see the
    # trust-certificates step above), confirmed via Harbor's own
    # /system/oidc/ping test returning 200 with verify_cert=true.
    'oidc_verify_cert': True,
    'oidc_auto_onboard': True,
    'oidc_user_claim': 'email',
}))
")"
        incus exec "$REGISTRY_CONTAINER" -- curl -sk -f -u "admin:${HARBOR_ADMIN_PASSWORD}" \
            -X PUT "https://${REGISTRY_FQDN}/api/v2.0/configurations" \
            -H 'Content-Type: application/json' -d "$OIDC_CONFIG_JSON"
        log "harbor's SSO is now wired to authentik — local admin login still works as break-glass"
    fi

    # oidc_admin_group + oidc_groups_claim: the other half of making SSO
    # actually usable, not just reachable. Harbor's OIDC auto-onboarding
    # (oidc_auto_onboard above) creates a brand new, completely
    # unprivileged Harbor user on first SSO login -- confirmed live
    # logging in via SSO as akadmin: 0 projects visible, no
    # Administration menu at all, since quarantine/trusted are private
    # projects this new user was never made a member of. Two DISTINCT
    # settings are both required, confirmed the hard way:
    #   - oidc_groups_claim tells Harbor which claim key in the token
    #     actually holds the group list ("groups") -- without this, Harbor
    #     never looks for group membership at all, and setting
    #     oidc_admin_group alone silently does nothing (no error anywhere,
    #     it just never matches).
    #   - oidc_admin_group is the group name that grants SysAdmin to any
    #     SSO login whose groups claim includes it.
    # Authentik's stock "profile" scope mapping (already requested -- see
    # oidc_scope above) already includes a "groups" claim for free
    # (confirmed live: its expression literally returns
    # `"groups": [group.name for group in request.user.groups.all()]`,
    # no separate Authentik-side mapping to add). "authentik Admins" is
    # Authentik's own built-in superuser group -- akadmin is already a
    # member by default, so this needs no new Authentik-side group
    # either. Both checked and reapplied on every run (unlike the
    # auth_mode wiring above, which only runs once) since it's cheap and
    # these exact settings are what was actually missing live.
    CURRENT_ADMIN_GROUP_JSON="$(incus exec "$REGISTRY_CONTAINER" -- curl -sk -u "admin:${HARBOR_ADMIN_PASSWORD}" \
        "https://${REGISTRY_FQDN}/api/v2.0/configurations")"
    CURRENT_ADMIN_GROUP="$(echo "$CURRENT_ADMIN_GROUP_JSON" | python3 -c 'import json,sys
try:
    print(json.load(sys.stdin)["oidc_admin_group"]["value"])
except Exception:
    print("")' 2>/dev/null || true)"
    CURRENT_GROUPS_CLAIM="$(echo "$CURRENT_ADMIN_GROUP_JSON" | python3 -c 'import json,sys
try:
    print(json.load(sys.stdin)["oidc_groups_claim"]["value"])
except Exception:
    print("")' 2>/dev/null || true)"
    if [ "$CURRENT_ADMIN_GROUP" = "authentik Admins" ] && [ "$CURRENT_GROUPS_CLAIM" = "groups" ]; then
        log "harbor's oidc_admin_group/oidc_groups_claim are already set correctly, skipping"
    else
        log "mapping authentik's 'authentik Admins' group to harbor's SysAdmin role for SSO logins"
        incus exec "$REGISTRY_CONTAINER" -- curl -sk -f -u "admin:${HARBOR_ADMIN_PASSWORD}" \
            -X PUT "https://${REGISTRY_FQDN}/api/v2.0/configurations" \
            -H 'Content-Type: application/json' \
            -d '{"oidc_admin_group": "authentik Admins", "oidc_groups_claim": "groups"}'
    fi

    # Harbor only evaluates oidc_admin_group/oidc_groups_claim at first-
    # time auto-onboarding, not on every login -- confirmed live: an
    # already-onboarded user's sysadmin status never changes on
    # subsequent logins even after fixing the config above, no matter how
    # many times you log out and back in. Any OIDC-onboarded user that's
    # still unprivileged (sysadmin_flag=false) therefore predates this
    # config being correct and is permanently stuck -- deleting it is
    # exactly what re-onboarding needs, since the very next SSO login
    # creates a brand new user record and evaluates the (now-correct)
    # group mapping fresh. Safe in this single-admin homelab: every OIDC-
    # onboarded Harbor user is expected to be a member of "authentik
    # Admins" (there's no notion here of an SSO user with intentionally
    # restricted access), so an unprivileged onboarded user is always a
    # bug to fix, never a deliberate state to preserve.
    STUCK_OIDC_USER_IDS="$(incus exec "$REGISTRY_CONTAINER" -- curl -sk -u "admin:${HARBOR_ADMIN_PASSWORD}" \
        "https://${REGISTRY_FQDN}/api/v2.0/users?page_size=100" \
        | python3 -c "
import json,sys
for u in json.load(sys.stdin):
    if u.get('comment') == 'Onboarded via OIDC provider' and not u.get('sysadmin_flag'):
        print(u['user_id'])
")"
    for stuck_id in $STUCK_OIDC_USER_IDS; do
        log "deleting unprivileged OIDC-onboarded harbor user ${stuck_id} so its next SSO login re-provisions with the correct group mapping"
        incus exec "$REGISTRY_CONTAINER" -- curl -sk -f -u "admin:${HARBOR_ADMIN_PASSWORD}" \
            -X DELETE "https://${REGISTRY_FQDN}/api/v2.0/users/${stuck_id}"
    done
    # A browser holding a session cookie for a just-deleted user crashes
    # Harbor's own session lookup (500, not a clean 401) -- confirmed
    # live: nginx's auth_request only maps 401 to the SSO redirect (see
    # @sso_redirect below), so an upstream 500 propagates straight to the
    # browser as a broken page instead. Flushing every session here
    # (cheap -- this only logs everyone out of the web UI, nothing else:
    # robot/AppRole/API credentials are entirely separate) means a
    # deleted user's stale cookie fails cleanly on its next request
    # instead of crashing the lookup.
    if [ -n "$STUCK_OIDC_USER_IDS" ]; then
        log "flushing harbor's session store (redis) so no browser is left holding a session for a just-deleted user"
        incus exec "$REGISTRY_CONTAINER" -- docker exec redis redis-cli -n 0 flushdb >/dev/null
    fi

    # Auto-redirect straight to Authentik when there's no existing Harbor
    # session, skipping the "choose your login method" screen entirely —
    # only added while SSO is actually wired (this whole block only runs
    # when HARBOR_OIDC_CODE=200 above). Harbor has no native "OIDC-only,
    # hide local login" setting, so this is a small addition to Harbor's
    # OWN nginx config via its documented extension point
    # (/etc/nginx/conf.d/harbor.https.*.conf, already included by
    # nginx.conf) rather than standing up a new sidecar container.
    HARBOR_SSO_REDIRECT_CONF="$(mktemp)"
    cat > "$HARBOR_SSO_REDIRECT_CONF" <<'EOF'
# Exact match, not a prefix: "=" always wins over the plain "location /"
# prefix match below it regardless of declaration order, so this only
# ever affects the literal SPA root — every other location (/api/, /c/,
# /v2/, /service/) stays completely untouched, meaning this can never
# interfere with docker push/pull, Harbor's REST API, or the OIDC
# callback route itself. No redirect loop: after a successful login,
# Harbor's own /c/oidc/callback sets this "sid" cookie itself and sends
# the browser back to this same "/", which then has the cookie and
# passes straight through to the real SPA below.
#
# Checking cookie PRESENCE (`$cookie_sid = ""`) instead of validity was
# the first version of this and it was a real bug, confirmed live: any
# leftover "sid" cookie — expired, from a previous login, whatever —
# counts as "present" even though Harbor itself rejects it, so the
# redirect never fired and the user just saw Harbor's own login screen
# again instead of bouncing to Authentik. Fixed with auth_request against
# Harbor's own /api/v2.0/users/current (the same "am I logged in" check
# Harbor's own SPA uses) — 200 means the session is actually still good,
# anything else (401 for missing/expired/garbage cookies) means it isn't.
location = /_sso_session_check {
    internal;
    proxy_pass http://core/api/v2.0/users/current;
    proxy_pass_request_body off;
    proxy_set_header Content-Length "";
}

location = / {
    auth_request /_sso_session_check;
    error_page 401 = @sso_redirect;
    proxy_pass http://portal/;
    proxy_set_header Host $http_host;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto $x_forwarded_proto;
    proxy_cookie_path / "/; HttpOnly; Secure";
    proxy_buffering off;
    proxy_request_buffering off;
}

location @sso_redirect {
    # $http_host, not a bare path: confirmed live that `return 302
    # /c/oidc/login` gets auto-completed by nginx into an ABSOLUTE URL
    # using ITS OWN internal $server_port (8443, what nginx listens on
    # *inside* this container) rather than whatever external port the
    # browser actually connected on — the exact same class of bug as
    # every other hardcoded-port issue found this session. $http_host is
    # the original Host header the browser sent (no port, since it
    # connected on plain 443 through ingress's SNI passthrough), and is
    # the same variable every other proxy_set_header in this file
    # already uses correctly.
    return 302 https://$http_host/c/oidc/login;
}
EOF
    REMOTE_SSO_REDIRECT_CONF="$(incus exec "$REGISTRY_CONTAINER" -- cat /opt/harbor/common/config/nginx/conf.d/harbor.https.sso-redirect.conf 2>/dev/null || true)"
    if [ "$REMOTE_SSO_REDIRECT_CONF" = "$(cat "$HARBOR_SSO_REDIRECT_CONF")" ]; then
        log "harbor's auto-redirect-to-SSO nginx rule already in place, skipping"
    else
        # mktemp defaults to 600 — confirmed live (again) that this leaves
        # a root-owned, world-unreadable file once pushed into the
        # container, which nginx (running as a non-root user inside its
        # own docker container) then can't even open, let alone reload
        # with. Same class of bug as harbor-core's own CA-trust file
        # earlier — chmod 644 before every push into a container fixes it.
        chmod 644 "$HARBOR_SSO_REDIRECT_CONF"
        incus file push "$HARBOR_SSO_REDIRECT_CONF" "$REGISTRY_CONTAINER/opt/harbor/common/config/nginx/conf.d/harbor.https.sso-redirect.conf"
        incus exec "$REGISTRY_CONTAINER" -- docker exec nginx nginx -s reload
        log "harbor now auto-redirects to authentik on '/' when there's no existing session"
    fi
    rm -f "$HARBOR_SSO_REDIRECT_CONF"
else
    log "no harbor-oidc credential in vault yet (idp/20-provision-oidc.sh hasn't run) — skipping SSO wiring"
fi

log "done. Harbor UI: https://${REGISTRY_FQDN} — admin password in /root/harbor-admin-password inside '$REGISTRY_CONTAINER' (600, root-only, never committed)"
log "robot credentials (push-quarantine, promote, pull-trusted) are in Vault at secret/data/registry/robot-<name> — never on disk here"
log "harbor's TLS cert is now PKI-issued (${VAULT_PKI_LEAF_TTL} TTL), auto-renewed by harbor-cert-renew.timer"
log "harbor's own stack now pulls its images from its own trusted project, not goharbor/* directly"
