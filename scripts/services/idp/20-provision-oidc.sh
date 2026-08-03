#!/usr/bin/env bash
# Provisions one OAuth2/OIDC provider + Application in Authentik per
# integrated service (Harbor, DefectDojo, Vault), via direct API calls —
# not blueprints, which apply asynchronously (file-watch + 60min cycle)
# and would be harder to sequence deterministically inside a bash install
# script than a synchronous call, matching how every other integration in
# this repo (Harbor, Vault, DefectDojo) already talks to its own APIs
# directly. Idempotent: re-running finds an existing provider/application
# by name and reuses its client_id/secret rather than creating a
# duplicate or rotating the secret out from under an already-configured
# app.
#
# Uses the implicit-consent authorization flow for all three — this is a
# single-admin homelab (same reasoning as Vault's Shamir 1/1 config), so
# a consent screen between the admin and their own infrastructure has no
# real separation-of-duty benefit, only friction.
set -euo pipefail
exec </dev/null
cd "$(dirname "${BASH_SOURCE[0]}")"
source ../lib.sh
source ../../../config/common.env
source ../../../config/networks/zones.env
source ../../../config/dns/hosts.env
source ../../../config/vault.env

IDP_CONTAINER="idp"
IDP_FQDN="idp.${DOMAIN}"
BOOTSTRAP_TOKEN="$(incus exec "$IDP_CONTAINER" -- cat /root/idp-bootstrap-token)"

api() {
    incus exec "$IDP_CONTAINER" -- curl -sk -H "Authorization: Bearer ${BOOTSTRAP_TOKEN}" -H "Content-Type: application/json" "$@"
}

AUTHORIZATION_FLOW_PK="$(api "https://localhost:9443/api/v3/flows/instances/?slug=default-provider-authorization-implicit-consent" \
    | python3 -c 'import json,sys; print(json.load(sys.stdin)["results"][0]["pk"])')"
INVALIDATION_FLOW_PK="$(api "https://localhost:9443/api/v3/flows/instances/?slug=default-provider-invalidation-flow" \
    | python3 -c 'import json,sys; print(json.load(sys.stdin)["results"][0]["pk"])')"
SIGNING_KEY_PK="$(api "https://localhost:9443/api/v3/crypto/certificatekeypairs/?name=authentik+Self-signed+Certificate" \
    | python3 -c 'import json,sys; print(json.load(sys.stdin)["results"][0]["pk"])')"

mapping_pk() {
    api "https://localhost:9443/api/v3/propertymappings/provider/scope/?scope_name=$1" \
        | python3 -c 'import json,sys; print(json.load(sys.stdin)["results"][0]["pk"])'
}
OPENID_MAPPING="$(mapping_pk openid)"
EMAIL_MAPPING="$(mapping_pk email)"
PROFILE_MAPPING="$(mapping_pk profile)"

VAULT_ADDRESS="$(resolve_host_ip vault)"
VAULT_URL="https://${VAULT_ADDRESS}:8200"
VAULT_ROOT_TOKEN="$(incus exec vault -- python3 -c "import json; print(json.load(open('/root/vault-init-credentials.json'))['root_token'])")"

# $1=service name (used for the provider/app name + Vault path)
# $2=JSON array of redirect URI objects
provision_one() {
    local service="$1" redirect_uris_json="$2"
    local provider_name="${service}-oidc"

    local existing_provider_id
    existing_provider_id="$(api "https://localhost:9443/api/v3/providers/oauth2/?name=${provider_name}" \
        | python3 -c 'import json,sys; r=json.load(sys.stdin)["results"]; print(r[0]["pk"] if r else "")')"

    local client_id client_secret provider_id
    if [ -n "$existing_provider_id" ]; then
        log "authentik oauth2 provider '${provider_name}' already exists, reusing"
        provider_id="$existing_provider_id"
        client_id="$(api "https://localhost:9443/api/v3/providers/oauth2/${provider_id}/" | python3 -c 'import json,sys; print(json.load(sys.stdin)["client_id"])')"
        client_secret="$(api "https://localhost:9443/api/v3/providers/oauth2/${provider_id}/" | python3 -c 'import json,sys; print(json.load(sys.stdin)["client_secret"])')"
    else
        log "creating authentik oauth2 provider '${provider_name}'"
        local payload
        payload="$(python3 -c "
import json
print(json.dumps({
    'name': '${provider_name}',
    'authorization_flow': '${AUTHORIZATION_FLOW_PK}',
    'invalidation_flow': '${INVALIDATION_FLOW_PK}',
    'client_type': 'confidential',
    'redirect_uris': ${redirect_uris_json},
    'signing_key': '${SIGNING_KEY_PK}',
    'property_mappings': ['${OPENID_MAPPING}', '${EMAIL_MAPPING}', '${PROFILE_MAPPING}'],
    'sub_mode': 'user_email',
    'include_claims_in_id_token': True,
    # Not optional despite the API accepting its absence silently:
    # confirmed live that a provider created without this explicit list
    # defaults to grant_types: [] (allows NOTHING), which never surfaces
    # as an error until an actual login is attempted — every API-level
    # check this repo already runs (discovery fetch, Harbor's own
    # /system/oidc/ping) passes regardless, since neither one actually
    # exercises the authorization_code grant. Authentik logged an
    # invalid-grant-type / malformed-request rejection the first time a
    # real login was attempted against all three providers.
    'grant_types': ['authorization_code', 'refresh_token'],
}))
")"
        local created
        created="$(api -X POST "https://localhost:9443/api/v3/providers/oauth2/" -d "$payload")"
        provider_id="$(echo "$created" | python3 -c 'import json,sys; print(json.load(sys.stdin)["pk"])')"
        client_id="$(echo "$created" | python3 -c 'import json,sys; print(json.load(sys.stdin)["client_id"])')"
        client_secret="$(echo "$created" | python3 -c 'import json,sys; print(json.load(sys.stdin)["client_secret"])')"
    fi

    local existing_app
    existing_app="$(api "https://localhost:9443/api/v3/core/applications/?slug=${service}" \
        | python3 -c 'import json,sys; r=json.load(sys.stdin)["results"]; print(r[0]["slug"] if r else "")')"
    if [ -n "$existing_app" ]; then
        log "authentik application '${service}' already exists, skipping"
    else
        log "creating authentik application '${service}'"
        local app_payload
        app_payload="$(python3 -c "
import json
print(json.dumps({'name': '${service}', 'slug': '${service}', 'provider': ${provider_id}}))
")"
        api -X POST "https://localhost:9443/api/v3/core/applications/" -d "$app_payload" >/dev/null
    fi

    log "writing ${service}'s OIDC client credentials into vault (secret/data/idp/${service}-oidc)"
    python3 -c "
import json, ssl, urllib.request
ctx = ssl.create_default_context()
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE
data = json.dumps({'data': {'client_id': '${client_id}', 'client_secret': '${client_secret}'}}).encode()
req = urllib.request.Request('${VAULT_URL}/v1/secret/data/idp/${service}-oidc', data=data,
    headers={'X-Vault-Token': '${VAULT_ROOT_TOKEN}', 'Content-Type': 'application/json'}, method='POST')
urllib.request.urlopen(req, context=ctx, timeout=30)
"
}

# Harbor's documented OIDC callback path.
provision_one harbor "[{\"matching_mode\": \"strict\", \"url\": \"https://registry.${DOMAIN}/c/oidc/callback\"}]"

# DefectDojo's python-social-auth backend is registered as "oidc"
# (DD_SOCIAL_AUTH_OIDC_* env vars), giving it the standard
# python-social-auth callback path /complete/<backend-name>/.
provision_one defectdojo "[{\"matching_mode\": \"strict\", \"url\": \"https://defectdojo.${DOMAIN}:8443/complete/oidc/\"}]"

# Vault needs its UI callback (mount path "oidc", Vault's own convention:
# <addr>/ui/vault/auth/<mount>/oidc/callback) AND a localhost callback for
# `vault login -method=oidc` run from an operator's own workstation.
# NOT ':8200' on the vault URL — that's Vault's own internal port; the
# browser reaches Vault through ingress's SNI passthrough on plain 443,
# same as every other service in this repo, and this has to match
# exactly what the browser will actually request back.
provision_one vault "[
    {\"matching_mode\": \"strict\", \"url\": \"https://vault.${DOMAIN}/ui/vault/auth/oidc/oidc/callback\"},
    {\"matching_mode\": \"strict\", \"url\": \"http://localhost:8250/oidc/callback\"}
]"

log "done. OIDC providers for harbor, defectdojo, vault are in Authentik; client credentials are in Vault at secret/data/idp/<service>-oidc"
