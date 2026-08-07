# Deployment

Applies to any Ubuntu 26.04 host this repo targets — a bare-metal container
host, a VM, whatever `config/` currently points at (see
[CONFIGURATION.md](CONFIGURATION.md) for what's configurable).

## Naming conventions

Arrived at ad hoc over the course of this repo's history (several
existing names got renamed mid-session once the pattern became clear —
`NUC_HOST`/`NUC_SSH_USER` → `SSH_HOST`/`SSH_USER`,
`defectdojo.${DOMAIN}` → `aspm.${DOMAIN}`); codified here so anything new
follows the same rule from the start instead of needing a later fix:

- **External/browser-facing DNS hostnames**: function-named, never the
  vendor/product name — `registry` (Harbor), `aspm` (DefectDojo), `idp`
  (Authentik), `vault`, `llm`. The reasoning: the hostname a person types
  is about *what the thing does*, not which vendor happens to implement
  it today — swapping DefectDojo for a different vulnerability-management
  tool later shouldn't mean re-training anyone's muscle memory.
- **Incus container names**: match the DNS hostname where one already
  exists and is stable (`registry`, `idp`, `vault`, `defectdojo`, `llm`,
  `n8n`) — not renamed just to chase the rule once a container is live
  and working; real operational cost (container recreation, updating
  every script that references it by name) for no functional benefit.
  New services should pick a function name from the start so this
  question never comes up for them.
- **Vault secret paths**: `secret/data/<service>/<purpose>` —
  `secret/data/n8n/admin-creds`, `secret/data/registry/robot-promote`,
  `secret/data/idp/admin-creds`.
- **Vault policies**: `<service>-<role>` — `sso-admin`, `registry-promote`.
- **GitHub Actions variables/secrets**: `SCREAMING_SNAKE_CASE`, generic
  and portable across environments — never a literal name tied to this
  specific deployment's hardware (`NUC_HOST` was the mistake here; fixed
  to `SSH_HOST`).
- **`config/vendor_images.env` entries**: `service:image-name:upstream-ref`
  — `image-name` is the bare name it's tagged as inside
  quarantine/trusted; when a service has multiple sidecars using the
  same common image (e.g. `postgres`, `valkey`), prefix with the service
  name (`defectdojo-postgres`, `authentik-postgres`) so
  `config/app_criticality.env` keys never collide across services that
  happen to share an upstream image.

## What gets deployed

- Incus, minimally initialized, with the stock flat bridge removed from the
  default profile (containers should only ever attach to a named zone
  network, never a flat unmanaged one).
- One Incus network per zone in `config/networks/zones.env`, each with a
  default-deny ACL. Cross-zone rules created so far: every zone can reach
  `mgmt` on port 53 (DNS) and port 8443 (DefectDojo's scan-import API).
- A DNS container (`dns01`) inside whichever zone `config/dns/hosts.env`
  places it in, serving the domain from `config/common.env` — config
  generated fresh from `config/*` on every run, not committed as a static
  per-domain file.
- **GHCR + GitHub Actions image pipeline** (`.github/workflows/`,
  `.github/scripts/`) — the current, active mechanism for every
  third-party image this stack runs (Vault, Postgres, Valkey, Authentik,
  and DefectDojo's own built images). Pull/build -> `trivy image` scan ->
  evaluate against the deterministic KEV/EPSS/ransomware policy
  (`30-evaluate-promotion.py`, unchanged from the legacy pipeline below,
  just fed raw Trivy JSON instead of DefectDojo-stored findings) -> if
  PROMOTE: keyless-sign + SBOM-attest (Sigstore, via GitHub Actions'
  own OIDC token — no signing key stored anywhere) -> push to GHCR -> a
  GitHub Release per image recording the decision, a digest-pinned pull
  command, a ready-to-run `cosign verify` command, and a vulnerability
  summary table. REJECT means the image is never pushed anywhere at
  all. Runs entirely on GitHub-hosted runners (no LAN dependency) except
  for one best-effort, non-blocking step that posts scan results to
  DefectDojo afterward for dashboard/history — see "Note on cryptographic
  image attestation" and "Note on the quarantine->trusted promotion
  pipeline" below, both since updated to describe this design; the
  original Harbor-specific content in those sections is retained,
  clearly marked, as the legacy design being replaced.
- **Legacy: a single Harbor registry** (`registry`, with Trivy scanning)
  in `cicd-trusted` — the self-hosted quarantine/promotion pipeline this
  repo used before the GHCR pipeline above. Being decommissioned after a
  burn-in period (left running, untouched, as a rollback path while the
  GHCR cutover is verified stable) — not a second active image pipeline
  running alongside the new one. Split into two projects: `quarantine`
  (mutable) and `trusted` (immutable-tag rule), with three scoped robot
  accounts (push-quarantine, promote, pull-trusted). The `cicd-quarantine`
  *network zone* is a separate, still-unused reservation for a future
  external-vendor ingestion runner — unrelated to the `quarantine` Harbor
  *project* name.
- **Authentik** (`idp`) in `mgmt`: the SSO identity provider for this
  stack. Deployed via docker-compose, OIDC applications provisioned via
  its own REST API (`idp/20-provision-oidc.sh`) for DefectDojo and Vault
  (and, while Harbor still runs, Harbor itself) — see "Note on Authentik
  (IdP) and SSO" below for the full design, including two real bugs found
  and fixed while wiring it up.
- An `ingress` container: the only thing in this architecture with a foot on
  the physical LAN, running two small single-purpose services. nginx does
  plain TCP passthrough on a single port 443 (no TLS termination — clients
  see each backend's real cert unchanged), routing to one of several
  backends by SNI hostname (`ssl_preread`, which inspects the TLS
  ClientHello without terminating the handshake) — `registry.<domain>` and
  `defectdojo.<domain>` today, each its own `upstream {}` block, one shared
  host port instead of one port per exposed service. Reaching `registry`
  needs one narrow, explicit ACL exception on `cicd-trusted-acl` (ingress
  zone → port 443 only); reaching `defectdojo` needs no new exception at
  all, since `mgmt-acl` already allows every zone — including ingress — to
  reach port 8443. A local `dnsmasq` answers DNS for the LAN: hosts listed
  in `config/dns/lan-exposed.env` (`registry`, `defectdojo`) resolve to the
  host's own LAN address instead of their true internal IP, since that's
  the only address a LAN client can actually reach; everything else
  forwards through to `dns01` and gets the real answer. Both services reach
  the LAN via Incus proxy devices that make the host's physical interface
  forward ports 443 and 53 into this one container.
- A CI runner (`runner`) in `cicd-trusted`: an ephemeral GitHub Actions
  self-hosted runner — registers, runs exactly one job, deregisters, and a
  systemd unit immediately repeats the cycle for a fresh runner. No static
  registration token or PAT is stored anywhere: `runner-cycle.sh` mints a
  short-lived registration token on demand by authenticating as a GitHub
  App (signs its own JWT with `openssl`, exchanges it for an installation
  token, then for the registration token). The App's private key lives
  only on the runner container (`/home/gha/app-private-key.pem`, 600, owned
  by the dedicated `gha` user — never root, never git). Runs Docker for job
  workloads, trusting the registry's cert the same way the registry
  container trusts its own.
- DefectDojo (`defectdojo`) in `mgmt`: the vulnerability/inventory oversight
  SSOT every scan in this repo reports into. It's a governance/oversight
  tool, not a deployed application, so it sits alongside `dns01` in `mgmt`
  rather than in `app-internal` (which is reserved for actual application
  workloads). Deployed via DefectDojo's own documented docker-compose
  method, pinned to a specific git tag *and* verified against the exact
  commit it resolves to, built on its Alpine variant
  (`DEFECTDOJO_OS=alpine` in `config/defectdojo.env`) rather than the
  Debian default — see "Note on reducing the actual OS vulnerability
  surface" below for why, and the real reduction it measured (42% fewer
  active findings). All secrets (Django secret key, credential
  encryption key, DB password, admin password) are freshly generated on
  install, never the weak defaults shipped in DefectDojo's own compose
  file — see "Note on DefectDojo's docker-compose.yml gaps" below for two
  real gaps this surfaced and how they're patched around.
- HashiCorp Vault (`vault`) in `mgmt`: the secrets store services fetch TLS
  private keys and other long-lived credentials from at runtime, instead of
  those keys sitting as permanent plaintext files on each container's own
  disk. Pinned release, single-node deployment with integrated Raft
  storage (no separate Consul cluster), a self-signed TLS listener, KV v2
  secrets engine, and AppRole auth for machine-to-machine access. Exposed
  through `ingress` (`https://vault.<domain>`, routed by SNI like every
  other exposed service) as well as reachable internally on `mgmt:8200`
  from every zone. See "Note on Vault" below for the honest tradeoffs —
  what this actually buys you versus what it doesn't — and a real seal-
  detection bug found and fixed while building it.
- A local LLM (`llm`, Ollama) in `mgmt`: CPU-only inference backing the
  vulnerability-triage pipeline's AI review step, no external API calls or
  per-token cost. Reachable internally on `mgmt:11434` from every zone and
  exposed through `ingress` like every other service. See "Note on the
  local LLM" below for real measured throughput on this hardware and why
  the model ended up smaller than first planned.
- n8n (`n8n`) in `mgmt`: orchestrates the scan pipeline on a schedule and
  the quarantine->trusted image promotion pipeline on a webhook, chosen
  over a bare systemd timer for its execution audit trail and GUI to
  extend later. Installed natively via npm (no Docker needed for a pure
  Node.js app), reachable internally on `mgmt:5678` and exposed through
  `ingress`. Reaches this NUC host over SSH using a key whose
  `authorized_keys` entry is a forced command — it can run *only*
  `scripts/services/registry/n8n-dispatch.sh`, which itself allow-lists a
  small fixed grammar of pipeline actions, nothing else. See "Note on n8n"
  below for the full design and a real TLS/SNI-routing gap caught before
  it became a deployed bug.
- Trivy filesystem scanning (`scripts/services/scanning/`) across every
  container this repo deploys (`dns01`, `registry`, `ingress`, `runner`,
  `defectdojo` itself). Trivy is installed inside each target container
  (pinned release + published checksum) and run as a self-contained
  `trivy fs /` scan; the JSON report is pulled back to the host and
  imported into DefectDojo via its `import-scan` API, one product per
  container, re-imported into the same engagement on every run so
  DefectDojo tracks new/resolved findings over time instead of piling up
  duplicate engagements. Runs from the NUC host itself — see "Note on the
  scanning pipeline's mgmt ACL exception" below for why that needed a new
  ACL rule, not just existing reachability.
- Docker image scanning (`scripts/services/scanning/25-scan-images.sh`)
  for every actual Docker image running inside `registry` (Harbor's own
  stack) and `defectdojo` (its own docker-compose stack) — `trivy image`
  against each image directly, not the filesystem-scan model above, since
  these are immutable image-based artifacts, not long-lived VM-like
  systems. See "Note on scanning Docker-hosted workloads by image, not by
  filesystem" below for why the two need genuinely different treatment.
- Residual-risk enrichment (`scripts/services/scanning/30-enrich-findings.sh`,
  run after `20-scan-and-import.sh`): raw CVE severity alone doesn't say
  what's actually worth acting on first, so every finding gets three more
  independently-verified signals layered in — EPSS score/percentile
  (FIRST.org's probability of real-world exploitation in the next 30 days),
  CISA KEV status and known-ransomware use (from CISA's own authoritative
  catalog), and a best-effort reachability tag (is the vulnerable package
  actually loaded by a running process right now, not just sitting
  installed on disk). Each scanned asset (DefectDojo Product) also gets a
  business criticality rating and role/zone tags/metadata from
  `config/scanning.env`'s `ASSET_METADATA`, so a finding can be judged in
  the context of what the component actually is. See "Note on residual-risk
  enrichment" below for exactly how each signal is sourced and its real
  limits — reachability in particular is a coarse proxy, not true
  code-level reachability.

## Prerequisites on the target host

- Ubuntu 26.04 LTS, internet egress, SSH access.
- A regular sudo-capable user account (don't run everything as root).
- If `ufw` is enabled, either disable it for now or be aware Incus manages
  its own nftables rules for the zone bridges — don't let the two fight over
  the same chains.

## Steps

```bash
git clone <this-repo-url> secure-infra
cd secure-infra/scripts/services

sudo ./incus/10-install.sh
# Log out and back in (or `newgrp incus-admin`) so your user picks up
# incus-admin group membership before continuing.

./incus/20-create-networks.sh
./dns/10-install.sh
./vault/10-install.sh    # save the root token + unseal key(s) it prints — see "Note on Vault"
./registry/10-install.sh # must run after vault/10-install.sh: pushes robot secrets into Vault
./defectdojo/10-install.sh

# Runner: create the GitHub App first (see "Setting up the CI runner's
# GitHub App" below), then copy its private key onto this host before
# running the script — vault/10-install.sh must have already run, since
# the key goes into Vault, not onto the runner's own disk:
#   scp ~/Downloads/<app-name>.*.private-key.pem <this-host>:secure-infra-runner-key.pem
./runner/10-install.sh

./llm/10-install.sh       # pulls a multi-GB model on first run — takes a while
./n8n/10-install.sh       # orchestrates the scan pipeline + image promotion — see "Note on n8n"
./ingress/10-install.sh   # only if you want registry/defectdojo/vault/llm/n8n reachable from the LAN
./scanning/10-install-trivy.sh
./scanning/20-scan-and-import.sh
./scanning/25-scan-images.sh   # scans registry/defectdojo's actual Docker images directly
./scanning/30-enrich-findings.sh
./scanning/40-ai-review.sh   # optional — reviews Critical/High findings with the local LLM
# or run all four scan steps in order: ./scanning/run-all.sh (what n8n's scheduled workflow calls)

# Quarantine->trusted image promotion (see "Note on the quarantine->trusted
# promotion pipeline"): normally driven by n8n via a webhook, but each
# stage can be run by hand too, e.g. after a manual test push:
#   docker push <robot-push-quarantine-creds>@registry.<domain>/quarantine/<app>:<tag>
./registry/26-scan-quarantine-image.sh <app>:<tag>
./registry/30-evaluate-promotion.sh <app>:<tag>   # prints PROMOTE or REJECT
./registry/promote-image.sh <app>:<tag>           # or ./registry/reject-image.sh <app>:<tag>
```

All of these are idempotent — re-running them after editing `config/` picks
up the change (new zone, new host, different domain) without erroring on
things that already exist.

## Verification

```bash
# Zones + ACLs
incus network list
incus network acl show mgmt-acl
incus network get app-internal security.acls.default.ingress.action   # expect: drop

# DNS container
incus list                       # dns01 should be RUNNING
incus exec dns01 -- systemctl is-active bind9

# Resolution from inside a different zone (proves the cross-zone ACL
# allow-rule for port 53 actually works, not just loopback)
incus launch images:ubuntu/26.04 test-client --network app-internal
sleep 10
incus exec test-client -- bash -c 'apt-get update -qq && apt-get install -y -qq dnsutils'
incus exec test-client -- dig @<dns01-address> ca.<domain> +short
incus exec test-client -- dig @<dns01-address> www.ubuntu.com +short  # external forwarding
incus delete test-client --force

# Registry
incus list                       # registry should be RUNNING
incus exec registry -- docker ps --format 'table {{.Names}}\t{{.Status}}'  # all 10 containers healthy
PW=$(incus exec registry -- cat /root/harbor-admin-password)
incus exec registry -- curl -sk -u "admin:$PW" https://registry.<domain>/api/v2.0/systeminfo

# From another zone: DNS should resolve registry.<domain> (port 53 is
# explicitly allowed), but the actual HTTPS connection must fail — proves
# the default-deny ACL is still blocking everything except the one rule
# that exists on purpose.
incus launch images:ubuntu/26.04 iso-test --network app-internal
sleep 12
incus exec iso-test -- getent hosts registry.<domain>              # resolves
incus exec iso-test -- curl -sk -m 5 -o /dev/null -w '%{http_code}\n' https://registry.<domain>/api/v2.0/systeminfo  # expect: 000 (blocked)
incus delete iso-test --force

# Ingress — from a machine on the LAN (not the NUC itself):
curl -sk --resolve registry.<domain>:443:<nuc-lan-ip> https://registry.<domain>/api/v2.0/systeminfo    # expect: 200, Harbor
curl -sk --resolve aspm.<domain>:443:<nuc-lan-ip> https://aspm.<domain>/login | grep -o DefectDojo  # expect: 200, DefectDojo (browser-facing name is "aspm", not the product name — see "Note on the aspm/DefectDojo external hostname")
# both share the same LAN IP and port 443 — nginx's ssl_preread routes by
# SNI hostname, so which backend answers depends on the requested name, not
# a different port per service.
dig @<nuc-lan-ip> registry.<domain> +short         # expect: the NUC's LAN IP, not registry's internal IP
dig @<nuc-lan-ip> aspm.<domain> +short             # expect: the NUC's LAN IP, not defectdojo's internal IP
dig @<nuc-lan-ip> ca.<domain> +short               # expect: ca's real internal IP (not LAN-exposed)
dig @<nuc-lan-ip> www.ubuntu.com +short            # expect: external IPs (forwarding works)
```

To make `<domain>` resolve automatically on a LAN client instead of typing
`dig @<nuc-lan-ip>` every time, point that client's DNS server at the NUC's
LAN IP (in macOS: System Settings → Network → your interface → DNS, add the
NUC's IP) — or set it as a conditional forwarder for just `<domain>` on
your router/local resolver, if it supports that, so unrelated lookups don't
route through the NUC.

**macOS gotcha, confirmed while setting this up:** `dig`/`nslookup` bypass
macOS's own resolver cache (`dscacheutil`/`mDNSResponder`), which is what
Safari, Chrome, and even plain `curl` actually use via `getaddrinfo()`. If
you change a DNS answer (e.g. after first setting this up, or after editing
`lan-exposed.env`), `dig` sees the new answer immediately but the browser
keeps using a stale cached one until you flush it:
```bash
sudo dscacheutil -flushcache
sudo killall -HUP mDNSResponder      # or killall -9 if -HUP doesn't clear it
```

(`<dns01-address>` and `<domain>` come from your `config/` — see
CONFIGURATION.md for how they're derived.)

```bash
# Runner
incus list                       # runner should be RUNNING
incus exec runner -- journalctl -u gha-runner --no-pager -n 30   # look for "Listening for Jobs"
gh api /repos/<owner>/<repo>/actions/runners --jq '.runners[] | {name, status, busy}'  # expect: status "online"

# DefectDojo
incus list                       # defectdojo should be RUNNING
incus exec defectdojo -- bash -c 'cd /opt/defectdojo && docker compose ps'   # all services Up, initializer exited 0
incus exec defectdojo -- docker inspect --format '{{.State.ExitCode}}' defectdojo-initializer-1   # expect: 0
incus exec defectdojo -- curl -sk -o /dev/null -w '%{http_code}\n' https://localhost:8443/login   # expect: 200

# Scanning: run the pipeline, then confirm real findings landed (never
# trust "script exited 0" alone — this caught two real bugs during setup,
# see the notes below)
./scanning/10-install-trivy.sh
./scanning/20-scan-and-import.sh
# each line should read "'<container>' imported OK (N findings)" with N > 0

PW=$(incus exec defectdojo -- cat /root/defectdojo-admin-password)
TOKEN=$(curl -sk -X POST https://<defectdojo-address>:8443/api/v2/api-token-auth/ \
    -H 'Content-Type: application/json' -d "{\"username\":\"admin\",\"password\":\"$PW\"}" \
    | grep -oP '"token":"\K[^"]*')
curl -sk https://<defectdojo-address>:8443/api/v2/findings/?product_name=defectdojo\&limit=5 \
    -H "Authorization: Token $TOKEN"   # expect real CVE titles, not an empty result set

# Vault
incus list                       # vault should be RUNNING
incus exec vault -- env VAULT_ADDR=https://127.0.0.1:8200 VAULT_SKIP_VERIFY=true vault status
    # expect: Initialized true, Sealed false, HA Mode active
curl -sk https://<vault-address>:8200/v1/sys/health -o /dev/null -w '%{http_code}\n'   # expect: 200
# from the LAN, once ingress/10-install.sh has run:
curl -sk https://vault.<domain>/v1/sys/health --resolve vault.<domain>:443:<nuc-lan-ip> -o /dev/null -w '%{http_code}\n'

# Residual-risk enrichment: run it, then confirm the native fields it
# populates actually changed from their post-import defaults (null/false)
./scanning/30-enrich-findings.sh
curl -sk "https://<defectdojo-address>:8443/api/v2/findings/1/" -H "Authorization: Token $TOKEN" \
    | python3 -c "import json,sys; f=json.load(sys.stdin); print({k:f[k] for k in ('epss_score','epss_percentile','known_exploited','ransomware_used','tags')})"
    # expect epss_score/epss_percentile no longer null, tags including "reachable" or "not-reachable"
curl -sk "https://<defectdojo-address>:8443/api/v2/products/?limit=100" -H "Authorization: Token $TOKEN" \
    | python3 -c "import json,sys; [print(p['name'], p['business_criticality'], p['tags']) for p in json.load(sys.stdin)['results']]"
    # expect a criticality + role/zone tags on every product, not null/empty
```

## Setting up the CI runner's GitHub App

`runner/10-install.sh` needs a GitHub App to mint its own registration
tokens — there's no static PAT anywhere. The App itself has to be created
once, by hand, through GitHub's UI (private key generation isn't scriptable):

1. https://github.com/settings/apps/new — name it anything unique, set
   **Homepage URL** to the repo, uncheck **Webhook → Active** (not used).
2. **Repository permissions** — exactly these three, nothing else:
   - **Administration:** Read and write *(mints runner registration tokens)*
   - **Actions:** Read and write *(workflow runs/status)*
   - **Contents:** Read-only *(checkout)*
3. **Where can this be installed:** "Only on this account".
4. Create the App, then **Generate a private key** (downloads a `.pem` —
   keep it out of git, always).
5. **Install App** → "Only select repositories" → pick *only* the repo this
   runner serves. Note the **App ID** (on the App's settings page) and the
   **Installation ID** (the number in the URL once installed, e.g.
   `github.com/settings/installations/<id>`).
6. Put `GITHUB_APP_ID` and `GITHUB_APP_INSTALLATION_ID` in
   `config/runner.env`, copy the private key onto the target host as
   `secure-infra-runner-key.pem` in the deploying user's home directory,
   then run `runner/10-install.sh` (requires `vault/10-install.sh` to have
   already run) — it writes the key into Vault, not onto the runner
   container's own disk, deletes the host-side copy once it's confirmed
   stored, and the runner authenticates via a narrowly-scoped Vault AppRole
   to fetch it fresh into tmpfs for each registration cycle. See "Note on
   Vault" for the full design and a real bug (a stale running process not
   picking up the migration) found while building this.

**Personal-account limitation, worth knowing before scaling this up:**
self-hosted runners on a personal GitHub account (not an organization) are
registered per-repository — there's no shared runner-group concept the way
organizations have. This runner only serves the one repo it's installed
against. If reusable workflows here need to run from *other* repos you own,
each would need its own runner registration (or the account would need to
become an organization to share one runner pool via runner groups).

## Note on the AppArmor default-profile setting

`incus/10-install.sh` sets `raw.lxc: lxc.apparmor.profile=unconfined` on the
`default` Incus profile, so every container inherits it. This works around
an AppArmor signal-mediation bug in Ubuntu 26.04's LXC/AppArmor combination
that denies signal delivery between a confined container's systemd and its
own children (systemd-udevd, systemd-networkd, ...), hanging boot
indefinitely. **This was confirmed on both a nested test VM and bare-metal
hardware** — it isn't a nesting artifact, it affects any container on this
distro/kernel combination. Without it, containers either hang on
create/start or come up with no network at all (systemd-networkd stuck in
`activating`).

It's applied at the profile level (not host-wide AppArmor disablement) —
containers are unconfined from AppArmor specifically, other host AppArmor
policy is untouched. If you want to test whether a future Ubuntu point
release has fixed the underlying bug, `incus profile unset default raw.lxc`
and confirm a fresh container reaches `systemctl is-system-running` ==
`running` before relying on it in production.

If any container still hangs on create/start: `sudo dmesg | grep -i
apparmor | grep DENIED` confirms the symptom, and `sudo systemctl restart
incus` followed by a retry is the first thing to try.

## Note on the registry's container settings

`registry/10-install.sh` sets `security.nesting=true` **and**
`security.privileged=true` on the `registry` container, because it runs
Docker (Harbor ships as a Docker Compose stack). Confirmed on this NUC that
`security.nesting` alone isn't sufficient: Docker's own AppArmor check reads
`/sys/kernel/security/apparmor/profiles`, and those entries are owned by
real host root — an unprivileged (UID-mapped) container's root can never
satisfy that check no matter what nesting/profile settings are applied.
`security.privileged` removes the UID mapping, which is the accepted
tradeoff for running Docker inside an Incus/LXC container. Only containers
that run Docker themselves need this (`registry`, later the CI `runner`) —
not every container in this repo.

Also confirmed: Docker's containerd-snapshotter image store does not
reliably honor `/etc/docker/certs.d/<host>/ca.crt` for the push token
exchange, even though `docker login` succeeds via that path. What actually
works is installing the cert into the container's system-wide trust store
(`/usr/local/share/ca-certificates/`, then `update-ca-certificates`,
then restart docker) — `registry/10-install.sh` does this for the registry
container itself. **Any other container that needs to push/pull over TLS
(the future CI runner) needs the same treatment** — copy
`/etc/harbor/ssl/registry.<domain>.crt` from the `registry` container
(`incus file pull registry/etc/harbor/ssl/registry.<domain>.crt .`) and
trust it the same way on the pushing container.

## Note on why DNS needed a local override, not just a proxy to dns01

The first approach was simpler: nginx TCP/UDP-passthrough port 53 straight
to `dns01`, same as the 443 registry passthrough. That's wrong for any host
listed in `lan-exposed.env`, because `dns01` always answers with a host's
*true internal IP* — correct for containers inside the zones, but
unreachable from the LAN. A LAN client resolving `registry.<domain>` needs
a *different* answer (the NUC's own LAN address) than a container in
`app-internal` resolving the same name.

The obvious fix — BIND views, split by client source address — was tried
and confirmed **not to work**: `tcpdump` on the `mgmt` bridge showed queries
relayed from `ingress` arriving at `dns01` with source `10.0.0.1` (the
`mgmt` bridge's own gateway address), not `10.5.0.10` (the real `ingress`
container). Incus's inter-zone NAT rewrites the source to the *destination*
zone's own gateway IP when routing between bridges, and that rewrite
happens before the packet reaches `named` — so BIND's view-matching can
never see the real origin, and `match-clients` can't distinguish "a LAN
client relayed through ingress" from anything else.

The fix that actually works: override by query *name*, one hop earlier, in
`ingress`'s own local `dnsmasq` — `address=/registry.<domain>/<lan-ip>` for
each entry in `lan-exposed.env`, `server=/<domain>/<dns01-ip>` forwarding
everything else in-domain to the real server, and `dns01` itself went back
to a single flat zone (no views) since it no longer needs to know about
"external" clients at all.

One more consequence of this: `ingress`'s own nginx config uses `dns01` and
`registry`'s *raw internal IPs*, computed from config at script run time —
never a hostname lookup. If nginx resolved `registry.<domain>` itself, it
would get the *override* answer (this same host's LAN IP, since nginx runs
inside the `ingress` zone) and proxy to itself in a loop instead of the
real backend.

## Note on the ingress container's port-53 binding

Two binding gotchas found and fixed, both confirmed on this NUC:

- **Inside the container:** `systemd-resolved`'s stub listener occupies
  `127.0.0.53:53`/`127.0.0.54:53` by default, which conflicts with
  `dnsmasq` binding port 53 — a wildcard bind conflicts with *any* existing
  specific-address bind on the same port, and even a specific `127.0.0.1`
  bind can collide with the stub's own loopback addresses. Fixed by
  stopping and disabling `systemd-resolved` entirely (`DNSStubListener=no`
  wasn't sufficient on its own here) and replacing `/etc/resolv.conf` with
  a plain static file pointing at `dns01` directly.
- **On the host:** every Incus zone's own dnsmasq already listens on port
  53 on its own bridge IP (`10.0.0.1:53`, `10.1.0.1:53`, ...). The Incus
  proxy devices that expose `ingress` to the LAN therefore can't bind
  `0.0.0.0` either — they bind the host's actual LAN IP specifically
  (`host_lan_ip()` in `lib.sh`, via `ip route get 1.1.1.1`), which doesn't
  overlap with any of the bridge-specific binds. Same reasoning for the 443
  proxy device, even though nothing else currently conflicts on that port.

## Note on why there's a dedicated ingress zone

The first approach tried was simpler: put an Incus proxy device directly on
the `registry` container (host 443 → registry's 443). It worked, but it
means the registry container itself carries a host-exposed port — no
chokepoint if a second service ever needs LAN exposure, and the
highest-value target in `cicd-trusted` is also the one thing reachable from
outside. Moving the proxy device to a separate, minimal `ingress` container
and adding one explicit ACL rule for it to reach the registry keeps that
exposure on a small, single-purpose component instead: if `ingress` is ever
compromised, it's a plain nginx TCP proxy holding no credentials and no
data, not the registry itself. Exposing a second service (DefectDojo)
later confirmed the design holds up: it needed one more `map` entry + one
more `upstream {}` block in `ingress`'s nginx config (routing by SNI
hostname on the same shared port 443, via `ssl_preread` — see the
`ingress` bullet in "What gets deployed" above) and, in this case, not even
a new ACL rule, since `mgmt-acl` already allowed every zone to reach
DefectDojo's port. Never a change to how `ingress` itself is reached from
the LAN.

## Note on the aspm/DefectDojo external hostname

DefectDojo is browsed at `https://aspm.${DOMAIN}`, not
`https://defectdojo.${DOMAIN}` — the externally-facing name is chosen for
function ("aspm", roughly matching the category of what it does here:
aggregating scan findings, tracking risk/promotion decisions across the
fleet), not the vendor/product name, the same reasoning that already made
"registry" the LAN-facing name for Harbor and "idp" the name for
Authentik rather than "harbor"/"authentik". This is a DNS alias, not a
container rename: `config/dns/hosts.env` has a second `aspm:mgmt:20` entry
sharing the exact same octet (so the exact same IP) as the existing
`defectdojo:mgmt:20` entry — the Incus container itself, every script's
own `DEFECTDOJO_CONTAINER` variable, `config/scanning.env`'s
`SCAN_TARGETS`, and everything else that refers to it internally all stay
"defectdojo" unchanged. Renaming the actual running container would have
meant stopping it and touching a much wider set of files for something
that was really just about the URL a browser sees.

Two things had to change together for this to actually work, not just the
DNS alias alone:

- `config/dns/lan-exposed.env`: `aspm` replaces `defectdojo` in
  `LAN_EXPOSED` — a LAN client resolving `defectdojo.${DOMAIN}` now gets
  the container's true (LAN-unreachable) internal IP instead of ingress's
  address, same as any other hostname not in that list. The old name is
  deliberately retired from browser use, not kept as a working alias
  alongside the new one.
- **Django's `ALLOWED_HOSTS` check would otherwise 400 the new hostname
  outright**, independent of whether DNS or ingress routing is correct —
  confirmed this is a real, separate failure mode by testing directly
  against the container with a Host header ALLOWED_HOSTS didn't
  recognize and getting exactly the same `400` a browser would see.
  `defectdojo/10-install.sh`'s `DD_ALLOWED_HOSTS` now lists both
  `DEFECTDOJO_FQDN` (`defectdojo.${DOMAIN}`, kept for this script's own
  internal self-check calls) and the new `DEFECTDOJO_EXTERNAL_FQDN`
  (`aspm.${DOMAIN}`).

Also fixed in the same pass, unrelated to the rename but found while
touching this area: `defectdojo/10-install.sh`'s own "done" log line
advertised the UI at `:8443` — DefectDojo's internal container listen
port, never actually reachable from the LAN once SNI-passthrough ingress
consolidated every exposed service onto a single port 443 (confirmed:
only `ingress`'s own port 443 has ever been LAN-reachable; `lan-defectdojo`,
the old per-service host-port proxy device, was removed when that
consolidation happened). A LAN browser was never supposed to type that
port at all — the log line just never got updated to say so.

**Three more real bugs surfaced actually deploying this, in sequence —
each looked fixed after the previous script run reported success, and
each turned out not to be:**

1. **`DD_ALLOWED_HOSTS` never actually updates on an already-installed
   instance.** The whole `.env`-writing block only runs inside the
   fresh-install branch (`defectdojo_already_installed = false`) — since
   DefectDojo was already deployed from earlier in this project, adding
   `DEFECTDOJO_EXTERNAL_FQDN` to that block did nothing on a re-run.
   `aspm.${DOMAIN}` 400'd with Django's own `ALLOWED_HOSTS` rejection even
   after DNS and ingress were both confirmed correct. Fixed with a
   separate check that runs regardless of install state, touching only
   that one `.env` line (never the secrets alongside it, which must not
   rotate on a re-run).
2. **`docker compose restart` doesn't re-read `.env` at all.** The first
   fix for (1) used `restart` to apply the new value — confirmed live via
   `docker exec ... env` that the running container kept the *old*
   `DD_ALLOWED_HOSTS` regardless, since `restart` just restarts the
   existing process with whatever environment it was originally created
   with. Only `docker compose up -d` (recreating the container) actually
   re-reads `.env` — fixed by switching to that, using the same
   `-f docker-compose.yml -f docker-compose.override.https.yml`
   combination the stack is normally started with.
3. **Docker's own registry-TLS trust is entirely separate from the OS
   trust store**, discovered while testing DefectDojo's "pull from
   trusted" path (`export-trusted-image.sh`) for the first time end to
   end — this exact code path (a `docker pull` *from* `registry.${DOMAIN}`
   on the `registry` container itself) had never actually been exercised
   before; every other script only ever `docker push`es there, or pulls
   from an unrelated upstream. Plain `curl` against the registry from
   that same container already succeeded (its system trust store was
   already fine), but `docker pull` failed with `x509: certificate signed
   by unknown authority` regardless, since Docker only ever consults
   `/etc/docker/certs.d/<host>/ca.crt`, never the OS bundle. Writing that
   file alone wasn't enough either — confirmed live that dockerd doesn't
   pick up a certs.d file added while already running, and only a full
   `systemctl restart docker` did. That restart also stops Harbor's own
   compose stack (which runs as docker containers on this same
   `registry` LXC container) — `export-trusted-image.sh` now brings that
   back up and waits for it to report healthy again immediately after,
   and only pays this cost once (inside the same branch that installs
   the cert for the first time), not on every steady-state run.

## Note on DefectDojo's docker-compose.yml gaps

Two real gaps in DefectDojo 3.1.305's own `docker-compose.yml`/entrypoint
code were found and worked around, both the hard way — confirming a script
exited 0 was not enough to trust either result; each required tracing the
actual runtime behavior before believing the deployment worked.

**`DD_DATABASE_URL` doesn't interpolate `DD_DATABASE_PASSWORD`.** The
compose file's default for `DD_DATABASE_URL` is the literal hardcoded
string `postgresql://defectdojo:defectdojo@postgres:5432/defectdojo` — it
does not substitute `DD_DATABASE_PASSWORD` into it, because Docker Compose
doesn't do nested variable interpolation inside a default value. Setting
`DD_DATABASE_PASSWORD` alone only reaches the `postgres` service itself
(which references it directly); every other service (`uwsgi`, `celery*`,
`initializer`) connects via `DD_DATABASE_URL`, so those kept falling back to
the literal default credentials and every DB connection from them failed
with `password authentication failed for user "defectdojo"` — confirmed via
`docker inspect <container> --format '{{range .Config.Env}}{{println .}}{{end}}'`
showing the un-substituted literal string in effect. Fixed by setting
`DD_DATABASE_URL` explicitly in the generated `.env` with the real password
embedded (`defectdojo/10-install.sh` does this).

**`DD_ADMIN_PASSWORD` isn't wired into the initializer's environment at
all.** Unlike `DD_DATABASE_URL`/`DD_SECRET_KEY`/etc., this version's compose
file never lists `DD_ADMIN_PASSWORD` under the `initializer` service's
`environment:` block — so no matter what's in `.env`, the value never
reaches the container process. `dojo/management/commands/
complete_initialization.py`'s `ensure_admin_secrets()` silently falls back
to generating its own random 22-character password when the env var is
unset, and only ever surfaces it in the initializer container's transient
stdout log (`docker compose logs initializer`) — never written anywhere
persistent. The admin password `10-install.sh` generated and saved to
`/root/defectdojo-admin-password` was therefore never the one actually in
effect; login with it failed even though the deploy looked clean. Confirmed
by reading `complete_initialization.py` directly rather than guessing, then
fixed by patching the cloned `docker-compose.yml` in place (`sed`, anchored
on the unique `DD_ADMIN_MAIL` line) to add
`DD_ADMIN_PASSWORD: "${DD_ADMIN_PASSWORD}"` to the initializer's environment
before building — verified by confirming the initializer's log no longer
contains a generated "Admin password:" line, and that the password file's
contents actually authenticate against the running instance.

## Note on the scanning pipeline's mgmt ACL exception

The scanning scripts (`scripts/services/scanning/`) run from the NUC host
itself, not from inside any container, on the assumption that the host
already reaches every zone — the same way `host -> dns01:53` has worked
since the network was created. That assumption turned out to be only
half true: it holds for DNS because `mgmt-acl` has an explicit allow rule
for port 53 sourced from every zone's CIDR, but nothing had ever opened a
path to DefectDojo's port 8443. The first end-to-end scan run hung
indefinitely on the very first `import-scan` API call; `curl -v` in
isolation showed the real symptom — `Connection timed out` reaching
`<defectdojo-address>:8443` from the host, a network-layer default-deny
drop, not an application error.

Fixed the same way DNS was opened up, not as a one-off host exception:
`incus/20-create-networks.sh` now adds a second explicit `mgmt-acl` rule,
`tcp/8443` allowed from every zone's CIDR (`all_zone_cidrs`), following the
identical remove-then-add idempotent pattern already used for port 53. This
treats DefectDojo as a shared core service every zone can reach, the same
category as DNS, rather than special-casing "the host" — which isn't a
distinct concept in Incus's ACL model anyway (host-originated traffic into
a zone bridge is filtered identically to any other zone-originated
traffic). Anything else that needs to report scan results into DefectDojo
later (a future CI job, an ingestion runner) gets this reachability for
free.

A second, smaller bug surfaced once connectivity was fixed: DefectDojo's
`import-scan` endpoint validates the upload by **filename extension**, not
content-type. The scan report is pulled from each container via
`incus file pull` into a `mktemp`-generated path with no suffix, and the
first real import attempt failed with `File extension "..." is not
allowed`. Fixed by generating the local temp file with `mktemp --suffix=.json`.

## Note on residual-risk enrichment

Raw CVE severity from Trivy alone is a poor prioritization signal on its
own — plenty of "Critical" CVEs are never exploited in practice, and
plenty of "Medium" ones are under active mass exploitation.
`30-enrich-findings.sh` layers in the actual industry-standard signals for
judging which findings matter *right now*, all sourced from authoritative
feeds, not invented locally:

- **EPSS score + percentile** (FIRST.org's Exploit Prediction Scoring
  System) — the modeled probability a CVE will be exploited in the next 30
  days, refreshed daily. Pulled from FIRST.org's bulk CSV
  (`epss.cyentia.com/epss_scores-current.csv.gz`), matched by CVE ID.
  DefectDojo's Finding model already has native `epss_score`/
  `epss_percentile` fields (confirmed by reading the live instance's API
  response for a finding before writing any code — they existed, just
  unpopulated, since nothing had ever set them) — no schema change needed,
  just filling in fields that were already there.
- **CISA KEV status + known ransomware use** — CISA's Known Exploited
  Vulnerabilities catalog is the authoritative "this is being actively
  exploited in the wild, right now" list, and as of this catalog it also
  flags which entries have documented ransomware campaign use
  (`knownRansomwareCampaignUse`). Matched the same way, populating
  DefectDojo's existing (also previously-unpopulated) `known_exploited`,
  `kev_date`, and `ransomware_used` fields. Verified this isn't silently
  broken by cross-checking directly: of the ~100 distinct CVEs across
  every scanned component at the time this was built, **zero** overlap
  with the ~1,656-entry KEV catalog — a real, confirmed result (KEV skews
  toward actively-targeted network/VPN/enterprise software, not generic
  base-OS packages on a freshly-provisioned container), not a matching
  bug silently reporting nothing.
- **Reachability (best-effort, real limits)** — Trivy's filesystem scan
  can't tell you whether a vulnerable package's code is ever actually
  invoked; that needs source-level call-graph analysis per language and
  doesn't apply at all to an OS-package `trivy fs` scan. What's actually
  implemented is a narrower, honest proxy:
  `detect-reachable-packages.sh` walks every running process's `/proc/*/maps`
  and `exe` symlink inside the container at scan time, resolves each loaded
  file back to the package that owns it (`dpkg -S`), and tags each finding
  `reachable` or `not-reachable` depending on whether *its* package appears
  in that loaded set. This answers "is this package's code loaded into a
  process running right now" — not "can an attacker reach the vulnerable
  code path," and not even "could this binary be invoked on demand." A
  case found while validating this: `bsdutils`'s `CVE-2026-27456` (a SUID
  `mount` TOCTOU bug) is tagged `not-reachable` on `dns01`, because
  `bsdutils` and `util-linux` are separate Debian binary packages built
  from the same source, and only `util-linux`'s binaries happened to be
  loaded at scan time — the `mount` SUID binary itself is real,
  installed, and invokable on demand any time, it's just not a
  *continuously running* process to be caught by this check. **Treat
  `not-reachable` as "not observed running," never as "safe to ignore"**
  — it's one weak signal among several, not a verdict.
- **Asset criticality + role/zone metadata** — each scanned component
  (DefectDojo Product) gets a `business_criticality` rating (DefectDojo's
  own native field/choices: very high, high, medium, low, very low, none)
  plus `role` and `zone` as both a tag and structured `DojoMeta` key/value
  metadata, sourced from `config/scanning.env`'s `ASSET_METADATA`. This is
  what lets the same CVE be judged differently depending on what actually
  has it — e.g. a Critical finding on `registry` (the CI/CD supply-chain
  gate, rated `high`) is a different story than the identical finding on
  `ingress` (rated `medium` — a credential-less TCP proxy by design, see
  "Note on why there's a dedicated ingress zone" above).

None of this needed a DefectDojo schema change or plugin — every field
used (`epss_score`, `epss_percentile`, `known_exploited`, `ransomware_used`,
`kev_date`, `business_criticality`, `tags`, `DojoMeta`) already existed in
this pinned version, confirmed by reading a real finding/product's full API
response before writing any enrichment code, not assumed from documentation
or an older version's behavior.

One real bug hit while building this: DojoMeta's validation
(`clean()`, "Metadata entries need either a product, endpoint, location or
a finding") is checked against the *submitted* PATCH fields, not the
existing instance merged with the patch — so updating an existing metadata
entry's `value` alone (without resending its `product` FK) failed with a
400, even though the entry unambiguously already belonged to a product.
Fixed by always resending the FK alongside `value` on updates.

Re-run `scanning/30-enrich-findings.sh` any time after
`20-scan-and-import.sh` — EPSS and KEV data change daily, so this isn't a
one-time step, and it's fully idempotent (re-fetches live threat-intel data
and overwrites the previous enrichment, doesn't duplicate tags or metadata
entries).

## Note on false-positive/risk-acceptance persistence and scan-noise sources

Reviewing DefectDojo's open findings surfaced two distinct problems, fixed
differently:

**Some "secret" findings were pure noise, not real secrets.** Of 64 total
secret findings at the time this was investigated, only 8 were real. The
rest split into two root causes:

- **24 findings** were inside `opt/defectdojo/unittests/scans/...` —
  DefectDojo's own test fixtures, deliberately fake sample credentials
  (AWS keys, GitHub/GitLab/Slack tokens, Stripe keys) used to unit-test its
  own secret-detection parsers. Fixed at the source: `config/scanning.env`'s
  `SCAN_SKIP_DIRS_EXTRA` now excludes this path from the `defectdojo`
  target's Trivy scan via `--skip-dirs`, confirmed by re-running `trivy fs`
  directly and checking the raw JSON contains zero results under that path
  before trusting DefectDojo's side of it.
- **~30+ findings** sit inside `var/lib/containerd/.../snapshots/*` or
  `var/lib/docker/rootfs/overlayfs/*` — Docker's own internal image-layer
  storage on `registry`/`runner`/`defectdojo` (the three containers that run
  Docker themselves). This is every historical build layer ever pulled or
  built, not the running application — investigated and found real
  duplication (e.g. the same `django_slack` "Slack Token" match, almost
  certainly a false positive against a placeholder/example string in that
  library's own source, appearing 3 times across 3 stale layers). **Left
  unresolved on purpose**: excluding these paths entirely would also drop
  the ~7.5% of findings in the same location that are genuine application-
  dependency coverage (Python `site-packages` for the actual Django app),
  since these scans run at the Incus-container OS level rather than
  `trivy image` against the actual running Docker images — there's no other
  vantage point that currently sees those files at all. The correct fix is
  switching `registry`/`runner`/`defectdojo` to `trivy image` scans of their
  actual running images (eliminates the noise and the duplication without
  losing coverage) — noted here as known follow-up work, not silently
  patched over with a blanket exclusion that trades real coverage for quiet
  logs.

**The 8 real secrets are genuine key material, expected by design, not
leaks**: Harbor's own self-signed TLS key and internal core secret, the
GitHub App private key `runner` needs to mint CI registration tokens, and
DefectDojo's own self-signed nginx TLS key. Marked via DefectDojo's Risk
Acceptance workflow (`/api/v2/risk_acceptance/`, not a direct
`false_p`/`risk_accepted` PATCH on the finding — confirmed that path is
rejected outright with `"Simple risk acceptance is disabled for this
product, use the UI to accept this finding"`, since every product here has
`enable_full_risk_acceptance=True`). One risk acceptance per **engagement**,
not one covering everything — `accepted_findings` across multiple
engagements is rejected with `"You are not permitted to add findings from
multiple engagements"`, even though every engagement here happens to share
the name `filesystem-scan`.

**Making "certify as false positive" actually stick required switching from
`import-scan` to `reimport-scan`.** `import-scan` unconditionally calls
`Test.objects.create()` — every run made a brand-new Test, so a finding
marked false positive or risk-accepted on one scan would simply reappear as
a fresh "active" finding next time, since there was no previous Test for
the new one to compare against. `reimport-scan` updates the existing test
(auto-detected as "the latest test inside the engagement" when no
`test_title` is given) and its reimporter explicitly skips reactivating any
finding already marked `false_p`, `risk_accepted`, or `out_of_scope` when
the same finding reappears (matched by Trivy's `hash_code` dedupe) —
confirmed by reading `dojo/importers/default_reimporter.py` directly, then
verified live: risk-accepted a finding, re-ran the scan, confirmed it
stayed `risk_accepted=true, active=false` rather than reactivating.
`20-scan-and-import.sh` now calls `/api/v2/reimport-scan/` on every run,
first run included (its docstring confirms it auto-creates
product/engagement/test on first use the same way import-scan does).

**One real mistake made and fixed while doing this**: every earlier
`import-scan` run (before the switch above) had left behind an orphaned
Test per product from each previous scan — deleting them to clean up
(`DELETE /api/v2/tests/<id>/`) is correct, but Test deletion cascades to
its Findings, which also deleted the risk acceptances built on top of
them. Redid the risk acceptances against the finding IDs that survived in
the current (surviving) test after cleanup. Lesson for next time: clean up
orphaned tests *before* building any risk acceptances or other findings-
level annotations on top of the current data, not after.

## Note on reducing the actual OS vulnerability surface, not just filtering scan noise

Given a choice between suppressing/whitelisting OS-layer findings and
actually having fewer of them, this repo prefers the latter — OS
vulnerabilities are real regardless of how a scan reports them.
DefectDojo's own upstream project ships a ready-made Alpine variant of its
Django/celery services (`Dockerfile.django-alpine`, alongside the
`Dockerfile.django-debian` default) — switched via a single build arg,
`DEFECTDOJO_OS="alpine"` in `config/defectdojo.env`, no fork or custom
Dockerfile needed. Alpine's musl-based, deliberately minimal package set
has a dramatically smaller OS-layer CVE count than Debian by design.

Applying this to an already-running instance is a **build-time** change,
not a data change: rebuilt just the `uwsgi`/`celerybeat`/`celeryworker`/
`initializer` images (`docker compose build`) and recreated those
containers (`docker compose up -d`, no `-v`, no `down` first) — `postgres`
and `valkey` were never touched, so every finding, risk acceptance, and
enrichment survived intact. Confirmed the switch actually took
(`docker exec ... cat /etc/os-release` inside the rebuilt `uwsgi`
container showed Alpine 3.23), and confirmed existing data survived (same
admin password still authenticates).

**A rebuild without cleanup can make Trivy's findings go up, not down** —
hit this directly: right after the alpine switch, `defectdojo`'s scan
initially reported *more* findings than before, not fewer. Docker's
containerd storage keeps a rebuilt image's *previous* layers around as
unreferenced build cache/dangling images until pruned; a `trivy fs` scan at
the Incus-container OS level sees those stale layers sitting on disk the
same as live ones, so the rebuild had briefly *added* a second, stale
`python:3.14-slim-trixie`-based layer set on top of the new Alpine one
instead of replacing it. `docker builder prune -af && docker image prune
-af` reclaimed 5.2GB and dropped `defectdojo`'s active finding count from
267 to 144 — `defectdojo/10-install.sh` now runs both prune commands
immediately after every `docker compose build`, so this doesn't recur on
future rebuilds.

**Net result, verified via real active-finding counts through the API (not
the scan script's own reported total, which turned out to reflect a
cumulative lifetime count across re-imports, not current active count —
worth knowing if you're comparing numbers yourself):** `defectdojo` went
from 250 to 144 active findings, a 42% reduction, from the base-image
switch alone.

**This doesn't generalize to every service in this repo.** Checked before
assuming it would: Harbor's own `docker-compose.yml` (`registry`) already
pins every component to `goharbor/*-photon` images — Photon OS, VMware's
own minimal container-focused distro, already comparable in spirit to
Alpine, and not a flag Harbor exposes for us to swap (would mean forking
Harbor's build from source, a materially bigger maintenance burden than a
one-line config change). The CI runner (`runner`) isn't containerized at
all — `actions/runner` is a native binary running directly on the Incus
container's own Ubuntu OS, not inside Docker, so there's no image base to
switch there either; its own OS-layer surface is the Incus container's
Ubuntu 26.04 itself, the same as `dns01` and `ingress`. Reducing that
surface further would mean switching the underlying Incus base image
repo-wide — a much larger change (every install script assumes
`apt`/Ubuntu) than this one.

## Note on routing multiple services through one port, not one port each

DefectDojo was first exposed on its own host port (`8443`, matching the port
it listens on internally) — the fastest way to get it reachable, but it
meant every future exposed service would claim another port, and a client
had to know which port belongs to which service. Since `ingress` already
exists specifically to be *the* chokepoint for LAN-facing traffic, a second
port per service undermines that: the point of a single ingress point is
one address surface, not a growing list of ports to remember.

Fixed by routing on **SNI** instead: nginx's `ssl_preread` module inspects
the hostname from the TLS ClientHello *before* any decryption or
termination happens, so `stream { map $ssl_preread_server_name $backend
{...} }` can send `registry.<domain>` and `defectdojo.<domain>` to
different `upstream {}` blocks while both still arrive on the same port
443 — clients still see each backend's real certificate unchanged, nothing
is decrypted or re-encrypted by `ingress` itself. The tradeoff: `ingress`
now needs to know each backend's real hostname (previously it never looked
at TLS content at all), and any client without SNI support falls through
to the `default` map entry rather than getting an error — `default` is set
to `registry` here, but pick whichever backend makes sense as the fallback
if adding more entries.

Confirmed this doesn't require any extra package: Ubuntu's
`libnginx-mod-stream` bundles `ssl_preread` support directly (`nginx -V`
shows `--with-stream_ssl_preread_module` compiled into the same dynamic
module as base `stream`) — there's no separate
`libnginx-mod-stream-ssl-preread` package to install.

## Note on AI-assisted finding triage

`scripts/services/scanning/40-ai-review.sh` (+ `40-ai-review.py` +
`ai_review_provider.py`) reviews active findings with an LLM, using all
the context already built up: CVE description, EPSS/KEV/ransomware
status, the reachability tag, and the asset's criticality/role/zone. Run
after `30-enrich-findings.sh`, since the review is only as good as that
context.

**Autonomy is deliberately narrow, and was a specific decision, not a
default** — confirmed before building this: an LLM incorrectly dismissing
a real vulnerability in a security tool is a worse failure mode than an
LLM being merely slow or occasionally wrong when only *suggesting*. So:

- **Every** reviewed finding gets a written review — a DefectDojo Note
  with the LLM's rationale, and a tag `ai-review:<disposition>:<confidence>`
  (`confirmed_risk` / `likely_false_positive` / `needs_more_info` /
  `likely_duplicate_noise`, each `high`/`medium`/`low` confidence). This
  always happens; nothing is silently skipped.
- The finding's actual status changes automatically **only** when *all*
  hold: disposition is `likely_false_positive` or `likely_duplicate_noise`,
  confidence is `high`, **and** an exact match (same component name,
  component version, and CVE/secret title with the container-name prefix
  stripped) already exists on a *different* product with `risk_accepted ==
  true` — i.e. a human already went through DefectDojo's full Risk
  Acceptance workflow for what is mechanically the identical finding
  elsewhere. This isn't "the LLM is confident, so act" — it's "a human
  already decided this exact case once, don't make them decide it again
  for an identical duplicate." Every other reviewed finding — the large
  majority — stays exactly as it was: suggestion only, human decides.
- Already-reviewed findings (tagged `ai-review:*`) are skipped on
  subsequent runs unless `--re-review` is passed, since EPSS/KEV context
  changes daily but a finding's actual content usually doesn't.
- **Scoped to `Critical`/`High` severity by default** (`--severities`),
  not every active finding — see "Note on the local LLM" below for the
  real throughput measurement that made this necessary, not just a nice-
  to-have. One query per severity value, not a single combined filter:
  confirmed against the live API that DefectDojo's findings endpoint
  doesn't recognize `severity__in` at all (silently ignored — returned
  447 results for a filter that should have matched 79), and repeating
  `severity=A&severity=B` doesn't union either, the last value simply
  wins. Verified the fix actually narrows results (down to exactly
  6 Critical + 73 High) before trusting it.

**Provider-agnostic by design.** `ai_review_provider.py` defines one
function, `review_finding(context) -> {disposition, confidence,
rationale}` — the orchestrator only depends on that contract, not on
which LLM answers it. Default provider is `ollama` (the local model —
see "Note on the local LLM"); `anthropic` (requires `ANTHROPIC_API_KEY`)
is available via `AI_REVIEW_PROVIDER=anthropic` if a hosted model is ever
preferred for higher-stakes review. Swap `review_finding()`'s body
entirely for a different backend — nothing else in the pipeline needs to
change.

**Verified the orchestration itself (DefectDojo API calls, tagging, note-
writing) with a stub provider before wiring up a real one** — this caught
one real bug on its own: the DefectDojo API client's token-fetch call was
sending `Authorization: Token None` on the very request meant to *obtain*
the token, which DefectDojo's API rejected with a 403 rather than the
expected 200 — fixed by only attaching the Authorization header when a
token is actually available.

```bash
./scanning/40-ai-review.sh                          # review not-yet-reviewed Critical/High findings
./scanning/40-ai-review.sh --limit 5                 # try it on a small batch first
./scanning/40-ai-review.sh --severities Critical      # narrower still
./scanning/40-ai-review.sh --re-review               # re-review everything, ignoring existing ai-review tags
AI_REVIEW_PROVIDER=anthropic ANTHROPIC_API_KEY=... ./scanning/40-ai-review.sh   # use a hosted model instead
```

## Note on the local LLM

`scripts/services/llm/` (Ollama, pinned release + checksum) runs in its
own `mgmt`-zone container. Ollama itself has no TLS support and is bound
to loopback only (`127.0.0.1:11434`); every other zone reaches it through
an nginx sidecar terminating TLS on `mgmt:11435` instead (see "Note on
TLS hardening" below for why). Chosen
specifically to answer the reason Incus/LXD was picked over KVM/Proxmox
at the very start of this project — leave enough of the NUC's own
resources unclaimed to run something like this later, rather than a full
hypervisor's overhead eating into it.

**CPU-only inference — no GPU offload.** This NUC's Intel Arc iGPU isn't
something Ollama's standard Linux build uses; there's no OpenVINO/IPEX-LLM
integration wired up (a real option for future work, not attempted here).

**Real measured performance forced a smaller model than originally
planned.** Started at `qwen2.5:14b`. A trivial two-token completion took
82 seconds; a realistic review prompt took **11 minutes** for 30 output
tokens (~15s/token). Investigated rather than assumed: `/sys/class/
thermal/thermal_zone*/temp` showed one zone at 98°C under sustained load
(right at typical Intel throttle thresholds), and `/proc/cpuinfo` showed
core clocks scattered between ~1.9GHz and ~3.3GHz mid-inference — classic
signs of thermal throttling on a laptop-class chip (Core Ultra 9 185H) in
a compact NUC enclosure under sustained AVX load. Downsized to
`qwen2.5:7b` (4.7GB, `Q4_K_M`) — roughly half the compute per token, which
matters far more here than raw model capability for a sustained CPU batch
workload.

**Even the smaller model is still genuinely slow, and that's not solely
thermal** — a clean test from a fully cooled start (thermal zones back
down to 40-59°C) still took ~310 seconds (~9s/token) for a 34-token
response, matching the "hot" run almost exactly. This means the ~9-10s/token
ceiling reflects a real limit of CPU inference on this hardware (very
likely `llama.cpp`'s parallel matrix-multiply fighting the Meteor Lake
P-core/E-core hybrid scheduling, where threads landing on slower E-cores
become the bottleneck for every synchronization step) — not just heat that
would go away with better cooling. Confirmed CPU utilization was genuinely
saturated throughout (763% of the container's 800% allocation) via `top`
mid-request, ruling out a thread-count/affinity misconfiguration as the
sole explanation.

**What this means practically**: reviewing all ~450 active findings in one
pass would take upwards of 36 hours — not viable as a one-shot backlog
clear. Scoping `40-ai-review.sh` to Critical/High severity by default
(79 findings, not 447) keeps a single run practical (still hours, but
intended to run unattended in the background, not block on). Once the
initial backlog is cleared, ongoing scheduled runs only review *new*
findings each cycle (already-reviewed ones are skipped by default), which
should stay fast regardless of the underlying per-token ceiling.

```bash
# verify Ollama is healthy and the model responds
incus exec llm -- env OLLAMA_HOST=127.0.0.1:11434 ollama list
# from another container/the host — through the TLS sidecar, not Ollama directly:
curl -sk https://<llm-address>:11435/api/generate \
    -d '{"model": "qwen2.5:7b", "prompt": "reply with exactly: ready", "stream": false}'
```

## Note on Vault

Deployed after noticing (via the scanning pipeline's own secret-detection
findings) that several real TLS private keys were sitting as permanent
plaintext files on their containers' own disks — expected and by-design,
not leaks, but a fair question: is that actually best practice? Vault
doesn't make the answer "no keys on disk anywhere" (something has to hold
the key material eventually, for any service that needs to present a
certificate), but it does make the answer better: keys move from a
standing file an attacker with disk access can just read, to something
fetched at runtime through an authenticated, audited, individually-
revocable channel.

**Deployment choices, and why:**

- **Containerized (`hashicorp/vault` official image via docker-compose),
  not a raw-binary-plus-systemd install** — a later change from how this
  started. Chosen so Vault's own image can flow through the same
  quarantine→trusted pipeline every other service's vendor images do
  (`config/vendor_images.env`), and so its deployment goes through the
  same CI/CD-triggered path as Harbor/DefectDojo/Authentik rather than a
  human running it by hand over SSH. `network_mode: host` on the compose
  service is deliberate: it means the container binds directly to the
  LXC's own network namespace, so every existing assumption downstream
  (AppRole/PKI consumers hitting `127.0.0.1:8200` or the container's LAN
  IP, the SSO-redirect nginx sidecar, ingress's SNI mapping) needed zero
  changes — this kept containerizing Vault a change to *how the server
  process is started*, not *how anything else finds it*. The standalone
  `vault` CLI binary stays installed directly on the LXC alongside the
  container purely for admin scripting (init/unseal/policy/auth writes)
  — rewriting every such call to go through `docker exec` instead would
  have meant touching most of this script for no real benefit.

  This containerization also runs into the same bootstrap exception
  Harbor's own install already documents (see "Note on routing
  infrastructure images through the promotion pipeline"), one level
  deeper: Vault is the very first thing this whole stack deploys, so its
  own first deployment can't pull from Harbor's `trusted` project either
  — that project doesn't exist yet, and Harbor itself needs Vault (PKI,
  KV) before Harbor can even finish its own bootstrap. Resolved the same
  way Harbor's own exception is: Vault's first deploy pulls
  `hashicorp/vault` directly from Docker Hub, and once both Vault and
  Harbor exist, a one-time backfill imports and promotes Vault's own
  image into `trusted` and repoints the compose file there — every real
  version bump after that goes through the normal pipeline like any other
  vendor image.
- **Integrated Raft storage**, not a separate Consul cluster — this is a
  single-node deployment, and Raft is Vault's own supported storage
  backend for exactly that case, no extra service to run.
- **Shamir key-shares=1, threshold=1** (`config/vault.env`). A real
  multi-operator deployment splits the unseal key across 3-5 people so no
  single person can unseal Vault alone. That model doesn't apply to a
  single admin on one NUC — more shares would just mean more copies of the
  same key material to separately protect, with no actual separation-of-
  duty benefit. Documented explicitly as a homelab-scale tradeoff, not
  presented as if it were a production-grade setup.
- **The root token and unseal key live in `/root/vault-init-credentials.json`
  inside the `vault` container itself (600, root-only)** — the same
  pattern as every other admin credential in this repo (Harbor, DefectDojo).
  Worth being honest about the tension this creates: Vault's entire value
  proposition is "don't leave the master key sitting on the same disk as
  what it protects," and this does exactly that for its *own* bootstrap
  secret. The alternative — printing it once and requiring the operator to
  store it somewhere else entirely (a password manager, a different
  machine) — is more correct but means a from-scratch redeploy requires a
  human to be present and paying attention at exactly the right moment,
  which didn't fit this session's fully-scripted, re-runnable deployment
  model. If this ever moves beyond a single-admin homelab, this is the
  first thing to change.
- **Self-signed TLS listener**, same pattern as every other internal
  service in this repo (Harbor, DefectDojo, ingress's own dnsmasq/nginx).
- **`disable_mlock = true`** — Vault normally locks its memory pages to
  prevent secrets from being swapped to disk, which needs `CAP_IPC_LOCK`;
  an unprivileged Incus/LXC container doesn't reliably have that capability
  available. Accepted as a non-issue here specifically because swap is
  already disabled at the host level on this NUC, so the scenario mlock
  protects against doesn't apply regardless.

**A real bug found and fixed while building this**: `vault status`
intentionally exits with code `2` when Vault is sealed — by design, not an
error — even though it still emits fully valid JSON either way. The first
version of this script piped that JSON through a parser under `set -o
pipefail`, which meant the *pipeline's* reported exit status still came
out non-zero (from the `vault status` stage) regardless of whether the
parser itself succeeded, and a `|| echo True` fallback then ran *in
addition to* the parser's own correct output — producing the literal
two-line string `"True\nTrue"`, which never matched the single-line `"True"`
the script was comparing against. Net effect: the script always concluded
"already unsealed" and skipped unsealing, even when Vault was freshly
initialized and definitely sealed — caught by directly checking `vault
status`'s real state on the NUC rather than trusting the script's own log
output, then fixed by checking the exit code directly (`0` = unsealed,
`2` = sealed, anything else = a real error) instead of round-tripping
through a JSON parse whose success or failure had no reliable relationship
to the pipeline's own reported exit status.

**What this doesn't solve, worth being explicit about**: any service that
authenticates to Vault to fetch a secret needs its own Vault credential
(an AppRole `role_id`/`secret_id`) — this doesn't eliminate "a secret has
to exist somewhere to bootstrap trust," any more than any other secrets
manager does. What it changes is the *shape* of that remaining secret:
an AppRole credential can be scoped to read exactly one path, rotated or
revoked independently of whatever it protects, and every read is logged
in Vault's own audit trail (file audit device, `/var/log/vault/audit.log`
inside the `vault` container — confirmed working by triggering a real
AppRole login and secret read, then checking the log actually captured
both) — none of which was true of a bare private-key file.

**Applied for real**: the CI runner's GitHub App private key
(`runner/10-install.sh`) no longer lives on the runner's own disk at all.
It's written once into Vault's KV store, readable only through a policy
scoped to that exact path (`secret/data/runner/github-app-key`, nothing
else), and the runner authenticates via AppRole (`role_id` + `secret_id`,
delivered once the same way the raw key used to be) to fetch it fresh into
`/dev/shm` (tmpfs, never persistent disk) for exactly one JWT-signing
operation per registration cycle, shredding it immediately after. Verified
end to end on the real deployment, not just read through: restarted the
runner service and watched it successfully mint a registration token,
connect to GitHub, and reach "Listening for Jobs" — using a key it never
wrote to disk.

One more real bug found doing this migration: systemd's `enable --now`
doesn't restart an already-running service, so replacing `runner-cycle.sh`
on disk left the *old*, pre-migration process running in memory
completely unaffected until it was explicitly `systemctl restart`ed by
hand. `runner/10-install.sh` now always restarts the service explicitly
rather than relying on `enable --now`, so a future edit to the cycle
script (or the systemd unit) can't silently fail to take effect the same
way.

## Note on scanning Docker-hosted workloads by image, not by filesystem

Prompted by a straightforward question worth asking explicitly: for actual
Docker containers (as opposed to the Incus system containers hosting
them), does the "scan the running system's filesystem" model even apply?
It doesn't, and the noise this repo had been fighting in `registry`'s and
`defectdojo`'s scans was a direct symptom of using it anyway.

**Two genuinely different things were being scanned by the same
mechanism.** The Incus containers themselves (`dns01`, `ingress`, and the
OS layer of `registry`/`runner`/`defectdojo`/`vault`/`llm`) behave like
long-lived VMs — persistent OS disk, packages installed via `apt`, never
rebuilt from an immutable artifact. `trivy fs /` is the right, necessary
model there; there's no "image" to scan instead. But the Docker containers
*running inside* `registry` (Harbor's own stack) and `defectdojo` (its own
docker-compose stack) are immutable image-based artifacts — for those,
industry practice is to scan the **image**, not the live running
container's filesystem, and definitely not by walking the host's
containerd/overlay2 storage from outside.

**Checked whether Harbor's own native scanning already covers this before
building anything new — it doesn't, yet.** `GET /api/v2.0/scanners`
confirmed Harbor's Trivy scanner adapter is already configured and set as
default. But `GET /api/v2.0/projects/trusted/repositories` came back
empty — Harbor's registry has never had an image pushed to it, since no
application has gone through the build→scan→push CI/CD pipeline yet.
Harbor's native scanning only applies to images actually sitting in its
registry, so it doesn't (and can't) cover Harbor's own vendor images
(`goharbor/*-photon`, pulled directly from Docker Hub) or DefectDojo's
self-built ones (`docker compose build`, never pushed anywhere) — neither
ever passes through Harbor's registry at all.

**The actual fix**: `scripts/services/scanning/25-scan-images.sh` runs
`trivy image <ref>` directly against every image sitting in each Docker-
hosting container's local image store (`config/scanning.env`'s
`DOCKER_IMAGE_SCAN_TARGETS`) — Trivy can scan a local Docker image
directly with no registry involved at all. Each image gets its own
DefectDojo Test (`test_title`), not a shared one: calling `reimport-scan`
repeatedly into the same engagement without a distinct `test_title` per
image would "auto-detect the latest test" and reimport different images'
scans into the *same* test, mixing up their findings — confirmed this
matters by reading `reimport-scan`'s own docstring before assuming
otherwise. Untagged/dangling images (`postgres:<none>`, `valkey:<none>` —
pulled by digest, not tag) are scanned by image ID instead, since Trivy
accepts either.

**With clean image-level coverage now in place, the original noise-vs-
coverage tradeoff resolved itself.** `config/scanning.env`'s
`SCAN_SKIP_DIRS_COMMON` previously left `/var/lib/docker` and
`/var/lib/containerd` unexcluded from `trivy fs`, despite being the
single largest noise source (318 of 1198 findings), because blanket-
excluding them would have also dropped the ~7.5% of findings there that
were genuine application-dependency coverage (e.g. DefectDojo's own
Python packages) — the *only* place that coverage was visible from at the
time. Now that `25-scan-images.sh` covers those images properly and
precisely, that real coverage no longer depends on the noisy path at all —
so the exclusion is finally safe, and `SCAN_SKIP_DIRS_COMMON` now excludes
both paths for real.

**One real bug found running this for the first time**: `registry` has 11
images and `defectdojo` has 4, but the very first run only scanned exactly
one image from each before silently stopping with no error. Root cause:
`while IFS='|' read -r ref image_id; do ... incus exec ... done <<<
"$IMAGES"` — the `incus exec` calls *inside* the loop body inherit the
same stdin the `while read` loop is consuming its input from, and reading
from that shared stream inside the loop stole bytes meant for the next
`read`, silently truncating the loop after one iteration. Fixed by reading
from a separate file descriptor (`read ... <&3` / `done 3<<< "$IMAGES"`)
instead of stdin, leaving FD 0 free for whatever runs inside the loop body.

**Net result**: Harbor's 11 own component images are now visible to
DefectDojo cleanly and completely for the first time (previously barely
visible at all, buried and duplicated inside containerd noise) — and
confirms, concretely, that choosing Photon OS (Harbor's own base) pays
off: most of those images came back with single-digit finding counts,
a fraction of the equivalent Ubuntu-based Incus container scans.

```bash
./scanning/25-scan-images.sh   # scan every actual Docker image directly
```

## Note on n8n

The scan pipeline (`20-scan-and-import.sh` → `25-scan-images.sh` →
`30-enrich-findings.sh` → `40-ai-review.sh`, chained as
`scripts/services/scanning/run-all.sh`) was entirely manual until now — it
only ran when someone remembered to run it. A bare systemd timer would
have solved "run it periodically" with almost no added complexity or
attack surface. n8n was chosen instead anyway, deliberately: what it adds
over a timer is a persistent execution audit trail (every run, its
duration, success/failure, logged and queryable) and a GUI to extend
later — Slack/email alerts on new Critical/KEV findings, a human-approval
step before an AI-suggested disposition gets applied, whatever comes up —
without touching the underlying pipeline scripts at all. That tradeoff
(a new service, its own web UI and credential surface, versus a timer's
near-zero footprint) is worth being explicit about, not just assumed.

**Installed natively via npm, not Docker.** n8n is pure Node.js with no
native dependencies that need containerization — running it via Docker
would mean adopting Harbor/DefectDojo's `security.nesting` +
`security.privileged` tradeoffs for no real benefit here. Pinned to a
specific release + published digest (`config/n8n.env`), same as every
other pinned version in this repo.

**n8n reaches this NUC host over SSH, not the other way around** — the
scan scripts assume they're running on the host itself (they use `incus
exec` throughout to reach into other containers), so n8n's workflow
triggers them via an SSH node rather than trying to reimplement that
logic inside a container that has no `incus` access at all. The key n8n
uses for this is scoped as narrowly as Vault's AppRole credentials were:
a dedicated ed25519 keypair, installed in the deploying user's
`authorized_keys` with a **forced command** —
`command="<repo>/scripts/services/registry/n8n-dispatch.sh",
no-port-forwarding,no-X11-forwarding,no-agent-forwarding,no-pty` — so
that key can only ever run `n8n-dispatch.sh`, regardless of what command
is actually requested over that connection. The dispatcher itself then
allow-lists a small, fixed grammar (`run-all` | `scan-quarantine <ref>` |
`evaluate-promotion <ref>` | `promote <ref>` | `reject <ref>`, each
`<ref>` validated against Harbor's own repo/tag character set before
being handed to anything) — this started as a forced-command pointing
directly at `run-all.sh` and was widened to a dispatcher once n8n needed
to trigger more than one action (the quarantine->trusted promotion
pipeline below), without loosening what the key can actually do. Even if
n8n's container or its stored credential were ever compromised, this key
still can't run anything outside that grammar. Verified the keypair
itself is internally consistent (`ssh-keygen -y` on the private key
matches the pushed public key) before trusting the mechanism.

**A real gap found before it caused a real problem**: n8n doesn't
terminate TLS by default (plain HTTP), but `ingress`'s SNI-based routing
(`ssl_preread`) only works by inspecting a real TLS ClientHello — a plain-
HTTP backend is invisible to it entirely, not just misrouted. Caught this
before wiring up the ingress map entry, not after deploying and finding it
broken: generated a self-signed cert for n8n (same pattern as every other
internal service) and set `N8N_SSL_KEY`/`N8N_SSL_CERT` so it serves HTTPS
like everything else exposed through `ingress`.

**First-run step that's genuinely left to the UI, not scripted**: n8n has
no default admin account — the very first visit to its UI prompts you to
create the owner account yourself, and building the actual
`Schedule Trigger -> SSH node` workflow is done visually. This isn't
inconsistency with the rest of this repo's "everything is code" approach —
scripting n8n's own workflow-JSON creation via its API was investigated
and set aside as more fragile than valuable for a two-node workflow, and
the whole reason n8n exists in this stack rather than a timer is its GUI,
so building the first workflow through it is the natural path, not a
shortcut. The **infrastructure** (the container, the service, the SSH
mechanism it triggers, the restriction on what that key can do) is fully
scripted and reproducible; only the workflow's own logic is a manual,
one-time step.

```bash
# verify n8n is healthy
curl -sk https://<n8n-address>:5678/healthz

# open the UI (create the owner account on first visit), then build TWO workflows:

#  1) Schedule Trigger (e.g. daily) -> SSH node
#     host: <nuc-lan-ip>, user: <deploying user>, key: /var/lib/n8n/.ssh/id_ed25519
#     command: run-all

#  2) Webhook Trigger (path: quarantine-scan — this is what Harbor's
#     per-project webhook, configured by registry/10-install.sh, POSTs to
#     on every scan) -> SSH "scan-quarantine <ref>" -> SSH
#     "evaluate-promotion <ref>" -> IF (stdout == "PROMOTE"): SSH
#     "promote <ref>", ELSE: SSH "reject <ref>" — see "Note on the
#     quarantine->trusted promotion pipeline" below for what each stage does
```

## Note on the quarantine->trusted promotion pipeline

A second Harbor instance dedicated to untrusted ingestion was considered
and explicitly rejected: it would have doubled Harbor's real resource cost
(4 CPU/8GiB per instance) for isolation Harbor's own project-scoped RBAC
already provides inside one instance. Instead, `registry/10-install.sh` now
creates two projects — `quarantine` (mutable, where freshly-built images
land first) and `trusted` (immutable, only ever populated by this
pipeline's own promote step) — plus three robot accounts, each scoped to
exactly one capability: `push-quarantine` (push+pull on `quarantine` only,
for whatever CI/ingestion pipeline eventually builds images),  `promote`
(pull `quarantine`, push+delete `trusted` — used only by
`promote-image.sh`), and `pull-trusted` (pull-only on `trusted` — this is
the actual enforcement mechanism: a real workload deployment authenticates
as this identity, and it cannot see `quarantine` at all, so "only approved
images can be used" is a Harbor-enforced fact, not a naming convention).
All three robot secrets are generated once by Harbor and pushed straight
into Vault (`secret/data/registry/robot-<name>`), never written to disk on
the NUC — same pattern as the runner's GitHub App key.

**The pipeline, end to end**: a `SCANNING_COMPLETED`/`SCANNING_FAILED`
webhook on the `quarantine` project (Harbor scans everything pushed there
automatically, same built-in Trivy adapter used everywhere else) fires to
n8n, which then walks four stages via its SSH dispatcher (see "Note on
n8n" above):

1. **`26-scan-quarantine-image.sh <repo:tag>`** — triggers Harbor's own
   native scan (its bundled Trivy adapter) via the Harbor API, polls for
   completion, then fetches Harbor's own vulnerability report and
   translates it into Trivy's own report shape before handing it to
   DefectDojo. This replaced an earlier version that ran a separate
   `trivy image` CLI call directly against the Harbor reference — that
   worked, but meant Harbor's own UI always showed "Not Scanned" for
   every image this pipeline ever processed, since the external scan
   never touched Harbor's own scan state at all, and there were
   effectively two independent scans of the same image (Harbor's
   auto-scan-on-push, and this pipeline's own separate one) rather than
   one. Using Harbor's own scan API means there is only ever one real
   scan, and Harbor's UI now accurately reflects it. Harbor's own report
   comes back in its own normalized schema (`id`/`package`/`version`/
   `severity`/...), confirmed live against a real scan with actual
   findings — translated field-for-field into Trivy's
   `VulnerabilityID`/`PkgName`/`InstalledVersion`/`FixedVersion`/
   `Severity`/`Description`/`References`/`CweIDs`/`CVSS` shape (the CVSS
   sub-structure is identical in both, no translation needed there) so
   every downstream step — DefectDojo's own Trivy importer, the EPSS/KEV
   enrichment (`enrich_findings.py`, unmodified), and
   `30-evaluate-promotion.py`'s decision logic — needed zero changes.
   Verified end-to-end against a real test image (alpine:3.20, promoted
   through the whole flow then cleaned up): 2720 real findings imported,
   2511 EPSS-matched, evaluation correctly returned `PROMOTE`. Criticality
   still comes from `config/app_criticality.env` (mirrors
   `ASSET_METADATA`'s format: `app-name:criticality:internet_facing`) — an
   app not listed there defaults to `medium:false` with a logged warning,
   so a missing entry is visible rather than silently mis-trusted.

   A real, separate bug fixed alongside this: `registry/10-install.sh`'s
   `create_or_reuse_robot()` helper used to skip re-creating a robot
   entirely whenever its secret already existed in Vault — meaning a
   robot's *permissions* changing in this file (nothing needed changing
   for this specific swap, since `26-scan-quarantine-image.sh` already
   authenticates as Harbor's admin account directly, but the gap was
   real and would have silently swallowed any future permission change)
   would never actually apply to an already-provisioned robot on a
   normal re-run. Now compares the robot's live Harbor-side permissions
   (canonicalized, order-independent) against what's requested, and only
   skips when they genuinely match.

2. **`30-evaluate-promotion.py`** (via its `.sh` wrapper) — decides
   promote or reject. **Fully deterministic, no AI review, no gray zone,
   no human approval gate** — this originally had a three-tier
   hard-reject/auto-promote/gray-zone-via-AI design, but the gray zone was
   removed after real use kept hitting the local LLM's throughput/
   availability limits (see "Note on the local LLM" below): a gate that
   decides what's allowed to run shouldn't depend on an LLM that might be
   unreachable or take hundreds of seconds per finding. An image is
   rejected if any active finding trips one of these, checked in order,
   otherwise it promotes:
   - `known_exploited` AND `ransomware_used` — CISA's own worst-case
     signal, rejected regardless of anything else.
   - `known_exploited` AND severity in (Critical, High) — a KEV-listed
     high-severity vulnerability doesn't need ransomware use confirmed too.
   - Critical severity with `epss_score >= PROMOTION_EPSS_HARD_REJECT`
     (0.50) on an `internet_facing=true` app.
   - Critical/High severity with `epss_score >= PROMOTION_EPSS_LOW`
     (0.10) — this threshold used to be where auto-promote kicked in
     regardless of severity; it's now the bar above which a Critical/High
     finding is rejected outright instead of needing judgment. Everything
     below it, at any severity, promotes.
   - Every decision is written back to DefectDojo as product metadata
     (`promotion_decision`, `promotion_reason`) so "why was this promoted"
     is always answerable later, and prints exactly `PROMOTE` or `REJECT`
     for the dispatcher to act on.

3. **`promote-image.sh <repo:tag>`** — copies `quarantine/<repo:tag>` to
   `trusted/<repo:tag>` via Harbor's artifact-copy API using the `promote`
   robot's Vault-stored credentials, then deletes the quarantine copy so
   there's exactly one place the real artifact lives.

4. **`reject-image.sh <repo:tag>`** — deletes the artifact from
   `quarantine`. The rejection reason already lives in DefectDojo from
   stage 2.

Harbor's project-level **"prevent vulnerable images from running"** was
tried on `trusted` as a defense-in-depth backstop, then deliberately
turned back off. **Confirmed live, not just in theory**: this gate is
Harbor's own native Trivy scan against a blunt CVSS-severity threshold
(any Critical present = blocked), entirely independent of this
pipeline's own EPSS/KEV-aware evaluation, and it conflicts with that
evaluation rather than backstopping it — retrofitting the vendor-images
pipeline (below) onto Harbor's own base images hit real, immediate
`412 Precondition Failed` pulls on images `30-evaluate-promotion.py` had
already correctly promoted (e.g. `registry-photon`, carrying 2 Critical
CVEs that aren't KEV-listed or high-EPSS), because Harbor's own scanner
found *some* Critical CVE and blocked regardless. Since nearly every real
base image carries at least one unpatched-but-unexploited Critical, this
setting would make `trusted` nearly unusable in practice — it doesn't add
a meaningful second layer, it just fights the first one. `10-install.sh`
now actively forces `prevent_vul` to `false` on every run (not merely
skips enabling it), since a prior run of this same repo had already
turned it on.

Also confirmed directly against the live deployment: `pull-trusted`'s
credentials authenticate successfully and can reach `trusted` (subject to
the gate above), and are cleanly refused (`401`, not the `412` above — a
different failure mode entirely) when attempting to reach `quarantine` —
the RBAC boundary this whole design depends on actually holds, not just
in the permissions JSON.

No real CI/ingestion pipeline exists yet to populate `quarantine`
organically — this was built and tested with a manually pushed image
(`docker tag` + push using the `push-quarantine` robot's credentials).
Whatever eventually builds application images should push using that
robot account, and real workload deployments should pull using
`pull-trusted` — never the Harbor admin account for either.

**The gray-zone/AI-review tier was removed entirely, not just deferred**:
it originally existed to adjudicate findings that didn't clearly hard-
reject or auto-promote, using the same local LLM as `40-ai-review.py`'s
finding triage. In practice this repeatedly hit the LLM's real throughput/
availability limits (Ollama's `-np 1` single-slot serving means a
client-side timeout doesn't cancel the still-running server-side
generation, so abandoned requests pile up faster than new ones can be
served — see "Note on the local LLM") — confirmed both as a jammed queue
during initial testing and later as the LLM simply not being deployed at
all during a rebuild. A gate that decides what's allowed to run
shouldn't depend on a component that can be unavailable or take hundreds
of seconds per finding. `30-evaluate-promotion.py` is now fully
deterministic (KEV/EPSS/severity thresholds only) — see its own module
docstring for the exact rules.

**The `push-quarantine` side is now real, not manual**: `secure-pipeline`
(the GitHub repo the runner is registered against) has a
`build-and-push.yml` workflow that builds `app/Dockerfile` and pushes the
result to `quarantine` on every push to `main`. It fetches the
`push-quarantine` robot's credential fresh from Vault at run time — using
the runner's own AppRole (the same `role_id`/`secret_id` files it already
has for its GitHub App key), scoped to a second, separate read-only policy
(`runner-registry-push-quarantine-read`) so a compromised CI job still
can't read anything beyond that one credential. No static registry
credential is ever stored in GitHub.

Building this surfaced a real, pre-existing bug, not something this
change introduced: `dns01`'s zone file was stale — `vault`, `llm`, and
`n8n` had been added to `config/dns/hosts.env` but `dns/10-install.sh` was
never re-run afterward, so none of the three resolved from *any*
container (confirmed on both `registry` and `runner`) even though
`resolve_host_ip`-based scripts never noticed, since they use raw IPs, not
DNS names. The GitHub Actions job was the first thing to actually rely on
resolving `vault.home.arap` from inside a container, which is what caught
it. Fixed by re-running `dns/10-install.sh`; see the new warning comment
in `config/dns/hosts.env` — re-run that script any time this file changes
on an already-deployed host, not just on first install.

## Note on routing infrastructure images through the promotion pipeline

Prompted by noticing Harbor's `trusted` project was essentially empty:
none of this repo's own infrastructure (Harbor's own stack, DefectDojo's
sidecars) was actually deployed from Harbor-approved images — every
service pulls directly from its real upstream (Docker Hub, GitHub
releases) and always has. The quarantine->trusted pipeline built for
application images had never been exercised by anything this repo
depends on to run itself.

`config/vendor_images.env` inventories every third-party image an
infrastructure service pulls directly (`service:image-name:upstream-ref`,
confirmed against Harbor v2.15.2's actual released compose template and
DefectDojo 3.1.305's actual Dockerfiles/compose file — not guessed).
`scripts/services/registry/import-vendor-image.sh <upstream-ref>
<name:tag>` pulls one directly from upstream, tags it, and pushes it into
`quarantine` using the existing `push-quarantine` robot — the entry point
into the same pipeline application images already use.
`import-and-promote-vendor-images.sh <service>` chains that with the
**existing, unmodified** scan/evaluate/promote pipeline for every image
listed under that service, reusing 100% of what already exists — no new
scanning or decision logic. It deliberately doesn't `set -e`: one image's
failure shouldn't abort the batch, and every outcome (promoted/rejected/
errored) is counted and reported, never silently dropped.

**The one hard, unavoidable constraint**: Harbor cannot pull its own very
first images from its own `trusted` project, because `trusted` doesn't
exist until Harbor is already running. The very first bootstrap of this
entire stack will always pull `goharbor/*` directly from upstream — no
mechanism changes that. What this changes is everything *after* that
first bootstrap.

**Harbor's own upgrade path is now retrofitted and done**: `10-install.sh`
imports+promotes every image in `config/vendor_images.env` under
`harbor:` before ever touching the running stack, then rewrites
`/opt/harbor/docker-compose.yml` to reference `registry.home.arap/trusted/*`
instead of `goharbor/*` directly, logs in as `pull-trusted`, and cycles
the stack onto the new images — confirmed live, including the one-time
backfill of the already-running v2.15.2 (all 10 images promoted, compose
repointed, all containers healthy afterward).

**A second real bug found doing this retrofit, not just the prevent_vul
one above**: `docker compose down && up` (the naive way to cycle onto new
images) tears down Harbor's own `registry`/`nginx` containers — which are
themselves two of the images being repointed — before the `up` step ever
tries to pull the replacements from that now-dead registry, so it fails
with "connection refused" on every run. Fixed by pulling first (`docker
compose pull`, while the OLD stack is still up and self-serving) and only
then `docker compose up -d` to recreate what changed, no explicit `down`
needed. The upgrade-path idempotency check itself also had to change to
match: it must compare against the *running containers'* actual images,
not just grep the compose file's text for `trusted/`, since a prior
failed attempt can leave the file already rewritten while the containers
are still on the old images — checking the file alone would then wrongly
skip the repoint forever.

**DefectDojo's build-then-deploy flow retrofit is also done**: its own
`10-install.sh` now imports+promotes its sidecars (postgres, valkey — via
the same `import-and-promote-vendor-images.sh` Harbor uses) and its own
built images (django, nginx — via new `import-local-image.sh`/`import-
and-promote-local-image.sh`, since these are built locally on the
`defectdojo` container rather than pulled from a real upstream), then
repoints its compose file the same way. One real architectural
difference from Harbor found doing this: **`defectdojo` (mgmt zone)
cannot reach `registry.home.arap:443` at all** — confirmed live
("context deadline exceeded") — `cicd-trusted`'s ACL only allows the
`ingress` zone in on 443 (see `ingress/10-install.sh`), the same reason
`26-scan-quarantine-image.sh` already runs `trivy image` from inside the
`registry` container rather than from wherever an image logically
"belongs". So both directions (push built images in, pull trusted images
back down) move over `incus file` (`docker save`/`load`), never the
network — `export-trusted-image.sh` handles the pull side, landing each
image on `defectdojo` already tagged as the exact ref its repointed
compose file expects, so `docker compose pull` is skipped entirely
(compose's default pull_policy is "missing" — it just uses what's
already local).

A second real bug surfaced here, not just the mgmt→cicd-trusted ACL
gap: `promote-image.sh`/`reject-image.sh` resolved their AppRole
role_id/secret_id files via plain `$HOME`, which is `/root` under `sudo`
(this retrofit's own `sudo ./10-install.sh` invocation) — but those files
live under the deploying user's real home, not root's. Fixed both scripts
to resolve `${SUDO_USER:-$USER}`'s home via `getent`, matching
`registry/10-install.sh`'s own DEPLOY_USER/DEPLOY_HOME pattern, so the
scripts work correctly whether invoked directly or under `sudo`.

## Note on cryptographic image attestation (cosign + SBOM)

Prompted by a direct question about the actual security value of the
quarantine->trusted pipeline above: "present in the `trusted` Harbor
project" was, until this note, the *entire* signal that an image had
cleared the scan/evaluate gate — and that is a weak control on its own.
The digest of a promoted image is byte-identical to whatever sat in
`quarantine` (`promote-image.sh` only ever copies an artifact by
reference, it never rebuilds or re-tags the underlying bytes), so a
consumer trusting "this Harbor project name" is trusting Harbor's own
access control (which robot can push where), not any independently-
checkable, portable proof. Two images with the identical hash could sit
in either project; nothing about the digest itself says which one is
"approved."

**Design choice: Vault Transit as the signing backend, not Sigstore's
keyless flow (Fulcio + Rekor).** Keyless signing needs either a public
certificate authority + transparency log, or self-hosting both — real
infrastructure this homelab doesn't otherwise need, for identity-binding
(OIDC) that doesn't map cleanly onto "this one pipeline" anyway. Vault
is already this stack's root of trust for PKI and every other secret;
its Transit secrets engine can act as cosign's KMS backend directly
(`cosign ... --key hashivault://<key>`) — the private key never leaves
Vault, never touches disk, and needs zero new infrastructure. This also
means a full destroy+recreate handles key rotation for free: a fresh
Vault gets a fresh Transit key the same way it already gets a fresh PKI
root CA, and there's no old signed artifact anywhere that needs to keep
verifying under an old key, since Harbor (and every signed image in it)
gets wiped in the same rebuild.

**What gets set up (`registry/10-install.sh`, "Vault Transit: cosign's
signing key" section)**:
- Vault's `transit` secrets engine, enabled once, idempotently.
- One asymmetric signing key, `cosign-registry-promote` (ecdsa-p256).
- Two distinct AppRoles, least-privilege in the same spirit as every
  other AppRole in this repo: `registry-cosign-sign` (`update` on
  `transit/sign/<key>`, `read` on `transit/keys/<key>`) and
  `registry-cosign-verify` (`read` on `transit/keys/<key>` only — the
  public half of the key, never sign capability). Both roles'
  role_id/secret_id files live *inside the `registry` container itself*
  (`/root/vault-cosign-{sign,verify}-{role,secret}-id`), not on the host
  — the actual `cosign sign`/`cosign verify` invocations run there, since
  that's the one container with cosign+syft installed and confirmed
  direct network reachability to both Vault (mgmt's 8200 ACL rule allows
  every zone in) and Harbor (this container IS Harbor).
- `cosign` (sigstore) and `syft` (anchore, SBOM generation) installed as
  pinned-version, checksum-verified static binaries (`lib.sh`'s
  `install_cosign_syft()`) — same discipline as Harbor's own
  `HARBOR_SHA256`, not a curl-to-bash installer.

**What happens at promotion time (`promote-image.sh` ->
`sign-and-attest-image.sh`)**: after the existing Harbor artifact-copy
(quarantine -> trusted, unchanged), `promote-image.sh` resolves the
digest now sitting in `trusted` and calls `sign-and-attest-image.sh
<trusted-ref>@<digest>` — a standalone script (the sign/attest logic
used to live inline in `promote-image.sh`; pulled out so
`backfill-signatures.sh`, below, can reuse the exact same logic instead
of maintaining a second copy). Entirely inside the `registry` container,
it logs into Vault with the sign AppRole, `cosign sign`s the digest,
generates an SPDX-JSON SBOM with `syft`, and `cosign attest`s it to the
same digest. Only a PROMOTE outcome ever gets signed; a REJECT never
produces a signature, matching the existing reject-image.sh behavior
(delete from quarantine, nothing more).

**Backfilling already-approved images that predate this system
(`backfill-signatures.sh`, wired into `registry/10-install.sh`)**: the
signing system didn't exist when vault, Authentik's 3 images, and
DefectDojo's 4 sidecars were originally promoted — those artifacts sat
in `trusted` with no signature at all, which would fail `export-trusted-
image.sh`'s verification forever with no way to fix it short of a full
destroy+recreate. `backfill-signatures.sh` lists every artifact
currently in `trusted` (Harbor's `with_accessory=true` API), skips
anything that already has a cosign accessory attached, and calls
`sign-and-attest-image.sh` for anything that doesn't. Idempotent by
design — confirmed live re-running it twice in a row: first run signed
all 7 outstanding images (vault was already signed from an earlier live
test), second run reported all 8 "already signed, skipping", 0 newly
signed. Wired into `registry/10-install.sh` right after the cosign/syft
install step so this self-heals on every future deploy automatically —
not something that has to be remembered and run by hand again.

**What verifies it before anything loads the image (`export-trusted-
image.sh`, and `registry/10-install.sh`'s own Harbor repoint)**: both now
log into Vault with the *read-only* verify AppRole and run `cosign
verify` + `cosign verify-attestation` against the live Harbor reference
before ever moving the image anywhere — `export-trusted-image.sh` before
building its OCI archive for the incus-file transfer to vault/idp/
defectdojo, Harbor's own repoint before rewriting its compose file at
all. A verification failure aborts the whole script (ordinary `set -e`
propagation) — nothing gets loaded into any container's docker daemon on
an unverified image. This is what actually closes the loop: "approved"
is now something every consumer independently, cryptographically checks,
not something they take on faith because of which Harbor project a
digest happens to sit in.

**Digest pinning, the other half of "verify the SHA" (`config/
vendor_image_digests.env`)**: `config/vendor_images.env` still pins by
tag alone for readability and because every existing consumer of that
file extracts the tag via `${upstream_ref##*:}` (a trailing `@sha256:...`
suffix would break that everywhere it's used). Instead,
`vendor_image_digests.env` is a separate `image-name:tag:digest` lookup
table that only `import-vendor-image.sh` — the one place that actually
pulls from upstream — consults: if a pinned digest exists for the target
name:tag, the actual upstream reference passed to skopeo becomes
`name@digest` (digest REPLACES the tag, not alongside it — confirmed
live that skopeo's `docker://` transport rejects a reference carrying
both: "Docker references with both a tag and digest are currently not
supported", even though `name:tag@digest` is valid Docker/OCI reference
syntax in general), which is self-verifying (content-addressed, so a
mismatch fails the pull outright rather than silently accepting whatever
the tag currently resolves to). Not fatal if a freshly-bumped version
has no pinned digest yet — falls back to a plain tag pull with a clear
warning, so a version bump doesn't hard-block on resolving its digest by
hand first; the workflow is meant to be lockfile-style (resolve once,
by hand, when you bump a version — same as `HARBOR_SHA256` above it).

**A real, unrelated bug found while resolving these digests**:
`vendor_images.env` had `harbor:valkey-photon:goharbor/valkey-photon:
v2.14.4` — but Harbor didn't switch `redis-photon` -> `valkey-photon`
until the v2.15 line; confirmed by reading v2.14.4's own live
`docker-compose.yml` directly (the running service is literally named
`redis`, image `goharbor/redis-photon`). That upstream reference never
existed at this pinned version, so this one entry had been silently
failing every single import run and getting miscounted as an "errored"
outcome indistinguishable from a real scan failure — nobody had noticed
because `import-and-promote-vendor-images.sh` deliberately doesn't treat
one image's failure as fatal to the batch (see the note above). Fixed
alongside the digest pinning, since resolving this entry's digest is
what surfaced the pull failure in the first place.

## Note on Harbor's own UI status badges (Vulnerabilities/SBOM/Signed) vs this repo's real security signal

Prompted directly by the user noticing an approved image in Harbor's own
UI showing "Not Scanned", "No SBOM", and a red X under "Signed" all at
once, and asking why. Three separate, distinct findings:

- **"Not Scanned" for already-vetted images**: the same bootstrap-order
  gap pattern seen elsewhere in this repo -- everything promoted before
  `26-scan-quarantine-image.sh` started routing scans through Harbor's
  own API (see the note above) was correctly scanned and evaluated at
  the time via the old direct-`trivy`-CLI path, but that never touched
  Harbor's own scan state at all. `trigger-harbor-scan.sh` was extracted
  out of `26-scan-quarantine-image.sh` (same reasoning as
  `sign-and-attest-image.sh`'s own extraction -- reusable instead of
  duplicated) and a new `backfill-scans.sh` lists every artifact
  currently in `trusted`, skips anything already `scan_status=Success`,
  and triggers Harbor's native scan for anything that isn't. Wired into
  `registry/10-install.sh` right after the signature backfill, so this
  self-heals on every future deploy too. Verified live: all 5
  previously-unscanned trusted images (vault, authentik-postgres,
  defectdojo-django, defectdojo-nginx, defectdojo-postgres) now show
  real vulnerability counts in Harbor's UI; a second run confirmed
  idempotency (0 scanned, 8 already scanned).

- **"No SBOM" — a real upstream manifest-format limitation, not fully
  resolved even after converting to OCI.** Harbor's own native SBOM
  generation (`POST .../scan` with `scan_type: sbom`) errors outright
  for every promoted image in this stack: `"addition SBOM isn't
  supported for IMAGE(manifest version 2)"`. Confirmed live: every
  promoted artifact's `manifest_media_type` is
  `application/vnd.docker.distribution.manifest.v2+json` (Docker
  Schema2, since that's what Docker Hub/GHCR still serve for
  compatibility) — Harbor's native SBOM feature expects OCI manifests.
  Tested the fix directly: `skopeo copy --format oci` genuinely converts
  the manifest to `application/vnd.oci.image.manifest.v1+json` (confirmed
  via the artifact API), and the initial `POST .../scan
  {"scan_type":"sbom"}` call does then return `202` instead of failing
  immediately — but the underlying SBOM job still fails asynchronously
  with the exact same "manifest version 2" message even against the
  OCI-converted artifact (also tried running a vulnerability scan first,
  in case SBOM generation depends on scan_overview already existing — no
  change). This means the manifest-type theory is only part of the real
  cause; something else in this Harbor version's SBOM/Trivy-adapter
  integration is still incompatible, not fully diagnosed. Given this
  repo already has a working SBOM via `syft` + `cosign attest` (see the
  cryptographic-attestation note above), not worth chasing further right
  now — Harbor's own SBOM tab staying empty is a cosmetic gap, tracked as
  a follow-up, not a security gap. (Test artifact used for this — a
  throwaway `alpine:3.20` copy — was deleted afterward.)

- **"Signed" showing a red X despite a real cosign signature being
  present.** Two distinct findings here, the first correcting an earlier
  version of this note:
  - Harbor v2.14.4 *does* have a project-level "Deployment security"
    toggle for Cosign (Project -> Configuration -> "Deployment security"
    -> Cosign checkbox, "Allow only verified images to be deployed") —
    missed originally because that check only queried the project's own
    `metadata` field and the system-wide `/configurations` endpoint via
    the API, neither of which surfaces this particular UI toggle.
  - **Tested it live, carefully, and reverted it immediately**: enabling
    it and attempting a real `skopeo` pull of `trusted/vault:2.0.3`
    (the same mechanism `export-trusted-image.sh` uses) failed instantly
    with `"unknown: The image is not signed by cosign"` — even though
    that exact artifact has a genuine, valid cosign signature attached
    and independently verifies correctly via `cosign verify` (see the
    cryptographic-attestation note's own live test). Harbor's own
    enforcement doesn't recognize this repo's Vault Transit-backed
    signing as valid — almost certainly because Harbor's cosign
    verification expects a specific trusted public key to be registered
    with it somewhere, which this repo has never configured, rather than
    just checking "is any cosign-shaped accessory present." **Do not
    enable this setting without first working out how Harbor's own
    cosign verification is supposed to learn the public key** — as
    tested, turning it on would immediately block every real pull from
    `trusted`, breaking every consuming service's next redeploy. Reverted
    within the same test and confirmed the pull works normally again; no
    other service was affected (idp, defectdojo, vault all confirmed
    healthy throughout).
  - The top-level "Signed" badge itself stays a red X regardless, since
    it isn't driven by this same setting either — it's the older Notary/
    Docker-Content-Trust indicator described in the previous version of
    this note. The actual proof still exists and is independently
    verifiable: expand an artifact's row in Harbor's UI (or query
    `?with_accessory=true` via the API) to see the real signature +
    attestation accessories directly — this is what every consumer in
    this repo (`export-trusted-image.sh`, Harbor's own repoint) actually
    verifies before ever loading an image, regardless of what either of
    Harbor's own badges show.

## Note on a silent Harbor TLS cert bug (found during Authentik/OIDC work)

Harbor's externally-served TLS certificate had been self-signed the
**entire time** since Phase B's original PKI cert-swap, despite
`harbor-cert-renew.sh` reporting success on every run — the renewal
script had been writing a genuinely valid Vault-PKI-issued cert to
`/etc/harbor/ssl/registry.${DOMAIN}.crt`, a path that is **only ever read
once**, by Harbor's own `./install.sh` at first-time bootstrap (it copies
`harbor.yml`'s referenced cert into `/data/secret/cert/` at that point and
never looks at `/etc/harbor/ssl` again). The `proxy` (nginx) service — the
one actually terminating external TLS on port 443 — reads
`/data/secret/cert/server.{crt,key}` directly, for the life of the
deployment, and that file had been sitting untouched since the very first
bootstrap's self-signed cert. Every "harbor's cert is already PKI-issued,
skipping" log line this whole time was checking the right THING (issuer)
at the wrong FILE.

Found while wiring Harbor's OIDC `verify_cert: true` (this note's sibling
section below) — flipping that setting made curl's TLS handshake with
Harbor itself the actual test that finally surfaced the mismatch. Two
more real bugs surfaced fixing this, both corrected in the same pass:

- **A permission bug that took Harbor down**: the CA-trust cert pushed
  into harbor-core's own trust store (`/harbor_cust_cert`) was written via
  `mktemp` without loosening its default `600` permissions — root-owned,
  unreadable by harbor-core's own non-root container user regardless of
  who owns it. harbor-core crash-looped on "Permission denied" reading
  it, taking Harbor's API down until fixed (recovered by `chmod 644` +
  restarting core; a safety snapshot — `pre-harbor-cert-path-fix` — was
  taken beforehand, per this repo's own established practice before
  risky container-level changes).
- **A broken idempotency check that caused an unrelated, unnecessary
  restart**: that same CA-trust step compared `diff <(echo "$CA_PEM")
  remote-file` across the `incus exec` boundary — process substitution's
  `/dev/fd/N` path is meaningless inside the container's own namespace,
  so the comparison always "failed," forcing a restart on every single
  run regardless of whether anything had actually changed. Fixed by
  comparing the two strings directly in bash instead of shelling out to
  `diff` at all.

`registry/10-install.sh` now issues Harbor's cert to the correct file
(`/data/secret/cert/server.{crt,key}`, with the ownership — uid/gid
10000 — that file already had), restarts the correct service (`proxy`,
not `core`, not the whole stack), and checks issuance against that same
real file. Confirmed live end-to-end after the fix: `openssl s_client`
against `registry.home.arap:443` now shows `issuer=CN=home.arap Internal
CA` with the expected 30-day TTL, Harbor's own `/system/oidc/ping` test
passes with `verify_cert: true`, and the LAN path through ingress still
returns `200`.

## Note on Authentik (IdP) and SSO

Deployed via Authentik's own documented docker-compose method
(server/worker/postgresql/redis) in `mgmt` at `idp.${DOMAIN}:9443`,
fronted by ingress the same SNI-passthrough way as every other service.

**All 3 of idp's own images now route through Harbor's quarantine→trusted
pipeline**, matching Harbor's and DefectDojo's own vendor images
(`config/vendor_images.env`: `authentik-server`, `authentik-postgres`,
`authentik-redis`). Unlike Harbor and Vault, idp has no bootstrap
exception of its own — by the time idp deploys, Vault and Harbor both
already exist, so the backfill+repoint (mirroring Harbor's own v2.15.2
backfill) can succeed on idp's very first real run rather than needing a
later separate pass. `POSTGRES_IMAGE`/`REDIS_IMAGE` env vars were added
to the compose file (previously hardcoded `postgres:18.4-alpine`/
`valkey/valkey:9.1.0-alpine` directly in the YAML) specifically so the
repoint step is a plain `.env` edit, the same mechanism `AUTHENTIK_IMAGE`/
`AUTHENTIK_TAG` already used — no `sed`-ing the compose file itself
needed, unlike Harbor's own repoint.

Two real bugs found standing it up, both fixed in `idp/10-install.sh`:

- **postgres:18's image fatally rejects the classic
  `/var/lib/postgresql/data` mount** unless `PGDATA` is set explicitly to
  match it (otherwise it treats an already-populated volume there as a
  stray leftover from the pre-18 default layout and refuses to start —
  confirmed live, container stuck in a restart loop). DefectDojo's own
  postgres service already set this; Authentik's compose (written fresh
  here, not vendored) initially didn't.
- **Authentik's default self-signed cert has SAN `*`**, which curl -k
  happily ignores but Go's stdlib TLS client (what Vault's own oidc auth
  backend uses) rejects outright for hostname verification
  ("certificate is valid for *, not idp.home.arap") — this is what
  actually blocked Vault's SSO wiring until fixed, not a hypothetical.
  Fixed with the same Vault-PKI treatment every other service gets
  (`idp/10-install.sh`'s PKI section), except the cert isn't read from a
  disk file — Authentik's web listener binds whatever's set as the
  default Brand's `web_certificate` (an API-managed object,
  `crypto/certificatekeypairs`), and confirmed live that neither a PATCH
  to that field nor a plain `docker compose up -d` actually swaps the
  served cert — only an explicit `docker compose restart server worker`
  does, since Authentik only reads that binding at process start.

OIDC providers for Harbor, DefectDojo, and Vault are provisioned via
`idp/20-provision-oidc.sh` (direct API calls against Authentik, same
reasoning as every other integration in this repo — not blueprints, which
apply asynchronously). Wiring into each app is real API calls, not just
provisioning:

- **Harbor**: wired (`registry/10-install.sh`), confirmed via Harbor's
  own `/api/v2.0/system/oidc/ping` connectivity test, `oidc_verify_cert:
  true`. Getting to `true` needed its own real CA-trust fix, not just
  flipping the flag: harbor-core is a **nested docker container with its
  own filesystem**, separate from the `registry` LXC container it runs
  inside — updating the LXC's own `update-ca-certificates` does nothing
  for harbor-core specifically (confirmed live: the ping test still
  failed with "failed to verify connection" after that alone). Harbor's
  actual documented mechanism is `common/config/shared/trust-
  certificates/`, bind-mounted into harbor-core as `/harbor_cust_cert`
  and read at container start (not live-reloaded — needs a `docker
  compose restart core` to pick up a newly-added cert). `registry/
  10-install.sh` now fetches the CA from Vault's public `pki/ca/pem`
  endpoint and drops it there idempotently before wiring OIDC.
- **Vault**: wired (`vault/10-install.sh`), confirmed by generating a
  real `auth/oidc/oidc/auth_url` and getting back a correctly-formed
  authorization URL pointing at Authentik with the right client_id and
  PKCE parameters — about as close to an end-to-end proof as this
  environment allows without an interactive browser login.

**A real bug found actually clicking the login button, not caught by any
API-level test above**: every `oidc_endpoint`/`oidc_discovery_url` in
this repo originally pointed at `idp.${DOMAIN}:9443` — the only port
reachable from *inside* the zones (mgmt-acl's exception). Authentik
builds every URL it returns (`issuer`, `authorization_endpoint`, ...) by
echoing back whatever host:port the *request that asked* arrived on —
confirmed live, and there's no fixed "canonical external hostname"
setting to override this (`AUTHENTIK_HOST` does nothing for it). So
Harbor/Vault's own server-side discovery fetch on `:9443` got back a
discovery document whose `authorization_endpoint` *also* said `:9443` —
and Harbor/Vault then redirect the **browser** to that exact URL. Port
9443 was never exposed to the LAN (only ingress's 443 is, via the same
SNI passthrough every other service uses), so the browser simply
couldn't complete the redirect — this is what broke Harbor's actual
login button even though every API-level check above had already passed.

Fixed by giving `idp` its own port-443 listener (`idp/10-install.sh`
maps `443:9443` on the server container, alongside the existing
`9443:9443` — same pattern Harbor/Vault/n8n's own internal listen ports
already use: the *same* port intra-zone traffic uses is what ingress
also forwards LAN clients to). A new mgmt-acl rule
(`incus/20-create-networks.sh`) opens that port the same way 9443 was.
Every `oidc_endpoint`/`oidc_discovery_url`/`allowed_redirect_uris`
(`registry/10-install.sh`, `vault/10-install.sh`, `idp/20-provision-
oidc.sh`'s registered redirect URIs) now uses the plain, port-less form
— so the server-side discovery call and the browser's own redirect echo
back the *identical* host:port, and both sides can actually reach it.
Confirmed end-to-end: `curl --resolve idp.${DOMAIN}:443:<LAN IP>
https://idp.${DOMAIN}/application/o/authorize/?...` returns Authentik's
own rendered login page through the exact same LAN path a real browser
uses, and Vault's real `auth_url` now shows a port-less
`authorization_endpoint`.

**A real, previously-invisible gap found only by actually logging into
Harbor via SSO in a real browser, not any API-level check**: every
earlier verification of Harbor's OIDC wiring (discovery fetch, real
`/system/oidc/ping`, generating a redirect, even a full manual `curl`
replay of the CSRF-protected login POST) confirmed the *authentication*
half works — but never checked what the logged-in user could actually
*see*. Logging in via SSO as akadmin showed 0 projects and no
Administration menu at all. Root cause, found in two layers:

- Harbor's OIDC auto-onboarding (`oidc_auto_onboard`) creates a brand
  new, completely unprivileged Harbor user on first SSO login — it is
  never automatically a member of any project, let alone SysAdmin.
  Harbor has a dedicated `oidc_admin_group` setting for exactly this
  (auto-grant SysAdmin to logins whose token includes a given group),
  but setting it alone did **nothing**, silently — no error, no log
  line, just never matched. The actual second setting required is
  `oidc_groups_claim`, which tells Harbor which claim key in the token
  holds the group list at all (`"groups"` here — confirmed Authentik's
  stock `profile` scope mapping, already requested, already returns this
  for free: `"groups": [group.name for group in
  request.user.groups.all()]`, no separate Authentik-side mapping
  needed). Both settings are required together; Harbor's own API gives
  no indication either is missing.
- Even with both settings correct, an **already-onboarded** user's
  privilege never changes on a later login — confirmed live, logging
  out and back in (even a fully fresh Authentik + Harbor session, both
  logged out first) left the same unprivileged user untouched. Harbor
  only evaluates `oidc_admin_group`/`oidc_groups_claim` at the moment of
  auto-onboarding a brand-new user record, not on every login. The fix
  is deleting the stuck user so the next login re-provisions fresh —
  `registry/10-install.sh` now does this automatically for any
  OIDC-onboarded user still `sysadmin_flag=false`, every run, since in
  this single-admin homelab every real OIDC login is expected to end up
  in `authentik Admins`.
- A **third** real bug surfaced doing this deletion live: a browser still
  holding a session cookie for the just-deleted user crashed Harbor's
  own session lookup with a bare `500` (confirmed via `harbor-core`'s own
  log: `"user admin@home.arap not found"`) instead of a clean `401` —
  and nginx's `auth_request`-based SSO auto-redirect (see above) only
  maps `401` to the redirect, so the `500` reached the browser as a
  broken page instead of bouncing back to login. Fixed by flushing
  Harbor's Redis-backed session store whenever a stuck user gets
  deleted — safe: this only logs out active web-UI sessions, entirely
  separate from robot/AppRole/API credentials.

**Closing the bootstrap-order gap, found by an actual full destroy+recreate
(not a config regression):** this repo's own dependency order deploys
Vault and Harbor *before* idp (Vault -> Harbor -> one-time backfill -> idp
-> DefectDojo), which means on a from-scratch rebuild, `vault/10-install.sh`
and `registry/10-install.sh` both run their own SSO-wiring step before any
`idp/20-provision-oidc.sh` credential exists in Vault yet — each correctly,
gracefully skips itself (logs `"...hasn't run — skipping SSO wiring"`)
rather than erroring, so the rebuild still completes cleanly, just without
SSO wired for either. Nothing re-ran them afterward, so a genuinely clean
rebuild silently ended up with Vault unreachable via its SSO redirect port
and Harbor stuck on `db_auth`, discovered only by a human trying to log in
post-rebuild. `idp/10-install.sh` now closes this loop itself: after its
own deploy, it runs `20-provision-oidc.sh`, then re-invokes
`vault/10-install.sh` and `registry/10-install.sh` directly (both fully
idempotent — every other step in them finds its own prior work done and
skips it, so this only ever performs the SSO wiring step that was
previously skipped). This is why idp's own deploy now always takes
noticeably longer than just standing up Authentik itself.

- **DefectDojo: not wired, and can't be with this build.** The original
  plan assumed `DD_SOCIAL_AUTH_OIDC_*` settings (python-social-auth) would
  exist, based on older public DefectDojo documentation. Confirmed by
  directly grepping the actual cloned source at this pinned version
  (3.1.305): `settings.dist.py`, `requirements.txt`, and
  `INSTALLED_APPS` contain **zero** references to social-auth, SAML, or
  OIDC of any kind — this Community Edition build has no SSO mechanism
  built in at all. Not a bug in this repo's config; a real gap in the
  upstream artifact. DefectDojo stays on local username/password auth
  only, break-glass admin unaffected.

n8n's forward-auth via Authentik's outpost is unchanged from the original
plan — separable, deliberately not started here since it requires
`ingress/10-install.sh` to stop treating `n8n.${DOMAIN}` as pure L4
passthrough for that one hostname specifically, a real change to
ingress's core architecture that's worth confirming before touching.

**Two more real bugs, only found by actually logging in through a real
browser** — every API-level check above (discovery fetch, Harbor's own
`/system/oidc/ping`, generating a real Vault `auth_url`) passed cleanly
and none of them caught either of these:

- **Every OAuth2Provider silently allowed zero grant types.** Confirmed
  live in Authentik's own server log: `Invalid grant_type for provider` /
  `The request is otherwise malformed`, for Harbor, Vault, and
  DefectDojo's providers alike. The API accepts a provider-creation
  payload that omits `grant_types` without complaint, silently defaulting
  to `grant_types: []` — allows *nothing*, including the standard
  `authorization_code` flow every one of these integrations needs.
  `idp/20-provision-oidc.sh` now sets `grant_types: ['authorization_code',
  'refresh_token']` explicitly; the three already-created providers were
  patched live to match.
- **Vault's role was missing `oidc_scopes`.** `user_claim="email"` was
  set correctly from the start, but without `oidc_scopes="email,profile"`
  Vault only ever requests the bare `openid` scope, so Authentik's ID
  token never actually carried an `email` claim to check against — Vault
  rejected the very first real login with `claim "email" not found in
  token`. Fixed in `vault/10-install.sh`.

Both confirmed fixed via an actual Chrome session (not curl): Harbor's
"Login via OIDC Provider" button and Vault's OIDC method both now
complete end-to-end, land on real authenticated pages (Harbor's Projects
list showing `quarantine`/`trusted`, Vault's Dashboard), and a **second**
login attempt with an already-live Authentik session skips the
credential prompt entirely — the actual SSO behavior being asked for,
not just a working redirect. One more thing this surfaced: Harbor's
`oidc_auto_onboard` creates a **non-admin** user on first OIDC login —
granted `sysadmin_flag` via the API afterward, and confirmed it only
takes effect on a fresh login (an already-open session keeps whatever
permissions it had at login time, not a live-refreshed set).

Initially, no separate "custom SSO login page" seemed needed: Harbor and
Vault (and Authentik itself) each already show the same kind of page by
default — a normal username/password form alongside the SSO option, on
one screen. What was actually asked for afterward was narrower and more
specific: skip that choice screen entirely and go straight to Authentik
whenever there's no existing session, falling back to each app's normal
page only on failure. That's the auto-redirect work below — it
supersedes this paragraph.

## Note on the Harbor/Vault SSO auto-redirect

Two different mechanisms, chosen per app because their session models
are genuinely different — not one shared "portal" module (that idea was
considered and deliberately dropped: the actual ask, once narrowed down,
was just "redirect if not logged in," not a common embedding page).

- **Harbor** (`registry/10-install.sh`, inside Harbor's own nginx via the
  documented `/etc/nginx/conf.d/harbor.https.*.conf` extension point):
  Harbor's session is a real server-visible cookie (`sid`, HttpOnly,
  Secure), so the redirect is *conditional* on an actually-valid session,
  not just a present cookie. The first version checked `$cookie_sid =
  ""` directly — plausible, and it passed every curl test at the time
  (fresh container, no cookie at all) — but it was a real bug, only
  surfaced once the user actually tried it in their own browser: any
  *leftover* `sid` cookie (expired, from an earlier login, anything)
  still counts as "present" even though Harbor itself rejects it, so the
  redirect never fired and the user just saw Harbor's normal login
  screen again instead of bouncing to Authentik. Confirmed the exact
  mechanism live: a deliberately garbage `sid` cookie got a `200` from
  the naive check (proxied straight through) while Harbor's own
  `/api/v2.0/users/current` correctly returned `401` for that same
  cookie — the check was asking the wrong question. Fixed with nginx's
  `auth_request` module (already compiled into Harbor's nginx image)
  calling that same `/api/v2.0/users/current` endpoint — the identical
  "am I really logged in" check Harbor's own SPA uses — and only
  treating a `200` as "has a session"; anything else (401 for
  missing/expired/garbage cookies) redirects to `/c/oidc/login` via
  `error_page 401 = @sso_redirect`. Re-verified with the same garbage
  cookie afterward: now correctly redirects, and the redirect chain still
  reaches Authentik's real login page end to end.
- **Vault** (`vault/10-install.sh`, a standalone nginx sidecar, not a
  Harbor-style same-process extension): Vault's web UI keeps its auth
  token in the browser's own `localStorage` and sends it as a header —
  there is no cookie or any other server-visible signal nginx could check
  on first page load, so a Harbor-style conditional check isn't possible
  here at all.

  **First version, and why it was wrong.** A static page called Vault's
  own `auth/oidc/oidc/auth_url` API itself, read back the dynamic
  PKCE/state URL, and did a plain top-level `window.location.href`
  redirect straight to Authentik. This looked right — Authentik's own
  session being warm meant the whole thing completed silently — until a
  real login produced `Error: Cannot read properties of null (reading
  'postMessage')` on Vault's side. Root-caused by extracting and reading
  Vault's actual shipped UI JavaScript for this exact version (not
  guessed): Vault's OIDC login is fundamentally a **popup**-based flow —
  its real "Sign in" button opens the IdP in a popup via `window.open`,
  and the IdP's redirect back to Vault's own
  `/ui/vault/auth/oidc/oidc/callback` route unconditionally calls
  `window.opener.postMessage(...)` to hand the result back to the tab
  that opened it, then closes itself. Redirecting the *top-level page*
  straight to Authentik (what this used to do) means that callback route
  never runs inside a popup at all — `window.opener` is `null`, and
  Vault's own code crashes exactly as observed.

  Reimplementing Vault's popup + postMessage handshake was considered,
  and so was going further and reimplementing session establishment
  entirely (bypassing Vault's broken-for-this-case callback route,
  completing the OAuth exchange directly, and seeding a valid session by
  hand). Both were explicitly rejected after tracing the real cost:
  Vault's session is a single `localStorage` entry
  (`vault-<mount>☃<clusterId>`, `☃` genuinely being the field separator)
  whose value requires a `token/lookup-self` call for display metadata
  and an Ember-data-managed `clusterId` with no documented, stable way to
  obtain it — every bit of this is Vault's own private UI implementation
  detail, not a public API, and a future Vault upgrade could silently
  change any of it with zero warning until it's actually hit.

  **What it does instead**: `location = /` on the sidecar returns a
  plain `302` to Vault's own real login page with OIDC pre-selected —
  `/ui/vault/auth?with=oidc&role=default` (`?with=` and `&role=` are
  Vault's own documented query params for this). The user sees Vault's
  real page with OIDC already chosen, not a confusing method chooser, and
  one click on Vault's own already-correct "Sign in" button runs Vault's
  own real popup + postMessage + session-persistence code, completely
  unmodified. One extra click compared to a fully silent redirect, in
  exchange for zero custom login logic to maintain and zero dependency on
  Vault's undocumented internals.

  The sidecar's own port took two tries to get right. It first went on
  8201, which collides with Vault's own Raft/cluster port
  (`cluster_addr` in `vault.hcl`) — even in this single-node deployment
  with no real peers, Vault still binds it, confirmed live via
  `bind() to 0.0.0.0:8201 failed (98: Address already in use)` in
  nginx's error log and `ss -tlnp` showing the port owned by the `vault`
  process itself. Moved to 8202 (`vault/10-install.sh`,
  `incus/20-create-networks.sh`'s new ACL rule,
  `ingress/10-install.sh`'s vault upstream mapping) — every non-browser
  Vault consumer (AppRole logins, PKI issuance, every host-side script in
  this repo) keeps talking to vault:8200 directly, completely unaffected;
  only what a LAN *browser* gets routed to changes. One more bug
  surfaced fixing the first one: a blanket find-and-replace of `8201` ->
  `8202` across the affected files also silently rewrote Vault's own
  genuine `cluster_addr` line — cosmetic only (Vault always binds its
  actual cluster port at listener-port+1 regardless of what
  `cluster_addr` claims, confirmed live it stayed on 8201 the whole
  time), but left the config lying about its own bind port. Reverted that
  one line back to `:8201`, the honest value.

  A third bug, this one a real config-corruption incident: the
  `tls_min_version` addition below was first written into `vault.hcl`
  via an **unquoted** heredoc (`<<EOF`, not `<<'EOF'`) whose surrounding
  comment happened to contain backticks (`` `ss -tlnp` ``) — bash treats
  backticks inside an unquoted heredoc as a live command substitution, so
  it actually *executed* `ss -tlnp` and spliced its real output into the
  middle of the HCL file, breaking the parser (`error loading
  configuration ... expected: IDENT | STRING | ASSIGN | LBRACE got:
  NUMBER`) and crash-looping the whole service. Fixed by removing the
  backticks from the comment text; worth remembering generally in this
  codebase, since several other heredocs here interpolate
  `${VAULT_ADDRESS}`-style variables and can't switch to a quoted
  delimiter to sidestep the class of bug entirely.

Both directions were verified the same way before being trusted: in the
target container directly, over the real LAN path via
`curl --resolve <fqdn>:443:<LAN IP>` (proving the actual SNI-routed
ingress path works, not just loopback), and — for Vault — confirmed
working by the user in a real Chrome session. Harbor's equivalent Chrome
check is blocked by this environment's own sandboxed browser pane having
no route to the LAN at all (a plain IP navigate times out) — a tooling
limitation, not a sign of a problem, since the same redirect chain was
independently confirmed correct via curl down to Authentik's actual
rendered login page.

## Note on TLS hardening (TLS 1.2+ everywhere)

Audited every TLS termination point this repo controls for two things:
no plaintext HTTP reachable across a zone boundary, and an explicit
TLS 1.2+ floor (not just an assumed-safe default).

- **Harbor's nginx and DefectDojo's nginx** already explicitly set
  `ssl_protocols TLSv1.2 TLSv1.3;` in their own shipped configs —
  confirmed by reading the live config inside each container directly,
  no change needed.
- **Vault's own listener** (`vault.hcl`) had no explicit floor — Vault's
  built-in default is already TLS 1.2, but implicit-by-default isn't the
  same as guaranteed, so `tls_min_version = "tls12"` is now set
  explicitly in the `listener "tcp"` block.
- **Vault's SSO-redirect sidecar and the new LLM sidecar** (both new
  nginx configs written this round) set `ssl_protocols TLSv1.2 TLSv1.3;`
  explicitly from the start.
- **n8n (Node.js) and Authentik (Go)** have no config knob exposed for
  this at all — both rely on their runtime's own secure-by-default
  minimum (confirmed live: n8n's container runs Node v22.22.1, whose
  `tls` module has defaulted to TLS 1.2 minimum since Node 12; Authentik
  2026.5.6 is recent enough that its underlying Go runtime's default
  (TLS 1.2 minimum since Go 1.18) applies). Documented here rather than
  silently assumed, since there's genuinely nothing to configure.
- **A real gap found, not assumed away: the local LLM (Ollama) had no
  TLS at all.** Ollama itself doesn't support TLS termination, full
  stop, and its API (port 11434) was bound to `0.0.0.0` and reachable
  from every zone via the existing mgmt-acl rule — plain HTTP, in the
  clear, across a zone boundary. Fixed in `llm/10-install.sh`: Ollama is
  now bound to `127.0.0.1:11434` (loopback only), and a new nginx
  sidecar terminates TLS on port 11435 (self-signed cert, same bootstrap
  convention as DefectDojo/idp's own certs; `ssl_protocols TLSv1.2
  TLSv1.3;` explicit) and proxies through to it. Every consumer updated
  to match: `incus/20-create-networks.sh`'s ACL rule now opens 11435
  instead of 11434, and `scanning/40-ai-review.sh` /
  `ai_review_provider.py` now call `https://<llm>:11435` (with
  certificate verification intentionally skipped for this one self-signed
  cert — mgmt-zone-internal traffic only, no real MITM exposure, same
  documented exception class already used for DefectDojo/idp's own
  bootstrap certs elsewhere in this repo). Confirmed end-to-end: Ollama's
  plaintext port is no longer reachable cross-zone at all
  (`curl` from another container times out), the new HTTPS port is, and
  a real `/api/chat` call through the sidecar — the exact code path
  `ai_review_provider.py` uses — returns 200.
- **Ingress itself** does pure L4 TCP passthrough (`ssl_preread`,
  no TLS termination) for every SNI-routed hostname, so there is no
  separate ingress-level TLS config to harden — whatever version each
  backend above negotiates is exactly what the browser gets, unchanged
  end to end.

**Task #49 (root CA distribution / drop -k), completed with a deliberately
bounded scope**: every `curl -sk`/`VAULT_SKIP_VERIFY` call site was
surveyed (~56 total, across `registry/`, `vault/`, `n8n/`), but only the
ones that verify **Vault's** identity specifically were converted to real
verification — `lib.sh`'s new `trust_internal_ca <container-or-"">`
installs the CA into the deploying host's own trust store and/or a
given container's, and both `registry/10-install.sh` and
`n8n/10-install.sh` call it once early, then use plain `curl -s` (no
`-k`) for every subsequent call to `VAULT_URL`, host-side or from inside
that container. Harbor's, idp's, and DefectDojo's own **self-referential**
API calls deliberately keep `-k` — see the comment where each first
appears: those run during that service's own bootstrap, where the same
code path executes with a self-signed cert on a fresh install and a
PKI-issued one on every later idempotent re-run, and there's no real
MITM exposure to defend against for a container calling its own
externally-facing hostname resolved to itself. Vault's own loopback
health checks (127.0.0.1) also correctly stay `-k` — hostname
verification can't meaningfully apply there regardless.

A real bug surfaced doing this, not just Harbor's own cert-path issue
above: **every host-side script was connecting to Vault by raw IP**
(`resolve_host_ip vault`, not the hostname) — because the NUC host
itself has no DNS resolution for `*.${DOMAIN}` at all (confirmed live:
`getent hosts vault.${DOMAIN}` fails on the host, only containers
resolve it via `dns01`). Vault's cert only had a DNS SAN, so curl
correctly refused every one of those connections once `-k` was dropped
("no alternative certificate subject name matches target ipv4 address").
Fixed by adding `allow_ip_sans=true` to the `vault-listener` PKI role and
passing `ip_sans="${VAULT_ADDRESS}"` at issuance (both the one-time
initial swap and the daily renewal script) — safe here since Vault's
address is static in this deployment, not something that changes.
Confirmed live end-to-end after both fixes: `curl` (no `-k`) against
Vault by IP returns `200`, and a full `registry/10-install.sh` /
`n8n/10-install.sh` re-run completes cleanly with both services healthy.

## Note on local accounts and break-glass access

"Local accounts should be disabled unless it's for break-glass use, and
that credential must also be in Vault" doesn't mean quite the same thing
for all four in-scope services — worth being explicit about the actual
reasoning per service rather than applying one rule uniformly where it
doesn't fit:

- **Harbor**: local `admin` stays enabled. Harbor has no way to fully
  disable it even under `auth_mode=oidc_auth` — confirmed earlier this
  session, it's not something Harbor's own settings expose a toggle for.
  So this is already exactly the target state: SSO is the enforced
  primary path, local admin is break-glass by construction (not a choice
  this repo made), and the password already lives in Vault at
  `secret/data/registry/admin-creds` (confirmed live, `200`).
- **DefectDojo**: has no SSO at all in this build — Community Edition
  gap, confirmed by grepping the actual source, not a config bug (see
  "Note on the aspm/DefectDojo external hostname" and the SSO section
  above). Its local admin *is* the only path, not a break-glass exception
  to an SSO primary that doesn't exist here. Documenting this plainly
  rather than attempting to force a "disable" that would just lock out
  all access to the tool. Already in Vault at
  `secret/data/defectdojo/admin-creds` (confirmed live, `200`).
- **Vault**: the root token and unseal keys are the ultimate break-glass
  — and structurally can't be "stored in Vault" themselves (Vault can't
  hold the keys that unseal it before it's unsealed). They stay exactly
  where they already are: `/root/vault-init-credentials.json` inside the
  `vault` container, 600, root-only. AppRole (for machine consumers) and
  the OIDC `sso-admin` role (for human SSO login) are the actual daily-use
  paths — root token usage elsewhere in this repo was already removed in
  an earlier audit (`promote-image.sh`/`reject-image.sh` moved to a
  scoped AppRole). This is the one credential in the whole stack that's a
  necessary, structural exception to "everything lives in Vault," not an
  oversight.
- **Authentik**: the `akadmin` bootstrap superuser stays enabled as
  break-glass — if Authentik's own OIDC configuration ever breaks, it's
  the only way back in, since Authentik *is* the IdP everything else
  depends on. Already in Vault at `secret/data/idp/admin-creds`
  (confirmed live, `200`).

All four Vault paths referenced above were checked live (`curl` against
each, `200` for all) before writing this section, along with the robot
credentials (`secret/data/registry/robot-{push-quarantine,promote,pull-trusted}`)
and both apps' OIDC client secrets (`secret/data/idp/{harbor,vault}-oidc`)
— all present, nothing found missing in this pass.

## Note on the Vault SSO account's real permissions

The Authentik OIDC role for Vault originally inherited the built-in
`default` policy — enough to log in, not enough to actually see or do
anything once there (confirmed by the user: "vault information is not
available to this sso login account"). `root` was considered and
rejected (an auto-mode safety classifier itself declined to run that
write directly, which is the right call — `root` bypasses every ACL
Vault has). Instead, `vault/10-install.sh` now creates a scoped
`sso-admin` policy (`secret/*`, `pki/*`, `auth/*` with sudo,
`sys/mounts` read/list, `sys/policies/*`, `sys/health`, `identity/*`) and
assigns it to `auth/oidc/role/default` in place of `default` — broad
enough for real day-to-day admin work through the SSO account, without
the blanket bypass `root` would mean.

**Session length was also a real problem, not just permissions**: the
role's `ttl` was left at `1h` (Vault's own example value from its docs),
and the user hit "your auth token expired... you will need to
re-authenticate" within a single normal session of using the UI.
`token_max_ttl` stays at its 0/mount-default (~32 days) — this is just
the per-login session length — but `ttl` is now `12h`, plus
`token_no_default_policy=true` added to match the same hardening already
applied to the `runner`/`harbor`/`n8n` AppRoles. Applied both in
`vault/10-install.sh` and directly to the already-wired live role (the
script's own idempotency check would otherwise skip re-applying it on a
normal re-run, since it only checks whether the OIDC client_id matches).

## Note on a disk-full incident during CA distribution (task #49)

Worth recording since it corrupted trust-store state silently before
being caught: while distributing Vault's root CA to every container's
trust store, the NUC's root filesystem hit 100% used, which made
Vault's own audit-log write fail — and Vault fails every request
**closed** when it can't write its audit trail, including normally-public
unauthenticated endpoints like `pki/ca/pem`. That returned a JSON error
body (`{"errors":["internal error"]}`) instead of a real certificate,
which got written straight into two trust stores before the disk-full
condition was even noticed, breaking every subsequently-verified `curl`
call using them. Root-caused via `df -h` and `journalctl` before taking
any action; fixed by removing six of this session's own now-unneeded
Incus snapshots (freed ~40GB), manually correcting the two corrupted
trust-store files, and — the actual permanent fix —
`trust_internal_ca()` in `lib.sh` now validates any cert with
`openssl x509 -noout` before writing it anywhere, so a Vault error body
can never silently corrupt a trust store again.

## Note on secure-infra's own change control

Until now, `secure-infra` was local-only (a deliberate earlier call) —
which meant whatever was actually deployed on the host was just whatever
happened to be `rsync`'d there by hand, with no diff, history, or review
trail for it. Fixing a script meant either an ad-hoc edit-and-rsync cycle
or SSHing in and hand-editing files directly on the host — no real
change control.

Fixed by pushing `secure-infra` to a private GitHub repo, and making the
two SSH forced-command dispatchers (`registry/runner-dispatch.sh`, used
by the vendor-images GitHub Actions workflow; `registry/n8n-dispatch.sh`,
used by n8n's scheduled pipeline) `git pull --ff-only` the repo before
dispatching whatever action was actually requested. The host's clone
authenticates with its own read-only GitHub deploy key
(`~/.ssh/secure-infra-deploy-key`, generated on the host, never
transmitted) — matching every other credential in this repo, scoped to
exactly what it needs and nothing more. A fix to either dispatched
pipeline now goes through a normal commit + push, and the next dispatched
run picks it up automatically.

One easy-to-miss correctness requirement, worth calling out since it
almost got missed: n8n's own workflow inspects a dispatched stage's
**stdout** directly (comparing `evaluate-promotion`'s output against the
literal string `PROMOTE`) to decide whether to promote or reject. `git
pull`'s own output is redirected to stderr in both dispatchers
specifically so it can never land in that stream and corrupt the
comparison — confirmed live by isolating stdout with `2>/dev/null` and
checking it was genuinely empty before trusting this.

**Originally scoped narrower than this** — this section used to end here
saying infra deployment itself stayed a human-triggered SSH action, full
stop, since `10-install.sh` scripts do root-level things (create
containers, rewrite ACLs, write Vault policies) that a bad merge or
compromised action dependency shouldn't be able to trigger unattended.
That call was revisited: see "Note on secure-infra's CI/CD (version-check
and deploy)" below for what actually changed and why — the short version
is a **third**, more powerful forced-command verb was added
(`deploy-service <name>`, re-running a whole service's own
`10-install.sh` under `sudo`), deliberately scoped to exactly 4 named
services and gated behind an explicit human-supplied `workflow_dispatch`
input, not an automatic trigger.

## Note on secure-infra's CI/CD (version-check and deploy)

New workflow: `.github/workflows/version-check-and-upgrade.yml`, in
`secure-infra` itself (not `secure-pipeline` — this concerns
secure-infra's own pinned dependencies). Two genuinely separate jobs:

- **`check`** (scheduled, weekly, runs on a plain GitHub-hosted runner —
  it only ever polls public release APIs, never touches the LAN): reports
  each of Harbor/DefectDojo/Authentik's real upstream latest release
  against what's currently pinned, in the run's own summary. Purely
  informational — nothing gets deployed from this job. Vault is
  deliberately not checked here; its own deploy goes through the same
  manual job below regardless of whether its version actually changed.
- **`deploy`** (`workflow_dispatch`, needs the self-hosted runner to
  reach the NUC over SSH): a human explicitly supplies both `service`
  (vault/harbor/defectdojo/idp) and the exact `target_version` — that
  input *is* the review gate, there's no automatic path from "check found
  something" to "deploy ran it". If the version actually changed, the
  job updates the relevant config file(s) (fetching DefectDojo's matching
  commit SHA the same way this whole round's version table was built),
  commits, and pushes directly to `main`, then SSHes to the runner's own
  dispatcher to trigger the real deploy.

**The new forced-command verb this needed**: `runner-dispatch.sh` already
had `import-vendor <service>` (pull/scan/promote one already-vetted
image — a narrow, self-contained action). `deploy-service <name>` is a
materially bigger grant — it re-runs a whole service's own
`10-install.sh` under `sudo`, real root-level changes (container
creation, network ACLs, Vault policies), not just an image pull.
Deliberately scoped to exactly 4 named services
(`vault`/`harbor`/`defectdojo`/`idp`) via a lookup table, nothing else
reachable, and only ever triggered by an explicit human
`workflow_dispatch` input — never automatically.

**A residual risk worth naming plainly, found while building this, not
assumed away**: the host account this SSH key authenticates as (`super`)
already has completely unrestricted passwordless sudo (`sudo -l` shows
`NOPASSWD: ALL`) — a pre-existing condition of this deployment, not
something introduced here. That means the forced-command grammar in
`runner-dispatch.sh` is the *only* thing limiting what this key can
actually do on the host; there's no second layer (a scoped sudoers entry,
for instance) behind it. A misconfiguration of the dispatcher script
itself — not just a compromise of the SSH key — would mean full root on
the NUC. Restructuring the host's own sudo policy was judged out of
scope for this round, but it's the honest tradeoff being accepted, not
something to lose track of.

## What's next

Zones, DNS, registry, LAN ingress, the CI runner, DefectDojo, and filesystem
scanning across every deployed component are all running. Next: an
ingestion runner in `cicd-quarantine` for external vendor content, and
CA/IdP/IGA containers in `mgmt` alongside `dns01` and `defectdojo`. Each
follows the same pattern — add its host(s) to `config/dns/hosts.env`, write
`scripts/services/<name>/10-install.sh` sourcing `config/common.env` +
`config/networks/zones.env` + `config/dns/hosts.env` the same way the
existing service scripts do. Once the ingestion runner exists, its pulled
images become natural additions to `SCAN_TARGETS` in
`config/scanning.env` alongside the container-level scans already running.

The reusable scan workflows themselves live in the `secure-pipeline` repo
this runner serves, not here — see that repo for the actual pipeline
templates (vendor image scan, internal app scan, internal build image
scan, etc.), each callable via `workflow_call` from other repos.
