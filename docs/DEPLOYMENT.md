# Deployment

Applies to any Ubuntu 26.04 host this repo targets — a bare-metal container
host, a VM, whatever `config/` currently points at (see
[CONFIGURATION.md](CONFIGURATION.md) for what's configurable).

## What gets deployed

- Incus, minimally initialized, with the stock flat bridge removed from the
  default profile (containers should only ever attach to a named zone
  network, never a flat unmanaged one).
- One Incus network per zone in `config/networks/zones.env`, each with a
  default-deny ACL. The only cross-zone rule created so far: every zone can
  reach `mgmt` on port 53.
- A DNS container (`dns01`) inside whichever zone `config/dns/hosts.env`
  places it in, serving the domain from `config/common.env` — config
  generated fresh from `config/*` on every run, not committed as a static
  per-domain file.
- A single Harbor registry (`registry`, with Trivy scanning) in
  `cicd-trusted`, project `trusted` with an immutable-tag rule. This is the
  only registry in the architecture — nothing is pushed here until it's
  already passed the CI gate (build → scan → push, never push → promote),
  so presence in the registry means approved. The `cicd-quarantine` zone is
  reserved for a future ingestion runner that pulls and scans *external*
  vendor content before it's allowed to reach this same registry.
- An `ingress` container: the only thing in this architecture with a foot on
  the physical LAN, running two small single-purpose services. nginx does
  plain TCP passthrough for 443 (no TLS termination — clients see the real
  backend's cert unchanged), fronting the registry via one narrow, explicit
  ACL exception on `cicd-trusted-acl` (ingress zone → port 443 only) — no
  other zone gained any new reachability from this. A local `dnsmasq`
  answers DNS for the LAN: hosts listed in `config/dns/lan-exposed.env`
  (just `registry` today) resolve to the host's own LAN address instead of
  their true internal IP, since that's the only address a LAN client can
  actually reach; everything else forwards through to `dns01` and gets the
  real answer. Both services reach the LAN via Incus proxy devices that
  make the host's physical interface forward ports 443 and 53 into this
  one container.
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
./registry/10-install.sh
./ingress/10-install.sh   # only if you want the registry reachable from the LAN

# Runner: create the GitHub App first (see "Setting up the CI runner's
# GitHub App" below), then copy its private key onto this host before
# running the script:
#   scp ~/Downloads/<app-name>.*.private-key.pem <this-host>:secure-pipeline-runner-key.pem
./runner/10-install.sh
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
curl -sk -o /dev/null -w '%{http_code}\n' https://<nuc-lan-ip>/api/v2.0/systeminfo   # expect: 200
dig @<nuc-lan-ip> registry.<domain> +short         # expect: the NUC's LAN IP, not registry's internal IP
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
   `secure-pipeline-runner-key.pem` in the deploying user's home directory,
   then run `runner/10-install.sh` — it pushes the key into the container,
   chmods it 600, deletes the host-side copy, and never touches it again
   except to read it for signing.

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
data, not the registry itself. Exposing a second service later means one
more `server {}` block in `ingress`'s nginx config plus one more narrow ACL
rule on that service's zone — never a change to how `ingress` itself is
reached.

## What's next

Zones, DNS, registry, LAN ingress, and the CI runner are all running. Next:
an ingestion runner in `cicd-quarantine` for external vendor content, and
CA/IdP/IGA containers in `mgmt` alongside `dns01`. Each follows the same
pattern — add its host(s) to `config/dns/hosts.env`, write
`scripts/services/<name>/10-install.sh` sourcing `config/common.env` +
`config/networks/zones.env` + `config/dns/hosts.env` the same way the
existing service scripts do.

The reusable scan workflows themselves live in the `secure-pipeline` repo
this runner serves, not here — see that repo for the actual pipeline
templates (vendor image scan, internal app scan, internal build image
scan, etc.), each callable via `workflow_call` from other repos.
