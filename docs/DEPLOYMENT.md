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
```

Both `incus/20-create-networks.sh` and `dns/10-install.sh` are idempotent —
re-running them after editing `config/` picks up the change (new zone, new
host, different domain) without erroring on things that already exist.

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
```

(`<dns01-address>` and `<domain>` come from your `config/` — see
CONFIGURATION.md for how they're derived.)

## Note on `dns01`'s AppArmor setting

`dns/10-install.sh` sets `raw.lxc: lxc.apparmor.profile=unconfined` on the
`dns01` container before starting it. This was required to work around an
AppArmor signal-mediation bug specific to running LXC containers nested
inside another VM (encountered during development, in a local test
environment) — it may not be necessary on bare metal. It's scoped to this
one container only, not host-wide, so it's safe to leave as-is. If you want
tighter confinement, try removing that line and confirm `dns01` starts
cleanly without it; add it back if `systemctl is-system-running` inside the
container never leaves `starting`.

If any container hangs on create/start for the same reason: `sudo dmesg |
grep -i apparmor | grep DENIED` confirms it, and `sudo systemctl restart
incus` followed by a retry is the first thing to try before touching
AppArmor settings.

## What's next

Once zones + DNS are running: a GitHub Actions self-hosted runner
(containerized, ephemeral, placed in `cicd-trusted`), Harbor as the trusted
registry plus the ingestion quarantine proxy, and CA/IdP/IGA containers in
`mgmt` alongside `dns01`. Each follows the same pattern — add its host(s) to
`config/dns/hosts.env`, write `scripts/services/<name>/10-install.sh`
sourcing `config/common.env` + `config/networks/zones.env` +
`config/dns/hosts.env` the same way `dns/10-install.sh` does.
