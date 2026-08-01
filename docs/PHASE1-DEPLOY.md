# Phase 1 — Network Placement + DNS: NUC Deployment

Scope: stand up the 5 trust-zone networks (Incus bridges + default-deny ACLs)
and the authoritative DNS server for `home.arap`, on the real Ubuntu 26.04
Asus NUC. Every script below ran to a clean, fully green result in a local
Ubuntu 26.04 test VM before being handed off here — same scripts, no rewrite
needed for the NUC.

## What's validated

| Piece | Status |
|---|---|
| Incus install + minimal init | Verified |
| 5 zone networks + default-deny ACLs (`mgmt`, `cicd-quarantine`, `cicd-trusted`, `app-internal`, `app-external`) | Verified — ACLs confirmed default-deny with only the DNS allow-rule open |
| DNS zone file (`db.home.arap`) + `named.conf.options`/`named.conf.local` | Verified — `named-checkzone`/`named-checkconf` pass |
| `dns01` container running *inside* the `mgmt` zone, bind9 active | Verified — resolved internal zone records (`ca.home.arap`, `registry.home.arap`, `int-web.home.arap`, etc.) and external names (forwarding) correctly from a client in a different zone |

## Prerequisites on the NUC

- Fresh Ubuntu 26.04 LTS Server install, has internet egress, SSH access.
- A regular sudo-capable user account (don't run everything as root).
- Know the NUC's physical uplink interface name (`ip addr` — usually `enp*`/`eno1`). The scripts don't touch it directly (Incus zone bridges are separate), but you should confirm it exists before starting so you know NAT egress has something to ride on.
- If `ufw` is enabled, either leave it disabled for now or be aware Incus manages its own nftables rules for the zone bridges — don't let ufw and Incus fight over the same chains. Simplest: `sudo ufw disable` until Phase 4 (admission control) revisits host firewalling deliberately.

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

## Verification

```bash
# Zones + ACLs
incus network list
incus network acl show mgmt-acl
incus network get app-internal security.acls.default.ingress.action   # expect: drop

# DNS container
incus list                       # dns01 should be RUNNING with 10.0.0.53
incus exec dns01 -- systemctl is-active bind9

# Resolution from inside a zone that isn't mgmt (proves the cross-zone
# ACL allow-rule for port 53 actually works, not just loopback)
incus launch images:ubuntu/26.04 test-client --network app-internal
sleep 10
incus exec test-client -- bash -c 'apt-get update -qq && apt-get install -y -qq dnsutils'
incus exec test-client -- dig @10.0.0.53 ca.home.arap +short         # expect: 10.0.0.10
incus exec test-client -- dig @10.0.0.53 registry.home.arap +short   # expect: 10.2.0.10
incus exec test-client -- dig @10.0.0.53 www.ubuntu.com +short       # expect: external IPs (forwarding works)
incus delete test-client --force
```

## Note on `dns01`'s AppArmor setting

`dns/10-install.sh` sets `raw.lxc: lxc.apparmor.profile=unconfined` on the
`dns01` container before starting it. This was required to work around an
AppArmor signal-mediation bug specific to running LXC containers nested
inside another VM (the local test environment) — it may not be necessary on
bare metal. It's scoped to this one container only, not host-wide, so it's
safe to leave as-is. If you want tighter confinement on the NUC, you can try
removing that line and see if `dns01` starts cleanly without it; add it back
if `systemctl is-system-running` inside the container never leaves `starting`.

If any container hangs on create/start for the same reason, `sudo dmesg |
grep -i apparmor | grep DENIED` confirms it, and `sudo systemctl restart
incus` followed by a retry is the first thing to try before touching
AppArmor settings.

## What's next (Phase 2 preview)

Once zones + DNS are confirmed running on the NUC: GitHub Actions
self-hosted runner (containerized, ephemeral, placed in `cicd-trusted`),
Harbor as the trusted registry + ingestion quarantine proxy (Zone 1/Zone 2
split from the design doc), and CA/IdP/IGA containers in `mgmt` alongside
`dns01`. Each gets its own provisioning script following the same pattern
as `00`–`02`.
