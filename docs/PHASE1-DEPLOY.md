# Phase 1 — Network Placement + DNS: NUC Deployment

Scope: stand up the 5 trust-zone networks (Incus bridges + default-deny ACLs)
and the authoritative DNS server for `home.arap`, on the real Ubuntu 26.04
Asus NUC. Everything here was written and tested against an Ubuntu 26.04
Multipass VM on macOS first — same scripts, no rewrite needed.

## What's validated vs. what to double-check on first run

| Piece | Status |
|---|---|
| Incus install + minimal init | Verified on Multipass VM |
| 5 zone networks + default-deny ACLs (`mgmt`, `cicd-quarantine`, `cicd-trusted`, `app-internal`, `app-external`) | Verified on Multipass VM |
| DNS zone file (`db.home.arap`) + `named.conf.options`/`named.conf.local` | Verified — `named-checkzone`/`named-checkconf` pass, and resolution was tested end-to-end (internal records + external forwarding both work) |
| `dns01` container actually running *inside* the `mgmt` zone | **Not verified locally.** Container creation hung repeatedly in the Multipass test VM due to a known AppArmor/LXC nested-virtualization issue (confirmed via `dmesg`: AppArmor denying signal delivery between the container's confined systemd and its own children — a documented problem specific to running LXC containers inside another VM). This is a test-environment artifact, not a script bug — the same `02-install-dns.sh` script should work normally on bare metal. **Verify this step carefully on first NUC run** (see the checkpoint below) and stop if it hangs the same way. |

## Prerequisites on the NUC

- Fresh Ubuntu 26.04 LTS Server install, has internet egress, SSH access.
- A regular sudo-capable user account (don't run everything as root).
- Know the NUC's physical uplink interface name (`ip addr` — usually `enp*`/`eno1`). The scripts don't touch it directly (Incus zone bridges are separate), but you should confirm it exists before starting so you know NAT egress has something to ride on.
- If `ufw` is enabled, either leave it disabled for now or be aware Incus manages its own nftables rules for the zone bridges — don't let ufw and Incus fight over the same chains. Simplest: `sudo ufw disable` until Phase 4 (admission control) revisits host firewalling deliberately.

## Steps

```bash
git clone <this-repo-url> secure-infra
cd secure-infra/scripts/provision

sudo ./00-install-incus.sh
# Log out and back in (or `newgrp incus-admin`) so your user picks up
# incus-admin group membership before continuing.

./01-create-networks.sh
./02-install-dns.sh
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

## If `dns01` (or any container) hangs on create/start

This happened repeatedly in the Multipass test VM and was traced to AppArmor
signal-mediation denials nested LXC containers hit. On bare metal this
shouldn't occur, but if it does:

1. `sudo dmesg | grep -i apparmor | grep DENIED` — confirms the same symptom.
2. `sudo systemctl restart incus` then retry once (clears any stuck daemon-side state).
3. As a last resort, `incus config set <name> raw.lxc "lxc.apparmor.profile=unconfined"` before starting — bypasses AppArmor confinement for that container. Only do this if the daemon restart doesn't fix it; don't apply it pre-emptively.

## What's next (Phase 2 preview)

Once zones + DNS are confirmed running on the NUC: GitHub Actions
self-hosted runner (containerized, ephemeral, placed in `cicd-trusted`),
Harbor as the trusted registry + ingestion quarantine proxy (Zone 1/Zone 2
split from the design doc), and CA/IdP/IGA containers in `mgmt` alongside
`dns01`. Each gets its own provisioning script following the same pattern
as `00`–`02`.
