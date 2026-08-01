# Configuration reference

All environment-specific values live in `config/`. Scripts read these files;
nothing environment-specific should ever need editing inside a script. To
deploy this repo against a different environment, edit these three files —
that's the whole retargeting surface.

## `config/common.env`

| Variable | Meaning |
|---|---|
| `DOMAIN` | Internal DNS domain, e.g. `home.arap`. Used as the BIND zone name and every host's FQDN suffix. |
| `IMAGE` | Incus image reference used for every container this repo creates, e.g. `images:ubuntu/26.04`. |

## `config/networks/zones.env`

One `ZONES` variable: a space-separated list of `name:network_cidr` pairs,
e.g.:

```
ZONES="mgmt:10.0.0.0/16 cicd-quarantine:10.1.0.0/16 ..."
```

- Zones do **not** need to share a common supernet — ACL/allow-list sources
  are generated from this list (`all_zone_cidrs` in `scripts/services/lib.sh`),
  not assumed to fit inside one big range.
- **Convention:** each zone's network address must end in `.0` (e.g.
  `10.0.0.0/16`, not `10.0.5.0/16`). The bridge gateway is derived as that
  network address with the last octet set to `1`; per-host IPs
  (`config/dns/hosts.env`) are the same network address with the last octet
  set to the host's assigned offset. This holds for `/16` or `/24` zones. If
  you need something more exotic (variable-length subnetting, non-`.0`
  bases), extend `zone_gateway()`/`host_ip()` in `scripts/services/lib.sh` —
  don't hand-edit computed addresses elsewhere.

## `config/dns/hosts.env`

One `HOSTS` variable: a newline-separated list of `hostname:zone:host_octet`
entries — the full service catalog. Every host that needs a static IP and a
DNS record goes here, e.g.:

```
HOSTS="
dns01:mgmt:53
ca:mgmt:10
registry:cicd-trusted:10
"
```

`scripts/services/dns/10-install.sh` regenerates the BIND zone file and
every container's static IP assignment from this list — add a line here
before writing a new service's install script, rather than inventing an IP
inside that script.

## Retargeting to a new environment

1. Edit `DOMAIN` in `config/common.env`.
2. Edit or replace the zone list in `config/networks/zones.env` (any CIDRs,
   any number of zones).
3. Edit `config/dns/hosts.env` to match whatever hosts the new environment
   actually needs.
4. Run the scripts in `scripts/services/` in order (see
   [DEPLOYMENT.md](DEPLOYMENT.md)) — no script edits required.

This was verified by generating the full BIND config against a
`corp.example` domain with non-contiguous `/24` subnets and confirming every
generated file (zone file, ACLs, gateway/host addresses) matched — no
leftover references to the original `home.arap` deployment.
