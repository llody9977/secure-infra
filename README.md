# secure-infra

Infrastructure-as-code for a network-segmented CI/CD pipeline: isolated
trust zones (management, CI/CD ingestion/trusted, internal app, external
app), each realized as an Incus-managed network with default-deny ACLs, plus
the services that live inside them (DNS and a single Harbor registry today;
CA/IdP/IGA and a CI runner follow the same pattern).

This repo is written to be **portable**: domain, subnets, and the per-host
service catalog are all config, not hardcoded in scripts. Point it at a
different environment by editing the three files in `config/` — see
[docs/CONFIGURATION.md](docs/CONFIGURATION.md).

## Layout

```
config/
  common.env              # domain, base OS image — the two globals every service needs
  networks/zones.env       # zone name -> network CIDR
  dns/hosts.env            # hostname -> zone + IP offset, for every service host
scripts/
  services/
    lib.sh                 # shared helpers (zone/host address math, existence checks)
    incus/
      10-install.sh         # install + minimally initialize Incus
      20-create-networks.sh # create the zone networks + default-deny ACLs
    dns/
      10-install.sh         # generate BIND9 config from config/*, stand up the DNS container
    registry/
      10-install.sh         # stand up the single Harbor registry (with Trivy) in cicd-trusted
docs/
  CONFIGURATION.md          # every configurable value, what it controls, how to retarget
  DEPLOYMENT.md             # how to run this against a host
```

## Trust zone model

Each zone is an isolated Incus network with default-deny ACLs — nothing
crosses a zone boundary unless an explicit allow rule exists. Today's zones:

| Zone | Purpose |
|---|---|
| `mgmt` | Shared core services — DNS, and later CA, IdP, IGA |
| `cicd-quarantine` | Untrusted-artifact ingestion (external vendor image/package scanning, before it's allowed to reach the registry) |
| `cicd-trusted` | The single Harbor registry (project `trusted`, immutable tags) and, later, the CI runner |
| `app-internal` | Internal-only application tier (web/app/db) |
| `app-external` | Public-facing application tier (web/app/db) |

The only cross-zone rule that exists so far: every zone can reach `mgmt` on
port 53 (DNS). Everything else stays deny-by-default until a real service
needs a specific, narrow exception.

## Quick start

See [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md).
