# secure-infra

> **Disclaimer**: this is a personal homelab project, built and run against
> my own home network, to learn and demonstrate how a secure CI/CD
> supply-chain pipeline (network segmentation, image quarantine/promotion,
> cryptographic signing, SBOM attestation, EPSS/KEV-based risk scoring) can
> be built from scratch. It is not a commercial product, not a hosted
> service, and not offered or supported for anyone else's production use.
> Everything here is provided as-is, with no warranty. Vendor container
> images republished from this repo's pipeline (Harbor, PostgreSQL, Valkey,
> Authentik, HashiCorp Vault) remain under their own original upstream
> licenses — in particular, the HashiCorp Vault image is licensed under the
> Business Source License 1.1; this project is not affiliated with, and its
> use here is not endorsed by, HashiCorp or IBM.

Infrastructure-as-code for a network-segmented CI/CD pipeline: isolated
trust zones (management, CI/CD ingestion/trusted, internal app, external
app), each realized as an Incus-managed network with default-deny ACLs, plus
the services that live inside them — DNS, a single Harbor registry, LAN
ingress, an ephemeral GitHub Actions runner, DefectDojo as the
vulnerability/inventory oversight SSOT, and Trivy filesystem scanning across
every deployed component, enriched with EPSS/CISA-KEV/ransomware signal and
asset criticality for residual-risk prioritization, today; CA/IdP/IGA and an
ingestion runner follow the same pattern.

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
  dns/lan-exposed.env      # hostnames that resolve to the LAN address (not internal IP) via ingress
  runner.env               # GitHub owner/repo + App ID/installation ID for the CI runner
  defectdojo.env           # DefectDojo version pin (git tag + verified commit)
  vault.env                # Vault version pin + Shamir key-shares/threshold + KV mount path
  llm.env                  # Ollama version pin + model tag for the AI-review pipeline
  n8n.env                  # n8n version pin + digest
  app_criticality.env      # per-app criticality + internet-facing flag for the promotion pipeline
  scanning.env             # Trivy version pin + which containers get scanned
scripts/
  services/
    lib.sh                 # shared helpers (zone/host address math, existence checks)
    incus/
      10-install.sh         # install + minimally initialize Incus
      20-create-networks.sh # create the zone networks + default-deny ACLs
    dns/
      10-install.sh         # generate BIND9 config from config/*, stand up the DNS container
    registry/
      10-install.sh                 # stand up Harbor (with Trivy) in cicd-trusted: quarantine + trusted projects, RBAC robots
      26-scan-quarantine-image.sh   # trivy-scan a quarantine artifact by reference, enrich, import into DefectDojo
      30-evaluate-promotion.py      # decide promote/reject: hard-reject/auto-promote thresholds, else AI review
      30-evaluate-promotion.sh      # wraps the above with DefectDojo/LLM config resolution
      promote-image.sh              # copy quarantine/<repo:tag> -> trusted, using the 'promote' robot's Vault creds
      reject-image.sh               # delete a rejected artifact from quarantine
      n8n-dispatch.sh                # n8n's forced-command target: allow-lists run-all/scan/evaluate/promote/reject
    ingress/
      10-install.sh         # the one LAN-facing container: TCP passthrough (443) + local DNS override (53)
    runner/
      10-install.sh         # ephemeral GitHub Actions runner: register -> run one job -> deregister -> repeat
    defectdojo/
      10-install.sh         # stand up DefectDojo (docker-compose) in mgmt, the scan-results SSOT
    vault/
      10-install.sh         # stand up Vault in mgmt: init, unseal, enable KV v2 + AppRole auth
    llm/
      10-install.sh         # stand up Ollama in mgmt, pull the pinned model (CPU-only inference)
    n8n/
      10-install.sh         # stand up n8n in mgmt; SSHes into this host to run the scan pipeline
    scanning/
      10-install-trivy.sh          # install Trivy inside every scanned container
      20-scan-and-import.sh        # trivy fs scan each container, import results into DefectDojo
      25-scan-images.sh            # trivy image scan of registry/defectdojo's actual Docker images
      30-enrich-findings.sh        # layer in EPSS/KEV/ransomware/reachability + asset criticality
      detect-reachable-packages.sh # pushed into each container by 30-*; best-effort reachability signal
      enrich_findings.py           # stdlib-only EPSS/KEV matching + DefectDojo API enrichment
      run-all.sh                   # chains all four scan steps — the command n8n's key is restricted to
      40-ai-review.sh              # LLM-assisted triage of Critical/High findings (suggest-only by default)
      40-ai-review.py              # orchestrator: fetch findings, review, tag + note, narrow auto-act rule
      ai_review_provider.py        # pluggable LLM call — defaults to the local Ollama model
docs/
  CONFIGURATION.md          # every configurable value, what it controls, how to retarget
  DEPLOYMENT.md             # how to run this against a host
```

## Trust zone model

Each zone is an isolated Incus network with default-deny ACLs — nothing
crosses a zone boundary unless an explicit allow rule exists. Today's zones:

| Zone | Purpose |
|---|---|
| `mgmt` | Shared core services — DNS, DefectDojo (scan/vulnerability oversight), Vault (secrets), a local LLM (AI-assisted triage), n8n (scheduled scan orchestration), and later CA, IdP, IGA |
| `cicd-quarantine` | Untrusted-artifact ingestion (external vendor image/package scanning, before it's allowed to reach the registry) |
| `cicd-trusted` | The single Harbor registry (project `trusted`, immutable tags) and the ephemeral CI runner |
| `app-internal` | Internal-only application tier (web/app/db) |
| `app-external` | Public-facing application tier (web/app/db) |
| `ingress` | The only zone with a foot on the physical LAN — one container, TCP-passthrough only, no other zone is ever directly reachable from outside the host |

Cross-zone rules that exist so far: every zone can reach `mgmt` on port 53
(DNS), port 8443 (DefectDojo's scan-import API), port 8200 (Vault's API),
port 11434 (the local LLM's API), and port 5678 (n8n's API/editor), and
`ingress` can reach `cicd-trusted` on port 443 (fronting the registry).
Everything else stays deny-by-default until a real service needs a
specific, narrow exception.

## Quick start

See [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md).
