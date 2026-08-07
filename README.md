# secure-infra

> **Disclaimer**: this is a personal homelab project, built and run against
> my own home network, to learn and demonstrate how a secure CI/CD
> supply-chain pipeline (network segmentation, image quarantine/promotion,
> cryptographic signing, SBOM attestation, EPSS/KEV-based risk scoring) can
> be built from scratch. It is not a commercial product, not a hosted
> service, and not offered or supported for anyone else's production use.
> Everything here is provided as-is, with no warranty. Vendor container
> images republished from this repo's own GHCR pipeline (PostgreSQL, Valkey,
> Authentik, HashiCorp Vault) remain under their own original upstream
> licenses — in particular, the HashiCorp Vault image is licensed under the
> Business Source License 1.1; this project is not affiliated with, and its
> use here is not endorsed by, HashiCorp or IBM.

Infrastructure-as-code for a network-segmented CI/CD pipeline: isolated
trust zones (management, CI/CD ingestion/trusted, internal app, external
app), each realized as an Incus-managed network with default-deny ACLs, plus
the services that live inside them — DNS, Authentik as the SSO identity
provider, LAN ingress, an ephemeral GitHub Actions runner, DefectDojo as the
vulnerability/inventory oversight SSOT, HashiCorp Vault as the secrets/PKI
backbone, and Trivy filesystem scanning across every deployed component,
enriched with EPSS/CISA-KEV/ransomware signal and asset criticality for
residual-risk prioritization.

Third-party images (Vault, Postgres, Valkey, Authentik, DefectDojo's own
built images) are scanned, evaluated against a deterministic KEV/EPSS/
ransomware policy, keylessly signed (Sigstore/GitHub OIDC), SBOM-attested,
and published to GHCR entirely via GitHub Actions
(`.github/workflows/`, `.github/scripts/`) — see the GitHub Releases page
for a per-image record of what was scanned, signed, and why it was
promoted. This replaced an earlier self-hosted Harbor-based quarantine/
promotion pipeline, which is being decommissioned (see
`docs/DEPLOYMENT.md`'s Harbor-decommission notes) after a burn-in period;
`scripts/services/registry/` and the `harbor:*` entries still in
`config/vendor_images.env` are that legacy pipeline, kept only until the
burn-in period ends, not a second active mechanism.

This repo is written to be **portable**: domain, subnets, and the per-host
service catalog are all config, not hardcoded in scripts. Point it at a
different environment by editing the three files in `config/` — see
[docs/CONFIGURATION.md](docs/CONFIGURATION.md).

## Layout

```
.github/
  workflows/
    _scan-sign-publish.yml        # reusable: pull -> trivy scan -> evaluate -> (if PROMOTE) keyless-sign + release
    vendor-images-ghcr.yml        # matrix driver over config/vendor_images.env, calls _scan-sign-publish.yml
    defectdojo-images-ghcr.yml    # builds defectdojo-django/nginx from source (no upstream ref to pull), then the same scan/sign/release flow
    version-check-and-upgrade.yml # weekly upstream-version check + human-triggered deploy-service dispatch
  scripts/
    evaluate-promote.sh           # shared: flattens app_criticality.env, calls 30-evaluate-promotion.py --trivy-json
    sign-and-attest-keyless.sh    # cosign sign + syft SBOM attest, keyless (Sigstore/GitHub OIDC)
    check-tag-immutable.sh        # refuses to overwrite an existing GHCR tag with different content
    create-release.sh             # per-image GitHub Release: pull/verify commands, vuln table, trivy+SBOM assets
    format-vuln-table.py          # renders the per-severity + top-findings table create-release.sh embeds
    record-to-defectdojo.sh       # best-effort, non-blocking: posts scan results to DefectDojo for dashboard/history
    install-tools.sh              # pinned trivy/skopeo/cosign/syft install for GitHub-hosted runners
    build-vendor-matrix.py        # parses config/vendor_images.env into the matrix driver's JSON input
config/
  common.env              # domain, base OS image — the two globals every service needs
  networks/zones.env       # zone name -> network CIDR
  dns/hosts.env            # hostname -> zone + IP offset, for every service host
  dns/lan-exposed.env      # hostnames that resolve to the LAN address (not internal IP) via ingress
  runner.env               # GitHub owner/repo + App ID/installation ID for the CI runner
  cosign.env               # cosign/syft version pins + the keyless-verify OIDC issuer/identity regexp
  vendor_images.env        # service:image-name:upstream-ref manifest the GHCR pipeline publishes from
  defectdojo.env           # DefectDojo version pin (git tag + verified commit)
  vault.env                # Vault version pin + Shamir key-shares/threshold + KV mount path
  idp.env                  # Authentik version pin + image reference
  llm.env                  # Ollama version pin + model tag for the filesystem-scan triage pipeline
  n8n.env                  # n8n version pin + digest
  app_criticality.env      # per-app criticality + internet-facing flag for the promotion pipeline
  scanning.env             # Trivy version pin + which containers get scanned
scripts/
  services/
    lib.sh                 # shared helpers (zone/host address math, existence checks, keyless verify)
    incus/
      10-install.sh         # install + minimally initialize Incus
      20-create-networks.sh # create the zone networks + default-deny ACLs
    dns/
      10-install.sh         # generate BIND9 config from config/*, stand up the DNS container
    registry/
      # Legacy: the self-hosted Harbor-based quarantine/promotion pipeline
      # this repo used before the GHCR + GitHub Actions pipeline above.
      # Being decommissioned after a burn-in period (see docs/DEPLOYMENT.md)
      # -- not a second active image pipeline running alongside the new one.
      10-install.sh                 # stand up Harbor (with Trivy) in cicd-trusted: quarantine + trusted projects, RBAC robots
      26-scan-quarantine-image.sh   # trivy-scan a quarantine artifact by reference, enrich, import into DefectDojo
      30-evaluate-promotion.py      # decide promote/reject: deterministic KEV/EPSS/ransomware policy (shared with the GHCR pipeline via --trivy-json mode)
      30-evaluate-promotion.sh      # wraps the above with DefectDojo config resolution
      promote-image.sh              # copy quarantine/<repo:tag> -> trusted, using the 'promote' robot's Vault creds
      reject-image.sh               # delete a rejected artifact from quarantine
      n8n-dispatch.sh                # n8n's forced-command target: allow-lists run-all/scan/evaluate/promote/reject
    ingress/
      10-install.sh         # the one LAN-facing container: TCP passthrough (443) + local DNS override (53)
    runner/
      10-install.sh         # ephemeral GitHub Actions runner: register -> run one job -> deregister -> repeat
    idp/
      10-install.sh          # stand up Authentik (docker-compose) in mgmt: the SSO identity provider
      20-provision-oidc.sh   # provision OIDC applications for defectdojo/vault (and, while still running, harbor)
    defectdojo/
      10-install.sh         # stand up DefectDojo (docker-compose) in mgmt, the scan-results SSOT
    vault/
      10-install.sh         # stand up Vault (containerized) in mgmt: init, unseal, PKI engine, KV v2 + AppRole auth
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
      40-ai-review.sh              # LLM-assisted triage of Critical/High findings from filesystem scans (suggest-only by default)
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
| `mgmt` | Shared core services — DNS, Authentik (SSO identity provider), DefectDojo (scan/vulnerability oversight), Vault (secrets/PKI), a local LLM (filesystem-scan triage), n8n (scheduled scan orchestration + the legacy Harbor pipeline's webhook target) |
| `cicd-quarantine` | Reserved, still unused (a future external-vendor ingestion runner) |
| `cicd-trusted` | The ephemeral GitHub Actions self-hosted runner, and (legacy, being decommissioned) the Harbor registry |
| `app-internal` | Internal-only application tier (web/app/db) |
| `app-external` | Public-facing application tier (web/app/db) |
| `ingress` | The only zone with a foot on the physical LAN — one container, TCP-passthrough only, no other zone is ever directly reachable from outside the host |

Cross-zone rules that exist so far: every zone can reach `mgmt` on port 53
(DNS), port 8443 (DefectDojo's scan-import API), port 8200 (Vault's API),
port 11434 (the local LLM's API), and port 5678 (n8n's API/editor), and
`ingress` can reach `cicd-trusted` on port 443 (fronting the legacy Harbor
registry — this rule goes away entirely once Harbor is decommissioned,
since the GHCR pipeline needs no inbound LAN exception at all). Everything
else stays deny-by-default until a real service needs a specific, narrow
exception.

## Quick start

See [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md).
