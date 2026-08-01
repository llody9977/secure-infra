#!/usr/bin/env bash
# Runs the full scan pipeline in order: OS-level scan, Docker image scan,
# residual-risk enrichment, then AI-assisted triage. This is the single
# command n8n's scheduled workflow invokes over SSH — see
# scripts/services/n8n/10-install.sh, which restricts n8n's SSH key to
# running *only* this exact command (forced-command in authorized_keys),
# not arbitrary access to this host.
set -euo pipefail
exec </dev/null
cd "$(dirname "${BASH_SOURCE[0]}")"

./20-scan-and-import.sh
./25-scan-images.sh
./30-enrich-findings.sh
./40-ai-review.sh
