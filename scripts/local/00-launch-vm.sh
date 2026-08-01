#!/usr/bin/env bash
# Mac-only: launches an Ubuntu 26.04 Multipass VM to test the provisioning
# scripts before they ever touch the real NUC server. Nothing here talks to
# the NUC — it's a fully local, throwaway VM.
set -euo pipefail

VM_NAME="${1:-cicd-dev}"
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"

if ! command -v multipass >/dev/null 2>&1; then
    echo "multipass not found — install with: brew install --cask multipass" >&2
    exit 1
fi

if multipass info "$VM_NAME" >/dev/null 2>&1; then
    echo "[launch-vm] '$VM_NAME' already exists"
else
    echo "[launch-vm] launching Ubuntu 26.04 VM '$VM_NAME'"
    multipass launch 26.04 --name "$VM_NAME" --cpus 4 --memory 8G --disk 30G
fi

# `multipass mount` (sshfs) has known UID-mapping bugs that silently produce
# an empty view inside the VM on some host/VM combos. A one-shot recursive
# transfer is slower to refresh but actually reliable — re-run this script
# any time the local scripts change and want to be re-synced.
echo "[launch-vm] copying $REPO_ROOT into the VM at ~/secure-infra"
multipass exec "$VM_NAME" -- rm -rf /home/ubuntu/secure-infra
multipass transfer -r "$REPO_ROOT" "$VM_NAME":/home/ubuntu/

cat <<EOF
[launch-vm] ready. Next:
  multipass shell $VM_NAME
  cd secure-infra/scripts/provision
  sudo ./00-install-incus.sh
  # log out/in of the shell once (group membership), then:
  ./01-create-networks.sh
  ./02-install-dns.sh
EOF
