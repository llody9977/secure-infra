#!/usr/bin/env bash
# Single forced-command target for n8n's SSH key (see
# scripts/services/n8n/10-install.sh's authorized_keys entry). Whatever
# n8n's SSH client actually asked to run arrives in $SSH_ORIGINAL_COMMAND —
# this dispatcher is the only thing that ever actually executes, and it
# only acts on an exact match against the grammar below. Anything else is
# refused outright: no shell, no arbitrary arguments, nothing beyond what
# each named subcommand explicitly expects.
#
# Used to also dispatch Harbor's own quarantine->trusted promotion
# pipeline stages (scan-quarantine/evaluate-promotion/promote/reject) —
# removed along with Harbor's decommission; n8n's scheduled workflow now
# only ever triggers run-all (host/image vulnerability scanning into
# DefectDojo, unrelated to Harbor).
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"

# Always run the latest committed version of this whole repo, not
# whatever happened to be rsynced here last — the actual point of
# pushing secure-infra to GitHub for real change control. Fast-forward
# only: this clone never has local commits of its own, so anything else
# means something unexpected happened and should fail loudly rather than
# silently diverge. Output redirected to stderr, not left on stdout,
# matching this dispatcher's own established convention.
GIT_SSH_COMMAND="ssh -i ${HOME}/.ssh/secure-infra-deploy-key -o IdentitiesOnly=yes -o StrictHostKeyChecking=accept-new" \
    git -C "$(git rev-parse --show-toplevel)" pull --ff-only origin main >&2

CMD="${SSH_ORIGINAL_COMMAND:-}"

case "$CMD" in
    "run-all")
        exec ../scanning/run-all.sh
        ;;
    *)
        echo "n8n-dispatch: command not allowed: '$CMD'" >&2
        exit 1
        ;;
esac
