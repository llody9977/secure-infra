#!/usr/bin/env bash
# Single forced-command target for n8n's SSH key (see
# scripts/services/n8n/10-install.sh's authorized_keys entry). Whatever
# n8n's SSH client actually asked to run arrives in $SSH_ORIGINAL_COMMAND —
# this dispatcher is the only thing that ever actually executes, and it
# only acts on an exact match against the grammar below. Anything else is
# refused outright: no shell, no arbitrary arguments, nothing beyond what
# each named subcommand explicitly expects. This is what lets n8n trigger
# the quarantine->trusted promotion pipeline's individual stages (needed
# now that it's more than the single run-all.sh action it started with)
# while keeping the same "this key can only ever do specific pre-approved
# things" property the original forced-command had.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"

# Always run the latest committed version of this whole repo, not
# whatever happened to be rsynced here last — the actual point of
# pushing secure-infra to GitHub for real change control. Fast-forward
# only: this clone never has local commits of its own, so anything else
# means something unexpected happened and should fail loudly rather than
# silently diverge. Output redirected to stderr specifically, not left on
# stdout: n8n's own workflow inspects a dispatched stage's stdout
# directly (comparing evaluate-promotion's output against the literal
# string "PROMOTE") — anything this pull prints has to stay off stdout or
# it would corrupt that comparison.
GIT_SSH_COMMAND="ssh -i ${HOME}/.ssh/secure-infra-deploy-key -o IdentitiesOnly=yes -o StrictHostKeyChecking=accept-new" \
    git -C "$(git rev-parse --show-toplevel)" pull --ff-only origin main >&2

CMD="${SSH_ORIGINAL_COMMAND:-}"

# The one place n8n-controlled input reaches a shell command argument, so
# it's validated here before being handed to any script — lowercase
# alnum/-/_/. for the repo, matching Harbor's own repo/tag naming rules.
REF_PATTERN='^[a-z0-9][a-z0-9._-]*:[a-zA-Z0-9._-]+$'

require_ref() {
    if ! [[ "$1" =~ $REF_PATTERN ]]; then
        echo "n8n-dispatch: invalid image reference: '$1'" >&2
        exit 1
    fi
}

case "$CMD" in
    "run-all")
        exec ../scanning/run-all.sh
        ;;
    "scan-quarantine "*)
        ref="${CMD#scan-quarantine }"
        require_ref "$ref"
        exec ./26-scan-quarantine-image.sh "$ref"
        ;;
    "evaluate-promotion "*)
        ref="${CMD#evaluate-promotion }"
        require_ref "$ref"
        exec ./30-evaluate-promotion.sh "$ref"
        ;;
    "promote "*)
        ref="${CMD#promote }"
        require_ref "$ref"
        exec ./promote-image.sh "$ref"
        ;;
    "reject "*)
        ref="${CMD#reject }"
        require_ref "$ref"
        exec ./reject-image.sh "$ref"
        ;;
    *)
        echo "n8n-dispatch: command not allowed: '$CMD'" >&2
        exit 1
        ;;
esac
