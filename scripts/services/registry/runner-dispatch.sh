#!/usr/bin/env bash
# Single forced-command target for the GitHub Actions runner's SSH key
# (see scripts/services/runner/10-install.sh's authorized_keys entry) —
# same model as n8n-dispatch.sh, but a separate key/dispatcher/grammar of
# its own rather than reusing n8n's, matching this repo's convention that
# every principal gets its own scoped identity even when the underlying
# logic looks similar. Whatever the runner's SSH client asked to run
# arrives in $SSH_ORIGINAL_COMMAND — this dispatcher is the only thing
# that ever actually executes, and only on an exact match against the
# grammar below.
#
# Lets a GitHub Actions workflow (running on the self-hosted runner,
# already inside cicd-trusted — same zone as the registry container, no
# incus exec needed for that part) trigger the vendor-images pull->scan-
# >evaluate->promote pipeline this repo already built for its own
# infrastructure images, instead of that only ever running when an
# operator manually re-runs a service's 10-install.sh.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"

# Always run the latest committed version of this whole repo, not
# whatever happened to be rsynced here last — the actual point of
# pushing secure-infra to GitHub. Fast-forward only: this clone never has
# local commits of its own, so anything else means something unexpected
# happened and should fail loudly rather than silently diverge. Output
# redirected to stderr, not left on stdout — harmless here, but this
# dispatcher shares its case-statement grammar with n8n-dispatch.sh's
# pattern, where a stage's stdout is inspected directly by the caller;
# keeping the convention identical in both avoids that class of bug ever
# sneaking in here later.
GIT_SSH_COMMAND="ssh -i ${HOME}/.ssh/secure-infra-deploy-key -o IdentitiesOnly=yes -o StrictHostKeyChecking=accept-new" \
    git -C "$(git rev-parse --show-toplevel)" pull --ff-only origin main >&2

CMD="${SSH_ORIGINAL_COMMAND:-}"

# Only services actually listed in config/vendor_images.env are allowed —
# never arbitrary input reaching import-and-promote-vendor-images.sh's
# own shell.
ALLOWED_SERVICES="harbor defectdojo"

case "$CMD" in
    "import-vendor "*)
        service="${CMD#import-vendor }"
        allowed=false
        for s in $ALLOWED_SERVICES; do
            [ "$s" = "$service" ] && allowed=true && break
        done
        if [ "$allowed" != true ]; then
            echo "runner-dispatch: unknown service: '$service'" >&2
            exit 1
        fi
        exec ./import-and-promote-vendor-images.sh "$service"
        ;;
    *)
        echo "runner-dispatch: command not allowed: '$CMD'" >&2
        exit 1
        ;;
esac
