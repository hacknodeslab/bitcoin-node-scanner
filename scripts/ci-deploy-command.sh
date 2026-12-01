#!/usr/bin/env bash
# Forced command for the CI deploy key. sshd runs this instead of the client's
# command; the original command arrives in SSH_ORIGINAL_COMMAND. Only two
# verbs are allowed, everything else is rejected — the deploy user has
# NOPASSWD sudo, so this key must never open a shell.
#
#   deploy [40-hex sha]   run scripts/deploy.sh (EXPECTED_SHA=<sha> when given)
#   status                print the commit recorded in .deployed-sha
#
# authorized_keys line (see docs/deploy-frodo.md):
#   command="/home/deploy/bitcoin-node-scanner/scripts/ci-deploy-command.sh",no-port-forwarding,no-agent-forwarding,no-X11-forwarding,no-pty <key>

set -euo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
MARKER="$REPO_DIR/.deployed-sha"

reject() {
    echo "ci-deploy-command: refused ($1)" >&2
    exit 2
}

cmd="${SSH_ORIGINAL_COMMAND:-}"
[[ -n "$cmd" ]] || reject "empty command"

case "$cmd" in
    status)
        [[ -f "$MARKER" ]] || { echo "ci-deploy-command: no deploy recorded yet" >&2; exit 1; }
        cat "$MARKER"
        ;;
    deploy)
        exec bash "$REPO_DIR/scripts/deploy.sh"
        ;;
    deploy\ *[0-9a-f])
        sha="${cmd#deploy }"
        [[ "$sha" =~ ^[0-9a-f]{40}$ ]] || reject "malformed sha in '$cmd'"
        EXPECTED_SHA="$sha" exec bash "$REPO_DIR/scripts/deploy.sh"
        ;;
    *)
        reject "unknown command '$cmd'"
        ;;
esac
