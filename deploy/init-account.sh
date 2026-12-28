#!/usr/bin/env bash
# Explicit one-time initialisation of one WhatsApp account (rootless Podman).
#
#   deploy/init-account.sh <account> [--plan]
#
# Checks the account configuration, networks, routes and the rootless UID
# mapping first; then, only for missing resources:
#   - creates the network wa-<account>-backend: internal, no DNS service,
#     BACKEND_SUBNET with its first address as gateway, account labels
#   - creates the volumes wa-<account>-session, -messages, -downloads with
#     account labels, owned by container UID/GID 10001, mode 0700
#   - creates UPLOAD_DIR (0700, container UID/GID 10001)
#   - sets the operator-provided TOKEN_FILE to container UID/GID 10001, 0400
#     (after checking its content against the bridge's token rules)
# Existing networks, volumes and directories are verified but never changed,
# overwritten, adopted or removed; no recursive permission changes, no sudo.
# --plan shows the steps without changing anything. Idempotent: an
# initialised account needs no steps. With RUNTIME=docker nothing is changed;
# the administrator steps are printed instead.
set -euo pipefail

usage() { sed -n '2,19p' "$0" | sed 's/^# \{0,1\}//' >&2; exit 2; }

[ $# -eq 1 ] || { [ $# -eq 2 ] && [ "$2" = "--plan" ]; } || usage
account="$1"
if ! [[ "$account" =~ ^[a-z0-9]([a-z0-9-]{0,30}[a-z0-9])?$ ]]; then
  echo "error: account id must be 1-32 characters: a-z, 0-9 and inner hyphens" >&2
  exit 2
fi

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
python="$(command -v python3 || true)"
[ -n "$python" ] || { echo "error: python3 is required" >&2; exit 1; }
exec "$python" -I "$here/preflight.py" init "$@"
