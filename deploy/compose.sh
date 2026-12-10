#!/usr/bin/env bash
# Runs one allowed Compose operation for one WhatsApp account.
#
#   deploy/compose.sh <account> <operation>
#
# Operations:
#   config        resolved Compose configuration (allowlists redacted)
#   validate      all preflight checks (networks, routes, volumes, UID mapping,
#                 upload directory, token file, images); changes nothing
#   status        containers of the account with state and bridge health
#   start-bridge  start the regular bridge (no build, no pull)
#   stop-bridge   stop the bridge (graceful, keeps the container and session)
#   run-mcp       MCP server over stdio in a one-off container (needs a
#                 running, healthy bridge; never starts the bridge)
#   pair          interactive QR pairing (bridge must be stopped)
#
# No other operation and no extra Compose argument is accepted: no down, rm,
# prune, exec, build, pull or push. The account configuration is read from
# ${WA_DEPLOY_CONFIG_DIR:-${XDG_CONFIG_HOME:-~/.config}/whatsapp-mcp-deploy}/accounts/<account>.conf
# by deploy/preflight.py (never sourced). The engine socket is never started
# or stopped here. This wrapper does not protect against a user who can talk
# to the container engine directly.
set -euo pipefail

usage() { sed -n '2,23p' "$0" | sed 's/^# \{0,1\}//' >&2; exit 2; }

[ $# -eq 2 ] || usage
account="$1"
operation="$2"
if ! [[ "$account" =~ ^[a-z0-9]([a-z0-9-]{0,30}[a-z0-9])?$ ]]; then
  echo "error: account id must be 1-32 characters: a-z, 0-9 and inner hyphens" >&2
  exit 2
fi
case "$operation" in
  config|validate|status|start-bridge|stop-bridge|run-mcp|pair) ;;
  *) echo "error: operation not allowed: $operation" >&2; usage ;;
esac

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
python="$(command -v python3 || true)"
[ -n "$python" ] || { echo "error: python3 is required" >&2; exit 1; }
exec "$python" -I "$here/preflight.py" compose "$account" "$operation"
