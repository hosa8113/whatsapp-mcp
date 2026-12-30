#!/usr/bin/env bash
# Runs one allowed Compose operation for one WhatsApp account.
#
#   deploy/compose.sh <account> <operation>
#   deploy/compose.sh <account> import-upload <file>
#   deploy/compose.sh <account> backup [--plan] [--include-downloads]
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
#   import-upload copy exactly one regular file into the account's upload
#                 directory (no overwrite; prints the path for the MCP tools);
#                 needs no running container and no engine socket
#   backup        encrypted offline backup (age, SSH signature) of session,
#                 messages and account file into BACKUP_DIR; the bridge must
#                 be stopped (never stopped here); --plan checks read-only,
#                 --include-downloads adds completed downloads
#
# No other operation and no extra Compose argument is accepted: no down, rm,
# prune, exec, build, pull or push. The account configuration is read from
# ${WA_DEPLOY_CONFIG_DIR:-${XDG_CONFIG_HOME:-~/.config}/whatsapp-mcp-deploy}/accounts/<account>.conf
# by deploy/preflight.py (never sourced). The engine socket is never started
# or stopped here. This wrapper does not protect against a user who can talk
# to the container engine directly.
set -euo pipefail

usage() { sed -n '2,31p' "$0" | sed 's/^# \{0,1\}//' >&2; exit 2; }

[ $# -ge 2 ] || usage
account="$1"
operation="$2"
if [ "$operation" = import-upload ]; then
  [ $# -eq 3 ] || usage
elif [ "$operation" = backup ]; then
  [ $# -le 4 ] || usage
  for flag in "${@:3}"; do
    case "$flag" in --plan|--include-downloads) ;; *) usage ;; esac
  done
  [ $# -lt 4 ] || [ "$3" != "$4" ] || usage
else
  [ $# -eq 2 ] || usage
fi
if ! [[ "$account" =~ ^[a-z0-9]([a-z0-9-]{0,30}[a-z0-9])?$ ]]; then
  echo "error: account id must be 1-32 characters: a-z, 0-9 and inner hyphens" >&2
  exit 2
fi
case "$operation" in
  config|validate|status|start-bridge|stop-bridge|run-mcp|pair|import-upload|backup) ;;
  *) echo "error: operation not allowed: $operation" >&2; usage ;;
esac

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
python="$(command -v python3 || true)"
[ -n "$python" ] || { echo "error: python3 is required" >&2; exit 1; }
if [ "$operation" = import-upload ]; then
  # the file name is passed as one argument: never expanded, evaluated or parsed as an option
  exec "$python" -I "$here/preflight.py" import-upload "$account" "$3"
fi
if [ "$operation" = backup ]; then
  exec "$python" -I "$here/preflight.py" backup "$account" "${@:3}"
fi
exec "$python" -I "$here/preflight.py" compose "$account" "$operation"
