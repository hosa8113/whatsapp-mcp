#!/usr/bin/env bash
# Runs one allowed Compose operation for one WhatsApp account.
#
#   deploy/compose.sh <account> <operation>
#   deploy/compose.sh <account> import-upload <file>
#   deploy/compose.sh <account> backup [--plan] [--include-downloads]
#   deploy/compose.sh <account> restore --plan|--stage <backup-directory> [--identity <age-identity-file>]
#   deploy/compose.sh <account> restore --activate <restore-id> [--compare-identity]
#   deploy/compose.sh <account> restore --status <restore-id>
#   deploy/compose.sh <account> session --status|--register|--retire <instance-id>
#   deploy/compose.sh <account> update --plan|--apply|--resolve <operation-id>
#   deploy/compose.sh <account> rollback --plan|--apply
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
#   restore       --plan checks a backup read-only (signature, no key);
#                 --stage decrypts it into new staging volumes (needs
#                 --identity); --activate copies a validated staging set into
#                 the empty volumes of the account as a QUARANTINED instance
#                 (never started or connected); --status shows a restore
#   session       session registry: --status, --register (explicit
#                 registration and marker migration of a stopped session),
#                 --retire (explicit; deletes nothing)
#   update        explicit image update to the pair in the account file:
#                 --plan read-only; --apply needs a current mandatory backup,
#                 exports the old bridge's logs and removes its stopped
#                 container (start-bridge creates the new one); --resolve
#                 finishes or withdraws an interrupted update/rollback
#   rollback      manual software rollback to the recorded previous pair
#                 (images only: never databases, generations or quarantine)
#
# No other operation and no extra Compose argument is accepted: no down, rm,
# prune, exec, build, pull or push. The account configuration is read from
# ${WA_DEPLOY_CONFIG_DIR:-${XDG_CONFIG_HOME:-~/.config}/whatsapp-mcp-deploy}/accounts/<account>.conf
# by deploy/preflight.py (never sourced). The engine socket is never started
# or stopped here. This wrapper does not protect against a user who can talk
# to the container engine directly.
set -euo pipefail

usage() { sed -n '2,52p' "$0" | sed 's/^# \{0,1\}//' >&2; exit 2; }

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
elif [ "$operation" = restore ]; then
  case "$#:${3:-}" in
    4:--plan|4:--status|4:--activate) ;;
    5:--activate) [ "$5" = --compare-identity ] || usage ;;
    6:--stage) [ "$5" = --identity ] || usage ;;
    *) usage ;;
  esac
elif [ "$operation" = session ]; then
  case "$#:${3:-}" in
    3:--status|3:--register|4:--retire) ;;
    *) usage ;;
  esac
elif [ "$operation" = update ]; then
  case "$#:${3:-}" in
    3:--plan|3:--apply|4:--resolve) ;;
    *) usage ;;
  esac
elif [ "$operation" = rollback ]; then
  case "$#:${3:-}" in
    3:--plan|3:--apply) ;;
    *) usage ;;
  esac
else
  [ $# -eq 2 ] || usage
fi
if ! [[ "$account" =~ ^[a-z0-9]([a-z0-9-]{0,30}[a-z0-9])?$ ]]; then
  echo "error: account id must be 1-32 characters: a-z, 0-9 and inner hyphens" >&2
  exit 2
fi
case "$operation" in
  config|validate|status|start-bridge|stop-bridge|run-mcp|pair|import-upload|backup|restore|session|update|rollback) ;;
  *) echo "error: operation not allowed: $operation" >&2; usage ;;
esac

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
python="$(command -v python3 || true)"
[ -n "$python" ] || { echo "error: python3 is required" >&2; exit 1; }
if [ "$operation" = import-upload ]; then
  # the file name is passed as one argument: never expanded, evaluated or parsed as an option
  exec "$python" -I "$here/preflight.py" import-upload "$account" "$3"
fi
if [ "$operation" = backup ] || [ "$operation" = restore ] || [ "$operation" = session ] ||
   [ "$operation" = update ] || [ "$operation" = rollback ]; then
  # every argument is passed as one argument: never expanded, evaluated or parsed by a shell
  exec "$python" -I "$here/preflight.py" "$operation" "$account" "${@:3}"
fi
exec "$python" -I "$here/preflight.py" compose "$account" "$operation"
