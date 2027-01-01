"""Explicit image update and manual software rollback of one account (stage
07.7d; Python standard library only).

  deploy/compose.sh <account> update --plan | --apply | --resolve <operation-id>
  deploy/compose.sh <account> rollback --plan | --apply

The target image pair is always the pair configured in the account file
(BRIDGE_IMAGE/MCP_IMAGE, optionally pinned by *_IMAGE_ID) and verified by the
preflight: local only (never pulled or built), same revision, build context and
build kind, policy version, schema-compat label of this checkout, linux/amd64,
UID 10001, descendant of MIN_REVISION. Nothing here changes a pin, pulls an
image, starts a container, connects to WhatsApp, restores a database, resets a
generation or lifts a quarantine.

--plan is read-only. --apply re-checks everything under the account lock and
then, in this order: validates the mandatory backup through its proof (update
only), exports the sanitised logs of the old bridge container, records the
operation (deployment record first, then the registry instance state updating /
rollback_pending, in one registry lock), removes exactly the old, stopped
bridge container of this account (verified by ID) and records the result. The
next start-bridge creates the new container from the recorded, verified image
IDs; the bridge's schema guard checks both databases before its first write.
The new container is deliberately not created here: a created, never started
container counts as holding the session (07.5d/07.7b) and would block backups
and start-bridge.

Every unclear state blocks start-bridge, pair and run-mcp and is never repaired,
retried or rolled back automatically. --resolve <operation-id> only compares
the recorded operation with the actual containers and finishes or withdraws the
record; it changes no container (see README, Update).
"""

from __future__ import annotations

import copy
import json
import os
import re
import secrets
import signal
import stat
from datetime import datetime, timezone
from typing import Dict, List, Optional, Tuple

EXIT_OK, EXIT_FAILED, EXIT_REFUSED, EXIT_UNCLEAR = 0, 1, 4, 5
LOGS_DIR = "logs"
LOG_TAIL_LINES = 50000
MAX_LOG_INPUT = 32 << 20
MAX_LOG_OUTPUT = 8 << 20
MAX_LOG_EXPORTS = 500
MIN_FREE_BYTES = 64 << 20
CONTAINER_USER = "10001:10001"
LOG_FORMAT = "whatsapp-mcp-log-export"

# Positive list of the bridge's structured log fields (JSON lines); every other
# field is dropped and counted, every unparsable line is dropped and counted.
_NAME = re.compile(r"[a-z][a-z0-9_]{0,63}")
_TEXT = re.compile(r"[A-Za-z0-9 _.,:;()'/=+-]{0,200}")
_TIME = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,9})?(?:Z|[+-][0-9]{2}:[0-9]{2})")
LOG_LEVELS = frozenset({"DEBUG", "INFO", "WARN", "ERROR"})
NAME_FIELDS = frozenset({"component", "whatsapp", "session", "messages", "source", "mode", "media_type", "outcome",
                         "route", "library", "module", "error", "qr_event", "messages_dir", "auth"})
ENUM_FIELDS = {"method": frozenset({"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "OTHER"}),
               "log_level": LOG_LEVELS}
TEXT_FIELDS = frozenset({"reason", "detail", "timezone"})
INT_FIELDS = frozenset({"generation", "count", "soft", "hard", "port", "bytes", "content_bytes", "duration_ms",
                        "duration_s", "status", "conversations", "stored_messages", "failed_messages",
                        "skipped_conversations", "partials_removed", "allowlist_entries", "static_entries"})
BOOL_FIELDS = frozenset({"paired", "registered", "fresh", "first", "forced", "from_me", "loopback", "log_json",
                         "monitor_write", "success", "auth_failed"})
ID_FIELDS = frozenset({"request_id"})
_REQUEST_ID = re.compile(r"[0-9a-f]{8,64}")


class UpdateError(Exception):
    def __init__(self, message: str, code: int = EXIT_REFUSED):
        super().__init__(message)
        self.code = code


class Assessment:
    def __init__(self):
        self.lines: List[Tuple[str, str]] = []
        self.problems: List[str] = []
        self.doc = None
        self.iid: Optional[str] = None
        self.entry: Optional[dict] = None
        self.dep: Optional[dict] = None
        self.container = None           # preflight.Container of the old bridge, or None
        self.container_id: Optional[str] = None
        self.container_image: Optional[str] = None
        self.target: Optional[Dict[str, str]] = None
        self.previous: Optional[Dict[str, str]] = None
        self.proof: Optional[dict] = None
        self.snapshot: Optional[dict] = None

    def ok(self, text: str) -> None:
        self.lines.append(("ok", text))

    def note(self, status: str, text: str) -> None:
        self.lines.append((status, text))

    def problem(self, text: str) -> None:
        self.lines.append(("PROBLEM", text))
        self.problems.append(text)


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _short(image_id: Optional[str]) -> str:
    return image_id[len("sha256:"):][:12] if image_id else "-"


def _pair_text(pair: Optional[Dict[str, str]]) -> str:
    return f"bridge {_short(pair['bridge'])}, mcp {_short(pair['mcp'])}" if pair else "UNKNOWN"


def _image_item(pf, ctx, image_id: str) -> Optional[dict]:
    rc, out = ctx.host.run([pf.runtime_cli(ctx.host, ctx.cfg), "image", "inspect", image_id], ctx.cfg)
    data = pf._json(out, "image inspect") if rc == 0 else None
    return data[0] if isinstance(data, list) and len(data) == 1 and isinstance(data[0], dict) else None


def _labels(pf, item: Optional[dict]) -> Dict[str, str]:
    if not item:
        return {}
    return pf._labels(item.get("Labels") or (item.get("Config") or {}).get("Labels"))


# --------------------------------------------------------------------------
# Mandatory backup (S8): only through a proof, only without any start since
# --------------------------------------------------------------------------

def check_backup(pf, ctx, a: Assessment, generation: int) -> Optional[dict]:
    """The newest proof of this instance that is still demonstrably current and
    whose files are intact and signed by a trusted key; None (with problems) otherwise."""
    registry = pf._load_module("registry")
    backup = pf._load_module("backup")
    try:
        proofs = [p for p in registry.load_backup_proofs(pf, ctx) if p["instance_id"] == a.iid]
    except registry.RegistryError as exc:
        a.problem(f"mandatory backup: {exc}")
        return None
    if not proofs:
        a.problem("mandatory backup: no backup proof for this session instance (run 'backup' with the bridge "
                  "stopped; backups of unregistered sessions and 07.7b/07.7c backups never count)")
        return None
    current = [p for p in proofs if p["generation"] == generation and a.snapshot is not None
               and p["session_generation"] == a.snapshot.get("session_generation")]
    if not current:
        a.problem("mandatory backup: every backup of this instance is older than the last observed use of the "
                  "session (generation or bridge start counter changed since; UNKNOWN never counts)")
        return None
    proof = max(current, key=lambda p: (p["created_utc"], p["backup_uuid"]))
    if a.container_image is not None and proof["images"]["bridge"] != a.container_image:
        a.problem("mandatory backup: it was taken with another bridge image than the current container's "
                  "(take the backup before changing the images in the account file)")
        return None
    others = pf.load_other_accounts(ctx.host, ctx.paths, ctx.cfg.account)
    fds: List[int] = []
    try:
        s = backup.load_settings(pf, ctx, others)
        signers_fd, signers = backup.open_checked(ctx.host, s.allowed_signers, "BACKUP_ALLOWED_SIGNERS_FILE",
                                                  backup.MAX_PUBLIC_FILE_BYTES, private=False)
        fds.append(signers_fd)
        backup.parse_allowed_signers(signers)
        name = os.path.basename(proof["backup_dir"])
        if proof["backup_dir"] != os.path.join(s.account_dir, name):
            raise UpdateError("the backup is not in this account's BACKUP_DIR")
        acc = os.open(s.account_dir, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        fds.append(acc)
        dfd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=acc)
        fds.append(dfd)
        if sorted(os.listdir(dfd)) != [backup.ENC_NAME, backup.SIG_NAME]:
            raise UpdateError("the backup directory does not contain exactly the encrypted file and its signature")
        data_fd = backup._open_in(dfd, backup.ENC_NAME)
        fds.append(data_fd)
        sig_fd = backup._open_in(dfd, backup.SIG_NAME)
        fds.append(sig_fd)
        if backup._hash_fd(data_fd) != (proof["ciphertext_size"], proof["ciphertext_sha256"]):
            raise UpdateError("the encrypted backup differs from its proof")
        if backup._hash_fd(sig_fd)[1] != proof["signature_sha256"]:
            raise UpdateError("the backup signature differs from its proof")
        if not backup.verify(pf, ctx.host, signers_fd, data_fd, sig_fd):
            raise UpdateError("the backup signature does not verify against BACKUP_ALLOWED_SIGNERS_FILE")
    except (UpdateError, backup.BackupError, pf.DeployError) as exc:
        a.problem(f"mandatory backup {proof['backup_uuid']}: {exc}")
        return None
    except OSError:
        a.problem(f"mandatory backup {proof['backup_uuid']}: the backup files cannot be opened safely")
        return None
    finally:
        for fd in fds:
            os.close(fd)
    a.ok(f"mandatory backup {proof['backup_uuid']} ({proof['created_utc']}): proof, ciphertext digest and "
         f"signature verified; generation {generation} and bridge start counter {proof['session_generation']} "
         "unchanged since (not decrypted here: the manifest was validated when the backup was made)")
    return proof


# --------------------------------------------------------------------------
# Assessment (read-only; also the first step of --apply)
# --------------------------------------------------------------------------

def assess(pf, ctx, kind: str, resolve) -> Assessment:
    host, cfg = ctx.host, ctx.cfg
    registry = pf._load_module("registry")
    backup = pf._load_module("backup")
    a = Assessment()
    if cfg.runtime != "podman":
        a.problem("RUNTIME=docker: updates and rollbacks are refused until the Docker acceptance (stage 07.8)")
        return a
    try:
        problems = pf.full_problems(ctx)
    except pf.DeployError as exc:
        problems = [str(exc)]
    for p in problems:
        a.problem(p)
    if ctx.image_ids:
        a.target = {"bridge": ctx.image_ids["BRIDGE_IMAGE"], "mcp": ctx.image_ids["MCP_IMAGE"]}
        a.ok(f"target images from the account file, verified and local: {_pair_text(a.target)} (full IDs used; "
             "same revision, build context and kind, policy version, schema label, linux/amd64, MIN_REVISION)")
        for key, image_id in a.target.items():
            item = _image_item(pf, ctx, image_id)
            if not item or (item.get("Config") or {}).get("User") != CONTAINER_USER:
                a.problem(f"target {key} image does not run as {CONTAINER_USER}")
    elif not problems:
        a.problem("the target images could not be verified")

    # registry, marker, open operations
    try:
        vids = registry.account_volumes(pf, ctx)
        a.doc = registry.load(pf, ctx)
        a.iid, a.entry = registry.bound_instance(pf, ctx, a.doc, vids)
        registry.check_marker(pf, ctx, vids["session"], a.iid)
        if a.entry["state"] != "active":
            a.problem(f"the session instance is {a.entry['state']}; only an active instance is updated")
        else:
            a.ok(f"session instance {a.iid[:12]} active, marker and volumes match")
        a.dep = registry.load_deployment(pf, ctx)
        if a.dep is not None and a.dep["state"] != "idle":
            op = a.dep["operation"]
            a.problem(f"{op['kind']} {op['id']} is not finished ({a.dep['state']}); see 'update --resolve'")
    except (registry.RegistryError, pf.DeployError) as exc:
        a.problem(f"session registry: {exc}")

    # containers: offline, at most our one stopped bridge
    try:
        bridges = pf.bridge_containers(host, cfg)
        if len(bridges) > 1:
            a.problem("more than one bridge container of this account exists")
        elif bridges:
            c = bridges[0]
            item = pf.inspect_container(host, cfg, c.id)
            cid = pf.normalize_image_id((item or {}).get("Id") or c.id)
            image = pf.normalize_image_id((item or {}).get("Image"))
            state = (item or {}).get("State")
            if c.state not in pf.STOPPED_STATES or not isinstance(state, dict) or state.get("Running") is not False:
                a.problem("the bridge container is not stopped (run stop-bridge first; nothing is stopped here)")
            elif pf.holds_session(host, cfg, c):
                a.problem("the stopped bridge may be restarted automatically by the engine; run stop-bridge first")
            if cid is None or image is None:
                a.problem("the bridge container cannot be identified")
            else:
                a.container, a.container_id, a.container_image = c, cid[len("sha256:"):], image
                a.ok(f"old bridge container {a.container_id[:12]} (image {_short(image)}) is stopped; it is removed "
                     "by --apply after its logs were exported, never started")
        else:
            a.note("info", "no bridge container: nothing is removed; start-bridge creates it from the target images")
        for p in backup.offline_problems(pf, ctx):
            a.problem(p)
        a.snapshot = registry.snapshot(pf, ctx)
        if a.snapshot is None:
            a.problem("the container state or the bridge start counter in the session volume is unclear")
    except pf.DeployError as exc:
        a.problem(str(exc))

    current_pair = a.dep["current"] if a.dep else None
    a.note("info", f"last recorded image pair: {_pair_text(current_pair)}"
           + ("" if current_pair else " (no update recorded yet)"))

    # generation: observed as --apply would observe it (copy; nothing is saved here)
    generation = None
    if a.entry is not None:
        probe = copy.deepcopy(a.entry)
        raised = registry.observe(probe, a.snapshot)
        generation = probe["generation"]
        a.note("info", f"session generation {generation}" + (" (raised: a use since the last observation)"
                                                              if raised else " (no use observed since)"))

    if a.target is not None:
        if kind == "update":
            if a.container_image == a.target["bridge"] or (a.container is None and current_pair == a.target):
                a.problem("the account already uses the target images; nothing to update")
        else:
            if a.dep is None or a.dep["previous"] is None:
                a.problem("no previous image pair is recorded (no update was applied); nothing to roll back to")
            elif a.dep["previous"] != a.target:
                a.problem("the account file does not name the recorded previous image pair (set BRIDGE_IMAGE/MCP_IMAGE "
                          f"and the *_IMAGE_ID pins to {_pair_text(a.dep['previous'])} yourself)")
            if a.dep is not None and a.container_image is not None and a.dep["current"] is not None \
                    and a.container_image != a.dep["current"]["bridge"]:
                a.problem("the bridge container does not use the recorded current image")

    # schema compatibility (labels supplement the bridge's own guard, never replace it)
    if a.container_image is not None:
        current_label = _labels(pf, _image_item(pf, ctx, a.container_image)).get(pf.SCHEMA_LABEL)
        if current_label is None:
            a.note("UNKNOWN", "schema label of the current bridge image: none (built before stage 07.7d)"
                   + ("; a rollback to it is refused" if kind == "rollback" else ""))
            if kind == "rollback":
                a.problem("the current bridge image has no schema label")
        elif a.target is not None and current_label != pf.schema_compat_label():
            a.problem("the current and the target images are built for different database schemas; never migrated")
        else:
            a.ok("schema label: current and target images write the same database schema")
    a.note("NOT CHECKED", "the databases in the volumes: the target bridge checks them read-only under the session "
           "lock before its first write and refuses every other schema (S5; never migrated)")

    # previous pair (what a later rollback would return to) and the mandatory backup
    if kind == "update" and a.entry is not None and generation is not None:
        if a.problems:
            a.note("NOT CHECKED", "mandatory backup: only when every other check passes")
        else:
            a.proof = check_backup(pf, ctx, a, generation)
            if a.proof is not None:
                a.previous = dict(a.proof["images"])
    elif kind == "rollback" and a.dep is not None:
        a.previous = a.dep["current"]
    if a.previous is not None:
        present = all(_image_item(pf, ctx, i) is not None for i in a.previous.values())
        a.note("ok" if present else "warning",
               f"a later rollback would return to {_pair_text(a.previous)}"
               + ("" if present else " (not all present locally: it would need them; never pulled)"))

    # configuration changes the new container will have
    if a.target is not None and a.container is not None and not a.problems:
        try:
            item = pf.inspect_container(host, cfg, a.container.id)
            image_config = (_image_item(pf, ctx, a.target["bridge"]) or {}).get("Config")
            changes = pf.bridge_config_problems(item, resolve(), a.target["bridge"], image_config)
            for c in changes:
                a.note("change", c.replace("the existing bridge container differs in", "the new container differs in"))
        except (KeyError, TypeError, AttributeError):
            a.note("UNKNOWN", "configuration changes of the new container cannot be listed")
        except pf.DeployError as exc:
            a.problem(str(exc))

    # log export and disk space
    try:
        free = os.statvfs(str(ctx.paths.config_dir))
        free_bytes = free.f_bavail * free.f_frsize
        if free_bytes < MIN_FREE_BYTES:
            a.problem("less than 64 MiB free in the configuration directory (log export)")
        existing = _existing_exports(pf, ctx)
        if existing >= MAX_LOG_EXPORTS:
            a.problem(f"{existing} log exports exist for this account (limit {MAX_LOG_EXPORTS}; never deleted "
                      "automatically)")
        if a.container is not None:
            a.ok(f"log export: the old container's logs go to {_log_dir(ctx)} (positive list of fields, bounded, "
                 "never overwritten); a failed export refuses the replacement")
    except (OSError, UpdateError) as exc:
        a.problem(f"log export: {exc}")
    a.note("UNKNOWN", "whether WhatsApp accepts the target client version: only a connection shows it")
    return a


def _print(ctx, kind: str, a: Assessment) -> None:
    print(f"{kind} plan for account {ctx.cfg.account} (read-only: nothing was changed, stopped, started or removed)")
    for status, text in a.lines:
        print(f"  {status:<12} {text}")
    print(f"  result: {'REFUSED' if a.problems else 'ready'} ({len(a.problems)} problem(s))")


# --------------------------------------------------------------------------
# Log export (O4)
# --------------------------------------------------------------------------

def _log_dir(ctx) -> str:
    return os.path.join(str(ctx.paths.config_dir), LOGS_DIR, ctx.cfg.account)


def _existing_exports(pf, ctx) -> int:
    d = _log_dir(ctx)
    if not os.path.lexists(d):
        return 0
    pf._check_private_dir(ctx.host, d, "the log export directory")
    return sum(1 for n in os.listdir(d) if n.endswith(".jsonl"))


def sanitise(raw: bytes) -> Tuple[List[dict], Dict[str, int]]:
    """Only the fields of the positive list, with their expected types; never raw text."""
    kept: List[dict] = []
    counts = {"lines": 0, "dropped_lines": 0, "dropped_fields": 0}
    for line in raw.split(b"\n"):
        if not line.strip():
            continue
        counts["lines"] += 1
        try:
            entry = json.loads(line.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            counts["dropped_lines"] += 1
            continue
        if not isinstance(entry, dict) or not isinstance(entry.get("time"), str) \
                or not _TIME.fullmatch(entry["time"]) or entry.get("level") not in LOG_LEVELS \
                or not isinstance(entry.get("event"), str) or not _NAME.fullmatch(entry["event"]):
            counts["dropped_lines"] += 1
            continue
        out = {"time": entry["time"], "level": entry["level"], "event": entry["event"]}
        for key, value in entry.items():
            if key in out:
                continue
            ok = ((key in NAME_FIELDS and isinstance(value, str) and _NAME.fullmatch(value) is not None)
                  or (key in TEXT_FIELDS and isinstance(value, str) and _TEXT.fullmatch(value) is not None)
                  or (key in INT_FIELDS and type(value) is int and -2 ** 53 < value < 2 ** 53)
                  or (key in BOOL_FIELDS and isinstance(value, bool))
                  or (key in ENUM_FIELDS and isinstance(value, str) and value in ENUM_FIELDS[key])
                  or (key in ID_FIELDS and isinstance(value, str) and _REQUEST_ID.fullmatch(value) is not None))
            if ok:
                out[key] = value
            else:
                counts["dropped_fields"] += 1
        kept.append(out)
    return kept, counts


def export_logs(pf, ctx, container_id: str, image_id: str, op_id: str) -> str:
    """Exports the old container's logs; raises UpdateError (no replacement then)."""
    host, cfg = ctx.host, ctx.cfg
    raw = host.container_logs([pf.runtime_cli(host, cfg), "logs", "--tail", str(LOG_TAIL_LINES), container_id],
                              cfg, MAX_LOG_INPUT)
    if raw is None:
        raise UpdateError("the logs of the old bridge container could not be read (or exceed the limit)", EXIT_FAILED)
    entries, counts = sanitise(raw)
    truncated = counts["lines"] >= LOG_TAIL_LINES
    header = {"format": LOG_FORMAT, "format_version": 1, "account": cfg.account, "container": container_id,
              "image": image_id, "operation": op_id, "exported_utc": _now(), "kept": len(entries),
              "lines": counts["lines"], "dropped_lines": counts["dropped_lines"],
              "dropped_fields": counts["dropped_fields"], "truncated_to_last_lines": LOG_TAIL_LINES if truncated else 0}
    data = b"".join(json.dumps(x, sort_keys=True, separators=(",", ":")).encode("ascii") + b"\n"
                    for x in [header, *entries])
    if len(data) > MAX_LOG_OUTPUT:
        raise UpdateError("the sanitised log export exceeds its limit", EXIT_FAILED)
    base = os.path.join(str(ctx.paths.config_dir), LOGS_DIR)
    for d in (base, _log_dir(ctx)):
        try:
            os.mkdir(d, 0o700)
        except FileExistsError:
            pass
        pf._check_private_dir(host, d, "the log export directory")
    if _existing_exports(pf, ctx) >= MAX_LOG_EXPORTS:
        raise UpdateError("too many log exports for this account (never deleted automatically)")
    name = f"{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}-{op_id[:12]}-{container_id[:12]}.jsonl"
    registry = pf._load_module("registry")
    dfd = os.open(_log_dir(ctx), os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        registry._write_new(dfd, name, data)
    except FileExistsError:
        raise UpdateError("a log export with the same name exists; nothing was overwritten") from None
    except OSError:
        raise UpdateError("the log export could not be written", EXIT_FAILED) from None
    finally:
        os.close(dfd)
    return os.path.join(_log_dir(ctx), name)


# --------------------------------------------------------------------------
# --apply
# --------------------------------------------------------------------------

def _resolver(pf, ctx):
    endpoint = pf.engine_endpoint(ctx.host, ctx.cfg, False)
    base = pf.compose_base(pf.compose_bin(ctx.host), ctx.cfg)

    def resolve() -> dict:
        rc, out = ctx.host.run(base + ["config", "--format", "json"],
                               env=pf.compose_environment(ctx, endpoint, ctx.image_ids), timeout=120)
        data = pf._json(out, "compose config") if rc == 0 else None
        if not isinstance(data, dict):
            raise pf.DeployError("compose config failed")
        return data
    return resolve


def apply(pf, ctx, kind: str) -> int:
    registry = pf._load_module("registry")
    resolve = _resolver(pf, ctx)
    with pf.AccountLock(ctx, busy="another lifecycle operation of this account is running; nothing was changed"):
        a = assess(pf, ctx, kind, resolve)
        if a.problems:
            _print(ctx, kind, a)
            raise UpdateError(f"{kind} refused: {len(a.problems)} problem(s); nothing was changed")
        op_id = secrets.token_hex(16)
        log_path = None
        if a.container is not None:
            log_path = export_logs(pf, ctx, a.container_id, a.container_image, op_id)
            pf.eprint(f"ok: logs of the old bridge container exported: {log_path}")
        blocked = "updating" if kind == "update" else "rollback_pending"
        operation = {"id": op_id, "kind": kind, "instance_id": a.iid, "old_container": a.container_id,
                     "target": a.target, "previous": a.previous, "log_export": log_path,
                     "backup_uuid": a.proof["backup_uuid"] if a.proof else None, "started_utc": _now()}
        previous_handlers = {sig: signal.signal(sig, signal.SIG_IGN)
                             for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)}
        try:
            with registry.registry_lock(pf, ctx):
                doc = registry.load(pf, ctx)
                revision = doc["revision"]
                e = doc["instances"].get(a.iid)
                if e is None or e["state"] != "active" or e["volumes"] != a.entry["volumes"]:
                    raise UpdateError("the session instance changed meanwhile; nothing was changed")
                snap = registry.snapshot(pf, ctx)
                if snap != a.snapshot:
                    raise UpdateError("the container state or the bridge start counter changed meanwhile; "
                                      "nothing was changed")
                registry.observe(e, snap)
                if kind == "update" and (e["generation"] != a.proof["generation"]
                                         or snap.get("session_generation") != a.proof["session_generation"]):
                    raise UpdateError("the mandatory backup is no longer current; nothing was changed")
                dep = registry.load_deployment(pf, ctx)
                if (dep is None) != (a.dep is None) or (dep is not None and dep["revision"] != a.dep["revision"]):
                    raise UpdateError("the deployment record changed meanwhile; nothing was changed")
                record = {"format": registry.DEPLOYMENT_FORMAT, "format_version": 1, "account": ctx.cfg.account,
                          "revision": 0, "state": blocked, "operation": operation,
                          "current": dep["current"] if dep else None, "previous": dep["previous"] if dep else None,
                          "updated_utc": _now()}
                dep = registry.save_deployment(pf, ctx, record, dep["revision"] if dep else None)
                e["state"], e["reason"], e["updated_utc"] = blocked, f"{kind} {op_id}", registry.now_utc()
                registry.save(pf, ctx, doc, revision)
            pf.eprint(f"ok: {kind} {op_id} recorded ({blocked}: every start is blocked until it is finished)")
            try:
                if a.container is not None:
                    remove_old(pf, ctx, a.container_id)
                return finish(pf, ctx, op_id, "applied")
            except UpdateError as exc:
                raise UpdateError(f"{exc}; the {kind} stays {blocked} (see 'update --resolve {op_id}')",
                                  EXIT_UNCLEAR) from None
        finally:
            for sig, handler in previous_handlers.items():
                signal.signal(sig, handler)


def remove_old(pf, ctx, container_id: str) -> None:
    """Exactly this account's old bridge container, verified again, stopped; no force."""
    host, cfg = ctx.host, ctx.cfg
    bridges = pf.bridge_containers(host, cfg)
    if len(bridges) != 1:
        raise UpdateError("the bridge containers changed before the removal; nothing was removed")
    c = bridges[0]
    item = pf.inspect_container(host, cfg, c.id)
    cid = pf.normalize_image_id((item or {}).get("Id") or c.id)
    state = (item or {}).get("State")
    if cid != "sha256:" + container_id or c.state not in pf.STOPPED_STATES or not isinstance(state, dict) \
            or state.get("Running") is not False or pf.holds_session(host, cfg, c):
        raise UpdateError("the old bridge container is no longer the verified, stopped one; nothing was removed")
    rc, _ = host.run([pf.runtime_cli(host, cfg), "rm", container_id], cfg, timeout=120)
    if rc != 0:
        raise UpdateError("the old bridge container could not be removed")
    if pf.bridge_containers(host, cfg):
        raise UpdateError("a bridge container still exists after the removal")
    pf.eprint(f"ok: old bridge container {container_id[:12]} removed (volumes, session and backups untouched)")


def _holds(e: Optional[dict], op: dict, op_id: str, nothing_removed_ok: bool) -> bool:
    """The instance is blocked by this operation, or (crash after the deployment
    record, before the instance state) still active and nothing was removed."""
    if e is None:
        return False
    blocked = "updating" if op["kind"] == "update" else "rollback_pending"
    if e["state"] == blocked and e["reason"] == f"{op['kind']} {op_id}":
        return True
    return nothing_removed_ok and e["state"] == "active" and e["reason"] == ""


def finish(pf, ctx, op_id: str, how: str) -> int:
    """Records the operation as done: no bridge container of the account exists."""
    registry = pf._load_module("registry")
    with registry.registry_lock(pf, ctx):
        doc = registry.load(pf, ctx)
        dep = registry.load_deployment(pf, ctx)
        if dep is None or dep["operation"] is None or dep["operation"]["id"] != op_id:
            raise UpdateError("the deployment record does not hold this operation")
        op = dep["operation"]
        e = doc["instances"].get(op["instance_id"])
        if not _holds(e, op, op_id, op["old_container"] is None):
            raise UpdateError("the session instance does not hold this operation")
        if pf.bridge_containers(ctx.host, ctx.cfg):
            raise UpdateError("a bridge container of the account exists")
        snap = registry.snapshot(pf, ctx)
        if snap is None:
            raise UpdateError("the bridge start counter is unreadable")
        registry.observe(e, snap)
        done = dict(dep, state="idle", operation=None, current=op["target"], previous=op["previous"])
        registry.save_deployment(pf, ctx, done, dep["revision"])
        e["state"], e["reason"], e["updated_utc"] = "active", "", registry.now_utc()
        registry.save(pf, ctx, doc, doc["revision"])
    print(f"{op['kind']} {op_id} {how}: images {_pair_text(op['target'])}; previous {_pair_text(op['previous'])}")
    pf.eprint("ok: nothing was started; start-bridge creates the bridge from the verified image IDs and its "
              "schema guard checks the databases before the first write")
    return EXIT_OK


def withdraw(pf, ctx, op_id: str) -> int:
    """The old container still exists unchanged: the operation did not replace anything."""
    registry = pf._load_module("registry")
    with registry.registry_lock(pf, ctx):
        doc = registry.load(pf, ctx)
        dep = registry.load_deployment(pf, ctx)
        op = dep["operation"]
        if not _holds(doc["instances"].get(op["instance_id"]), op, op_id, True):
            raise UpdateError("the session instance does not hold this operation")
        e = doc["instances"][op["instance_id"]]
        registry.save_deployment(pf, ctx, dict(dep, state="idle", operation=None), dep["revision"])
        e["state"], e["reason"], e["updated_utc"] = "active", "", registry.now_utc()
        registry.save(pf, ctx, doc, doc["revision"])
    print(f"{op['kind']} {op_id} withdrawn: the old bridge container was not removed; nothing was replaced")
    return EXIT_OK


def resolve_operation(pf, ctx, op_id: str) -> int:
    """Finishes or withdraws an interrupted operation after comparing it with the
    actual containers; changes no container and refuses every other state."""
    registry = pf._load_module("registry")
    if not re.fullmatch(r"[0-9a-f]{32}", op_id):
        raise pf.UsageError("update --resolve needs the 32-hex operation id (see session --status)")
    with pf.AccountLock(ctx, busy="another lifecycle operation of this account is running; nothing was changed"):
        dep = registry.load_deployment(pf, ctx)
        if dep is None or dep["operation"] is None or dep["operation"]["id"] != op_id:
            raise UpdateError("no unfinished operation with this id")
        op = dep["operation"]
        bridges = pf.bridge_containers(ctx.host, ctx.cfg)
        if not bridges:
            return finish(pf, ctx, op_id, "finished (resolved: the old container is gone)")
        if len(bridges) == 1 and op["old_container"] is not None:
            c = bridges[0]
            item = pf.inspect_container(ctx.host, ctx.cfg, c.id)
            cid = pf.normalize_image_id((item or {}).get("Id") or c.id)
            image = pf.normalize_image_id((item or {}).get("Image"))
            if cid == "sha256:" + op["old_container"] and image == op["previous"]["bridge"] \
                    and c.state in pf.STOPPED_STATES:
                return withdraw(pf, ctx, op_id)
        raise UpdateError("the containers match neither the finished nor the withdrawn operation; nothing was "
                          "changed (inspect them; a manual decision is needed, see README, Update)")


def run(pf, ctx, kind: str, action: str, op_id: Optional[str] = None) -> int:
    registry = pf._load_module("registry")
    try:
        if action == "--plan":
            a = assess(pf, ctx, kind, _resolver(pf, ctx))
            _print(ctx, kind, a)
            return EXIT_REFUSED if a.problems else EXIT_OK
        if action == "--apply":
            return apply(pf, ctx, kind)
        if action == "--resolve" and kind == "update":
            return resolve_operation(pf, ctx, op_id or "")
    except UpdateError as exc:
        pf.eprint(f"error: {exc}")
        return exc.code
    except registry.RegistryError as exc:
        pf.eprint(f"error: {exc}")
        return EXIT_REFUSED
    raise pf.UsageError(f"{kind}: --plan | --apply" + (" | --resolve <operation-id>" if kind == "update" else ""))
