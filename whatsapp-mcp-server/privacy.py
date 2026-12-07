"""Read-side enforcement of the chat sync policy for messages.db.

Three layers protect stored messages:

1. Policy verification: before any data access, the MCP server compares its
   own policy with GET /api/policy of the bridge. Any difference or any
   failure to verify denies access (verified_policy()).
2. Row filtering: connect_messages_db() opens the database read-only and
   shadows "messages" and "chats" with TEMP VIEWs that only contain permitted
   chats. SQLite resolves unqualified names in the temp schema first, so the
   existing queries in whatsapp.py are filtered without being rewritten.
3. SQL authorizer: after the views exist, an authorizer only allows SELECTs,
   functions and reads of main.messages/main.chats *through* those views.
   Direct reads of main.*, ATTACH, PRAGMA, DDL and writes are denied.

Database access outside a verified tool call raises PolicyVerificationError.
"""

import contextlib
import contextvars
import sqlite3
from pathlib import Path
from typing import Iterator, Optional

import bridge_client
from config import POLICY_VERSION, SEND_MODES, SYNC_MODES, SyncPolicy, load_sync_policy

_FILTERED_VIEWS = ("messages", "chats")

_policy: Optional[SyncPolicy] = None
_verified: contextvars.ContextVar = contextvars.ContextVar("verified_policy", default=None)


class PolicyVerificationError(Exception):
    """Data access refused because the bridge policy could not be confirmed.

    Messages are generic and never contain JIDs, tokens or fingerprints.
    """


def get_sync_policy() -> SyncPolicy:
    global _policy
    if _policy is None:
        _policy = load_sync_policy()
    return _policy


def reset_sync_policy() -> None:
    """Forget the cached policy (used by tests)."""
    global _policy
    _policy = None


def fetch_bridge_policy() -> dict:
    """GET /api/policy. Raises PolicyVerificationError on any failure."""
    try:
        response = bridge_client.get("/api/policy", timeout=bridge_client.POLICY_TIMEOUT)
    except Exception:
        raise PolicyVerificationError("bridge policy could not be verified (bridge unreachable or misconfigured)") from None
    try:
        if response.status_code == 401:
            raise PolicyVerificationError("bridge policy could not be verified (authentication failed)")
        if response.status_code != 200:
            raise PolicyVerificationError(f"bridge policy could not be verified (HTTP {response.status_code})")
        try:
            body = response.json()
        except ValueError:
            raise PolicyVerificationError("bridge policy could not be verified (invalid response)") from None
    finally:
        response.close()
    if not isinstance(body, dict):
        raise PolicyVerificationError("bridge policy could not be verified (invalid response)")
    return body


def verify_bridge_policy(policy: Optional[SyncPolicy] = None) -> SyncPolicy:
    """Return the local policy if the bridge reports exactly the same policy."""
    policy = policy or get_sync_policy()
    remote = fetch_bridge_policy()

    version = remote.get("policy_version")
    mode = remote.get("sync_mode")
    write = remote.get("monitor_write_enabled")
    fingerprint = remote.get("static_allowlist_fingerprint")
    if (
        remote.get("success") is not True
        or type(version) is not int
        or mode not in SYNC_MODES
        or type(write) is not bool
        or not isinstance(fingerprint, str)
        or remote.get("send_mode") not in SEND_MODES
        or not isinstance(remote.get("send_allowlist_fingerprint"), str)
    ):
        raise PolicyVerificationError("bridge policy could not be verified (invalid response)")
    if version != POLICY_VERSION:
        raise PolicyVerificationError("bridge uses an unsupported policy version")
    if mode != policy.mode:
        raise PolicyVerificationError("sync mode differs between MCP server and bridge")
    if write != policy.allow_monitor_write:
        raise PolicyVerificationError("monitor write setting differs between MCP server and bridge")
    if fingerprint != policy.allowlist_fingerprint():
        raise PolicyVerificationError("static chat allowlist differs between MCP server and bridge")
    return policy


@contextlib.contextmanager
def verified_policy() -> Iterator[SyncPolicy]:
    """Verify the policy against the bridge and allow DB access inside the block."""
    policy = verify_bridge_policy()
    token = _verified.set(policy)
    try:
        yield policy
    finally:
        _verified.reset(token)


def _current_policy(policy: Optional[SyncPolicy]) -> SyncPolicy:
    policy = policy or _verified.get()
    if policy is None:
        raise PolicyVerificationError("database access requires a verified policy")
    return policy


def _open_read_only(db_path: str) -> sqlite3.Connection:
    return sqlite3.connect(Path(db_path).as_uri() + "?mode=ro", uri=True)


def _read_dynamic_entries(conn: sqlite3.Connection) -> Optional[list]:
    try:
        return [row[0] for row in conn.execute("SELECT jid FROM main.monitored_jids")]
    except sqlite3.Error:
        return None


def _authorizer(action, arg1, arg2, db_name, source):
    if action == sqlite3.SQLITE_READ:
        # main.* may only be read by the filtering views themselves.
        if db_name == "main" and source not in _FILTERED_VIEWS:
            return sqlite3.SQLITE_DENY
        return sqlite3.SQLITE_OK
    if action in (sqlite3.SQLITE_SELECT, sqlite3.SQLITE_FUNCTION):
        return sqlite3.SQLITE_OK
    return sqlite3.SQLITE_DENY


def connect_messages_db(db_path: str, policy: Optional[SyncPolicy] = None) -> sqlite3.Connection:
    policy = _current_policy(policy)
    conn = _open_read_only(db_path)
    try:
        dynamic = _read_dynamic_entries(conn) if policy.allow_monitor_write else []
        allowed = policy.allowed_set(dynamic)
        if allowed is None:
            conn.create_function("wa_chat_allowed", 1, lambda jid: 1, deterministic=True)
        else:
            conn.create_function("wa_chat_allowed", 1, lambda jid: 1 if jid in allowed else 0, deterministic=True)
        conn.execute("CREATE TEMP VIEW messages AS SELECT rowid AS rowid, * FROM main.messages WHERE wa_chat_allowed(chat_jid)")
        conn.execute("CREATE TEMP VIEW chats AS SELECT * FROM main.chats WHERE wa_chat_allowed(jid)")
        conn.set_authorizer(_authorizer)
    except Exception:
        conn.close()
        raise
    return conn


def max_message_rowid(db_path: str, policy: Optional[SyncPolicy] = None) -> int:
    """Highest rowid over all stored messages (a number only, no row data)."""
    _current_policy(policy)
    conn = _open_read_only(db_path)
    try:
        return conn.execute("SELECT COALESCE(MAX(rowid), 0) FROM main.messages").fetchone()[0]
    finally:
        conn.close()


def chat_allowed(db_path: str, chat_jid: str, policy: Optional[SyncPolicy] = None) -> bool:
    """Evaluate the policy for one chat with the same data the read views use."""
    policy = _current_policy(policy)
    if policy.mode != "allowlist" or not policy.allow_monitor_write:
        return policy.allows(chat_jid, None)
    try:
        conn = _open_read_only(db_path)
    except sqlite3.Error:
        return False
    try:
        return policy.allows(chat_jid, lambda jid: jid in (_read_dynamic_entries(conn) or []))
    finally:
        conn.close()
