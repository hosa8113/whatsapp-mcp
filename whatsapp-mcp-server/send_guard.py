"""The MCP server's view of the bridge's send policy.

The Go bridge is the security boundary: it checks every POST /api/send
against WHATSAPP_SEND_MODE and WHATSAPP_SEND_ALLOWLIST, whichever client
calls it. This module only avoids offering or preparing what the bridge
would refuse anyway:

- At startup, send tools are registered only if GET /api/policy reports a
  supported policy version and send_mode "allowlist" or "all". Any failure
  (bridge unreachable, invalid answer, unknown version) registers none.
- Before a media file is opened, validated or converted (ffmpeg), the
  recipient is checked with POST /api/send/check. Any failure means "not sent".

Refusals are reported as "not sent" with a fixed text and never retried.
Messages never contain recipients, tokens or fingerprints.
"""

import logging
from typing import Optional

import requests

import bridge_client
import privacy
from app_logging import log_event
from config import POLICY_VERSION, SEND_MODES

REFUSALS = {
    "send_disabled": "Not sent: sending is disabled on the bridge (WHATSAPP_SEND_MODE=none).",
    "recipient_not_allowed": "Not sent: the recipient is not in the bridge's WHATSAPP_SEND_ALLOWLIST.",
    "invalid_recipient": (
        "Not sent: invalid recipient. Use an international phone number (digits with country code, "
        "optional leading +) or a JID ending in @s.whatsapp.net, @lid or @g.us."
    ),
}
UNVERIFIED = "Not sent: the bridge's send policy could not be verified."


class SendPolicyError(Exception):
    """The bridge's send policy could not be confirmed. Generic message only."""


def bridge_send_mode() -> str:
    """Return send_mode from GET /api/policy or raise SendPolicyError."""
    try:
        remote = privacy.fetch_bridge_policy()
    except privacy.PolicyVerificationError as e:
        raise SendPolicyError(str(e)) from None
    version = remote.get("policy_version")
    mode = remote.get("send_mode")
    if (
        remote.get("success") is not True
        or type(version) is not int
        or not isinstance(mode, str)
        or not isinstance(remote.get("send_allowlist_fingerprint"), str)
    ):
        raise SendPolicyError("bridge send policy could not be verified (invalid response)")
    if version != POLICY_VERSION:
        raise SendPolicyError("bridge uses an unsupported policy version")
    if mode not in SEND_MODES:
        raise SendPolicyError("bridge send policy could not be verified (invalid response)")
    return mode


def send_tools_enabled() -> bool:
    """Decide once at startup whether the send group's tools are registered."""
    try:
        mode = bridge_send_mode()
    except SendPolicyError:
        log_event(logging.WARNING, "send_tools_disabled", reason="bridge_policy_unverified")
        return False
    if mode == "none":
        log_event(logging.INFO, "send_tools_disabled", reason="send_mode_none")
        return False
    log_event(logging.INFO, "send_tools_enabled", send_mode=mode)
    return True


def _json_body(response) -> dict:
    try:
        body = response.json()
    except ValueError:
        return {}
    return body if isinstance(body, dict) else {}


def refusal(status_code: int, body: dict) -> Optional[str]:
    """The "not sent" text for a policy refusal of /api/send or /api/send/check, else None."""
    error = body.get("error")
    if (status_code == 403 and body.get("status") == "denied") or (status_code == 400 and error == "invalid_recipient"):
        reason = error if error in REFUSALS else "unknown"
        log_event(logging.WARNING, "send_denied", reason=reason)
        return REFUSALS.get(error, "Not sent: refused by the bridge's send policy.")
    return None


def precheck_recipient(recipient: str) -> Optional[str]:
    """Ask the bridge whether recipient is permitted, before any local media work.

    Returns None if permitted, otherwise the "not sent" message (fail closed).
    """
    try:
        response = bridge_client.post("/api/send/check", json={"recipient": recipient}, timeout=bridge_client.POLICY_TIMEOUT)
    except requests.RequestException:
        return UNVERIFIED
    try:
        body = _json_body(response)
    finally:
        response.close()
    if response.status_code == 200 and body.get("success") is True and body.get("status") == "allowed":
        return None
    return refusal(response.status_code, body) or UNVERIFIED
