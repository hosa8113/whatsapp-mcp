"""Test doubles for the bridge policy endpoint and bridge responses."""

import hashlib
import io
import json

import requests

import privacy
from config import POLICY_VERSION

# Fingerprint of an empty send allowlist (domain string only), see send_policy.go.
EMPTY_SEND_ALLOWLIST_FINGERPRINT = "sha256:" + hashlib.sha256(b"whatsapp-mcp/send-allowlist/v1\n").hexdigest()


def policy_response(policy, **overrides) -> dict:
    body = {
        "success": True,
        "policy_version": POLICY_VERSION,
        "sync_mode": policy.mode,
        "monitor_write_enabled": policy.allow_monitor_write,
        "static_allowlist_fingerprint": policy.allowlist_fingerprint(),
        "send_mode": "none",
        "send_allowlist_fingerprint": EMPTY_SEND_ALLOWLIST_FINGERPRINT,
    }
    body.update(overrides)
    return body


def response(status: int = 200, body=None) -> requests.Response:
    """A real requests.Response with a readable body (works with streaming reads)."""
    if body is None:
        body = {"success": True, "message": "ok", "path": "/tmp/x"}
    resp = requests.Response()
    resp.status_code = status
    resp.raw = io.BytesIO(json.dumps(body).encode())
    resp.headers["Content-Type"] = "application/json"
    return resp


ALLOWED_CHECK = {"success": True, "status": "allowed", "message": "Recipient is permitted by the send policy"}


def session_router(send=None, check_status: int = 200, check_body=None):
    """side_effect for requests.Session.request: POST /api/send/check gets the
    given answer (default: allowed); every other call is answered by `send`
    (a response, a callable with the request arguments, or an exception)."""
    def route(session, method, url, **kwargs):
        if url.endswith("/api/send/check"):
            return response(check_status, ALLOWED_CHECK if check_body is None else check_body)
        if isinstance(send, BaseException):
            raise send
        if callable(send):
            return send(session, method, url, **kwargs)
        return send if send is not None else response(200, {"success": True, "message": "ok"})
    return route


def send_calls(request_mock) -> list:
    """Calls of a mocked requests.Session.request that went to POST /api/send."""
    return [c for c in request_mock.call_args_list if c.args[2].endswith("/api/send")]


def matching_bridge_policy() -> dict:
    """What a bridge configured identically to this process would answer."""
    return policy_response(privacy.get_sync_policy())


def json_responder(body, status=200, raw=None):
    """RecordingServer responder for /api/policy; other paths get a JSON success."""
    def respond(handler):
        if handler.path.startswith("/api/policy"):
            payload = raw if raw is not None else json.dumps(body).encode()
            code = status
        elif handler.path == "/api/send/check":
            payload = json.dumps(ALLOWED_CHECK).encode()
            code = 200
        else:
            payload = json.dumps({"success": True, "message": "ok", "path": "/tmp/x"}).encode()
            code = 200
        handler.send_response(code)
        handler.send_header("Content-Type", "application/json")
        handler.send_header("Content-Length", str(len(payload)))
        handler.end_headers()
        handler.wfile.write(payload)
    return respond
