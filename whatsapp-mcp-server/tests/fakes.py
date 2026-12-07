"""Test doubles for the bridge policy endpoint and bridge responses."""

import io
import json

import requests

import privacy
from config import POLICY_VERSION


def policy_response(policy, **overrides) -> dict:
    body = {
        "success": True,
        "policy_version": POLICY_VERSION,
        "sync_mode": policy.mode,
        "monitor_write_enabled": policy.allow_monitor_write,
        "static_allowlist_fingerprint": policy.allowlist_fingerprint(),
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


def matching_bridge_policy() -> dict:
    """What a bridge configured identically to this process would answer."""
    return policy_response(privacy.get_sync_policy())


def json_responder(body, status=200, raw=None):
    """RecordingServer responder for /api/policy; other paths get a JSON success."""
    def respond(handler):
        if handler.path.startswith("/api/policy"):
            payload = raw if raw is not None else json.dumps(body).encode()
            code = status
        else:
            payload = json.dumps({"success": True, "message": "ok", "path": "/tmp/x"}).encode()
            code = 200
        handler.send_response(code)
        handler.send_header("Content-Type", "application/json")
        handler.send_header("Content-Length", str(len(payload)))
        handler.end_headers()
        handler.wfile.write(payload)
    return respond
