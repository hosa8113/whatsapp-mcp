"""Single entry point for all HTTP calls from the MCP server to the Go bridge.

- Every request carries "Authorization: Bearer <token>" and only goes to the
  configured bridge base URL plus a fixed API path.
- Redirects are never followed, so the header cannot leak to another host.
- trust_env is disabled: proxy variables and ~/.netrc can neither reroute the
  request nor replace the Authorization header.
- Configuration is loaded lazily on first use; importing this module performs
  no network access.
"""

from typing import Any, Dict, Optional, Tuple

import requests

from config import BridgeSettings, load_bridge_settings

# (connect, read) timeouts in seconds
DEFAULT_TIMEOUT: Tuple[float, float] = (5.0, 30.0)
# Media upload/download is done synchronously by the bridge.
MEDIA_TIMEOUT: Tuple[float, float] = (5.0, 300.0)

ALLOWED_PATHS = frozenset({"/api/send", "/api/download", "/api/monitor", "/api/policy"})
# The policy check precedes every data access, so it must fail fast.
POLICY_TIMEOUT: Tuple[float, float] = (2.0, 5.0)

_settings: Optional[BridgeSettings] = None


class BridgeRedirectError(requests.RequestException):
    """The bridge answered with a redirect, which is never followed."""


def get_settings() -> BridgeSettings:
    global _settings
    if _settings is None:
        _settings = load_bridge_settings()
    return _settings


def reset_settings() -> None:
    """Forget cached settings (used by tests)."""
    global _settings
    _settings = None


def request(
    method: str,
    path: str,
    *,
    json: Optional[Dict[str, Any]] = None,
    params: Optional[Dict[str, str]] = None,
    timeout: Tuple[float, float] = DEFAULT_TIMEOUT,
) -> requests.Response:
    if path not in ALLOWED_PATHS:
        raise ValueError(f"Unsupported bridge path: {path}")
    settings = get_settings()
    with requests.Session() as session:
        session.trust_env = False
        response = session.request(
            method,
            settings.base_url + path,
            json=json,
            params=params,
            headers={
                "Authorization": f"Bearer {settings.token}",
                "Accept": "application/json",
            },
            timeout=timeout,
            allow_redirects=False,
        )
    if response.is_redirect or 300 <= response.status_code < 400:
        response.close()
        raise BridgeRedirectError(f"Bridge returned an unexpected redirect (HTTP {response.status_code})")
    return response


def get(path: str, **kwargs: Any) -> requests.Response:
    return request("GET", path, **kwargs)


def post(path: str, **kwargs: Any) -> requests.Response:
    return request("POST", path, **kwargs)


def delete(path: str, **kwargs: Any) -> requests.Response:
    return request("DELETE", path, **kwargs)
