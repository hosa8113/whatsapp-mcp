"""WHATSAPP_BRIDGE_INTERNAL_HTTP: explicit plain-http endpoint on a private container network.

Connections to the private test addresses are redirected to a loopback test
server at the socket layer; no request ever leaves the machine.
"""

import json
import os
import secrets
import socket
import unittest
from pathlib import Path
from unittest import mock

import requests

import bridge_client
import config
import whatsapp
from config import ConfigError, load_bridge_settings, parse_internal_http_endpoint
from tests.test_bridge_client import RecordingServer, redirect_to

INTERNAL = "WHATSAPP_BRIDGE_INTERNAL_HTTP"
URL = "WHATSAPP_BRIDGE_URL"
BASELINE = json.loads((config.PROJECT_ROOT / "testdata" / "mcp_tool_schemas_baseline.json").read_text())["tools"]


def settings(internal=None, url=None, **extra):
    env = {"WHATSAPP_BRIDGE_TOKEN": secrets.token_hex(32), **extra}
    if internal is not None:
        env[INTERNAL] = internal
    if url is not None:
        env[URL] = url
    return load_bridge_settings(env)


class EndpointValidationTests(unittest.TestCase):
    def test_valid_endpoints_in_each_network(self):
        for endpoint in ("10.0.0.2:8080", "10.255.255.254:1", "172.16.0.1:8080", "172.30.10.2:8080",
                         "172.31.255.254:65535", "192.168.0.1:8080", "192.168.255.254:443"):
            with self.subTest(endpoint=endpoint):
                host, port = parse_internal_http_endpoint(endpoint)
                self.assertEqual(f"{host}:{port}", endpoint)
                self.assertEqual(settings(endpoint, f"http://{endpoint}").base_url, f"http://{endpoint}")

    def test_rejected_endpoints(self):
        rejected = {
            "public": ["8.8.8.8:8080", "1.1.1.1:80", "172.32.0.1:8080", "172.15.255.255:8080",
                       "192.169.0.1:8080", "11.0.0.1:8080"],
            "loopback/wildcard": ["127.0.0.1:8080", "127.1.2.3:8080", "0.0.0.0:8080", "255.255.255.255:8080"],
            "link-local/metadata": ["169.254.169.254:80", "169.254.0.1:8080"],
            "cgnat/other special": ["100.64.0.1:8080", "100.127.255.254:8080", "192.0.2.1:8080",
                                    "198.18.0.1:8080", "224.0.0.1:8080", "240.0.0.1:8080"],
            "range boundaries": ["10.0.0.0:8080", "10.255.255.255:8080", "172.16.0.0:8080",
                                 "172.31.255.255:8080", "192.168.0.0:8080", "192.168.255.255:8080"],
            "host names": ["bridge:8080", "localhost:8080", "bridge.internal:8080", "wa-bridge:8080"],
            "ipv6": ["[fd00::2]:8080", "fd00::2:8080", "[::ffff:10.0.0.2]:8080", "::1:8080"],
            "alternative forms": ["010.0.0.1:8080", "0xa.0.0.1:8080", "167772161:8080", "10.1:8080",
                                  "10.0.1:8080", "10.0.0.01:8080", "012.0.0.1:8080", "10.0.0.1.:8080",
                                  "１０.0.0.1:8080", "10.0.0.256:8080", "10.0.0.999:8080"],
            "ports": ["10.0.0.2", "10.0.0.2:", "10.0.0.2:0", "10.0.0.2:65536", "10.0.0.2:08080",
                      "10.0.0.2:99999", "10.0.0.2:-1", "10.0.0.2:+80", "10.0.0.2:80a", "10.0.0.2:８０"],
            "wildcards/lists": ["*:8080", "10.0.0.*:8080", "10.0.0.2:8080,10.0.0.3:8080",
                                "10.0.0.2:8080 10.0.0.3:8080", "10.0.0.0/24:8080"],
            "url parts": ["http://10.0.0.2:8080", "10.0.0.2:8080/", "10.0.0.2:8080/api", "10.0.0.2:8080?x=1",
                          "10.0.0.2:8080#f", "user@10.0.0.2:8080", "user:pw@10.0.0.2:8080"],
            "whitespace/control": [" 10.0.0.2:8080", "10.0.0.2:8080 ", "10.0.0.2:8080\n", "10.0.0.2\t:8080",
                                   "10.0.0.2:80\x0080", "\u200b10.0.0.2:8080", " "],
        }
        for category, values in rejected.items():
            for value in values:
                with self.subTest(category=category, value=value):
                    with self.assertRaises(ConfigError) as ctx:
                        parse_internal_http_endpoint(value)
                    if value.strip():
                        self.assertNotIn(value.strip(), str(ctx.exception))
                    with self.assertRaises(ConfigError):
                        settings(value, "http://" + value)

    def test_url_must_match_exactly(self):
        endpoint = "172.30.10.2:8080"
        for url in (None, "", "http://172.30.10.3:8080", "http://172.30.10.2:8081", "http://172.30.10.2",
                    "https://172.30.10.2:8080", "HTTP://172.30.10.2:8080", "http://172.30.10.2:8080/",
                    "http://172.30.10.2:8080/api", "http://172.30.10.2:08080", "http://user@172.30.10.2:8080",
                    "http://127.0.0.1:8080", "https://bridge.example:8443", " http://172.30.10.2:8080"):
            with self.subTest(url=url):
                with self.assertRaises(ConfigError) as ctx:
                    settings(endpoint, url)
                self.assertIn(URL, str(ctx.exception))

    def test_default_and_existing_rules_unchanged_without_the_variable(self):
        for internal in (None, ""):
            with self.subTest(internal=internal):
                self.assertEqual(settings(internal).base_url, "http://127.0.0.1:8080")
                self.assertEqual(settings(internal, "http://localhost:9000").base_url, "http://localhost:9000")
                self.assertEqual(settings(internal, "https://bridge.example:8443").base_url,
                                 "https://bridge.example:8443")
                self.assertEqual(settings(internal, "https://10.0.0.2:8443").base_url, "https://10.0.0.2:8443")
                for url in ("http://172.30.10.2:8080", "http://bridge:8080", "http://192.168.1.10:8080"):
                    with self.assertRaises(ConfigError):
                        settings(internal, url)

    def test_variable_is_not_a_token_or_url_leak_channel(self):
        with self.assertRaises(ConfigError) as ctx:
            settings("172.30.10.2:8080", "http://172.30.10.2:8081")
        self.assertNotIn("172.30.10.2", str(ctx.exception))


class TransportTests(unittest.TestCase):
    """The configured endpoint is the only connection target, without DNS lookups."""

    def setUp(self):
        self.token = secrets.token_hex(32)
        self.env = mock.patch.dict(os.environ, {
            "WHATSAPP_BRIDGE_TOKEN": self.token, INTERNAL: "172.30.10.2:8080", URL: "http://172.30.10.2:8080",
            "HTTP_PROXY": "http://127.0.0.1:9", "http_proxy": "http://127.0.0.1:9", "ALL_PROXY": "http://127.0.0.1:9",
            "NO_PROXY": "", "no_proxy": "",
        })
        self.env.start()
        bridge_client.reset_settings()

    def tearDown(self):
        self.env.stop()
        bridge_client.reset_settings()

    def route_to(self, server, lookups):
        """getaddrinfo that records every lookup and maps only the internal endpoint to loopback."""
        real = socket.getaddrinfo

        def fake(host, port, *args, **kwargs):
            lookups.append((host, port))
            if (host, port) == ("172.30.10.2", 8080):
                return real("127.0.0.1", server.port, *args, **kwargs)
            raise socket.gaierror(socket.EAI_NONAME, "blocked in test")

        return mock.patch.object(socket, "getaddrinfo", side_effect=fake)

    def test_requests_reach_only_the_configured_endpoint(self):
        lookups = []
        with RecordingServer() as server, self.route_to(server, lookups):
            for method, path in (("GET", "/api/policy"), ("POST", "/api/send"), ("DELETE", "/api/monitor")):
                bridge_client.request(method, path, json={"recipient": "1", "message": "x"} if method == "POST" else None)
        self.assertEqual(set(lookups), {("172.30.10.2", 8080)}, "no other name may be resolved")
        self.assertEqual([(r["method"], r["path"]) for r in server.requests],
                         [("GET", "/api/policy"), ("POST", "/api/send"), ("DELETE", "/api/monitor")])
        for r in server.requests:
            self.assertEqual(r["authorization"], [f"Bearer {self.token}"])

    def test_endpoint_literal_needs_no_resolver(self):
        info = socket.getaddrinfo("172.30.10.2", 8080, socket.AF_INET, socket.SOCK_STREAM, 0, socket.AI_NUMERICHOST)
        self.assertEqual(info[0][4], ("172.30.10.2", 8080))

    def test_redirects_are_not_followed(self):
        lookups = []
        with RecordingServer() as foreign, RecordingServer(redirect_to(foreign.url + "/api/send", 307)) as server, \
                self.route_to(server, lookups):
            with self.assertRaises(bridge_client.BridgeRedirectError):
                bridge_client.post("/api/send", json={"recipient": "1", "message": "x"})
            success, message = whatsapp.send_message("10000000009", "x")
        self.assertFalse(success)
        self.assertIn("not sent", message)
        self.assertEqual(foreign.requests, [])
        self.assertEqual(set(lookups), {("172.30.10.2", 8080)})

    def test_no_additional_paths(self):
        with mock.patch.object(requests.Session, "request") as req:
            for path in ("/api/other", "/", "//10.0.0.9:8080/api/send", "@10.0.0.9/api/send", "/api/send?x=1"):
                with self.subTest(path=path), self.assertRaises(ValueError):
                    bridge_client.post(path)
        req.assert_not_called()

    def test_adapter_refuses_any_other_target(self):
        adapter = bridge_client._BridgeOnlyAdapter("http://172.30.10.2:8080")
        for url in ("http://172.30.10.3:8080/api/send", "http://172.30.10.2:8081/api/send",
                    "https://172.30.10.2:8080/api/send", "http://bridge:8080/api/send",
                    "http://user:pw@172.30.10.2:8080/api/send"):
            with self.subTest(url=url), mock.patch.object(socket, "getaddrinfo") as lookup:
                request = requests.Request("POST", url).prepare()
                with self.assertRaises(bridge_client.BridgeTargetError):
                    adapter.send(request, timeout=1)
                lookup.assert_not_called()

    def test_session_has_no_other_adapter(self):
        seen = {}

        def capture(session, *args, **kwargs):
            seen["adapters"] = dict(session.adapters)
            with self.assertRaises(requests.exceptions.InvalidSchema):
                session.get_adapter("http://10.9.9.9:8080/api/send")
            raise requests.ConnectionError("stop here")

        with mock.patch.object(requests.Session, "request", autospec=True, side_effect=capture):
            with self.assertRaises(requests.ConnectionError):
                bridge_client.get("/api/policy")
        self.assertEqual(list(seen["adapters"]), ["http://172.30.10.2:8080/"])

    def test_tools_cannot_choose_the_target(self):
        """No tool takes a host, URL or port; the baseline schemas are the reference."""
        forbidden = {"url", "host", "port", "base_url", "bridge_url", "endpoint", "address"}
        for name, schema in BASELINE.items():
            with self.subTest(tool=name):
                self.assertFalse(forbidden & set(schema.get("properties", {})))


if __name__ == "__main__":
    unittest.main()
