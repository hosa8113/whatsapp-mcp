import asyncio
import json
import os
import secrets
import sys
import tempfile
import unittest
from pathlib import Path

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client
from mcp.server.fastmcp.exceptions import ToolError

import config
import main
from config import ConfigError, load_tool_groups
from tests import fakes, synthetic_db
from tests.test_bridge_client import RecordingServer

SERVER_DIR = Path(__file__).resolve().parent.parent
BASELINE = json.loads((config.PROJECT_ROOT / "testdata" / "mcp_tool_schemas_baseline.json").read_text())["tools"]

READ = {
    "search_contacts", "list_messages", "list_chats", "get_chat", "get_direct_chat_by_contact",
    "get_contact_chats", "get_last_interaction", "get_message_context", "wait_for_message",
}
SEND = {"send_message", "send_file", "send_audio_message"}
MEDIA = {"download_media"}
ADMIN = {"monitor_chat", "unmonitor_chat", "list_monitored_chats"}


def tool_names(groups):
    server = main.build_server(groups)
    return {t.name for t in asyncio.run(server.list_tools())}


class ToolGroupConfigTests(unittest.TestCase):
    def test_default_enables_no_groups(self):
        self.assertEqual(load_tool_groups({}), ())
        self.assertEqual(load_tool_groups({"WHATSAPP_MCP_TOOL_GROUPS": ""}), ())
        self.assertEqual(load_tool_groups({"WHATSAPP_MCP_TOOL_GROUPS": "  "}), ())

    def test_valid_groups(self):
        self.assertEqual(load_tool_groups({"WHATSAPP_MCP_TOOL_GROUPS": "send, read"}), ("read", "send"))
        self.assertEqual(load_tool_groups({"WHATSAPP_MCP_TOOL_GROUPS": "read,read,read"}), ("read",))

    def test_rejected_groups(self):
        for raw in ["write", "all", "*", "read,*", "READ", "read,,send", "read,", "read;send", "admin,unknown"]:
            with self.subTest(raw=raw):
                with self.assertRaises(ConfigError):
                    load_tool_groups({"WHATSAPP_MCP_TOOL_GROUPS": raw})

    def test_group_table_is_complete_and_disjoint(self):
        names = [fn.__name__ for fns in main.TOOL_GROUPS.values() for fn in fns]
        self.assertEqual(len(names), 16)
        self.assertEqual(len(set(names)), 16)
        self.assertEqual(set(main.TOOL_GROUPS), set(config.TOOL_GROUP_NAMES))


class ToolRegistrationTests(unittest.TestCase):
    def test_counts(self):
        cases = {
            (): set(),
            ("read",): READ,
            ("send",): SEND,
            ("media",): MEDIA,
            ("admin",): ADMIN,
            ("read", "send"): READ | SEND,
            ("read", "send", "media", "admin"): READ | SEND | MEDIA | ADMIN,
        }
        expected_counts = {(): 0, ("read",): 9, ("send",): 3, ("media",): 1, ("admin",): 3, ("read", "send"): 12}
        for groups, expected in cases.items():
            with self.subTest(groups=groups):
                names = tool_names(groups)
                self.assertEqual(names, expected)
                self.assertEqual(len(names), expected_counts.get(groups, 16))

    def test_duplicate_groups_do_not_duplicate_tools(self):
        server = main.build_server(("read", "read", "send", "send"))
        tools = asyncio.run(server.list_tools())
        self.assertEqual(len(tools), 12)
        self.assertEqual(len({t.name for t in tools}), 12)

    def test_signatures_unchanged(self):
        server = main.build_server(config.TOOL_GROUP_NAMES)
        tools = {t.name: t.inputSchema for t in asyncio.run(server.list_tools())}
        self.assertEqual(set(tools), set(BASELINE))
        for name, schema in tools.items():
            with self.subTest(tool=name):
                self.assertEqual(schema, BASELINE[name])

    def test_unregistered_tool_cannot_be_called_in_process(self):
        server = main.build_server(("read",))
        for name in SEND | MEDIA | ADMIN:
            with self.subTest(tool=name):
                with self.assertRaises(ToolError):
                    asyncio.run(server.call_tool(name, {"recipient": "1", "message": "x", "jid": "1"}))

    def test_server_is_built_per_call_and_not_at_import(self):
        self.assertFalse(hasattr(main, "mcp"), "main must not create a server with tools at import time")


class StdioProtocolTests(unittest.TestCase):
    """Real MCP protocol round-trips against an isolated `python main.py` process."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = os.path.join(self.tmp.name, "messages.db")
        synthetic_db.create(self.db)

    def tearDown(self):
        self.tmp.cleanup()

    def run_session(self, groups, bridge_url, calls):
        env = {k: v for k, v in os.environ.items() if not k.startswith("WHATSAPP_")}
        env.update({
            "WHATSAPP_MCP_TOOL_GROUPS": groups,
            "WHATSAPP_BRIDGE_TOKEN": secrets.token_hex(32),
            "WHATSAPP_BRIDGE_URL": bridge_url,
            "WHATSAPP_MESSAGES_DB": self.db,
            "WHATSAPP_CHAT_SYNC_MODE": "allowlist",
            "WHATSAPP_CHAT_ALLOWLIST": synthetic_db.CHAT_A,
        })
        params = StdioServerParameters(command=sys.executable, args=["-B", "main.py"], env=env, cwd=str(SERVER_DIR))

        async def session():
            with open(os.devnull, "w") as devnull:
                async with stdio_client(params, errlog=devnull) as (read, write):
                    async with ClientSession(read, write) as s:
                        await s.initialize()
                        listed = await s.list_tools()
                        results = {name: await s.call_tool(name, args) for name, args in calls}
                        return {t.name for t in listed.tools}, results

        return asyncio.run(asyncio.wait_for(session(), timeout=60))

    def go_verified_policy_body(self, send_mode="none"):
        """Policy body with the fingerprint value that the Go tests verify for CHAT_A."""
        vectors = json.loads((config.PROJECT_ROOT / "testdata" / "sync_policy_vectors.json").read_text())
        fingerprint = next(f["fingerprint"] for f in vectors["fingerprints"] if f["name"] == "single")
        return {
            "success": True, "policy_version": vectors["policy_version"], "sync_mode": "allowlist",
            "monitor_write_enabled": False, "static_allowlist_fingerprint": fingerprint,
            "send_mode": send_mode, "send_allowlist_fingerprint": fakes.EMPTY_SEND_ALLOWLIST_FINGERPRINT,
        }

    def test_read_only_session(self):
        with RecordingServer(fakes.json_responder(self.go_verified_policy_body())) as bridge:
            names, results = self.run_session("read", bridge.url, [
                ("send_message", {"recipient": "10000000009", "message": "must not be sent"}),
                ("monitor_chat", {"jid": synthetic_db.CHAT_B}),
                ("download_media", {"message_id": "A2", "chat_jid": synthetic_db.CHAT_A}),
                ("list_chats", {}),
                ("list_messages", {"query": synthetic_db.SECRET_B}),
            ])
        self.assertEqual(names, READ)
        for name in ("send_message", "monitor_chat", "download_media"):
            self.assertTrue(results[name].isError, f"{name} must not be callable")
        non_policy = [r for r in bridge.requests if not r["path"].startswith("/api/policy")]
        self.assertEqual(non_policy, [], "disabled tools must not reach the bridge")
        self.assertGreaterEqual(len(bridge.requests), 2, "every data tool call verifies the policy")
        chats_text = "".join(c.text for c in results["list_chats"].content)
        self.assertIn("Synthetic A", chats_text)
        self.assertNotIn(synthetic_db.SECRET_B, chats_text)
        self.assertFalse(results["list_chats"].isError)
        self.assertNotIn(synthetic_db.SECRET_B, "".join(c.text for c in results["list_messages"].content))

    def test_mismatching_bridge_policy_denies_read_tools(self):
        body = dict(self.go_verified_policy_body(), sync_mode="all")
        with RecordingServer(fakes.json_responder(body)) as bridge:
            names, results = self.run_session("read", bridge.url, [("list_chats", {}), ("list_messages", {})])
        self.assertEqual(names, READ)
        for name in ("list_chats", "list_messages"):
            text = "".join(c.text for c in results[name].content)
            self.assertTrue(results[name].isError)
            self.assertIn("sync mode differs", text)
            self.assertNotIn("Synthetic A", text)
            self.assertNotIn(synthetic_db.CHAT_A, text)

    def test_debug_logging_keeps_stdout_pure_jsonrpc(self):
        """Raw JSON-RPC over stdio with WHATSAPP_LOG_LEVEL=DEBUG: stdout must only carry
        protocol messages; logs go to stderr as valid JSON without private data."""
        import queue
        import subprocess
        import threading

        token = secrets.token_hex(32)
        upload = tempfile.TemporaryDirectory()
        self.addCleanup(upload.cleanup)
        marker = "SYNTHETIC-DEBUG-MARKER"
        with RecordingServer(fakes.json_responder(self.go_verified_policy_body(send_mode="all"))) as bridge:
            env = {k: v for k, v in os.environ.items() if not k.startswith("WHATSAPP_")}
            env.update({
                "WHATSAPP_MCP_TOOL_GROUPS": "read,send,media,admin", "WHATSAPP_BRIDGE_TOKEN": token,
                "WHATSAPP_BRIDGE_URL": bridge.url, "WHATSAPP_MESSAGES_DB": self.db,
                "WHATSAPP_CHAT_SYNC_MODE": "allowlist", "WHATSAPP_CHAT_ALLOWLIST": synthetic_db.CHAT_A,
                "WHATSAPP_MEDIA_UPLOAD_DIR": upload.name,
                "WHATSAPP_LOG_LEVEL": "DEBUG", "WHATSAPP_LOG_FORMAT": "json",
            })
            proc = subprocess.Popen([sys.executable, "-B", "main.py"], cwd=SERVER_DIR, env=env, text=True,
                                    stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            lines: "queue.Queue[str]" = queue.Queue()
            threading.Thread(target=lambda: [lines.put(l) for l in proc.stdout], daemon=True).start()
            requests_ = [
                {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
                    "protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": {"name": "test", "version": "0"}}},
                {"jsonrpc": "2.0", "method": "notifications/initialized"},
                {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
                {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "list_chats", "arguments": {}}},
                {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "get_message_context", "arguments": {"message_id": "B1"}}},
                {"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "send_message", "arguments": {"recipient": "10000000009", "message": marker}}},
                {"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {"name": "send_file", "arguments": {"recipient": "10000000009", "media_path": "/synthetic/" + marker}}},
                {"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": "no_such_tool", "arguments": {}}},
                {"jsonrpc": "2.0", "id": 8, "method": "tools/call", "params": {"name": "wait_for_message", "arguments": {"timeout_seconds": -1}}},
            ]
            stdout_lines, answered = [], set()
            try:
                for msg in requests_:
                    proc.stdin.write(json.dumps(msg) + "\n")
                    proc.stdin.flush()
                    if "id" not in msg:
                        continue
                    while msg["id"] not in answered:
                        line = lines.get(timeout=30)
                        stdout_lines.append(line)
                        parsed = json.loads(line)
                        if "id" in parsed:
                            answered.add(parsed["id"])
            finally:
                proc.kill()
                proc.wait(timeout=10)
                stderr = proc.stderr.read()
                for stream in (proc.stdin, proc.stdout, proc.stderr):
                    stream.close()

        self.assertEqual(answered, {1, 2, 3, 4, 5, 6, 7, 8})
        for line in stdout_lines:
            self.assertEqual(json.loads(line).get("jsonrpc"), "2.0", f"non-protocol output on stdout: {line!r}")
        log_lines = [l for l in stderr.splitlines() if l.strip()]
        self.assertTrue(log_lines)
        events = set()
        for line in log_lines:
            entry = json.loads(line)  # every stderr line is a JSON log entry
            events.add(entry["event"])
            self.assertEqual(entry["component"], "mcp-server")
        self.assertIn("mcp_server_starting", events)
        self.assertIn("bridge_request", events)
        self.assertIn("library_log", events, "DEBUG must include (sanitised) SDK logs")
        for secret in (marker, token, synthetic_db.SECRET_B, synthetic_db.CHAT_A, "Synthetic A", "Traceback"):
            self.assertNotIn(secret, stderr)

    def test_default_session_has_no_tools(self):
        with RecordingServer() as bridge:
            env_groups = ""
            names, results = self.run_session(env_groups, bridge.url, [("list_chats", {})])
        self.assertEqual(names, set())
        self.assertTrue(results["list_chats"].isError)


if __name__ == "__main__":
    unittest.main()
