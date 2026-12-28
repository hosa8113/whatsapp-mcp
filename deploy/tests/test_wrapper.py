"""deploy/compose.sh and deploy/init-account.sh as subprocesses, with fake tools.

The fake podman, ip and Compose programs only log their arguments and
environment to a private file and answer from fixed synthetic data; no
container engine is contacted.
"""

import json
import os
import secrets
import subprocess
import sys
import unittest

import preflight
from tests.support import DeployTestCase

COMPOSE_SH = preflight.HERE / "compose.sh"
INIT_SH = preflight.HERE / "init-account.sh"

FAKE_TOOL = """\
#!{python} -I
import json, os, sys
with open({log!r}, "a") as f:
    f.write(json.dumps({{"tool": {name!r}, "argv": sys.argv[1:], "env": dict(os.environ)}}) + "\\n")
args = sys.argv[1:]
name = {name!r}
if name == "compose":
    print("5.8.1" if args[:1] == ["version"] else json.dumps({{"services": {{}}}}))
elif name == "ip":
    print("[]")
elif name == "podman":
    if args[:2] == ["unshare", "cat"]:
        print("0 %d 1\\n1 200000 65536" % (os.getuid() if args[2].endswith("uid_map") else os.getgid()))
    elif args[:2] in (["network", "ls"], ["volume", "ls"]):
        pass
    else:
        sys.exit(9)
else:
    sys.exit(9)
"""


class WrapperTests(DeployTestCase):
    def setUp(self):
        super().setUp()
        self.log = self.root / "tool.log"
        bindir = self.root / "fakebin"
        bindir.mkdir(mode=0o700)
        for name in ("compose", "podman", "ip"):
            path = bindir / name
            path.write_text(FAKE_TOOL.format(python=sys.executable, log=str(self.log), name=name))
            path.chmod(0o700)
        self.caller_secret = secrets.token_hex(16)
        self.env = dict(self.environ, PATH=os.environ["PATH"], WA_DEPLOY_COMPOSE_BIN=str(bindir / "compose"),
                        WA_DEPLOY_PODMAN_CLI=str(bindir / "podman"), WA_DEPLOY_IP_CLI=str(bindir / "ip"),
                        COMPOSE_FILE="/evil/compose.yaml", COMPOSE_PROFILES="pairing", DOCKER_CONTEXT="evil",
                        WHATSAPP_BRIDGE_TOKEN=self.caller_secret, PYTHONPATH="/evil", PYTHONSTARTUP="/evil")

    def run_script(self, script, *args):
        r = subprocess.run([str(script), *args], env=self.env, capture_output=True, text=True, timeout=60,
                           stdin=subprocess.DEVNULL)
        return r.returncode, r.stdout, r.stderr

    def tool_calls(self):
        if not self.log.exists():
            return []
        return [json.loads(line) for line in self.log.read_text().splitlines()]

    def test_compose_sh_refuses_bad_arguments_without_running_anything(self):
        cases = [(), ("account-a",), ("account-a", "status", "--volumes"), ("account-a", "down"),
                 ("account-a", "rm"), ("account-a", "exec"), ("account-a", "up"), ("account-a", "pull"),
                 ("account-a", "build"), ("account-a", "-f"), ("account-a", "down -v"), ("../x", "status"),
                 ("Account", "status"), ("-a", "status"), ("a b", "status"), ("$(id)", "status"),
                 ("a" * 33, "status"), ("account-a\n", "status")]
        for args in cases:
            with self.subTest(args=args):
                rc, out, err = self.run_script(COMPOSE_SH, *args)
                self.assertEqual(rc, 2, err)
                self.assertEqual(out, "")
        self.assertEqual(self.tool_calls(), [])
        self.assertFalse((self.config_dir / "run").exists())

    def test_init_sh_refuses_bad_arguments(self):
        for args in ((), ("account-a", "--force"), ("account-a", "--plan", "x"), ("../x",), ("account-a", "-v")):
            with self.subTest(args=args):
                rc, _, _ = self.run_script(INIT_SH, *args)
                self.assertEqual(rc, 2)
        self.assertEqual(self.tool_calls(), [])

    def test_config_runs_compose_with_a_clean_environment(self):
        rc, out, err = self.run_script(COMPOSE_SH, "account-a", "config")
        self.assertEqual(rc, 0, err)
        compose = [c for c in self.tool_calls() if c["tool"] == "compose"]
        self.assertEqual([c["argv"][0] for c in compose], ["version", "--project-name"])
        call = compose[-1]
        self.assertEqual(call["argv"][-7:], ["--profile", "mcp", "--profile", "pairing", "config", "--format", "json"])
        self.assertIn("--env-file", call["argv"])
        env = call["env"]
        self.assertNotIn(self.caller_secret, json.dumps(env))
        for key in ("COMPOSE_FILE", "COMPOSE_PROFILES", "DOCKER_CONTEXT", "WHATSAPP_BRIDGE_TOKEN", "PYTHONPATH"):
            self.assertNotIn(key, env)
        self.assertEqual(env["WA_ACCOUNT_ID"], "account-a")

    def test_engine_operation_without_socket_starts_nothing(self):
        rc, out, err = self.run_script(COMPOSE_SH, "account-a", "start-bridge")
        self.assertEqual(rc, 1)
        self.assertIn("systemctl --user start podman.socket", err)
        self.assertEqual([c["argv"][0] for c in self.tool_calls() if c["tool"] == "compose"], ["version"])

    def test_init_plan_end_to_end(self):
        rc, out, err = self.run_script(INIT_SH, "account-a", "--plan")
        self.assertEqual(rc, 0, err)
        self.assertIn("plan only: no changes made", out)
        self.assertEqual(out.count("plan: create volume"), 3)
        self.assertEqual(out.count("plan: create network wa-account-a-backend"), 1)
        calls = [c["argv"][:2] for c in self.tool_calls() if c["tool"] == "podman"]
        self.assertNotIn(["volume", "create"], calls)
        self.assertNotIn(["network", "create"], calls)
        self.assertFalse(any(a[0] == "unshare" and a[1] != "cat" for a in calls))
        self.assertFalse((self.data / "uploads").exists())
        self.assertNotIn(self.token.read_text().strip(), out + err)


class ShellcheckTests(unittest.TestCase):
    def test_scripts_are_executable_and_syntax_clean(self):
        for script in (COMPOSE_SH, INIT_SH):
            with self.subTest(script=script.name):
                self.assertTrue(os.access(script, os.X_OK))
                self.assertEqual(subprocess.run(["bash", "-n", str(script)]).returncode, 0)

    def test_no_passthrough_of_arguments(self):
        text = COMPOSE_SH.read_text()
        self.assertNotIn('"$@"', text)
        self.assertIn('exec "$python" -I "$here/preflight.py" compose "$account" "$operation"', text)
        code = [line.strip() for line in text.splitlines() if not line.lstrip().startswith("#")]
        self.assertFalse([line for line in code if line.startswith(("eval", "source ", ". "))])


if __name__ == "__main__":
    unittest.main()
