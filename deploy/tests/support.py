"""Synthetic host for deployment tests: no container engine, no real network change.

FakeHost answers the runtime, ip, git and Compose commands from in-memory
state, records every command and simulates the rootless UID mapping: files
"chowned" inside the user namespace get an owner override instead of a real
chown. Everything lives in a private temporary directory.
"""

import fcntl
import json
import os
import secrets
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import preflight

MAPPED_UID = 210000  # synthetic host UID of container UID 10001
MAPPED_GID = 210000
REVISION = "1" * 40
CONTEXT = "c" * 64
TOKEN = secrets.token_hex(32)

BASE_CONFIG = {
    "ACCOUNT_ID": "account-a",
    "RUNTIME": "podman",
    "BRIDGE_IMAGE": "localhost/whatsapp-bridge:111111111111",
    "MCP_IMAGE": "localhost/whatsapp-mcp-server:111111111111",
    "BACKEND_SUBNET": "172.31.250.0/28",
    "BRIDGE_IP": "172.31.250.2",
    "EGRESS_SUBNET": "172.31.251.0/28",
    "SEND_MODE": "none",
    "CHAT_SYNC_MODE": "none",
    "LOG_FORMAT": "json",
}


def config_text(values):
    return "".join(f"{k}={v}\n" for k, v in values.items())


def image(title, **labels):
    base = {"org.opencontainers.image.title": title, "org.opencontainers.image.revision": REVISION,
            "ch.klf.whatsapp-mcp.build-kind": "release", "ch.klf.whatsapp-mcp.context-sha256": CONTEXT,
            "ch.klf.whatsapp-mcp.policy-version": "2", preflight.SCHEMA_LABEL: preflight.schema_compat_label()}
    base.update(labels)
    return {"Id": secrets.token_hex(32), "Os": "linux", "Architecture": "amd64",
            "Labels": {k: v for k, v in base.items() if v is not None}}


class FakeHost(preflight.Host):
    def __init__(self, root: Path, environ: dict):
        super().__init__(environ)
        self.root = root
        self.calls = []
        self.envs = []
        self.execs = []
        self.owner = {}  # path -> (uid, gid, perm)
        self.tty = True
        self.uid_map = f"0 {os.getuid()} 1\n1 200000 65536\n"
        self.gid_map = f"0 {os.getgid()} 1\n1 200000 65536\n"
        self.networks = []          # podman network inspect items
        self.routes = [{"dst": "default", "dev": "eth0"}, {"dst": "192.0.2.0/24", "dev": "eth0"}]
        self.volumes = {}           # name -> inspect item
        self.images = {}            # ref -> inspect item
        self.containers = {}        # filter -> ps items
        self.health = {}            # id -> status
        self.inspect = {}           # id -> container inspect item (State/HostConfig/Image) overrides
        self.bridge_image = None    # Image of an inspected container unless overridden
        self.engine_version = "27.5.1"
        self.network_create_hook = None  # changes the network item that "network create" adds
        self.git_rc = 0
        self.fail = set()           # command keys that fail
        self.compose_rc = 0
        self.helper_prefix = None   # Python code run after importing the helper module (error injection, pauses)
        self.helper_runs = []       # (argv as given, return code, stdout)
        self.token_owners = None    # owners the token helper accepts (default: the test user, as 0 and 10001)
        self.token_result = None    # (rc, stdout) instead of running the token helper
        self.token_hook = None      # called before the token helper runs
        self.token_runs = []        # (argv as given, return code, stdout, stderr, token lock held)
        self.exec_token_lock = []   # token lock held at exec (must be False)
        self.registry_runs = []     # (args, return code, stdout) of the session marker helper
        self.registry_hook = None   # called with the helper args; may return (rc, stdout) instead

    # filesystem with owner overrides
    def lstat(self, path):
        st = os.lstat(path)
        override = self.owner.get(os.path.normpath(str(path)))
        if override is None:
            return st
        uid, gid, perm = override
        return os.stat_result((stat.S_IFMT(st.st_mode) | perm, st.st_ino, st.st_dev, st.st_nlink, uid, gid,
                               st.st_size, st.st_atime, st.st_mtime, st.st_ctime))

    def tool(self, name):
        return f"/fake/bin/{name}"

    def isatty(self):
        return self.tty

    def token_lock_held(self):
        """True if another open file description holds the wrapper's token lock."""
        path = Path(self.environ["WA_DEPLOY_CONFIG_DIR"]) / "run" / "_tokens.lock"
        try:
            fd = os.open(path, os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC)
        except FileNotFoundError:
            return False
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return False
        except BlockingIOError:
            return True
        finally:
            os.close(fd)

    def _token_helper(self, args):
        """The real token helper without a user namespace: the operator and the
        container user are both the test user unless token_owners says otherwise."""
        held = self.token_lock_held()
        if self.token_hook:
            self.token_hook()
        if self.token_result is not None:
            rc, out = self.token_result
            self.token_runs.append((args, rc, out, "", held))
            return rc, out
        owners = [str(o) for o in (self.token_owners or (os.getuid(), os.getuid()))]
        r = subprocess.run([sys.executable, "-I", "-B", args[4], "helper", *owners, *args[8:]],
                           capture_output=True, timeout=30, env={"PATH": "/usr/bin:/bin"})
        out, err = r.stdout.decode("ascii", "replace"), r.stderr.decode("ascii", "replace")
        self.token_runs.append((args, r.returncode, out, err, held))
        return r.returncode, out

    def exec(self, argv, env, keep_fds=()):
        self.exec_token_lock.append(self.token_lock_held())
        self.execs.append((list(argv), dict(env), list(keep_fds)))
        for fd in keep_fds:  # the real exec hands them to Compose, which ends later
            os.close(fd)

    def run_helper(self, argv, stdin_fd, cfg=None, timeout=600):
        """The real import helper, without a user namespace: the "podman unshare"
        prefix is dropped and the target owner is the test user instead of 10001."""
        argv = list(argv)
        self.calls.append(argv)
        i = argv.index("/usr/bin/python3")
        args = argv[i + 4:-2] + [str(os.getuid()), str(os.getgid())]
        code = ("import os, sys, time\nsys.path.insert(0, %r)\nimport upload_import\n" % os.path.dirname(argv[i + 3])
                + (self.helper_prefix or "") + "\nsys.exit(upload_import.helper_main(sys.argv[1:]))\n")
        r = subprocess.run([sys.executable, "-I", "-B", "-c", code, *args], stdin=stdin_fd, capture_output=True,
                           timeout=timeout, env={"PATH": "/usr/bin:/bin"})
        out = r.stdout.decode("ascii", "replace")
        self.helper_runs.append((argv, r.returncode, out))
        return r.returncode, out

    def _key(self, argv):
        return " ".join(argv[1:3])

    def run(self, argv, cfg=None, timeout=60, env=None):
        argv = list(argv)
        self.calls.append(argv)
        self.envs.append(env)
        name = os.path.basename(argv[0])
        if self._key(argv) in self.fail or name in self.fail:
            return 1, ""
        if name == "ip":
            return 0, json.dumps(self.routes)
        if name == "git":
            return self.git_rc, ""
        if name in ("podman", "docker"):
            return self._runtime(argv[1:])
        return self._compose(argv)

    def _runtime(self, args):
        if args[:2] == ["unshare", "cat"]:
            return 0, self.uid_map if args[2].endswith("uid_map") else self.gid_map
        if args[:5] == ["unshare", "/usr/bin/python3", "-I", "-B", str(preflight.HERE / "token_check.py")]:
            assert args[5:9] == ["helper", "0", "10001", "--"], args[5:9]
            return self._token_helper(args)
        if args[:5] == ["unshare", "/usr/bin/python3", "-I", "-B", str(preflight.HERE / "registry.py")]:
            return self._registry_helper(args[5:])
        if args[:2] == ["unshare", "/usr/bin/python3"]:
            path, kind, mode, dev, ino = args[5:10]
            st = os.lstat(path)
            if (st.st_dev, st.st_ino) != (int(dev), int(ino)) or stat.S_ISLNK(st.st_mode):
                return 3, ""
            self.owner[os.path.normpath(path)] = (MAPPED_UID, MAPPED_GID, int(mode, 8))
            if kind == "dir":
                os.chmod(path, int(mode, 8))
            return 0, ""
        if args[:2] == ["network", "ls"]:
            return 0, "".join(n["name"] + "\n" for n in self.networks)
        if args[:2] == ["network", "inspect"]:
            return 0, json.dumps([n for n in self.networks if n["name"] in args[2:]])
        if args[:2] == ["network", "create"]:
            return self._network_create(args[2:])
        if args[:1] == ["version"]:
            return 0, self.engine_version + "\n"
        if args == ["--version"]:
            return 0, "Docker version %s, build synthetic\n" % self.engine_version
        if args[:2] == ["volume", "ls"]:
            return 0, "".join(n + "\n" for n in self.volumes)
        if args[:2] == ["volume", "inspect"]:
            return (0, json.dumps([self.volumes[args[2]]])) if args[2] in self.volumes else (1, "")
        if args[:2] == ["volume", "create"]:
            name = args[-1]
            if name in self.volumes:
                return 1, ""
            labels = dict(a.split("=", 1) for a in args[3:-1:2])
            self.add_volume(name, labels, owned=False)
            return 0, ""
        if args[:2] == ["image", "inspect"]:
            return (0, json.dumps([self.images[args[2]]])) if args[2] in self.images else (1, "")
        if args[0] == "ps":
            return 0, json.dumps(self.containers.get(args[args.index("--filter") + 1], []))
        if args[0] == "inspect":
            cid = args[-1]
            if self.inspect.get(cid) == "fail":
                return 1, ""
            item = {"State": {"Health": {"Status": self.health.get(cid, "starting")}, "Status": "running",
                              "Running": True},
                    "HostConfig": {"RestartPolicy": {"Name": "unless-stopped", "MaximumRetryCount": 0}},
                    "Image": self.bridge_image}
            for key, value in self.inspect.get(cid, {}).items():
                item[key] = dict(item[key], **value) if isinstance(value, dict) and key in item else value
            return 0, json.dumps([item])
        raise AssertionError(f"unexpected runtime command: {args[:3]}")

    def _registry_helper(self, args):
        """The real session marker helper without a user namespace: container
        UID/GID 10001 is the test user."""
        args = list(args)
        assert args[0] == "marker" and args[2:4] == ["10001", "10001"], args[:4]
        args[2:4] = [str(os.getuid()), str(os.getgid())]
        if self.registry_hook:
            answer = self.registry_hook(args)
            if answer is not None:
                self.registry_runs.append((args, *answer))
                return answer
        r = subprocess.run([sys.executable, "-I", "-B", str(preflight.HERE / "registry.py"), *args],
                           capture_output=True, timeout=30, env={"PATH": "/usr/bin:/bin"})
        out = r.stdout.decode("ascii", "replace")
        self.registry_runs.append((args, r.returncode, out))
        return r.returncode, out

    def _network_create(self, args):
        """podman network create: options as preflight passes them, then the name."""
        name, opts, labels = args[-1], {}, {}
        i = 0
        while i < len(args) - 1:
            flag = args[i]
            if flag in ("--internal", "--disable-dns"):
                opts[flag] = True
                i += 1
                continue
            value = args[i + 1]
            if flag == "--label":
                key, _, val = value.partition("=")
                labels[key] = val
            elif flag == "--opt":
                key, _, val = value.partition("=")
                opts.setdefault("options", {})[key] = val
            else:
                opts[flag] = value
            i += 2
        if any(n["name"] == name for n in self.networks):
            return 1, ""
        item = {"name": name, "driver": opts.get("--driver", "bridge"),
                "subnets": [{"subnet": opts["--subnet"], "gateway": opts.get("--gateway")}],
                "ipv6_enabled": False, "internal": bool(opts.get("--internal")),
                "dns_enabled": not opts.get("--disable-dns"), "options": opts.get("options", {}), "labels": labels}
        if self.network_create_hook:
            self.network_create_hook(item)
        self.networks.append(item)
        return 0, ""

    def _compose(self, argv):
        if argv[1:] == ["version", "--short"]:
            return 0, "5.8.1\n"
        return self.compose_rc, json.dumps({"services": {"bridge": {"environment": {
            "WHATSAPP_SEND_ALLOWLIST": "10000000001", "WHATSAPP_CHAT_ALLOWLIST": "10000000001@s.whatsapp.net"}}}})

    def add_volume(self, name, labels, owned=True):
        mountpoint = self.root / "volumes" / name / "_data"
        mountpoint.mkdir(parents=True, mode=0o755)
        self.volumes[name] = {"Name": name, "Labels": labels, "Mountpoint": str(mountpoint)}
        if owned:
            self.owner[str(mountpoint)] = (MAPPED_UID, MAPPED_GID, 0o700)
            mountpoint.chmod(0o700)
        return mountpoint

    def commands(self):
        return [" ".join(os.path.basename(c[0]) if i == 0 else c[i] for i in range(min(len(c), 3))) for c in self.calls]


class DeployTestCase(unittest.TestCase):
    """A private synthetic deployment: config dir, upload dir, token file, fake host."""

    account = "account-a"

    def setUp(self):
        old = os.umask(0o077)
        self.addCleanup(os.umask, old)
        self.root = Path(tempfile.mkdtemp(prefix="wa-deploy-test-"))
        self.addCleanup(shutil.rmtree, self.root, ignore_errors=True)
        self.home = self.root / "home"
        self.config_dir = self.root / "config"
        self.data = self.root / "data" / self.account
        for d in (self.home, self.config_dir / "accounts", self.data / "secrets"):
            d.mkdir(parents=True, mode=0o700)
        self.compose_bin = self.root / "bin" / "docker-compose"
        self.compose_bin.parent.mkdir(mode=0o700)
        self.compose_bin.write_text("#!/bin/sh\nexit 0\n")
        self.compose_bin.chmod(0o700)
        runtime_dir = self.root / "xdg-run"
        (runtime_dir / "podman").mkdir(parents=True, mode=0o700)
        self.environ = {"HOME": str(self.home), "WA_DEPLOY_CONFIG_DIR": str(self.config_dir),
                        "WA_DEPLOY_COMPOSE_BIN": str(self.compose_bin), "XDG_RUNTIME_DIR": str(runtime_dir)}
        self.host = FakeHost(self.root, self.environ)
        self.socket_path = runtime_dir / "podman" / "podman.sock"
        self.values = dict(BASE_CONFIG, UPLOAD_DIR=str(self.data / "uploads"),
                           TOKEN_FILE=str(self.data / "secrets" / "bridge_token"))
        self.write_config()
        self.token = self.data / "secrets" / "bridge_token"
        self.token.write_text(TOKEN + "\n")
        self.token.chmod(0o600)

    def write_config(self, values=None, account=None):
        path = self.config_dir / "accounts" / f"{account or self.account}.conf"
        path.write_text(config_text(values or self.values))
        path.chmod(0o600)
        return path

    def paths(self):
        return preflight.resolve_paths(self.host)

    def ctx(self):
        paths = self.paths()
        return preflight.Context(self.host, paths, preflight.load_account(self.host, paths, self.account))

    def provision(self):
        """State after a successful init: volumes, upload dir and token owned by container 10001."""
        upload = self.data / "uploads"
        upload.mkdir(mode=0o700)
        self.host.owner[str(upload)] = (MAPPED_UID, MAPPED_GID, 0o700)
        self.host.owner[str(self.token)] = (MAPPED_UID, MAPPED_GID, 0o400)
        for kind in preflight.VOLUME_KINDS:
            self.host.add_volume(f"wa-{self.account}-{kind}", {
                "ch.klf.whatsapp-mcp.account": self.account, "ch.klf.whatsapp-mcp.volume": kind,
                "ch.klf.whatsapp-mcp.managed-by": "init-account"})
        self.host.images = {self.values["BRIDGE_IMAGE"]: image("whatsapp-bridge"),
                            self.values["MCP_IMAGE"]: image("whatsapp-mcp-server")}
        self.host.bridge_image = self.host.images[self.values["BRIDGE_IMAGE"]]["Id"]
        self.host.networks = [self.own_network("backend")]

    def register_session(self, account=None):
        """A registered, active session instance with its marker, as after
        'session --register' (synthetic files only)."""
        registry = preflight._load_module("registry")
        account = account or self.account
        session = Path(self.host.volumes[f"wa-{account}-session"]["Mountpoint"])
        for name, data in (("session.lock", b""), ("whatsapp.db", b"synthetic")):
            if not (session / name).exists():
                (session / name).write_bytes(data)
                (session / name).chmod(0o600)
        paths = self.paths()
        ctx = preflight.Context(self.host, paths, preflight.load_account(self.host, paths, account))
        doc = registry.load(preflight, ctx, check_markers=False)
        iid, ts = registry.new_id(), registry.now_utc()
        doc["instances"][iid] = {"account": account, "state": "active", "volumes": registry.account_volumes(preflight, ctx),
                                 "generation": 0, "observed": None, "pending": None, "origin": {"kind": "registered"},
                                 "created_utc": ts, "updated_utc": ts, "reason": ""}
        registry.save(preflight, ctx, doc, doc["revision"])
        marker = session / registry.MARKER_NAME
        marker.write_text(registry.MARKER_PREFIX + iid + "\n")
        marker.chmod(0o600)
        return iid

    def add_account(self, name, token_text=None, index=1, initialised=False, provisioned=False):
        """Another account of the same configuration directory with its own subnets,
        upload directory and token file (token_text None: no token file)."""
        data = self.root / "data" / name
        (data / "secrets").mkdir(parents=True, mode=0o700)
        values = dict(self.values, ACCOUNT_ID=name, BACKEND_SUBNET=f"172.31.{200 + 2 * index}.0/28",
                      BRIDGE_IP=f"172.31.{200 + 2 * index}.2", EGRESS_SUBNET=f"172.31.{201 + 2 * index}.0/28",
                      UPLOAD_DIR=str(data / "uploads"), TOKEN_FILE=str(data / "secrets" / "bridge_token"))
        self.write_config(values, account=name)
        token = data / "secrets" / "bridge_token"
        if token_text is not None:
            token.write_bytes(token_text.encode("ascii") if isinstance(token_text, str) else token_text)
            token.chmod(0o600)
        if provisioned:
            self.host.owner[str(token)] = (MAPPED_UID, MAPPED_GID, 0o400)
        if initialised:
            for kind in preflight.VOLUME_KINDS:
                self.host.add_volume(f"wa-{name}-{kind}", {
                    "ch.klf.whatsapp-mcp.account": name, "ch.klf.whatsapp-mcp.volume": kind,
                    "ch.klf.whatsapp-mcp.managed-by": "init-account"})
        return token

    def own_network(self, kind, **changes):
        """podman network inspect item: the backend as init creates it, the egress as Compose does."""
        subnet = self.values["BACKEND_SUBNET" if kind == "backend" else "EGRESS_SUBNET"]
        if kind == "backend":
            net = {"name": f"wa-{self.account}-backend", "driver": "bridge", "internal": True, "dns_enabled": False,
                   "ipv6_enabled": False, "options": {"isolate": "true"},
                   "subnets": [{"subnet": subnet, "gateway": str(preflight.gateway_of(preflight.parse_subnet("S", subnet)))}],
                   "labels": {"ch.klf.whatsapp-mcp.account": self.account, "ch.klf.whatsapp-mcp.network": "backend",
                              "ch.klf.whatsapp-mcp.managed-by": "init-account"}}
        else:
            net = {"name": f"wa-{self.account}-egress", "driver": "bridge", "internal": False, "dns_enabled": True,
                   "ipv6_enabled": False, "options": {"isolate": "true"}, "subnets": [{"subnet": subnet}],
                   "labels": {"com.docker.compose.project": f"wa-{self.account}",
                              "ch.klf.whatsapp-mcp.account": self.account, "ch.klf.whatsapp-mcp.network": "egress"}}
        net.update(changes)
        return net

    def fake_socket(self):
        import socket
        s = socket.socket(socket.AF_UNIX)
        s.bind(str(self.socket_path))
        self.addCleanup(s.close)

    def destructive_calls(self):
        bad = ("rm", "rmi", "prune", "down", "kill", "remove", "reset", "push", "pull", "build")
        return [c for c in self.host.calls if any(part in bad for part in c[1:4])]
