"""Token file, upload directory, UID mapping and volume ownership checks."""

import os
import shutil
import unittest

import preflight
from tests.support import MAPPED_GID, MAPPED_UID, DeployTestCase


class MappingTests(DeployTestCase):
    def test_rootless_mapping(self):
        m = preflight.id_mapping(self.host, self.ctx().cfg)
        self.assertEqual((m.uid, m.gid, m.root_uid, m.verified), (MAPPED_UID, MAPPED_GID, os.getuid(), True))
        self.assertNotEqual(m.uid, preflight.CONTAINER_UID)  # never assumed equal to the host UID

    def test_bad_mappings(self):
        cfg = self.ctx().cfg
        cases = {
            "10001 unmapped": f"0 {os.getuid()} 1\n1 200000 1000\n",
            "root not current user": "0 4242 1\n1 200000 65536\n",
            "10001 is current user": f"0 {os.getuid()} 1\n10001 {os.getuid()} 1\n",
            "garbage": "x y z\n",
            "empty": "",
        }
        for why, uid_map in cases.items():
            with self.subTest(case=why):
                self.host.uid_map = uid_map
                with self.assertRaises(preflight.DeployError):
                    preflight.id_mapping(self.host, cfg)
        self.host.fail = {"unshare cat"}
        with self.assertRaises(preflight.DeployError):
            preflight.id_mapping(self.host, cfg)

    def test_podman_as_root_is_refused(self):
        cfg = self.ctx().cfg
        self.host.getuid = lambda: 0
        with self.assertRaisesRegex(preflight.DeployError, "must be rootless"):
            preflight.id_mapping(self.host, cfg)
        with self.assertRaisesRegex(preflight.DeployError, "must be rootless"):
            preflight.engine_endpoint(self.host, cfg, False)

    def test_docker_endpoint_must_be_a_socket(self):
        cfg = preflight.parse_config_text("".join(f"{k}={v}\n" for k, v in dict(
            self.values, RUNTIME="docker", DOCKER_ENDPOINT="unix://" + str(self.root / "missing.sock")).items()),
            "account-a")
        with self.assertRaisesRegex(preflight.DeployError, "Unix socket"):
            preflight.engine_endpoint(self.host, cfg, True)
        self.assertTrue(preflight.engine_endpoint(self.host, cfg, False).startswith("unix://"))

    def test_docker_identity_is_marked_unverified(self):
        cfg = preflight.parse_config_text(
            "".join(f"{k}={v}\n" for k, v in dict(self.values, RUNTIME="docker",
                                                  DOCKER_ENDPOINT="unix:///var/run/docker.sock").items()), "account-a")
        m = preflight.id_mapping(self.host, cfg)
        self.assertEqual((m.uid, m.verified), (10001, False))


class TokenFileTests(DeployTestCase):
    def setUp(self):
        super().setUp()
        self.cfg = self.ctx().cfg
        self.mapping = preflight.id_mapping(self.host, self.cfg)
        self.host.owner[str(self.token)] = (MAPPED_UID, MAPPED_GID, 0o400)

    def problem(self):
        return preflight.token_file_problem(self.host, self.cfg, self.mapping)

    def test_provisioned_file_is_accepted(self):
        self.assertIsNone(self.problem())

    def test_wrong_owner_or_mode(self):
        for owner, why in (((os.getuid(), os.getgid(), 0o400), "owned"), ((MAPPED_UID, MAPPED_GID, 0o600), "0400"),
                           ((MAPPED_UID, MAPPED_GID, 0o440), "0400"), ((MAPPED_UID, 4242, 0o400), "owned")):
            with self.subTest(owner=owner):
                self.host.owner[str(self.token)] = owner
                self.assertIn(why, self.problem())

    def test_missing_symlink_hardlink_size(self):
        os.link(self.token, self.data / "secrets" / "second")
        self.assertIn("hard links", self.problem())
        (self.data / "secrets" / "second").unlink()
        self.token.write_text("x" * 1025)
        self.assertIn("bytes", self.problem())
        self.token.write_text("")
        self.assertIn("bytes", self.problem())
        self.token.unlink()
        self.assertIn("does not exist", self.problem())
        self.token.symlink_to(self.root / "elsewhere")
        self.host.owner.pop(str(self.token))
        self.assertIn("symlink", self.problem())

    def test_symlinked_or_open_directory(self):
        (self.data / "secrets").chmod(0o750)
        self.assertIn("group or others", self.problem())
        (self.data / "secrets").chmod(0o700)
        real = self.root / "real-secrets"
        (self.data / "secrets").rename(real)
        (self.data / "secrets").symlink_to(real)
        self.assertIn("symlink", self.problem())

    def test_token_content_rules(self):
        for bad in ("short", "a" * 64, "changeme" + "0123456789abcdef" * 3, "0123456789abcdef 0123456789abcdef",
                    "0123456789abcdef0123456789abcdef\n\n"):
            with self.subTest(length=len(bad)), self.assertRaises(preflight.DeployError) as ctx:
                preflight.check_token_text(bad)
            self.assertNotIn(bad.strip(), str(ctx.exception))
        preflight.check_token_text("0123456789abcdef" * 4 + "\n")


class UploadDirTests(DeployTestCase):
    def setUp(self):
        super().setUp()
        self.cfg = self.ctx().cfg
        self.mapping = preflight.id_mapping(self.host, self.cfg)
        self.upload = self.data / "uploads"

    def problem(self):
        return preflight.upload_dir_problem(self.host, self.cfg, self.mapping)

    def test_states(self):
        self.assertIn("does not exist", self.problem())
        self.upload.mkdir(mode=0o700)
        self.assertIn("owned", self.problem())
        self.host.owner[str(self.upload)] = (MAPPED_UID, MAPPED_GID, 0o700)
        self.assertIsNone(self.problem())
        self.host.owner[str(self.upload)] = (MAPPED_UID, MAPPED_GID, 0o750)
        self.assertIn("0700", self.problem())

    def test_symlinks(self):
        real = self.root / "real-uploads"
        real.mkdir(mode=0o700)
        self.upload.symlink_to(real)
        self.assertIn("symlink", self.problem())
        self.upload.unlink()
        real_data = self.root / "real-data"
        self.data.rename(real_data)
        self.data.symlink_to(real_data)
        self.assertIn("symlink", self.problem())

    def test_unsafe_locations(self):
        paths = self.paths()
        home = str(paths.home)
        for path in ("/", "/tmp", "/home", "/var", home, os.path.dirname(home), str(preflight.REPO),
                     str(preflight.REPO / "deploy"), "/etc/wa", "/usr/local/wa", "/proc/wa", "/run/wa",
                     str(paths.config_dir / "uploads"), home + "/.local/share/containers/storage/volumes/x"):
            with self.subTest(path=path):
                values = dict(self.values, UPLOAD_DIR=path)
                cfg = preflight.AccountConfig(values)
                self.assertTrue(preflight.upload_problems(cfg, paths, []), path)
        self.assertEqual(preflight.upload_problems(self.cfg, paths, []), [])

    def test_unsafe_token_locations(self):
        paths = self.paths()
        home = str(paths.home)
        for path in ("/bridge_token", "/tmp/bridge_token", home + "/bridge_token", "/etc/wa/bridge_token",
                     str(preflight.REPO / "deploy" / "bridge_token"), str(paths.config_dir / "bridge_token"),
                     str(paths.config_dir / "accounts" / "bridge_token"), "/home/bridge_token",
                     home + "/.local/share/containers/x/bridge_token"):
            with self.subTest(path=path):
                cfg = preflight.AccountConfig(dict(self.values, TOKEN_FILE=path))
                self.assertTrue([p for p in preflight.upload_problems(cfg, paths, []) if "TOKEN_FILE" in p], path)

    def test_overlap_with_other_accounts(self):
        paths = self.paths()
        other = preflight.AccountConfig(dict(self.values, ACCOUNT_ID="account-b",
                                             UPLOAD_DIR=str(self.upload / "nested")))
        self.assertTrue(preflight.upload_problems(self.cfg, paths, [other]))
        shared_token = preflight.AccountConfig(dict(self.values, ACCOUNT_ID="account-b",
                                                    UPLOAD_DIR=str(self.root / "b-uploads")))
        self.assertTrue(any("TOKEN_FILE" in p for p in preflight.upload_problems(self.cfg, paths, [shared_token])))


class VolumeTests(DeployTestCase):
    def labels(self, kind, account="account-a"):
        return {"ch.klf.whatsapp-mcp.account": account, "ch.klf.whatsapp-mcp.volume": kind,
                "ch.klf.whatsapp-mcp.managed-by": "init-account"}

    def test_missing_and_own(self):
        cfg = self.ctx().cfg
        self.assertEqual(set(preflight.list_volumes(self.host, cfg).values()), {None})
        self.host.add_volume("wa-account-a-session", self.labels("session"))
        vols = preflight.list_volumes(self.host, cfg)
        self.assertEqual(vols["session"].name, "wa-account-a-session")
        self.assertIsNone(vols["messages"])

    def test_foreign_volume_with_own_name_is_never_adopted(self):
        cfg = self.ctx().cfg
        for labels in ({}, self.labels("session", "account-b"), self.labels("messages"),
                       dict(self.labels("session"), **{"ch.klf.whatsapp-mcp.managed-by": "manual"})):
            with self.subTest(labels=labels):
                shutil.rmtree(self.root / "volumes", ignore_errors=True)
                self.host.volumes = {}
                self.host.add_volume("wa-account-a-session", labels)
                with self.assertRaisesRegex(preflight.DeployError, "never adopted"):
                    preflight.list_volumes(self.host, cfg)

    def test_unexpected_mountpoint(self):
        cfg = self.ctx().cfg
        self.host.add_volume("wa-account-a-session", self.labels("session"))
        self.host.volumes["wa-account-a-session"]["Mountpoint"] = "/elsewhere/_data"
        with self.assertRaisesRegex(preflight.DeployError, "mountpoint"):
            preflight.list_volumes(self.host, cfg)

    def test_ownership(self):
        cfg = self.ctx().cfg
        mapping = preflight.id_mapping(self.host, cfg)
        mp = self.host.add_volume("wa-account-a-session", self.labels("session"))
        self.assertIsNone(preflight.dir_owner_problem(self.host, str(mp), mapping, "v"))
        self.host.owner[str(mp)] = (os.getuid(), os.getgid(), 0o755)
        self.assertIn("owned", preflight.dir_owner_problem(self.host, str(mp), mapping, "v"))


if __name__ == "__main__":
    unittest.main()
