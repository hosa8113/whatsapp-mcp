"""Subnets, addresses and conflicts with runtime networks, host routes and other accounts."""

import ipaddress
import json
import unittest

import preflight
from tests.support import DeployTestCase
from tests.test_config import parse

N = ipaddress.IPv4Network


class SubnetTests(unittest.TestCase):
    def test_valid(self):
        for value in ("10.0.0.0/28", "172.16.0.16/28", "172.31.255.240/28", "192.168.255.0/24", "10.1.2.0/26"):
            with self.subTest(value=value):
                self.assertEqual(str(preflight.parse_subnet("K", value)), value)

    def test_prefixes(self):
        for value in ("10.0.0.0/23", "10.0.0.0/8", "10.0.0.0/29", "10.0.0.0/30", "10.0.0.0/32", "10.0.0.0/33",
                      "10.0.0.0/0", "10.0.0.0/028", "10.0.0.0/"):
            with self.subTest(value=value), self.assertRaises(preflight.DeployError):
                preflight.parse_subnet("K", value)

    def test_public_or_partly_private(self):
        for value in ("8.8.8.0/28", "172.32.0.0/28", "172.15.255.240/28", "192.169.0.0/28", "100.64.0.0/28",
                      "169.254.0.0/28", "127.0.0.0/28", "11.0.0.0/24"):
            with self.subTest(value=value), self.assertRaises(preflight.DeployError):
                preflight.parse_subnet("K", value)

    def test_ambiguous_notations(self):
        for value in ("010.0.0.0/28", "10.0.0.00/28", "0xa.0.0.0/28", "10.0.0/28", "167772160/28",
                      " 10.0.0.0/28", "10.0.0.0/28 ", "10.0.0.1/28", "１０.0.0.0/28", "10.0.0.0.0/28"):
            with self.subTest(value=value), self.assertRaises(preflight.DeployError):
                preflight.parse_subnet("K", value)

    def test_ipv4_canonical(self):
        for value in ("010.0.0.1", "10.0.0.01", "0x0a.0.0.1", "10.1", "167772161", "10.0.0.256", "10.0.0.1.",
                      "-10.0.0.1", "10.0.0.1/32", "::ffff:10.0.0.1"):
            with self.subTest(value=value), self.assertRaises(preflight.DeployError):
                preflight.parse_ipv4("K", value)


class BridgeAddressTests(unittest.TestCase):
    def test_bridge_ip_rules(self):
        self.assertEqual(str(parse(BRIDGE_IP="172.31.250.14").bridge_ip), "172.31.250.14")
        for ip, why in (("172.31.250.0", "network"), ("172.31.250.15", "broadcast"), ("172.31.250.1", "gateway"),
                        ("172.31.250.16", "inside"), ("172.31.251.2", "inside"), ("172.031.250.2", "canonical")):
            with self.subTest(ip=ip), self.assertRaisesRegex(preflight.DeployError, why):
                parse(BRIDGE_IP=ip)

    def test_backend_and_egress_must_not_overlap(self):
        with self.assertRaisesRegex(preflight.DeployError, "overlap"):
            parse(EGRESS_SUBNET="172.31.250.0/28")
        with self.assertRaisesRegex(preflight.DeployError, "overlap"):
            parse(BACKEND_SUBNET="172.31.250.0/24", EGRESS_SUBNET="172.31.250.16/28")


def inv(**kw):
    return preflight.Inventory(**kw)


def net(name, subnet, labels=None, internal=False):
    return preflight.Network(name, [N(subnet)], labels or {}, internal)


class ConflictTests(unittest.TestCase):
    def setUp(self):
        self.cfg = parse()

    def own(self, kind):
        subnet = self.cfg["BACKEND_SUBNET" if kind == "backend" else "EGRESS_SUBNET"]
        return net(f"wa-account-a-{kind}", subnet, {"com.docker.compose.project": "wa-account-a",
                                                    "ch.klf.whatsapp-mcp.account": "account-a",
                                                    "ch.klf.whatsapp-mcp.network": kind}, kind == "backend")

    def test_no_conflicts(self):
        routes = [preflight.Route(N("192.0.2.0/24"), "eth0"), preflight.Route(N("10.255.255.254/32"), "lo")]
        self.assertEqual(preflight.network_problems(self.cfg, inv(networks=[net("podman", "10.88.0.0/16")],
                                                                  routes=routes)), [])

    def test_runtime_network_overlap(self):
        problems = preflight.network_problems(self.cfg, inv(networks=[net("other", "172.31.0.0/16")]))
        self.assertEqual(len(problems), 2)  # backend and egress

    def test_host_routes(self):
        for dst in ("172.31.250.8/29", "172.16.0.0/12", "172.31.251.5/32"):
            with self.subTest(dst=dst):
                problems = preflight.network_problems(self.cfg, inv(routes=[preflight.Route(N(dst), "tun0")]))
                self.assertTrue(problems)
                self.assertIn("host route", problems[0])

    def test_reserved_vpn_network(self):
        self.assertTrue(preflight.network_problems(self.cfg, inv(reserved=[N("172.31.0.0/16")])))

    def test_other_account(self):
        other = parse(ACCOUNT_ID="account-b", BACKEND_SUBNET="172.31.252.0/28", BRIDGE_IP="172.31.252.2",
                      EGRESS_SUBNET="172.31.251.0/28")
        problems = preflight.network_problems(self.cfg, inv(accounts=[other]))
        self.assertEqual(problems, ["EGRESS_SUBNET overlaps EGRESS_SUBNET of account account-b"])
        separate = parse(ACCOUNT_ID="account-b", BACKEND_SUBNET="172.31.252.0/28", BRIDGE_IP="172.31.252.2",
                         EGRESS_SUBNET="172.31.253.0/28")
        self.assertEqual(preflight.network_problems(self.cfg, inv(accounts=[separate])), [])

    def test_own_existing_networks_are_not_conflicts(self):
        own = [self.own("backend"), self.own("egress")]
        routes = [preflight.Route(N(self.cfg["BACKEND_SUBNET"]), "br-1"),
                  preflight.Route(N(self.cfg["EGRESS_SUBNET"]), "br-2")]
        self.assertEqual(preflight.network_problems(self.cfg, inv(networks=own, routes=routes)), [])

    def test_foreign_network_with_own_name_is_not_adopted(self):
        cases = {
            "no labels": net("wa-account-a-backend", "172.31.250.0/28", internal=True),
            "other project": net("wa-account-a-backend", "172.31.250.0/28", dict(
                self.own("backend").labels, **{"com.docker.compose.project": "wa-other"}), True),
            "other subnet": net("wa-account-a-backend", "172.31.240.0/28", self.own("backend").labels, True),
            "not internal": net("wa-account-a-backend", "172.31.250.0/28", self.own("backend").labels, False),
        }
        for why, foreign in cases.items():
            with self.subTest(case=why):
                problems = preflight.network_problems(self.cfg, inv(networks=[foreign]))
                self.assertTrue(any("never adopted" in p for p in problems), problems)

    def test_own_label_under_other_name(self):
        odd = net("renamed", "172.30.0.0/28", {"ch.klf.whatsapp-mcp.account": "account-a"})
        self.assertTrue(preflight.network_problems(self.cfg, inv(networks=[odd])))

    def test_route_of_a_foreign_network_with_own_subnet_still_conflicts(self):
        routes = [preflight.Route(N(self.cfg["BACKEND_SUBNET"]), "br-x")]
        self.assertTrue(preflight.network_problems(self.cfg, inv(routes=routes)))


class InventoryTests(DeployTestCase):
    def test_podman_and_docker_formats(self):
        cfg = self.ctx().cfg
        self.host.networks = [{"name": "podman", "subnets": [{"subnet": "10.88.0.0/16", "gateway": "10.88.0.1"}],
                               "internal": False, "labels": None}]
        nets = preflight.list_networks(self.host, cfg)
        self.assertEqual((nets[0].name, nets[0].subnets), ("podman", [N("10.88.0.0/16")]))
        docker_item = {"Name": "bridge", "Internal": True, "Labels": {"a": "b"},
                       "IPAM": {"Config": [{"Subnet": "172.17.0.0/16"}, {"Subnet": "fd00::/64"}]}}
        self.host.networks = [dict(docker_item, name="bridge")]
        self.host._runtime = lambda args: (0, "bridge\n") if args[1] == "ls" else (0, json.dumps([docker_item]))
        nets = preflight.list_networks(self.host, cfg)
        self.assertEqual((nets[0].subnets, nets[0].internal, nets[0].labels), ([N("172.17.0.0/16")], True, {"a": "b"}))

    def test_routes(self):
        self.host.routes = [{"dst": "default", "dev": "eth0"}, {"dst": "0.0.0.0/0", "dev": "wg0"},
                            {"dst": "10.8.0.0/24", "dev": "tun0"}, {"type": "local", "dst": "192.0.2.10", "dev": "eth0"}]
        routes = preflight.list_routes(self.host)
        self.assertEqual([str(r.dst) for r in routes], ["10.8.0.0/24", "192.0.2.10/32"])

    def test_failed_inventory_denies(self):
        cfg = self.ctx().cfg
        for key in ("network ls", "ip"):
            with self.subTest(fail=key):
                self.host.fail = {key}
                with self.assertRaises(preflight.DeployError):
                    preflight.list_networks(self.host, cfg) if key != "ip" else preflight.list_routes(self.host)
        self.host.fail = set()
        for garbage in ("not json", json.dumps({"x": 1}), json.dumps([{"dst": 5}]), json.dumps([{"dst": "10.0.0.0/99"}])):
            with self.subTest(output=garbage):
                self.host.run = lambda argv, cfg=None, timeout=60, env=None, g=garbage: (0, g)
                with self.assertRaises(preflight.DeployError):
                    preflight.list_routes(self.host)

    def test_unexpected_network_names_deny(self):
        cfg = self.ctx().cfg
        self.host.networks = [{"name": "--format=x", "subnets": []}]
        with self.assertRaises(preflight.DeployError):
            preflight.list_networks(self.host, cfg)

    def test_reserved_networks_file(self):
        paths = self.paths()
        self.assertEqual(preflight.load_reserved_networks(self.host, paths), [])
        paths.reserved_file.write_text("# VPN\n10.8.0.0/16\n")
        paths.reserved_file.chmod(0o600)
        self.assertEqual(preflight.load_reserved_networks(self.host, paths), [N("10.8.0.0/16")])
        paths.reserved_file.write_text("10.8.0.1/16\n")
        with self.assertRaises(preflight.DeployError):
            preflight.load_reserved_networks(self.host, paths)


if __name__ == "__main__":
    unittest.main()
