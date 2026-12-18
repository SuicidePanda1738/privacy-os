"""Policy objects are validated before any firewall text is produced.

Everything that ends up inside an nftables script passes through here, so
these tests are the guard against rule injection through application ids,
interface names or addresses.
"""

import unittest

from tests import ROOT  # noqa: F401
from privacyos.policy.model import Grant, Policy, PolicyError, Tunnel

APP = "user.slice/user-1000.slice/user@1000.service/app.slice/app-gnome-firefox-4242.scope"


def policy(**changes) -> Policy:
    base = {"mode": "controlled"}
    base.update(changes)
    return Policy(**base)


class Modes(unittest.TestCase):
    def test_known_modes_are_accepted(self):
        for mode in ("silent", "local", "controlled"):
            policy(mode=mode).validate()

    def test_unknown_mode_is_rejected(self):
        with self.assertRaises(PolicyError):
            policy(mode="open").validate()

    def test_vpn_mode_needs_a_tunnel(self):
        with self.assertRaises(PolicyError):
            policy(mode="vpn").validate()
        policy(mode="vpn", tunnel=Tunnel("wg0", (("192.0.2.1", 51820),))).validate()


class Grants(unittest.TestCase):
    def test_level_is_the_depth_of_the_cgroup(self):
        self.assertEqual(Grant(APP, "internet").level, 5)
        self.assertEqual(Grant("system.slice/systemd-resolved.service", "dns").level, 2)

    def test_real_unit_names_are_accepted(self):
        for name in ("app-gnome-org.gnome.Nautilus-1234.scope",
                     "dbus-:1.2-org.gnome.Foo@0.service",
                     r"app-gnome-google\x2dchrome-123.scope",
                     "snap.firefox.firefox-0a1b2c3d-0000-4000-8000-000000000000.scope"):
            policy(grants=(Grant(f"user.slice/{name}", "internet"),)).validate()

    def test_paths_that_could_break_out_of_a_quoted_string_are_rejected(self):
        for path in ('a"b', "a\nb", "a b", "a;b", "a{b", "a}b", "a\tb", "a'b", "a$b", "a,b"):
            with self.assertRaises(PolicyError, msg=repr(path)):
                policy(grants=(Grant(f"user.slice/{path}", "internet"),)).validate()

    def test_paths_that_leave_the_cgroup_tree_are_rejected(self):
        for path in ("", "/abs/path", "a//b", "a/../b", "..", "a/./b", "a/"):
            with self.assertRaises(PolicyError, msg=repr(path)):
                policy(grants=(Grant(path, "internet"),)).validate()

    def test_unknown_kind_is_rejected(self):
        with self.assertRaises(PolicyError):
            policy(grants=(Grant(APP, "everything"),)).validate()

    def test_timeout_must_be_a_positive_number_of_seconds(self):
        policy(grants=(Grant(APP, "internet", timeout=300),)).validate()
        for bad in (0, -5, 1.5, "60", True):
            with self.assertRaises(PolicyError, msg=repr(bad)):
                policy(grants=(Grant(APP, "internet", timeout=bad),)).validate()

    def test_one_cgroup_cannot_hold_two_permissions(self):
        with self.assertRaises(PolicyError):
            policy(grants=(Grant(APP, "internet"), Grant(APP, "local"))).validate()

    def test_very_deep_cgroups_are_rejected(self):
        with self.assertRaises(PolicyError):
            policy(grants=(Grant("/".join(["a"] * 40), "internet"),)).validate()


class Addresses(unittest.TestCase):
    def test_subnets_are_split_by_family(self):
        p = policy(local_subnets=("192.168.7.0/24", "fd00:7::/64"))
        p.validate()
        self.assertEqual(p.subnets(4), ["192.168.7.0/24"])
        self.assertEqual(p.subnets(6), ["fd00:7::/64"])

    def test_host_bits_are_not_silently_widened_or_narrowed(self):
        with self.assertRaises(PolicyError):
            policy(local_subnets=("192.168.7.9/24",)).validate()

    def test_the_whole_address_space_is_not_a_local_network(self):
        for everything in ("0.0.0.0/0", "::/0"):
            with self.assertRaises(PolicyError):
                policy(local_subnets=(everything,)).validate()

    def test_garbage_is_rejected(self):
        for bad in ("192.168.7.0/24 accept", "example.org", "10.0.0.0/8; drop", ""):
            with self.assertRaises(PolicyError, msg=repr(bad)):
                policy(local_subnets=(bad,)).validate()

    def test_scoped_addresses_are_rejected(self):
        # "fe80::1%eth0" is a valid address for Python but not for a firewall set.
        for bad in ("fe80::1%eth0", "fe80::1%2"):
            with self.assertRaises(PolicyError, msg=bad):
                policy(dns_servers=(bad,)).validate()
            with self.assertRaises(PolicyError, msg=bad):
                policy(tunnel=Tunnel("wg0", ((bad, 51820),))).validate()

    def test_dns_servers_must_be_single_addresses(self):
        policy(dns_servers=("192.168.7.1", "fd00:7::1")).validate()
        for bad in ("192.168.7.0/24", "resolver.example", "192.168.7.1 accept"):
            with self.assertRaises(PolicyError, msg=repr(bad)):
                policy(dns_servers=(bad,)).validate()


class Interfaces(unittest.TestCase):
    def test_tunnel_interface_name_is_checked(self):
        for bad in ("wg0; accept", 'wg"0', "", "a" * 16, "wg 0", "lo"):
            with self.assertRaises(PolicyError, msg=repr(bad)):
                policy(tunnel=Tunnel(bad, (("192.0.2.1", 51820),))).validate()

    def test_tunnel_endpoint_is_an_address_and_a_port(self):
        for endpoint in (("vpn.example", 51820), ("192.0.2.1", 0), ("192.0.2.1", 70000),
                         ("192.0.2.1", "51820")):
            with self.assertRaises(PolicyError, msg=repr(endpoint)):
                policy(tunnel=Tunnel("wg0", (endpoint,))).validate()

    def test_device_and_bridge_names_are_checked(self):
        policy(devices=("enp3s0", "wlp2s0"), bridges=("docker0", "br-0123456789ab")).validate()
        with self.assertRaises(PolicyError):
            policy(devices=("eth0 }",)).validate()
        with self.assertRaises(PolicyError):
            policy(bridges=('br"0',)).validate()

    def test_log_group_is_a_small_number(self):
        policy(log_group=7).validate()
        for bad in (-1, 70000, "7", True):
            with self.assertRaises(PolicyError, msg=repr(bad)):
                policy(log_group=bad).validate()


if __name__ == "__main__":
    unittest.main()
