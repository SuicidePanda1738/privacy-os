"""What the generated ruleset actually does to packets.

Every test loads the rendered script into a real kernel (in the throw-away
namespace) and observes traffic. "Blocked" means the echo never comes back
and, where it matters, that nothing arrived at the far side at all.
"""

import subprocess
import sys
import time
import unittest

from tests import ROOT  # noqa: F401
from tests.netns import lab as L
from privacyos.policy import ruleset
from privacyos.policy.model import Grant, Policy, Tunnel

LOCAL = ("10.77.0.0/24", "fd77::/64")
TUNNEL = Tunnel(L.TUNNEL, ((L.LAN4, L.ENDPOINT_PORT),))


@unittest.skipUnless(L.inside(), "runs inside the namespace: tests/netns/run.sh")
class Behaviour(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.lab = L.shared()
        cls.browser = cls.lab.cgroup("browser")      # holds an internet permission
        cls.files = cls.lab.cgroup("files")          # holds a local-network permission
        cls.blocked = cls.lab.cgroup("blocked")      # holds nothing
        cls.resolver = cls.lab.cgroup("resolver")    # stands for systemd-resolved
        cls.vpnapp = cls.lab.cgroup("vpnapp")        # may only use the tunnel

    def setUp(self):
        L.sh("ip", "link", "set", L.TUNNEL, "up")
        self.lab.routes()

    def grants(self, *extra: Grant) -> tuple:
        return (Grant(L.nft_path(self.browser), "internet"),
                Grant(L.nft_path(self.files), "local"),
                Grant(L.nft_path(self.resolver), "dns"),
                Grant(L.nft_path(self.vpnapp), "vpn")) + extra

    def load(self, mode: str, **settings) -> Policy:
        settings.setdefault("grants", self.grants())
        settings.setdefault("local_subnets", LOCAL)
        settings.setdefault("dns_servers", (L.LAN4, L.LAN6))
        settings.setdefault("devices", ("lan0", L.TUNNEL))
        policy = Policy(mode=mode, **settings).validate()
        self.lab.nft(ruleset.render(policy))
        return policy

    def flush_neighbours(self):
        L.sh("ip", "neigh", "flush", "all", check=False)
        L.sh("ip", "-6", "neigh", "flush", "all", check=False)


class RadioSilence(Behaviour):
    def test_no_application_reaches_anything_whatever_it_was_granted(self):
        self.load("silent")
        for cgroup in (self.browser, self.files, self.resolver, self.vpnapp, self.blocked):
            for kind, address in (("tcp", L.NET4), ("udp", L.NET6), ("tcp", L.LAN4), ("udp", L.LAN6)):
                self.assertFalse(self.lab.reaches(cgroup, kind, address, timeout=0.4),
                                 f"{cgroup.name} reached {address} over {kind}")

    def test_not_one_frame_leaves_a_listed_device(self):
        self.load("silent")
        self.flush_neighbours()               # any traffic would now need ARP or ND first
        before = self.lab.link_frames()
        self.lab.reaches(self.browser, "tcp", L.NET4, timeout=0.4)
        self.lab.reaches(self.browser, "udp", L.LAN6, timeout=0.4)
        L.sh("ping", "-c1", "-W1", L.LAN4, check=False)
        raw = ("import socket\ns = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)\n"
               "s.bind(('lan0', 0))\ns.send(b'\\xff' * 6 + b'\\x02' * 6 + b'\\x88\\xb5' + b'x' * 50)\n")
        subprocess.run([sys.executable, "-c", raw], check=False, capture_output=True)
        time.sleep(0.3)
        self.assertEqual(self.lab.link_frames(), before)

    def test_loopback_still_works(self):
        self.load("silent")
        server = subprocess.Popen([sys.executable, str(L.HERE / "echo_server.py"), "7001",
                                   "127.0.0.1", "::1"], stdout=subprocess.PIPE, text=True)
        try:
            server.stdout.readline()
            self.assertTrue(self.lab.reaches(self.blocked, "tcp", "127.0.0.1", port=7001))
            self.assertTrue(self.lab.reaches(self.blocked, "udp", "::1", port=7001))
        finally:
            server.kill()
            server.wait()
            server.stdout.close()

    def test_dhcp_is_not_possible(self):
        self.load("silent")
        self.assertFalse(self.lab.reaches(self.lab.base, "udp", L.LAN4, port=L.DHCP_PORT,
                                          timeout=0.4, source_port=68))


class LocalNetworkOnly(Behaviour):
    def test_local_permission_reaches_the_approved_subnets_only(self):
        self.load("local")
        self.assertTrue(self.lab.reaches(self.files, "tcp", L.LAN4))
        self.assertTrue(self.lab.reaches(self.files, "udp", L.LAN6))
        self.assertFalse(self.lab.reaches(self.files, "tcp", L.NET4, timeout=0.4))
        self.assertFalse(self.lab.reaches(self.files, "udp", L.NET6, timeout=0.4))

    def test_internet_permission_is_capped_at_the_local_network(self):
        before = self.lab.internet_arrivals()
        self.load("local")
        self.assertTrue(self.lab.reaches(self.browser, "tcp", L.LAN4))
        self.assertFalse(self.lab.reaches(self.browser, "tcp", L.NET4, timeout=0.4))
        self.assertFalse(self.lab.reaches(self.browser, "udp", L.NET6, timeout=0.4))
        self.assertEqual(self.lab.internet_arrivals(), before)

    def test_a_private_range_is_not_trusted_until_it_is_approved(self):
        self.load("local", local_subnets=())
        self.assertFalse(self.lab.reaches(self.files, "tcp", L.LAN4, timeout=0.4))
        self.assertFalse(self.lab.reaches(self.browser, "tcp", L.LAN6, timeout=0.4))

    def test_an_application_without_permission_reaches_nothing(self):
        self.load("local")
        for kind, address in (("tcp", L.LAN4), ("udp", L.LAN6), ("tcp", L.NET4)):
            self.assertFalse(self.lab.reaches(self.blocked, kind, address, timeout=0.4))

    def test_dhcp_client_traffic_is_possible(self):
        self.load("local")
        self.assertTrue(self.lab.reaches(self.lab.base, "udp", L.LAN4, port=L.DHCP_PORT,
                                         source_port=68))
        # ... but that is not a general opening on the DHCP server port.
        self.assertFalse(self.lab.reaches(self.blocked, "udp", L.LAN4, port=L.DHCP_PORT, timeout=0.4))

    def test_tunnel_permission_is_worth_nothing_without_a_tunnel(self):
        self.load("local")
        for address in (L.LAN4, L.NET4, L.VPN4):
            self.assertFalse(self.lab.reaches(self.vpnapp, "tcp", address, timeout=0.4))


class NameLookups(Behaviour):
    """The resolver answers on this computer. Who may put a question to it there?"""

    STUBS = ("127.0.0.53", "127.0.0.54")

    def setUp(self):
        super().setUp()
        self.server = subprocess.Popen(
            [sys.executable, str(L.HERE / "echo_server.py"), "53,7053", *self.STUBS, "127.0.0.1"],
            stdout=subprocess.PIPE, text=True)
        self.server.stdout.readline()
        self.addCleanup(self._stop_server)

    def _stop_server(self):
        self.server.kill()
        self.server.wait()
        self.server.stdout.close()

    def asks(self, cgroup, kind="udp", address="127.0.0.53", timeout=1.0) -> bool:
        return self.lab.reaches(cgroup, kind, address, port=53, timeout=timeout)

    def refused(self) -> int:
        import json
        listing = json.loads(L.sh("nft", "-j", "list", "counter", "inet", "privacyos", "dropped_out").stdout)
        return next(o["counter"]["packets"] for o in listing["nftables"] if "counter" in o)

    def test_what_holds_a_permission_may_ask(self):
        self.load("controlled", resolver_stubs=self.STUBS)
        for cgroup in (self.browser, self.files):
            for kind in ("udp", "tcp"):
                for address in self.STUBS:
                    self.assertTrue(self.asks(cgroup, kind, address), f"{cgroup.name} {kind} {address}")

    def test_what_holds_none_is_refused_and_learns_it_at_once(self):
        self.load("controlled", resolver_stubs=self.STUBS)
        before = self.refused()
        # A lookup is a datagram: the kernel answers the send itself ("not permitted"), so
        # the program fails at once instead of waiting for an answer that cannot come.
        for address in self.STUBS:
            started = time.monotonic()
            self.assertFalse(self.asks(self.blocked, "udp", address, timeout=5.0), address)
            self.assertLess(time.monotonic() - started, 2.0, f"{address}: waited instead of being refused")
        # Over TCP it is blocked like any other connection: nothing comes back.
        for address in self.STUBS:
            self.assertFalse(self.asks(self.blocked, "tcp", address, timeout=0.6), address)
        self.assertGreaterEqual(self.refused() - before, 4)

    def test_no_kernel_module_for_refusing_is_asked_for(self):
        self.load("controlled", resolver_stubs=self.STUBS)
        listing = L.sh("nft", "list", "table", "inet", "privacyos").stdout
        self.assertNotIn("reject", listing)
        self.assertIn("jump resolver", listing)

    def test_the_resolvers_own_permission_is_not_one_for_asking(self):
        self.load("controlled", resolver_stubs=self.STUBS)
        self.assertFalse(self.asks(self.resolver, timeout=3.0))

    def test_a_tunnel_permission_asks_only_where_there_is_a_tunnel(self):
        self.load("controlled", resolver_stubs=self.STUBS)
        self.assertFalse(self.asks(self.vpnapp, timeout=3.0))
        self.load("controlled", resolver_stubs=self.STUBS, tunnel=TUNNEL)
        self.assertTrue(self.asks(self.vpnapp))

    def test_in_local_network_only_the_same_holds(self):
        self.load("local", resolver_stubs=self.STUBS)
        self.assertTrue(self.asks(self.files))
        self.assertTrue(self.asks(self.browser))
        self.assertFalse(self.asks(self.blocked, timeout=3.0))
        self.assertFalse(self.asks(self.vpnapp, timeout=3.0))

    def test_processes_in_child_cgroups_share_the_permission(self):
        self.load("controlled", resolver_stubs=self.STUBS)
        self.assertTrue(self.asks(self.lab.cgroup("browser/renderer")))

    def test_the_rest_of_loopback_stays_open_to_everyone(self):
        self.load("controlled", resolver_stubs=self.STUBS)
        for kind in ("udp", "tcp"):
            self.assertTrue(self.lab.reaches(self.blocked, kind, "127.0.0.53", port=7053), kind)
            self.assertTrue(self.lab.reaches(self.blocked, kind, "127.0.0.1", port=53), kind)

    def test_taking_the_permission_away_ends_the_asking(self):
        self.load("controlled", resolver_stubs=self.STUBS)
        self.assertTrue(self.asks(self.browser))
        self.load("controlled", resolver_stubs=self.STUBS, grants=())
        self.assertFalse(self.asks(self.browser, timeout=3.0))

    def test_without_the_setting_anyone_may_ask(self):
        self.load("controlled")
        self.assertTrue(self.asks(self.blocked))

    def test_the_kernel_reads_back_what_was_loaded(self):
        from privacyos.policy.firewall import Firewall
        firewall = Firewall()
        firewall.apply(Policy(mode="controlled", resolver_stubs=self.STUBS, grants=self.grants(),
                              local_subnets=LOCAL, dns_servers=(L.LAN4, L.LAN6), log_group=7))
        self.assertEqual(firewall.verify(), (True, ""))


class ControlledInternet(Behaviour):
    def test_internet_permission_reaches_internet_and_local_network(self):
        self.load("controlled")
        for kind in ("tcp", "udp"):
            for address in (L.NET4, L.NET6, L.LAN4, L.LAN6):
                self.assertTrue(self.lab.reaches(self.browser, kind, address), f"{kind} {address}")

    def test_local_permission_does_not_reach_the_internet(self):
        before = self.lab.internet_arrivals()
        self.load("controlled")
        self.assertTrue(self.lab.reaches(self.files, "tcp", L.LAN4))
        self.assertFalse(self.lab.reaches(self.files, "tcp", L.NET4, timeout=0.4))
        self.assertFalse(self.lab.reaches(self.files, "udp", L.NET6, timeout=0.4))
        self.assertEqual(self.lab.internet_arrivals(), before)

    def test_an_application_without_permission_sends_nothing_to_the_internet(self):
        self.load("controlled")
        before = self.lab.internet_arrivals()
        for kind in ("tcp", "udp"):
            for address in (L.NET4, L.NET6, L.LAN4, L.LAN6):
                self.assertFalse(self.lab.reaches(self.blocked, kind, address, timeout=0.4))
        self.assertEqual(self.lab.internet_arrivals(), before)

    def test_a_temporary_permission_ends_by_itself(self):
        self.load("controlled", grants=(Grant(L.nft_path(self.blocked), "internet", timeout=2),))
        self.assertTrue(self.lab.reaches(self.blocked, "tcp", L.NET4))
        time.sleep(2.5)                       # nothing is reloaded: the kernel drops the element
        self.assertFalse(self.lab.reaches(self.blocked, "tcp", L.NET4, timeout=0.4))

    def test_revoking_a_permission_cuts_an_established_connection(self):
        self.load("controlled")
        for kind in ("tcp", "udp"):
            held = self.lab.hold(self.browser, kind, L.NET4)
            try:
                self.assertTrue(held.connected and held.send())
                self.load("controlled", grants=())
                self.assertFalse(held.send(), f"{kind} flow survived the revocation")
            finally:
                held.close()
            self.load("controlled")

    def test_reloading_the_same_policy_keeps_permitted_connections_alive(self):
        self.load("controlled")
        held = self.lab.hold(self.browser, "tcp", L.NET4)
        try:
            self.assertTrue(held.connected)
            self.load("controlled")
            self.assertTrue(held.send())
        finally:
            held.close()

    def test_ipv6_works_from_an_empty_neighbour_cache(self):
        self.load("controlled")
        self.flush_neighbours()
        self.assertTrue(self.lab.reaches(self.browser, "tcp", L.NET6, timeout=3))

    def test_ping_follows_the_permission(self):
        self.load("controlled")
        self.assertEqual(self.lab.run_in(self.browser, "ping", "-c1", "-W1", L.NET4).returncode, 0)
        self.assertEqual(self.lab.run_in(self.browser, "ping", "-c1", "-W1", L.NET6).returncode, 0)
        self.assertNotEqual(self.lab.run_in(self.blocked, "ping", "-c1", "-W1", L.NET4).returncode, 0)

    def test_processes_in_child_cgroups_share_the_permission(self):
        self.load("controlled")
        self.assertTrue(self.lab.reaches(self.lab.cgroup("browser/renderer"), "tcp", L.NET4))

    def test_unit_names_with_escapes_can_be_authorised(self):
        escaped = self.lab.cgroup(r"app-gnome-google\x2dchrome-77.scope")
        self.load("controlled", grants=(Grant(L.nft_path(escaped), "internet"),))
        self.assertTrue(self.lab.reaches(escaped, "tcp", L.NET4))

    def test_a_refused_port_is_reported_to_the_application_at_once(self):
        self.load("controlled")
        started = time.monotonic()
        self.assertFalse(self.lab.reaches(self.browser, "tcp", L.NET4, port=7999, timeout=3))
        self.assertLess(time.monotonic() - started, 1.5)     # the RST came back; no timeout

    def test_connections_from_outside_are_not_accepted(self):
        self.load("controlled")
        code = (f"import socket\nopen(r'{self.browser}/cgroup.procs', 'w').write('0')\n"
                "s = socket.socket()\ns.setsockopt(1, 2, 1)\ns.bind(('0.0.0.0', 7100))\ns.listen()\n"
                "print('up', flush=True)\nc, _ = s.accept()\nc.send(c.recv(9))\n")
        server = subprocess.Popen([sys.executable, "-c", code], stdout=subprocess.PIPE, text=True)
        try:
            server.stdout.readline()
            client = ("import socket\ns = socket.create_connection(('10.77.0.2', 7100), 1)\n"
                      "s.send(b'hi')\nprint(s.recv(9))\n")
            self.assertNotEqual(self.lab.in_peer(sys.executable, "-c", client, check=False).returncode, 0)
        finally:
            server.kill()
            server.wait()
            server.stdout.close()


class Resolver(Behaviour):
    def test_the_resolver_reaches_configured_servers_on_dns_ports_only(self):
        self.load("controlled", dns_servers=(L.LAN4,))
        self.assertTrue(self.lab.reaches(self.resolver, "udp", L.LAN4, port=L.DNS_PORT))
        self.assertTrue(self.lab.reaches(self.resolver, "tcp", L.LAN4, port=L.DNS_PORT))
        self.assertFalse(self.lab.reaches(self.resolver, "tcp", L.LAN4, timeout=0.4))
        self.assertFalse(self.lab.reaches(self.resolver, "udp", L.NET4, port=L.DNS_PORT, timeout=0.4))
        self.assertFalse(self.lab.reaches(self.resolver, "udp", L.LAN6, port=L.DNS_PORT, timeout=0.4))

    def test_other_applications_cannot_use_the_dns_opening(self):
        self.load("controlled", dns_servers=(L.NET4,))
        self.assertFalse(self.lab.reaches(self.blocked, "udp", L.NET4, port=L.DNS_PORT, timeout=0.4))
        self.assertFalse(self.lab.reaches(self.files, "udp", L.NET4, port=L.DNS_PORT, timeout=0.4))


class VpnOnly(Behaviour):
    def test_application_traffic_leaves_through_the_tunnel_only(self):
        self.load("vpn", tunnel=TUNNEL)
        before = self.lab.internet_arrivals()
        for cgroup in (self.browser, self.vpnapp):
            self.assertTrue(self.lab.reaches(cgroup, "tcp", L.VPN4), cgroup.name)
            self.assertTrue(self.lab.reaches(cgroup, "udp", L.VPN6), cgroup.name)
            self.assertFalse(self.lab.reaches(cgroup, "tcp", L.NET4, timeout=0.4), cgroup.name)
            self.assertFalse(self.lab.reaches(cgroup, "tcp", L.LAN4, timeout=0.4), cgroup.name)
        self.assertEqual(self.lab.internet_arrivals(), before)

    def test_local_permission_is_suspended(self):
        self.load("vpn", tunnel=TUNNEL)
        for address in (L.LAN4, L.VPN4, L.NET4):
            self.assertFalse(self.lab.reaches(self.files, "tcp", address, timeout=0.4))

    def test_only_the_tunnel_endpoint_is_reachable_outside_the_tunnel(self):
        self.load("vpn", tunnel=TUNNEL)
        self.assertTrue(self.lab.reaches(self.lab.base, "udp", L.LAN4, port=L.ENDPOINT_PORT))
        self.assertFalse(self.lab.reaches(self.lab.base, "udp", L.LAN4, timeout=0.4))
        self.assertFalse(self.lab.reaches(self.lab.base, "tcp", L.LAN4, port=L.ENDPOINT_PORT, timeout=0.4))
        self.assertFalse(self.lab.reaches(self.lab.base, "udp", L.NET4, port=L.ENDPOINT_PORT, timeout=0.4))

    def test_nothing_falls_back_to_the_physical_link_when_the_tunnel_drops(self):
        self.load("vpn", tunnel=TUNNEL)
        self.assertTrue(self.lab.reaches(self.browser, "tcp", L.VPN4))
        L.sh("ip", "link", "set", L.TUNNEL, "down")     # the route to the far side now points at lan0
        for address in (L.VPN4, L.NET4, L.LAN4):
            self.assertFalse(self.lab.reaches(self.browser, "tcp", address, timeout=0.4), address)

    def test_the_resolver_is_confined_to_the_tunnel(self):
        self.load("vpn", tunnel=TUNNEL, dns_servers=(L.VPN4, L.LAN4))
        self.assertTrue(self.lab.reaches(self.resolver, "udp", L.VPN4, port=L.DNS_PORT))
        self.assertFalse(self.lab.reaches(self.resolver, "udp", L.LAN4, port=L.DNS_PORT, timeout=0.4))

    def test_tunnel_permission_in_controlled_mode_never_uses_the_physical_link(self):
        self.load("controlled", tunnel=TUNNEL)
        self.assertTrue(self.lab.reaches(self.vpnapp, "tcp", L.VPN4))
        self.assertFalse(self.lab.reaches(self.vpnapp, "tcp", L.NET4, timeout=0.4))
        self.assertFalse(self.lab.reaches(self.vpnapp, "tcp", L.LAN4, timeout=0.4))


class Coexistence(Behaviour):
    def test_tables_of_other_software_are_left_alone(self):
        self.lab.nft("table inet other {\n\tchain c {\n\t\ttype filter hook output priority 10; "
                     "policy accept;\n\t\tcounter\n\t}\n}\n")
        self.load("controlled")
        self.load("silent")
        listing = L.sh("nft", "list", "ruleset").stdout
        self.assertIn("table inet other", listing)
        L.sh("nft", "delete", "table", "inet", "other")

    def test_every_mode_passes_the_kernel_check_before_loading(self):
        for mode in ("silent", "local", "controlled", "vpn"):
            text = ruleset.render(Policy(mode=mode, grants=self.grants(), local_subnets=LOCAL,
                                         dns_servers=(L.LAN4, L.LAN6), tunnel=TUNNEL,
                                         devices=("lan0",), bridges=("lan0",), log_group=5).validate())
            done = L.sh("nft", "-c", "-f", "-", input=text, check=False)
            self.assertEqual(done.returncode, 0, f"{mode}: {done.stderr}")


if __name__ == "__main__":
    unittest.main()
