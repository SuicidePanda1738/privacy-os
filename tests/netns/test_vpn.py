"""A real WireGuard tunnel between the two namespaces.

The far side plays the VPN server; this side imports a configuration and
brings the tunnel up through the production code. VPN Only mode is then
checked with real encrypted traffic: the kernel's own WireGuard socket (which
belongs to no application) must get through to the endpoint, applications
must reach the far side only through the tunnel.
"""

import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

from tests import ROOT  # noqa: F401
from tests.netns import lab as L
from privacyos import vpn
from privacyos.policy import ruleset
from privacyos.policy.model import Grant, Policy, Tunnel
from privacyos_netpolicyd.tunnel import TunnelControl

PORT = 51821                       # the far side's WireGuard port (the lab's echo already uses 51820)
INSIDE = "10.200.0.1"              # the server's address inside the tunnel
NAME = "labvpn"


def wg(*argv: str, text: str | None = None) -> str:
    return subprocess.run(["wg", *argv], input=text, capture_output=True, text=True, check=True).stdout.strip()


@unittest.skipUnless(L.inside(), "runs inside the namespace: tests/netns/run.sh")
class RealTunnel(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.lab = L.shared()
        cls.app = cls.lab.cgroup("app-gnome-labvpnapp-3.scope")
        cls.other = cls.lab.cgroup("app-gnome-labnovpn-4.scope")
        cls.server_key, cls.client_key = wg("genkey"), wg("genkey")
        cls.server_public = wg("pubkey", text=cls.server_key)
        cls.client_public = wg("pubkey", text=cls.client_key)
        # the far side: a WireGuard "server" and an echo service inside the tunnel
        cls.lab.in_peer("ip", "link", "add", "wgsrv", "type", "wireguard")
        cls.lab.in_peer("wg", "setconf", "wgsrv", "/dev/stdin", input=(
            f"[Interface]\nPrivateKey = {cls.server_key}\nListenPort = {PORT}\n"
            f"[Peer]\nPublicKey = {cls.client_public}\nAllowedIPs = 10.200.0.2/32\n"))
        cls.lab.in_peer("ip", "address", "add", f"{INSIDE}/24", "dev", "wgsrv")
        cls.lab.in_peer("ip", "link", "set", "up", "dev", "wgsrv")
        cls.lab.in_peer("nft", "-f", "-", input=(
            "table inet vpnprobe {\n\tcounter direct { }\n\tcounter tunnelled { }\n\tchain pre {\n"
            "\t\ttype filter hook prerouting priority -300; policy accept;\n"
            f"\t\tiifname \"up0\" ip daddr {L.NET4} counter name \"direct\"\n"
            f"\t\tiifname \"wgsrv\" ip daddr {L.NET4} counter name \"tunnelled\"\n\t}}\n}}\n"))
        cls.echo = subprocess.Popen(
            ["nsenter", "-t", str(cls.lab.peer.pid), "-n", sys.executable, str(L.HERE / "echo_server.py"),
             str(L.PORT), INSIDE], stdout=subprocess.PIPE, text=True)
        assert cls.echo.stdout.readline().strip() == "ready"

    @classmethod
    def tearDownClass(cls):
        cls.echo.kill()
        cls.echo.wait()
        cls.echo.stdout.close()
        cls.lab.in_peer("ip", "link", "del", "wgsrv", check=False)
        cls.lab.in_peer("nft", "delete", "table", "inet", "vpnprobe", check=False)

    def setUp(self):
        self.lab.routes()
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dns_calls = []
        self.store = vpn.TunnelStore(Path(self.tmp.name) / "vpn")
        self.control = TunnelControl(self.store, dns=lambda *call: self.dns_calls.append(call))
        self.addCleanup(self.control.down, NAME)
        self.addCleanup(L.sh, "nft", "-f", "-", input=ruleset.render_removal(), check=False)
        self.marker = Path(self.tmp.name) / "hook-ran"

    def config(self, allowed: str) -> str:
        return (f"[Interface]\nPrivateKey = {self.client_key}\nAddress = 10.200.0.2/24\nDNS = {INSIDE}\n"
                f"PostUp = touch {self.marker}\n"
                f"[Peer]\nPublicKey = {self.server_public}\nEndpoint = {L.LAN4}:{PORT}\n"
                f"AllowedIPs = {allowed}\nPersistentKeepalive = 1\n")

    def bring_up(self, allowed: str) -> None:
        self.store.save(NAME, vpn.parse(self.config(allowed)))
        self.control.up(NAME)

    def counter(self, name: str) -> int:
        import json
        listing = json.loads(self.lab.in_peer("nft", "-j", "list", "counter", "inet", "vpnprobe", name).stdout)
        return next(o["counter"]["packets"] for o in listing["nftables"] if "counter" in o)

    def vpn_only(self) -> None:
        self.lab.nft(ruleset.render(Policy(
            mode="vpn", tunnel=Tunnel(NAME, ((L.LAN4, PORT),)),
            grants=(Grant(L.nft_path(self.app), "internet"),)).validate()))

    def test_the_tunnel_comes_up_by_our_own_steps_and_carries_traffic(self):
        self.bring_up("10.200.0.0/24")
        self.assertEqual(self.control.active(), NAME)
        self.assertTrue(self.lab.reaches(self.app, "tcp", INSIDE, timeout=3))
        self.assertNotEqual(wg("show", NAME, "latest-handshakes").split()[-1], "0")

    def test_the_latest_handshake_is_reported_once_the_other_side_has_answered(self):
        self.bring_up("10.200.0.0/24")
        self.assertTrue(self.lab.reaches(self.app, "tcp", INSIDE, timeout=3))
        stamp = self.control.handshake(NAME)
        self.assertLess(abs(time.time() - stamp), 30, stamp)

    def test_no_answer_is_reported_as_no_handshake_not_as_an_error(self):
        silent = self.config("10.200.0.0/24").replace(f":{PORT}", f":{PORT + 1}")   # nobody listens there
        self.store.save(NAME, vpn.parse(silent))
        self.control.up(NAME)
        time.sleep(1.5)                                   # the keepalive has tried by now
        self.assertEqual(self.control.handshake(NAME), 0)
        self.assertEqual(self.control.handshake("nosuchtunnel"), 0)

    def foreign_rule(self, present: bool) -> int:
        """A routing rule as wg-quick makes it for a tunnel someone started by hand."""
        shown = L.sh("ip", "-4", "rule", "show").stdout
        count = sum(1 for line in shown.splitlines() if "suppress_prefixlength 0" in line)
        self.assertEqual(count > 0, present, shown)
        return count

    def test_taking_ours_down_leaves_a_rule_someone_else_made(self):
        L.sh("ip", "-4", "rule", "add", "table", "main", "suppress_prefixlength", "0")
        self.addCleanup(L.sh, "ip", "-4", "rule", "del", "table", "main", "suppress_prefixlength", "0",
                        check=False)
        self.bring_up("10.200.0.0/24")                    # a split tunnel: adds no such rule itself
        self.control.down(NAME)
        self.foreign_rule(True)
        self.store.remove(NAME)
        self.bring_up("0.0.0.0/0")                        # a full tunnel: adds its own
        self.assertEqual(self.foreign_rule(True), 2)
        self.control.down(NAME)
        self.assertEqual(self.foreign_rule(True), 1)      # ours is gone, the other one is still there

    def test_hook_commands_from_the_file_never_run(self):
        self.bring_up("10.200.0.0/24")
        self.assertFalse(self.marker.exists())
        self.assertNotIn("PostUp", (Path(self.tmp.name) / "vpn" / f"{NAME}.conf").read_text())

    def test_the_resolver_is_told_about_the_tunnels_dns(self):
        self.bring_up("10.200.0.0/24")
        self.assertEqual(self.dns_calls, [(NAME, (INSIDE,), False)])

    def test_vpn_only_lets_the_encrypted_tunnel_out_and_applications_in_only_through_it(self):
        self.bring_up("10.200.0.0/24")
        self.vpn_only()
        self.assertTrue(self.lab.reaches(self.app, "tcp", INSIDE, timeout=3))       # through the tunnel
        self.assertFalse(self.lab.reaches(self.app, "tcp", L.NET4, timeout=0.4))    # not around it
        self.assertFalse(self.lab.reaches(self.other, "tcp", INSIDE, timeout=0.4))  # no permission

    def controlled(self, *grants) -> None:
        self.lab.nft(ruleset.render(Policy(
            mode="controlled", tunnel=Tunnel(NAME, ((L.LAN4, PORT),)), grants=tuple(grants)).validate()))

    def test_in_controlled_internet_a_connected_tunnel_can_shake_hands_and_carry_its_permission(self):
        # Rules first, then the tunnel: the handshake has to get out under the policy.
        self.controlled(Grant(L.nft_path(self.app), "vpn"))
        self.bring_up("10.200.0.0/24")
        self.assertTrue(self.lab.reaches(self.app, "tcp", INSIDE, timeout=4))        # through the tunnel
        self.assertGreater(self.control.handshake(NAME), 0)
        self.assertFalse(self.lab.reaches(self.app, "tcp", L.NET4, timeout=0.4))     # "vpn" is not "internet"
        self.assertFalse(self.lab.reaches(self.other, "tcp", INSIDE, timeout=0.4))   # no permission, no tunnel

    def test_in_controlled_internet_a_full_tunnel_carries_authorised_traffic(self):
        self.controlled(Grant(L.nft_path(self.app), "internet"))
        self.bring_up("0.0.0.0/0")
        tunnelled = self.counter("tunnelled")
        self.assertTrue(self.lab.reaches(self.app, "tcp", L.NET4, timeout=4))        # not black-holed
        self.assertGreater(self.counter("tunnelled"), tunnelled)

    def test_a_full_tunnel_carries_internet_traffic_and_none_goes_around_it(self):
        self.bring_up("0.0.0.0/0")
        self.vpn_only()
        direct, tunnelled = self.counter("direct"), self.counter("tunnelled")
        self.assertTrue(self.lab.reaches(self.app, "tcp", L.NET4, timeout=3))
        self.assertGreater(self.counter("tunnelled"), tunnelled)
        self.assertEqual(self.counter("direct"), direct)

    def test_when_the_tunnel_disappears_nothing_falls_back_to_the_physical_link(self):
        self.bring_up("0.0.0.0/0")
        self.vpn_only()
        self.assertTrue(self.lab.reaches(self.app, "tcp", L.NET4, timeout=3))
        direct = self.counter("direct")
        L.sh("ip", "link", "del", "dev", NAME)
        self.assertFalse(self.lab.reaches(self.app, "tcp", L.NET4, timeout=0.5))
        self.assertEqual(self.counter("direct"), direct)

    def test_taking_it_down_removes_the_interface_and_the_routing_rules(self):
        self.bring_up("0.0.0.0/0")
        self.assertIn("20850", L.sh("ip", "rule", "show").stdout)
        self.control.down(NAME)
        self.assertIsNone(self.control.active())
        self.assertNotIn("20850", L.sh("ip", "rule", "show").stdout)
        self.assertNotIn("suppress_prefixlength", L.sh("ip", "rule", "show").stdout)
        self.assertTrue(self.lab.reaches(self.app, "tcp", L.NET4))              # no firewall loaded here

    def test_an_interface_that_is_not_a_tunnel_is_never_deleted(self):
        self.store.save("lan0", vpn.parse(self.config("10.200.0.0/24")))
        with self.assertRaises(vpn.VpnError):
            self.control.up("lan0")
        self.control.down("lan0")
        self.assertIn("lan0", L.sh("ip", "-br", "link").stdout)

    def test_the_key_is_not_on_any_command_line(self):
        self.bring_up("10.200.0.0/24")
        self.assertNotIn(self.client_key, L.sh("ps", "-eo", "args").stdout)
        self.assertNotIn(self.client_key, L.sh("ip", "-d", "link", "show", NAME).stdout)


if __name__ == "__main__":
    unittest.main()
