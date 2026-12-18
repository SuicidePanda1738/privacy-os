"""The blocked-connection log against a real kernel: what the firewall drops is
reported by the kernel, attributed while the socket still exists, and stored."""

import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

from tests import ROOT  # noqa: F401
from tests.netns import lab as L
from privacyos import activity
from privacyos.policy import nflog, ruleset
from privacyos.policy.model import Grant, Policy
from privacyos_netpolicyd.monitor import ActivityMonitor

GROUP = 28
SPY = "app-gnome-labspy-5.scope"


def wait(condition, seconds=4.0):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        result = condition()
        if result:
            return result
        time.sleep(0.05)
    return condition()


@unittest.skipUnless(L.inside(), "runs inside the namespace: tests/netns/run.sh")
class Logging(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.lab = L.shared()
        cls.spy = cls.lab.cgroup(SPY)
        cls.allowed = cls.lab.cgroup("app-gnome-laballowed-6.scope")

    def setUp(self):
        self.lab.routes()
        self.lab.nft(ruleset.render(Policy(
            mode="controlled", log_group=GROUP,
            grants=(Grant(L.nft_path(self.allowed), "internet"),)).validate()))
        self.addCleanup(L.sh, "nft", "-f", "-", input=ruleset.render_removal(), check=False)
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.store = activity.ActivityStore(Path(self.tmp.name) / "activity.db")
        self.monitor = ActivityMonitor(GROUP, self.store)
        self.addCleanup(self.monitor.close)

    def attempt(self, cgroup, kind="tcp", address=L.NET4, port=L.PORT, seconds=2.0) -> subprocess.Popen:
        """A connection attempt that stays open for a while, as a real application's would."""
        proc = subprocess.Popen([sys.executable, str(L.HERE / "probe.py"), str(cgroup), kind, address,
                                 str(port), str(seconds)], stdout=subprocess.DEVNULL)
        self.addCleanup(proc.wait)
        return proc

    def rows(self) -> list[dict]:
        self.monitor.poll()
        return self.store.recent()

    def test_a_dropped_packet_is_reported_with_its_destination(self):
        self.attempt(self.spy)
        rows = wait(self.rows)
        self.assertTrue(rows, "nothing was logged")
        row = rows[0]
        self.assertEqual((row["direction"], row["proto"], row["dst"], row["dport"], row["interface"]),
                         ("out", "tcp", L.NET4, L.PORT, "lan0"))

    def test_the_application_is_named_from_its_socket(self):
        self.attempt(self.spy)
        rows = wait(self.rows)
        self.assertEqual((rows[0]["app_id"], rows[0]["unit"]), ("labspy", SPY))

    def test_ipv6_and_udp_are_reported_too(self):
        self.attempt(self.spy, "udp", L.NET6, L.DNS_PORT)
        rows = wait(self.rows)
        self.assertEqual((rows[0]["proto"], rows[0]["dst"], rows[0]["dport"]), ("udp", L.NET6, L.DNS_PORT))

    def test_retries_of_one_attempt_are_one_entry(self):
        self.attempt(self.spy, seconds=3.5)            # the kernel retransmits the SYN after a second
        wait(lambda: self.rows() and self.rows()[0]["count"] >= 2, 5)
        rows = self.rows()
        self.assertEqual(len(rows), 1)
        self.assertGreaterEqual(rows[0]["count"], 2)

    def test_permitted_traffic_is_not_logged(self):
        self.assertTrue(self.lab.reaches(self.allowed, "tcp", L.NET4))
        time.sleep(0.3)
        self.assertEqual(self.rows(), [])

    def test_a_flood_is_rate_limited_before_it_reaches_the_log(self):
        code = (f"import socket\nopen(r'{self.spy}/cgroup.procs', 'w').write('0')\n"
                "s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)\n"
                f"[s.sendto(b'x', ('{L.NET4}', 9000 + n)) for n in range(300)]\n")
        subprocess.run([sys.executable, "-c", code], check=False, capture_output=True)
        time.sleep(0.5)
        logged = len(self.rows())
        self.assertGreater(logged, 0)
        self.assertLess(logged, 60, "the rate limit did not hold")

    def test_packets_logged_under_another_prefix_are_not_ours(self):
        self.lab.nft("table inet other {\n\tchain c {\n\t\ttype filter hook output priority -10; policy accept;\n"
                     f"\t\tip daddr {L.NET4} log group {GROUP} prefix \"someone-else \"\n\t}}\n}}\n")
        self.addCleanup(L.sh, "nft", "delete", "table", "inet", "other", check=False)
        self.assertTrue(self.lab.reaches(self.allowed, "tcp", L.NET4))
        time.sleep(0.3)
        self.assertEqual(self.rows(), [])

    def test_the_reader_refuses_a_group_that_makes_no_sense(self):
        with self.assertRaises(ValueError):
            nflog.NflogReader(0)


if __name__ == "__main__":
    unittest.main()
