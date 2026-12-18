"""The service's view of network interfaces: one look serves a whole pass, and never goes stale."""

import json
import subprocess
import unittest
from unittest import mock

from tests import ROOT  # noqa: F401
from privacyos_netpolicyd import ports

TABLE = [
    {"ifname": "lo", "link_type": "loopback", "flags": ["LOOPBACK", "UP"]},
    {"ifname": "enp3s0", "link_type": "ether", "flags": ["BROADCAST", "UP"]},
    {"ifname": "wlp2s0", "link_type": "ether", "flags": ["BROADCAST"]},
    {"ifname": "wlan1mon", "link_type": "ieee802.11/radiotap", "flags": ["UP"]},
    {"ifname": "docker0", "link_type": "ether", "flags": ["UP"], "linkinfo": {"info_kind": "bridge"}},
]


class LinkReads(unittest.TestCase):
    def setUp(self):
        self.reads, self.writes, self.now = 0, [], 100.0

        def run(argv, timeout=15):
            if argv[:2] == ["ip", "-j"]:
                self.reads += 1
                return subprocess.CompletedProcess(argv, 0, json.dumps(TABLE), "")
            self.writes.append(argv)
            return subprocess.CompletedProcess(argv, 0, "", "")

        for target, value in ((ports, "_run"),):
            patcher = mock.patch.object(target, value, side_effect=run)
            patcher.start()
            self.addCleanup(patcher.stop)
        clock = mock.patch.object(ports.time, "monotonic", side_effect=lambda: self.now)
        clock.start()
        self.addCleanup(clock.stop)
        self.links = ports.IpLinks()

    def test_it_lists_what_the_service_may_act_on(self):
        self.assertEqual(self.links.names(), ["docker0", "enp3s0", "wlp2s0"])     # no loopback, no monitor
        self.assertEqual(self.links.bridges(), ["docker0"])
        self.assertTrue(self.links.enabled("enp3s0"))
        self.assertFalse(self.links.enabled("wlp2s0"))

    def test_one_look_serves_a_whole_pass(self):
        for name in self.links.names():
            self.links.enabled(name)
        self.links.bridges()
        self.assertEqual(self.reads, 1)

    def test_the_view_is_not_kept_beyond_a_moment(self):
        self.links.names()
        self.now += 1.0                       # the service looks once a second
        self.links.names()
        self.assertEqual(self.reads, 2)

    def test_after_a_change_it_looks_again(self):
        self.links.names()
        self.links.set_enabled("enp3s0", False)
        self.links.enabled("enp3s0")
        self.assertEqual(self.reads, 2)
        self.assertEqual(self.writes, [["ip", "link", "set", "dev", "enp3s0", "down"]])


if __name__ == "__main__":
    unittest.main()
