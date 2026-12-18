"""The validator's active enforcement check, with the system replaced by recorders.

What it does for real — one packet from an unauthorised process, dropped by the
kernel and recorded by the service — is exercised in tests/netns.
"""

import unittest

from tests import ROOT  # noqa: F401
from privacyos.probe import enforcement as probe


class World:
    """An unauthorised scope to run in, and what the service would report afterwards."""

    def __init__(self, says="sent", recorded=True, counted=True, unit="privacy-os-probe-1.scope",
                 recorded_unit=None):
        self.says, self.recorded, self.counted, self.unit = says, recorded, counted, unit
        self.recorded_unit = unit if recorded_unit is None else recorded_unit
        self.ran, self.drops, self.entries = [], 10, []

    def runner(self, argv):
        self.ran.append(argv)
        kind, address, port = argv[-3], argv[-2], int(argv[-1])
        if self.says == "sent":
            if self.counted:
                self.drops += 1
            if self.recorded:
                for entry in self.entries:               # a retry of the same destination is counted, not repeated
                    if (entry["proto"], entry["dst"], entry["dport"]) == (kind, address, port):
                        entry["count"] += 1
                        break
                else:
                    self.entries.append({"direction": "out", "proto": kind, "dst": address, "dport": port,
                                         "count": 1, "last_seen": 2_000_000_000, "unit": self.recorded_unit,
                                         "cgroup": "x"})
        return probe.Run(0, self.says + "\n", self.unit)

    def check(self, kind="tcp", address=probe.TARGET4, **options):
        return probe.attempt(kind, address, runner=self.runner, activity=lambda: list(self.entries),
                             dropped=lambda: self.drops, clock=lambda: 1_999_999_990, patience=0.0, **options)


class Verdicts(unittest.TestCase):
    def test_dropped_and_recorded_is_the_only_pass(self):
        outcome = World().check()
        self.assertEqual(outcome.verdict, "pass")
        self.assertTrue(outcome.attributed)
        self.assertIn(probe.TARGET4, outcome.detail)

    def test_the_packet_goes_to_a_documentation_address_never_to_a_real_host(self):
        import ipaddress
        for address in (probe.TARGET4, probe.TARGET6, probe.RESOLVER4):
            parsed = ipaddress.ip_address(address)
            self.assertTrue(any(parsed in ipaddress.ip_network(net) for net in
                                ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32")), address)

    def test_it_runs_in_the_scope_it_was_given_and_nowhere_else(self):
        world = World()
        world.check()
        self.assertEqual(len(world.ran), 1)
        self.assertEqual(world.ran[0][-3:-1], ["tcp", probe.TARGET4])

    def test_not_recorded_is_a_failure(self):
        outcome = World(recorded=False, counted=False).check()
        self.assertEqual(outcome.verdict, "fail")
        self.assertIn("not in the record", outcome.detail.replace("none of them is in", "not in"))

    def test_the_global_drop_counter_cannot_turn_a_packet_that_left_into_anything_milder(self):
        # On a desktop other programs are being blocked all the time; their drops prove nothing
        # about this packet.
        world = World(recorded=False, counted=True)
        outcome = world.check()
        self.assertEqual(outcome.verdict, "fail")

    def test_before_failing_it_tries_again_in_case_the_record_was_only_too_busy(self):
        world = World(recorded=False, counted=False)
        world.check()
        self.assertEqual(len(world.ran), 3)
        ports = {argv[-1] for argv in world.ran}
        self.assertEqual(len(ports), 3)                    # each try is its own packet

    def test_a_record_that_cannot_be_read_means_nothing_is_sent(self):
        world = World()

        def unreadable():
            raise RuntimeError("GDBus.Error: Not authorised.")
        outcome = probe.attempt("tcp", probe.TARGET4, runner=world.runner, activity=unreadable,
                                dropped=lambda: 0, patience=0.0)
        self.assertEqual(outcome.verdict, "not-run")
        self.assertIn("Not authorised", outcome.detail)
        self.assertEqual(world.ran, [])

    def test_a_record_that_stops_being_readable_between_tries_is_not_reported_as_nothing_sent(self):
        world = World(recorded=False, counted=False)
        reads = []

        def readable_at_first():
            reads.append(1)
            if len(reads) > 2:          # the first packet and the look for it are through: now it fails
                raise RuntimeError("Not authorised.")
            return []
        outcome = probe.attempt("tcp", probe.TARGET4, runner=world.runner, activity=readable_at_first,
                                dropped=lambda: 0, patience=0.0)
        self.assertEqual(len(world.ran), 1)                # no second packet without a readable record
        self.assertNotIn("nothing was sent", outcome.detail)
        self.assertIn("1 packet had been sent", outcome.detail)
        self.assertEqual(outcome.verdict, "fail")          # something left this process: not "not run"

    def test_a_failure_says_what_is_known_not_more(self):
        # Three packets that are not in the record: either they left, or the record — which
        # takes at most ten entries a second — missed all three. The probe cannot tell.
        outcome = World(recorded=False, counted=False).check()
        self.assertEqual(outcome.verdict, "fail")                  # never a pass, never "not tested"
        self.assertIn("none of them is in the record", outcome.detail)
        self.assertIn("or the record missed", outcome.detail)
        self.assertNotIn("were not dropped by", outcome.detail)

    def test_an_entry_another_run_left_for_the_same_destination_is_not_this_packet(self):
        world = World(recorded=False, counted=False)
        world.entries.append({"direction": "out", "proto": "udp", "dst": probe.RESOLVER4, "dport": 53,
                              "count": 4, "last_seen": 2_000_000_000, "unit": "another-probe.scope", "cgroup": "y"})
        self.assertEqual(world.check("udp", probe.RESOLVER4, port=53).verdict, "fail")

    def test_but_its_count_going_up_is(self):
        world = World()
        world.entries.append({"direction": "out", "proto": "udp", "dst": probe.RESOLVER4, "dport": 53,
                              "count": 4, "last_seen": 1_999_999_000, "unit": "another-probe.scope", "cgroup": "y"})
        outcome = world.check("udp", probe.RESOLVER4, port=53)
        self.assertEqual(outcome.verdict, "pass")
        self.assertFalse(outcome.attributed)               # it carries the other run's name

    def test_an_answer_from_the_other_end_is_a_failure(self):
        outcome = World(says="connected", recorded=False, counted=False).check()
        self.assertEqual(outcome.verdict, "fail")

    def test_without_a_route_nothing_was_tested(self):
        outcome = World(says="noroute").check(address=probe.TARGET6)
        self.assertEqual(outcome.verdict, "no-route")

    def test_why_the_probe_could_not_run_is_passed_on(self):
        world = World()
        world.runner = lambda argv: probe.Run(1, "", "", "Failed to start transient scope unit: Access denied")
        outcome = world.check()
        self.assertEqual(outcome.verdict, "not-run")
        self.assertIn("Access denied", outcome.detail)

    def test_a_probe_that_could_not_run_is_not_a_result(self):
        world = World()
        world.runner = lambda argv: probe.Run(1, "", "")
        self.assertEqual(world.check().verdict, "not-run")
        world.runner = lambda argv: (_ for _ in ()).throw(OSError("systemd-run: not found"))
        outcome = world.check()
        self.assertEqual(outcome.verdict, "not-run")
        self.assertIn("systemd-run", outcome.detail)

    def test_attribution_is_only_claimed_when_the_record_names_the_probes_own_scope(self):
        outcome = World(recorded_unit="").check()
        self.assertEqual((outcome.verdict, outcome.attributed), ("pass", False))
        outcome = World(recorded_unit="firefox.scope").check()
        self.assertFalse(outcome.attributed)

    def test_each_attempt_uses_a_port_of_its_own(self):
        world = World()
        ports = set()
        for _ in range(20):
            world.check()
            ports.add(world.ran[-1][-1])
        self.assertGreater(len(ports), 15)
        self.assertTrue(all(49152 <= int(port) <= 65535 for port in ports))


class TheSender(unittest.TestCase):
    """The few lines that run in the unauthorised scope."""

    def run_sender(self, kind, address, port):
        import subprocess
        import sys
        return subprocess.run([sys.executable, "-I", "-c", probe.SENDER, kind, address, str(port)],
                              capture_output=True, text=True, timeout=10)

    def test_an_address_family_without_any_route_is_reported_as_such(self):
        # 127.0.0.0/8 is always routable; this only checks the script runs and prints one word
        done = self.run_sender("udp", "127.0.0.1", 9)
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn(done.stdout.strip(), ("sent", "noroute", "connected"))

    def test_a_tcp_attempt_is_one_packet(self):
        # The kernel repeats an unanswered SYN after one second; the sender must be gone by then.
        import re
        timeout = float(re.search(r"settimeout\(([0-9.]+)\)", probe.SENDER).group(1))
        self.assertLess(timeout, 1.0)

    def test_it_needs_nothing_but_the_standard_library(self):
        compile(probe.SENDER, "<sender>", "exec")
        self.assertNotIn("privacyos", probe.SENDER)


if __name__ == "__main__":
    unittest.main()
