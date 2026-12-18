"""The validator: what it reports for enforcement, and that it never reports what it did not check."""

import unittest
from unittest import mock

from tests import ROOT  # noqa: F401
from privacyos import __version__, check
from privacyos.probe import enforcement

ENFORCING = {"version": __version__, "mode": "controlled", "enforced": True, "firewall": "active", "error": "",
             "capabilities": ["set-mode", "activity-log"], "lookups_guarded": True}


def outcomes(**by_target):
    """A stand-in for the probe: target -> Outcome; records what was asked."""
    asked = []

    def probe(kind, address, port=None):
        asked.append((kind, address, port))
        return by_target.get({enforcement.TARGET4: "v4", enforcement.TARGET6: "v6",
                              enforcement.RESOLVER4: "dns", enforcement.STUB: "lookup"}[address],
                             enforcement.Outcome("pass", "dropped and recorded", attributed=True))
    probe.asked = asked
    return probe


def rows(results) -> dict:
    return {result.name: (result.status, result.detail) for result in results}


class Enforcement(unittest.TestCase):
    NAMES = ("IPv4 enforcement", "IPv6 enforcement", "DNS enforcement", "Application enforcement",
             "Name-lookup enforcement")

    def test_without_being_asked_nothing_is_sent_and_nothing_is_claimed(self):
        found = rows(check.enforcement_results(ENFORCING, None))
        for name in self.NAMES:
            self.assertEqual(found[name][0], check.NOT_TESTED, name)
            self.assertIn("--probe", found[name][1])

    def test_all_five_pass_only_on_evidence(self):
        probe = outcomes()
        found = rows(check.enforcement_results(ENFORCING, probe))
        self.assertEqual([found[name][0] for name in self.NAMES], [check.PASS] * 5)
        self.assertEqual(sorted(kind for kind, _address, _port in probe.asked), ["tcp", "tcp", "tcp", "udp"])
        self.assertIn((("udp", enforcement.RESOLVER4, 53)), probe.asked)
        self.assertIn("not tested here", found["Application enforcement"][1])     # the half it cannot show

    def test_the_resolver_on_this_computer_is_asked_over_its_second_address_by_tcp(self):
        """Blocked programs ask 127.0.0.53 by UDP all day (a refused one of theirs in the
        record would look like the probe's): the probe goes where nobody else does. And a
        connection that is established shows by itself that nothing stood in the way."""
        probe = outcomes()
        check.enforcement_results(ENFORCING, probe)
        self.assertEqual(enforcement.STUB, "127.0.0.54")
        self.assertIn(("tcp", enforcement.STUB, 53), probe.asked)

    def test_a_lookup_that_got_through_is_a_failure(self):
        found = rows(check.enforcement_results(ENFORCING, outcomes(
            lookup=enforcement.Outcome("fail", "a connection to 127.0.0.54 tcp/53 was established"))))
        self.assertEqual(found["Name-lookup enforcement"][0], check.FAIL)
        self.assertEqual(found["IPv4 enforcement"][0], check.PASS)

    def test_where_the_rules_do_not_guard_the_resolver_that_is_said_and_nothing_is_sent_there(self):
        for status in (dict(ENFORCING, lookups_guarded=False),
                       {key: value for key, value in ENFORCING.items() if key != "lookups_guarded"}):
            probe = outcomes()
            found = rows(check.enforcement_results(status, probe))
            self.assertEqual(found["Name-lookup enforcement"][0], check.WARNING)
            self.assertIn("resolver_stubs", found["Name-lookup enforcement"][1])
            self.assertNotIn(enforcement.STUB, [address for _kind, address, _port in probe.asked])
            self.assertEqual(found["IPv4 enforcement"][0], check.PASS)

    def test_a_packet_that_got_out_is_a_failure(self):
        found = rows(check.enforcement_results(ENFORCING, outcomes(v4=enforcement.Outcome("fail", "not dropped"))))
        self.assertEqual(found["IPv4 enforcement"][0], check.FAIL)
        self.assertEqual(found["Application enforcement"][0], check.FAIL)

    def test_there_is_no_verdict_between_pass_and_fail_for_a_probe_that_ran(self):
        self.assertEqual(set(check._VERDICT), {"pass", "fail", "no-route", "not-run"})

    def test_no_route_and_no_run_are_not_tested(self):
        found = rows(check.enforcement_results(ENFORCING, outcomes(
            v6=enforcement.Outcome("no-route", "there is no route"),
            dns=enforcement.Outcome("not-run", "systemd-run is missing"))))
        self.assertEqual(found["IPv6 enforcement"], (check.NOT_TESTED, "there is no route"))
        self.assertEqual(found["DNS enforcement"][0], check.NOT_TESTED)
        self.assertEqual(found["IPv4 enforcement"][0], check.PASS)

    def test_blocked_but_not_attributed_is_said(self):
        found = rows(check.enforcement_results(ENFORCING, outcomes(
            v4=enforcement.Outcome("pass", "dropped", attributed=False),
            v6=enforcement.Outcome("no-route", "none"))))
        self.assertEqual(found["IPv4 enforcement"][0], check.PASS)
        self.assertEqual(found["Application enforcement"][0], check.WARNING)

    def test_with_no_mode_enforced_nothing_is_probed(self):
        probe = outcomes()
        status = dict(ENFORCING, mode="none", enforced=False, firewall="inactive")
        found = rows(check.enforcement_results(status, probe))
        self.assertEqual({found[name][0] for name in self.NAMES}, {check.NOT_TESTED})
        self.assertEqual(probe.asked, [])

    def test_a_service_without_the_record_cannot_be_probed(self):
        probe = outcomes()
        found = rows(check.enforcement_results(dict(ENFORCING, capabilities=["set-mode"]), probe))
        self.assertEqual({found[name][0] for name in self.NAMES}, {check.NOT_TESTED})
        self.assertIn("record of blocked connections", found["IPv4 enforcement"][1])
        self.assertEqual(probe.asked, [])

    def test_without_the_service_there_is_nothing_to_test(self):
        found = rows(check.enforcement_results(None, outcomes()))
        self.assertNotIn(check.PASS, {status for status, _ in found.values()})


class TheServiceItself(unittest.TestCase):
    def test_a_running_service_of_this_version_passes(self):
        result = check.backend_result(ENFORCING, None)
        self.assertEqual(result.status, check.PASS)

    def test_a_service_older_than_the_files_is_pointed_out(self):
        result = check.backend_result(dict(ENFORCING, version="0.2.1"), "development")
        self.assertEqual(result.status, check.WARNING)
        self.assertIn("0.2.1", result.detail)
        self.assertIn(__version__, result.detail)
        self.assertIn("install.sh --network", result.detail)


class FirstRun(unittest.TestCase):
    def test_the_assistant_is_reported_as_what_it_is(self):
        with mock.patch("privacyos.firstrun.is_done", return_value=True):
            done = check.first_run_result()
        with mock.patch("privacyos.firstrun.is_done", return_value=False):
            pending = check.first_run_result()
        self.assertEqual(done.status, check.PASS)
        self.assertEqual(pending.status, check.NOT_TESTED)
        for result in (done, pending):
            self.assertNotIn("not implemented", result.detail)


class CommandLine(unittest.TestCase):
    def test_probing_has_to_be_asked_for_and_says_what_it_sends(self):
        import contextlib
        import io
        said = io.StringIO()
        with contextlib.redirect_stdout(said), self.assertRaises(SystemExit):
            check.main(["--help"])
        text = " ".join(said.getvalue().split())
        self.assertIn("--probe", text)
        self.assertIn("documentation address", text)


if __name__ == "__main__":
    unittest.main()
