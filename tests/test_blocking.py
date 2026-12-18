"""When a component of the catalogue may be called "blocked by the firewall".

Only when the policy service confirmed that a mode is enforced, said for every cgroup and
every application the component's traffic would come from that no permission covers it,
and nothing about the component was left that could not be tied to either. Everything
else is said as what it is: permitted, not enforced, not known, not judged.
"""

import unittest

from tests import ROOT  # noqa: F401
from privacyos import blocking, status as statuslib
from privacyos.probe import services
from privacyos.probe.services import ActivationPath, ComponentStatus

AVAHI = "system.slice/avahi-daemon.service"
ENFORCED = {"mode": "controlled", "firewall": "active", "enforced": True}
NO_MODE = {"mode": "none", "firewall": "inactive", "enforced": False}
BROKEN = {"mode": "controlled", "firewall": "error", "enforced": False, "error": "chain output differs"}


def component(state=services.RUNNING, cgroups=(AVAHI,), apps=(), unattributed=(), **spec) -> ComponentStatus:
    status = ComponentStatus(spec=dict({"id": "x", "name": "X"}, **spec), state=state)
    status.paths = [ActivationPath("service", path.rsplit("/", 1)[-1], "system", "active", True, True, path)
                    for path in cgroups]
    status.app_ids, status.unattributed = list(apps), list(unattributed)
    return status


def judge(item, status=ENFORCED, reach=None):
    state = statuslib.display_state(status, "development")
    return blocking.judge(item, state, reach)


class Blocked(unittest.TestCase):
    def test_no_permission_under_an_enforced_mode_is_blocked(self):
        verdict = judge(component(), reach={AVAHI: "blocked"})
        self.assertEqual((verdict.key, verdict.severity), (blocking.BLOCKED, "secure"))
        self.assertIn("Controlled Internet", verdict.detail)

    def test_the_resolvers_own_permission_is_not_one_for_anything_else(self):
        # It reaches the configured DNS servers on the DNS ports: not multicast, not the web.
        verdict = judge(component(), reach={AVAHI: "dns"})
        self.assertEqual(verdict.key, blocking.BLOCKED)

    def test_an_application_without_a_permission_is_blocked(self):
        verdict = judge(component(cgroups=(), apps=("firefox_firefox",)), reach={"app:firefox_firefox": "blocked"})
        self.assertEqual(verdict.key, blocking.BLOCKED)

    def test_services_and_applications_together_all_have_to_be_blocked(self):
        item = component(apps=("update-notifier",))
        self.assertEqual(judge(item, reach={AVAHI: "blocked", "app:update-notifier": "blocked"}).key,
                         blocking.BLOCKED)
        self.assertEqual(judge(item, reach={AVAHI: "blocked", "app:update-notifier": "internet"}).key,
                         blocking.PERMITTED)

    def test_it_says_what_the_word_covers_and_what_it_does_not(self):
        # Its own services. Not what the user starts from a terminal that holds a permission.
        detail = judge(component(), reach={AVAHI: "blocked"}).detail
        self.assertIn("its own", detail)
        self.assertIn("counts as that application", detail)


class NotBlocked(unittest.TestCase):
    def test_a_permission_is_said_with_its_kind_and_its_holder(self):
        for kind in ("internet", "vpn", "local"):
            verdict = judge(component(), reach={AVAHI: kind})
            self.assertEqual((verdict.key, verdict.severity), (blocking.PERMITTED, "warning"), kind)
            self.assertIn("avahi-daemon.service", verdict.detail)

    def test_one_permitted_part_is_enough(self):
        other = "system.slice/avahi-dnsconfd.service"
        verdict = judge(component(cgroups=(AVAHI, other)), reach={AVAHI: "blocked", other: "internet"})
        self.assertEqual(verdict.key, blocking.PERMITTED)

    def test_a_permitted_application_is_named(self):
        verdict = judge(component(cgroups=(), apps=("org.gnome.Evolution-alarm-notify",)),
                        reach={"app:org.gnome.Evolution-alarm-notify": "internet"})
        self.assertEqual(verdict.key, blocking.PERMITTED)
        self.assertIn("org.gnome.Evolution-alarm-notify (internet)", verdict.detail)

    def test_with_no_mode_nothing_is_blocked(self):
        verdict = judge(component(), status=NO_MODE, reach={AVAHI: "unenforced"})
        self.assertEqual((verdict.key, verdict.severity), (blocking.UNENFORCED, "warning"))

    def test_rules_that_are_not_verified_prove_nothing(self):
        verdict = judge(component(), status=BROKEN, reach={AVAHI: "blocked"})
        self.assertEqual((verdict.key, verdict.severity), (blocking.UNKNOWN, "error"))

    def test_no_service_no_claim(self):
        for profile in ("development", "preview"):
            verdict = blocking.judge(component(), statuslib.display_state(None, profile), None)
            self.assertEqual(verdict.key, blocking.UNKNOWN, profile)

    def test_an_answer_that_did_not_come_is_not_a_no(self):
        for reach in (None, {}, {AVAHI: "unknown"}, {AVAHI: "something-new"}):
            self.assertEqual(judge(component(), reach=reach).key, blocking.UNKNOWN, reach)
        self.assertEqual(judge(component(), reach={AVAHI: "unenforced"}).key, blocking.UNENFORCED)

    def test_nor_is_one_that_did_not_come_for_an_application(self):
        item = component(apps=("firefox",))
        self.assertEqual(judge(item, reach={AVAHI: "blocked"}).key, blocking.UNKNOWN)
        self.assertEqual(judge(component(cgroups=(), apps=("firefox",)), reach=None).key, blocking.UNKNOWN)

    def test_what_could_not_be_tied_to_a_program_is_not_called_blocked(self):
        verdict = judge(component(unattributed=("org.x.Daemon",)), reach={AVAHI: "blocked"})
        self.assertEqual(verdict.key, blocking.UNATTRIBUTED)
        self.assertIn("org.x.Daemon", verdict.detail)

    def test_a_component_tied_to_nothing_is_not_called_blocked(self):
        verdict = judge(component(cgroups=()))
        self.assertEqual((verdict.key, verdict.severity), (blocking.UNATTRIBUTED, "neutral"))

    def test_what_happens_below_the_firewall_is_never_judged_by_it(self):
        verdict = judge(component(firewall="none"), reach={AVAHI: "blocked"})
        self.assertEqual((verdict.key, verdict.severity), (blocking.BELOW, "neutral"))

    def test_a_permission_outweighs_what_could_not_be_tied(self):
        verdict = judge(component(unattributed=("org.x.Daemon",)), reach={AVAHI: "internet"})
        self.assertEqual(verdict.key, blocking.PERMITTED)


class WhatIsAsked(unittest.TestCase):
    def test_every_cgroup_and_every_application_of_every_component_once(self):
        items = [component(), component(cgroups=(AVAHI, "system.slice/snapd.service")),
                 component(cgroups=(), apps=("firefox",)), component(apps=("firefox",))]
        self.assertEqual(blocking.subjects_to_ask(items),
                         ["app:firefox", AVAHI, "system.slice/snapd.service"])

    def test_nothing_is_asked_about_what_is_below_the_firewall(self):
        self.assertEqual(blocking.subjects_to_ask([component(firewall="none", apps=("x",))]), [])

    def test_a_name_the_service_would_refuse_is_not_sent_and_leaves_the_component_unjudged(self):
        """One bad name would make the service refuse the whole question, and every row
        would read "unknown". (A desktop file can be called anything.)"""
        item = component(cgroups=(), apps=("not an id!",))
        self.assertEqual(blocking.subjects_to_ask([item, component()]), [AVAHI])
        self.assertEqual(judge(item, reach={}).key, blocking.UNATTRIBUTED)


class TheStateShown(unittest.TestCase):
    """The table's restriction column: what the audit found, unless the firewall settles it."""

    def shown(self, state, key):
        verdict = blocking.Verdict(key, "", "", "neutral")
        return blocking.shown_state(component(state=state), verdict)

    def test_running_or_enabled_and_blocked_is_blocked_by_the_firewall(self):
        for state in (services.RUNNING, services.ENABLED):
            self.assertEqual(self.shown(state, blocking.BLOCKED), services.BLOCKED)

    def test_anything_but_a_block_leaves_what_the_audit_found(self):
        for key in (blocking.PERMITTED, blocking.UNENFORCED, blocking.UNKNOWN, blocking.UNATTRIBUTED,
                    blocking.BELOW):
            self.assertEqual(self.shown(services.RUNNING, key), services.RUNNING, key)

    def test_what_is_closed_already_stays_disabled(self):
        self.assertEqual(self.shown(services.DISABLED, blocking.BLOCKED), services.DISABLED)

    def test_what_the_audit_could_not_read_stays_unknown(self):
        self.assertEqual(self.shown(services.UNKNOWN, blocking.BLOCKED), services.UNKNOWN)
        self.assertEqual(self.shown(services.NOT_INSTALLED, blocking.BLOCKED), services.NOT_INSTALLED)


class TheSummary(unittest.TestCase):
    def summary(self, status):
        return blocking.summary(statuslib.display_state(status, "development"), status)

    def test_under_an_enforced_mode_it_says_what_that_means_and_who_is_let_out(self):
        text, severity = self.summary(dict(ENFORCED, authorized_apps=3))
        self.assertEqual(severity, "secure")
        self.assertIn("Controlled Internet is enforced", text)
        self.assertIn("3", text)

    def test_name_lookups_are_claimed_only_where_the_service_says_they_are_guarded(self):
        self.assertNotIn("name", self.summary(dict(ENFORCED, authorized_apps=0))[0])
        self.assertNotIn("name", self.summary(dict(ENFORCED, lookups_guarded=False))[0])
        self.assertIn("gets no name looked up", self.summary(dict(ENFORCED, lookups_guarded=True))[0])

    def test_with_no_mode_it_warns(self):
        text, severity = self.summary(NO_MODE)
        self.assertEqual(severity, "warning")
        self.assertIn("nothing is blocked", text)

    def test_without_the_service_it_claims_nothing(self):
        text, severity = blocking.summary(statuslib.display_state(None, "development"), None)
        self.assertEqual(severity, "error")
        self.assertNotIn("enforced:", text)

    def test_broken_rules_are_an_error(self):
        text, severity = self.summary(BROKEN)
        self.assertEqual(severity, "error")


if __name__ == "__main__":
    unittest.main()
