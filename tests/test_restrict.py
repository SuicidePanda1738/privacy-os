"""The "Restrict this component" switch of the Privacy Services page, without the page.

The system part is done by a helper run as root through pkexec; here that helper is the
real code working on a scratch directory tree, called in place of pkexec. The per-user
part runs in the page's own process, as the user.
"""

import contextlib
import io
import os
import shutil
import subprocess
import unittest
import unittest.mock
from pathlib import Path

import gi
gi.require_version("Gio", "2.0")
from gi.repository import GLib  # noqa: E402

from tests import ROOT  # noqa: F401,E402
from tests.test_harden import CATALOG, Case  # noqa: E402
from privacyos import harden, restrict  # noqa: E402


@unittest.skipUnless(shutil.which("systemctl"), "systemctl is needed")
class Switch(Case):
    def setUp(self):
        super().setUp()
        self.home = Path(self.tmp) / "home"
        self.home.mkdir()
        self.calls: list[list[str]] = []
        self.answer = None                          # an exit status pkexec itself would give
        self.settings: dict = {("org.gnome.system.location", "enabled"): True}
        self.changed: set = set()                   # the settings the user has a value of their own for
        self.files = {name: Path(self.tmp) / name for name in ("helper", "action")}
        for path in self.files.values():
            path.write_text("")
        self.restrictor = self.new_restrictor()

    def user_hardener(self):
        tool = harden.Hardener(CATALOG, root=str(self.root), state_dir=Path(self.tmp) / "userstate",
                               user=True, home=self.home, running_system=False)
        store, changed = self.settings, self.changed

        class Settings:                             # stands for the user's desktop settings
            def __init__(self, schema, key):
                self.id = (schema, key)

            def get_value(self, _key):
                return GLib.Variant("b", store[self.id])

            def get_user_value(self, _key):
                return GLib.Variant("b", store[self.id]) if self.id in changed else None

            def set_value(self, _key, value):
                store[self.id] = value.unpack()
                changed.add(self.id)

            def reset(self, _key):
                store[self.id] = True
                changed.discard(self.id)
        tool._settings = lambda schema, key: Settings(schema, key) if (schema, key) in store else None
        return tool

    def run_helper(self, argv, **_):
        """In place of pkexec: the helper's own code, as root would run it, on the scratch tree."""
        self.calls.append(list(argv))
        if self.answer is not None:
            return subprocess.CompletedProcess(argv, self.answer, "", "")
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = harden.helper_main(argv[2:], catalog=CATALOG, euid=lambda: 0,
                                      hardener=lambda catalog: self.new())
        return subprocess.CompletedProcess(argv, code, out.getvalue(), err.getvalue())

    def new_restrictor(self, **changes):
        settings = dict(helper=str(self.files["helper"]), action_file=str(self.files["action"]),
                        pkexec="/usr/bin/pkexec", run=self.run_helper,
                        system=self.new, user=self.user_hardener)
        settings.update(changes)
        return restrict.Restrictor(CATALOG, **settings)


class WhatTheSwitchShows(Switch):
    def test_nothing_restricted_and_something_to_do(self):
        state = self.restrictor.state("motd-news")
        self.assertFalse(state.restricted)
        self.assertEqual((state.left_system, state.left_user), (3, 0))      # two units and one setting

    def test_restricted_once_the_system_part_is_on_record(self):
        self.new().apply("motd-news")
        state = self.restrictor.state("motd-news")
        self.assertTrue(state.restricted and state.system)
        self.assertEqual(state.left, 0)

    def test_restricted_for_this_user_only(self):
        self.user_hardener().apply("location")
        state = self.restrictor.state("location")
        self.assertTrue(state.restricted and state.user)
        self.assertFalse(state.system)
        self.assertEqual(state.left_system, 1)          # geo.service is still to be masked

    def test_closed_by_other_means_is_not_restricted_by_us(self):
        subprocess.run(["systemctl", f"--root={self.root}", "mask", "docker.service"], check=True,
                       capture_output=True)
        state = self.restrictor.state("docker")
        self.assertFalse(state.restricted)
        self.assertEqual(state.left, 0)

    def test_what_it_does_not_do_is_among_the_notes(self):
        notes = " ".join(self.restrictor.state("location").notes)
        self.assertIn("org.example.ExecOnly", notes)

    def test_every_component_has_a_state(self):
        self.assertEqual(set(self.restrictor.states()), {c["id"] for c in CATALOG["components"]})

    def test_it_plans_as_root_would_because_it_reads_roots_record(self):
        """Found by an independent read: the page planned without the record (it was for root
        only), saw a change to the package-manager settings that root had already made, and
        advised to "switch it off and on again" — for a password and nothing."""
        self.new().apply("apt-lists")
        state = self.restrictor.state("apt-lists")
        self.assertTrue(state.system)
        self.assertEqual(state.left, 0)

    def test_a_record_it_cannot_read_is_a_reason_not_an_empty_list(self):
        """One written before this version was for root only."""
        self.new().apply("motd-news")
        os.chmod(self.state, 0o000)
        self.addCleanup(os.chmod, self.state, 0o755)
        if os.access(self.state / "manifest.json", os.R_OK):
            self.skipTest("this user reads everything")
        self.assertIn("cannot be read", self.restrictor.record_problem())
        self.assertIn("cannot be read", self.restrictor.unavailable())
        self.assertIn("sudo ./update.sh", self.restrictor.unavailable())
        outcome = self.restrictor.restrict(["cloud"])
        self.assertFalse(outcome.ok)
        self.assertEqual(self.calls, [])                 # nothing is asked of root on a guess

    def test_a_component_whose_plan_cannot_be_made_is_reported_not_dropped(self):
        def broken():
            tool = self.new()
            tool.plan = lambda component: (_ for _ in ()).throw(harden.HardenError("unreadable"))
            return tool
        state = self.new_restrictor(system=broken).state("motd-news")
        self.assertFalse(state.restricted)
        self.assertEqual(state.left, 0)
        self.assertIn("unreadable", " ".join(state.notes))


class Availability(Switch):
    def test_available_with_helper_rule_and_pkexec(self):
        self.assertEqual(self.restrictor.unavailable(), "")

    def test_each_missing_part_is_named(self):
        for change, word in (({"helper": "/nonexistent/helper"}, "install"),
                             ({"action_file": "/nonexistent/action"}, "install"),
                             ({"pkexec": ""}, "pkexec")):
            reason = self.new_restrictor(**change).unavailable()
            self.assertIn(word, reason, change)

    def test_without_it_nothing_is_run_and_nothing_changes(self):
        outcome = self.new_restrictor(pkexec="").restrict(["motd-news"])
        self.assertFalse(outcome.ok)
        self.assertEqual(self.calls, [])
        self.assertEqual(self.enabled("motd-news.timer"), "enabled")

    def test_a_component_with_only_a_per_user_part_needs_none_of_it(self):
        only_user = {"components": [{"id": "location-setting", "name": "L", "level": "standard",
                                     "checks": [{"type": "gsettings", "schema": "org.gnome.system.location",
                                                 "key": "enabled", "want": False}]}]}
        restrictor = restrict.Restrictor(
            only_user, helper="/nonexistent", action_file="/nonexistent", pkexec="", run=self.run_helper,
            system=lambda: harden.Hardener(only_user, root=str(self.root), state_dir=self.state),
            user=lambda: self._user(only_user))
        outcome = restrictor.restrict(["location-setting"])
        self.assertTrue(outcome.ok, outcome.lines)
        self.assertEqual(self.calls, [])
        self.assertIs(self.settings[("org.gnome.system.location", "enabled")], False)

    def _user(self, catalog):
        tool = self.user_hardener()
        tool.components = {c["id"]: c for c in catalog["components"]}
        return tool


class Restricting(Switch):
    def test_the_system_part_goes_through_pkexec_with_the_names_and_nothing_else(self):
        outcome = self.restrictor.restrict(["motd-news"])
        self.assertTrue(outcome.ok, outcome.lines)
        self.assertEqual(self.calls, [["/usr/bin/pkexec", str(self.files["helper"]), "apply", "motd-news"]])
        self.assertEqual(self.enabled("motd-news.timer"), "masked")
        self.assertTrue(self.restrictor.state("motd-news").restricted)

    def test_both_parts_of_a_component(self):
        outcome = self.restrictor.restrict(["location"])
        self.assertTrue(outcome.ok, outcome.lines)
        self.assertEqual(self.enabled("geo.service"), "masked")
        self.assertIs(self.settings[("org.gnome.system.location", "enabled")], False)
        self.assertTrue((self.home / ".config/autostart/geo-agent.desktop").exists())
        state = self.restrictor.state("location")
        self.assertTrue(state.system and state.user)

    def test_a_set_is_one_question_for_the_password(self):
        outcome = self.restrictor.restrict(["motd-news", "cloud", "location"])
        self.assertTrue(outcome.ok, outcome.lines)
        self.assertEqual(len(self.calls), 1)
        self.assertEqual(self.calls[0][-1], "motd-news,cloud,location")

    def test_what_has_nothing_left_for_root_is_not_sent_to_root(self):
        self.new().apply("motd-news")
        self.restrictor.restrict(["motd-news", "cloud"])
        self.assertEqual(self.calls[0][-1], "cloud")

    def test_a_dismissed_password_dialog_changes_nothing_at_all(self):
        self.answer = 126
        outcome = self.restrictor.restrict(["location"])
        self.assertFalse(outcome.ok)
        self.assertTrue(outcome.cancelled)
        self.assertEqual(self.enabled("geo.service"), "static")
        self.assertIs(self.settings[("org.gnome.system.location", "enabled")], True)   # not the user part either
        self.assertFalse((self.home / ".config/autostart/geo-agent.desktop").exists())

    def test_a_helper_that_failed_is_a_failure_with_its_words(self):
        settings = self.root / "etc/default/motd-news"
        settings.rename(settings.with_name("motd-news.real"))
        os.symlink("motd-news.real", settings)
        outcome = self.restrictor.restrict(["motd-news"])
        self.assertFalse(outcome.ok)
        self.assertFalse(outcome.cancelled)
        self.assertIn("FAILED", " ".join(outcome.lines))

    def test_a_name_that_is_not_in_the_catalogue_is_refused_before_anything_runs(self):
        outcome = self.restrictor.restrict(["motd-news", "nonsense"])
        self.assertFalse(outcome.ok)
        self.assertEqual(self.calls, [])

    def test_the_sets(self):
        self.assertEqual(self.restrictor.level("standard"), ["motd-news", "insights", "location", "cloud", "connectivity"])
        self.assertIn("apt-lists", self.restrictor.level("strict"))
        self.assertNotIn("docker", self.restrictor.level("strict"))


class Restoring(Switch):
    def test_it_is_put_back_as_it_was(self):
        self.restrictor.restrict(["location"])
        self.calls.clear()
        outcome = self.restrictor.restore(["location"])
        self.assertTrue(outcome.ok, outcome.lines)
        self.assertEqual(self.calls, [["/usr/bin/pkexec", str(self.files["helper"]), "revert", "location"]])
        self.assertEqual(self.enabled("geo.service"), "static")
        self.assertIs(self.settings[("org.gnome.system.location", "enabled")], True)
        self.assertFalse((self.home / ".config/autostart/geo-agent.desktop").exists())
        self.assertFalse(self.restrictor.state("location").restricted)

    def test_only_what_is_on_record_for_the_system_is_sent_to_root(self):
        self.user_hardener().apply("location")
        outcome = self.restrictor.restore(["location"])
        self.assertTrue(outcome.ok, outcome.lines)
        self.assertEqual(self.calls, [])
        self.assertIs(self.settings[("org.gnome.system.location", "enabled")], True)

    def test_a_dismissed_password_dialog_leaves_the_user_part_restricted_too(self):
        self.restrictor.restrict(["location"])
        self.answer = 126
        outcome = self.restrictor.restore(["location"])
        self.assertTrue(outcome.cancelled)
        self.assertEqual(self.enabled("geo.service"), "masked")
        self.assertIs(self.settings[("org.gnome.system.location", "enabled")], False)

    def test_everything_that_is_restricted(self):
        self.restrictor.restrict(["motd-news", "cloud", "location"])
        self.assertEqual(sorted(self.restrictor.restricted()), ["cloud", "location", "motd-news"])
        outcome = self.restrictor.restore(self.restrictor.restricted())
        self.assertTrue(outcome.ok, outcome.lines)
        self.assertEqual(self.restrictor.restricted(), [])
        self.assertEqual(self.enabled("motd-news.timer"), "enabled")

    def test_nothing_to_restore_is_said_and_is_no_failure(self):
        outcome = self.restrictor.restore(["motd-news"])
        self.assertTrue(outcome.ok)
        self.assertEqual(self.calls, [])
        self.assertIn("nothing", " ".join(outcome.lines).lower())


class WhatItSaysAfterwards(Switch):
    """The page words its message from what is on record afterwards, not from the exit
    status of a program."""

    def test_what_is_on_record_once_it_is_over(self):
        outcome = self.restrictor.restrict(["motd-news", "cloud"])
        self.assertEqual(sorted(outcome.restricted), ["cloud", "motd-news"])
        outcome = self.restrictor.restore(["motd-news"])
        self.assertEqual(outcome.restricted, ["cloud"])

    def test_after_a_dismissed_dialog_it_is_what_it_was(self):
        self.restrictor.restrict(["cloud"])
        self.answer = 126
        outcome = self.restrictor.restrict(["motd-news"])
        self.assertEqual(outcome.restricted, ["cloud"])

    def test_what_the_tools_did_not_do_is_kept_in_their_words(self):
        outcome = self.restrictor.restrict(["location"])     # a bus name it cannot close
        self.assertTrue(outcome.ok)
        self.assertTrue(any("org.example.ExecOnly" in line for line in outcome.not_done()), outcome.lines)

    # ── the sentence the page shows ──
    def said(self, restrict_them, components, outcome):
        return restrict.message("the set", restrict_them, components, outcome)

    def test_restricted_is_said_only_of_what_is_on_record(self):
        outcome = self.restrictor.restrict(["motd-news", "cloud"])
        self.assertEqual(self.said(True, ["motd-news", "cloud"], outcome), ("the set: restricted.", None))

    def test_a_helper_that_found_nothing_to_do_is_not_reported_as_restricted(self):
        """Found by an independent read: the page said "restricted." whenever the helper
        exited with 0 — also when it had answered "nothing to do"."""
        outcome = restrict.Outcome(True, ["motd-news:", "    nothing to do"], restricted=[])
        text, severity = self.said(True, ["motd-news"], outcome)
        self.assertEqual(severity, "warning")
        self.assertIn("nothing was changed", text)
        self.assertNotIn("restricted.", text)

    def test_some_and_not_others(self):
        outcome = restrict.Outcome(True, [], restricted=["cloud"])
        text, severity = self.said(True, ["motd-news", "cloud", "docker"], outcome)
        self.assertIn("1 of 3", text)
        self.assertEqual(severity, "warning")

    def test_what_was_not_done_is_said_with_it(self):
        outcome = self.restrictor.restrict(["location"])
        text, _ = self.said(True, ["location"], outcome)
        self.assertIn("restricted.", text)
        self.assertIn("org.example.ExecOnly", text)

    def test_put_back_is_said_only_when_nothing_of_it_is_left_on_record(self):
        self.restrictor.restrict(["cloud"])
        outcome = self.restrictor.restore(["cloud"])
        self.assertEqual(self.said(False, ["cloud"], outcome), ("the set: put back as it was.", None))
        still = restrict.Outcome(True, [], restricted=["cloud"])
        text, severity = self.said(False, ["cloud"], still)
        self.assertEqual(severity, "error")
        self.assertIn("still restricted", text)

    def test_a_dismissed_dialog_a_failure_and_a_crash_each_say_what_they_are(self):
        cancelled = restrict.Outcome(False, ["Not authorised: nothing was changed."], cancelled=True)
        self.assertEqual(self.said(True, ["cloud"], cancelled),
                         ("the set: Not authorised: nothing was changed.", "warning"))
        failed = restrict.Outcome(False, ["cloud:", "    FAILED — no space left"], restricted=[])
        text, severity = self.said(True, ["cloud"], failed)
        self.assertEqual(severity, "error")
        self.assertIn("no space left", text)
        text, severity = self.said(True, ["cloud"], RuntimeError("boom"))
        self.assertEqual(severity, "error")
        self.assertIn("boom", text)

    def test_no_stand_in_for_the_helper_is_taken_from_the_environment(self):
        """An independent read: the shipped page honoured a variable that named a program to
        run in place of pkexec. It gave no privilege — and has no business in a release."""
        with unittest.mock.patch.dict(os.environ, {"PRIVACY_OS_TEST_HARDEN": "/tmp/fake-helper"}):
            restrictor = restrict.Restrictor(CATALOG, run=self.run_helper, system=self.new,
                                             user=self.user_hardener, helper=str(self.files["helper"]),
                                             action_file=str(self.files["action"]), pkexec="/usr/bin/pkexec")
            restrictor.restrict(["cloud"])
        self.assertEqual(self.calls[0][:2], ["/usr/bin/pkexec", str(self.files["helper"])])
        source = (ROOT / "lib/privacyos/restrict.py").read_text() + (ROOT / "frontend/privacyos_control/pages/privacy.py").read_text()
        self.assertNotIn("PRIVACY_OS_TEST", source)


if __name__ == "__main__":
    unittest.main()
