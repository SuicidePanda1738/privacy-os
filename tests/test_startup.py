"""What the service enforces when it starts and has nothing to resume.

The configured start mode — unless the recovery tool left word that nothing is to be
enforced at this start. "Give the computer its network back" has to hold on a computer
that enforces a mode at every start too: before this, the tool removed the rules and the
service, started again, put the start mode straight back, without a single permission.

The word is a file in the service's directory under /run: a restart of the computer
empties it, so start-up is as configured again; and it goes when a mode is chosen.
"""

import os
import tempfile
import unittest
from pathlib import Path

from tests import ROOT  # noqa: F401
from tests.test_engine import Case
from privacyos_netpolicyd import startup

CONTROLLED = {"network": {"boot_mode": "controlled"}}
OPEN = {"network": {"boot_mode": "none"}}


class StartCase(Case):
    def setUp(self):
        super().setUp()
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.runtime = Path(scratch.name)
        self.hold = self.runtime / startup.HOLD_NAME
        self.lines = []

    def begin(self, cfg=CONTROLLED):
        startup.begin(self.engine, cfg, self.firewall, self.radios, self.runtime, say=self.lines.append)
        return self.engine.status()


class AtStart(StartCase):
    def test_the_configured_mode_is_enforced_and_is_not_on_trial(self):
        status = self.begin()
        self.assertEqual((status["mode"], status["enforced"], status["rollback_remaining"]),
                         ("controlled", True, 0))
        self.assertEqual(self.lines, ["enforcing: controlled"])

    def test_radios_the_profile_wants_off_at_start_are_switched_off_first(self):
        self.firewall.kernel_mode = "boot"           # the computer has just started (tests.test_boot_radios)
        self.begin({"network": {"boot_mode": "local", "radios_at_boot": {"bluetooth": "off"}}})
        self.assertEqual(self.lines, ["radios switched off at start: bluetooth", "enforcing: local"])
        self.assertLess(self.log.index("radio:bluetooth:off"), self.log.index("firewall:local"))

    def test_a_profile_that_starts_open_enforces_nothing(self):
        status = self.begin(OPEN)
        self.assertEqual((status["mode"], status["notice"]), ("none", ""))
        self.assertEqual(self.lines, ["no mode is enforced (boot_mode: none)"])

    def test_a_mode_that_was_resumed_is_left_as_it_is(self):
        self.engine.set_mode("local")
        self.engine.confirm_change()
        self.hold.write_text("x")
        status = self.begin()
        self.assertEqual(status["mode"], "local")
        self.assertEqual(self.lines, ["enforcing: local"])


class WordFromTheRecoveryTool(StartCase):
    def test_nothing_is_enforced_whatever_is_configured_for_start_up(self):
        self.hold.write_text("left by privacy-os-rollback\n")
        status = self.begin()
        self.assertEqual((status["mode"], status["enforced"], status["firewall"]), ("none", False, "inactive"))
        self.assertEqual(self.firewall.policies, [])
        self.assertIn("recovery tool", self.lines[0])

    def test_the_status_says_why_and_until_when(self):
        self.hold.write_text("x")
        notice = self.begin()["notice"]
        self.assertIn("recovery tool", notice)
        self.assertIn("controlled", notice)
        self.assertIn("restarts", notice)

    def test_radios_are_not_switched_off_at_such_a_start_either(self):
        self.hold.write_text("x")
        self.begin({"network": {"boot_mode": "local", "radios_at_boot": {"wifi": "off", "bluetooth": "off"}}})
        self.assertEqual([entry for entry in self.log if entry.startswith("radio:")], [])

    def test_it_lasts_over_a_restart_of_the_service(self):
        self.hold.write_text("x")
        self.begin()
        self.setUp_engine_again()
        self.assertEqual(self.begin()["mode"], "none")
        self.assertTrue(self.hold.exists())

    def setUp_engine_again(self):
        from privacyos.policy.engine import Engine
        self.engine = Engine(firewall=self.firewall, links=self.links, radios=self.radios, apps=self.apps,
                             settings=self.settings, clock=self.clock, watchdog=self.watchdog)

    def test_it_ends_when_a_mode_is_chosen(self):
        self.hold.write_text("x")
        self.begin()
        self.engine.set_mode("controlled")
        self.assertFalse(self.hold.exists())
        self.assertEqual(self.engine.status()["notice"], "")
        self.engine.deactivate()
        self.setUp_engine_again()
        self.assertEqual(self.begin()["mode"], "controlled")       # from here on, start-up is as configured

    def test_whoever_hears_of_the_chosen_mode_no_longer_hears_of_the_recovery(self):
        # The service's own listener (it sends the status to the front ends) was there first.
        heard = []
        self.engine.on_change(lambda: heard.append(self.engine.status()["notice"]))
        self.hold.write_text("x")
        self.begin()
        self.engine.set_mode("controlled")
        self.assertEqual(heard[0], "")

    def test_switched_off_again_afterwards_it_is_not_said_again(self):
        # The word is gone by then: the next start enforces. Saying otherwise would be untrue.
        self.hold.write_text("x")
        self.begin()
        self.engine.set_mode("controlled")
        self.engine.confirm_change()
        self.engine.deactivate()
        self.assertEqual(self.engine.status()["notice"], "")

    def test_where_start_up_is_open_anyway_there_is_nothing_to_say(self):
        self.hold.write_text("x")
        status = self.begin(OPEN)
        self.assertEqual((status["mode"], status["notice"]), ("none", ""))

    def test_only_an_ordinary_file_of_the_services_own_user_counts(self):
        # The directory is root's. Anything else there under that name is not the tool's word.
        elsewhere = self.runtime / "elsewhere"
        elsewhere.write_text("x")
        os.symlink(elsewhere, self.hold)
        self.assertEqual(self.begin()["mode"], "controlled")
        self.setUp_engine_again()
        self.firewall.remove()
        self.hold.unlink()
        self.hold.mkdir()
        self.assertEqual(self.begin()["mode"], "controlled")

    def test_rules_still_in_the_kernel_are_taken_over_word_or_no_word(self):
        # The tool could not remove them, or something loaded them since. "Nothing is
        # enforced" must never be said over rules that are loaded.
        self.engine.set_mode("local")
        self.engine.confirm_change()
        self.setUp_engine_again()                    # a new service; the rules are still there
        self.hold.write_text("x")
        status = self.begin()
        self.assertNotEqual(status["mode"], "none")
        self.assertNotIn("recovery tool", status["notice"])

    def test_a_file_of_another_user_does_not_count(self):
        self.hold.write_text("x")
        real = os.lstat

        def someone_elses(path, *args, **kwargs):
            info = real(path, *args, **kwargs)
            if Path(path) == self.hold:
                values = list(info)
                values[4] = info.st_uid + 1          # st_uid
                return os.stat_result(values)
            return info
        from unittest import mock
        with mock.patch("os.lstat", someone_elses):
            self.assertEqual(self.begin()["mode"], "controlled")

    def test_a_mode_that_cannot_be_enforced_is_reported_not_raised(self):
        from privacyos.policy.engine import EngineError
        self.engine.set_mode = lambda mode: (_ for _ in ()).throw(EngineError("nft said no"))
        self.begin()
        self.assertEqual(self.lines, ["could not enforce controlled: nft said no"])


if __name__ == "__main__":
    unittest.main()
