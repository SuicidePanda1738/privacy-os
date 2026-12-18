"""Radios off when the computer starts — and still off a moment later.

Its owner, after the first restart with everything blocked from the start: "wifi
automaticlly on reboot it should have all radios off when rebooted". The log of that
start shows who switched Wi-Fi on: NetworkManager, from its saved state, as it started
("rfkill: Wi-Fi hardware radio set enabled") — and systemd puts every kill switch back
to what it was before the restart as the adapters appear. Both happen at about the time
this service starts, so switching off once is not enough: for a short while a radio that
is found on again is switched off again. After that the service leaves radios alone;
and a radio switched on through the service ends the hold at once.

Only when the computer has just started. The same service start in the middle of a
session — an update, the set-up command itself — must not take the network away.
"""

import unittest

from tests import ROOT  # noqa: F401
from tests.test_engine import Case
from tests.test_startup import StartCase
from privacyos_netpolicyd import bootradios, settings as settingslib

ALL_OFF = {"network": {"boot_mode": "controlled", "radios_at_boot": {"all": "off"}}}


class Radios:
    """Three radios with a control in the window, and one (NFC) the kernel has a switch for."""

    def __init__(self):
        self.off = {"wifi": False, "bluetooth": False, "nfc": False}
        self.calls = []
        self.broken = set()
        self.one_adapter_on = set()        # kinds with two switches, one of them open
        self.network = True                # NetworkManager is there to be told

    def any_on(self, name):
        return name in self.one_adapter_on or not self.off[name]

    def network_present(self):
        return self.network

    def kinds(self):
        return [kind for kind in ("wifi", "bluetooth", "cellular") if kind in self.off]

    def all_kinds(self):
        return sorted(self.off)

    def enabled(self, name):
        return not self.off[name]

    def set_enabled(self, name, enabled):
        self.calls.append((name, enabled))
        if name in self.broken:
            raise RuntimeError("rfkill failed")
        self.off[name] = not enabled
        if not enabled:
            self.one_adapter_on.discard(name)


class Clock:
    def __init__(self):
        self.now = 100.0

    def __call__(self):
        return self.now


class Hold(unittest.TestCase):
    def setUp(self):
        self.radios, self.clock, self.lines = Radios(), Clock(), []
        self.hold = bootradios.BootRadios(self.radios, {"all": "off"}, clock=self.clock, say=self.lines.append)

    def test_every_radio_the_kernel_has_a_switch_for_is_switched_off(self):
        self.assertEqual(self.hold.begin(), ["bluetooth", "nfc", "wifi"])
        self.assertEqual(self.radios.off, {"wifi": True, "bluetooth": True, "nfc": True})

    def test_only_the_kinds_named_where_not_all_are_wanted_off(self):
        hold = bootradios.BootRadios(self.radios, {"bluetooth": "off"}, clock=self.clock, say=self.lines.append)
        self.assertEqual(hold.begin(), ["bluetooth"])
        self.assertEqual(self.radios.off, {"wifi": False, "bluetooth": True, "nfc": False})

    def test_a_kind_can_be_left_out_of_all(self):
        # A keyboard on Bluetooth: without this there is nothing to type the password with.
        hold = bootradios.BootRadios(self.radios, {"all": "off", "bluetooth": "on"}, clock=self.clock,
                                     say=self.lines.append)
        self.assertEqual(hold.begin(), ["nfc", "wifi"])
        self.assertFalse(self.radios.off["bluetooth"])

    def test_nothing_is_ever_switched_on(self):
        self.radios.off["wifi"] = True
        hold = bootradios.BootRadios(self.radios, {"wifi": "on", "bluetooth": True, "nfc": "yes"},
                                     clock=self.clock, say=self.lines.append)
        self.assertEqual(hold.begin(), [])
        self.assertEqual(self.radios.calls, [])
        self.assertFalse(hold.active)

    def test_one_that_was_off_already_is_told_again_so_that_it_stays_off(self):
        # NetworkManager keeps Wi-Fi off across its own restarts only when it was told.
        self.radios.off["wifi"] = True
        self.hold.begin()
        self.assertIn(("wifi", False), self.radios.calls)

    def test_one_found_on_again_is_switched_off_again_and_that_is_said(self):
        self.hold.begin()
        self.radios.off["wifi"] = False              # NetworkManager, from its saved state
        self.clock.now += 1
        self.hold.tick()
        self.assertTrue(self.radios.off["wifi"])
        self.assertTrue([line for line in self.lines if "wifi" in line and "again" in line], self.lines)

    def test_during_the_hold_only_what_came_back_is_switched_off_again(self):
        self.hold.begin()
        before = len(self.radios.calls)
        self.clock.now += 1
        self.hold.tick()                             # nothing has come back
        self.assertEqual(self.radios.calls[before:], [])
        self.radios.off["wifi"] = False
        self.clock.now += 1
        self.hold.tick()
        self.assertEqual(self.radios.calls[before:], [("wifi", False)])

    def test_one_adapter_of_a_kind_coming_on_is_seen_while_another_of_it_stays_off(self):
        """Found by an independent read: "is this kind on" asked whether every switch of it
        is open. This laptop has two for Wi-Fi; an adapter put back by the system next to
        one that stays blocked was not seen."""
        self.hold.begin()
        before = len(self.radios.calls)
        self.radios.one_adapter_on.add("wifi")
        self.clock.now += 1
        self.hold.tick()
        self.assertEqual(self.radios.calls[before:], [("wifi", False)])
        self.assertTrue([line for line in self.lines if "wifi" in line and "again" in line], self.lines)

    def test_when_networkmanager_appears_every_one_is_switched_off_once_more_at_once(self):
        """It sets the kernel's switch for Wi-Fi to what it has saved as it starts, and can
        only be told once it is there. Waiting for the next look left up to a second."""
        self.radios.network = False
        self.hold.begin()
        before = len(self.radios.calls)
        self.radios.off["wifi"] = False              # NetworkManager, starting
        self.hold.network_appeared()
        self.assertEqual(sorted(self.radios.calls[before:]), [("bluetooth", False), ("nfc", False), ("wifi", False)])
        self.assertTrue(self.radios.off["wifi"])
        self.hold.network_appeared()                 # started again later: its owner may have switched Wi-Fi on
        self.assertEqual(len(self.radios.calls), before + 3)

    def test_what_could_not_be_switched_off_then_is_not_said_to_have_been(self):
        self.radios.network = False
        self.radios.broken.update(("wifi", "bluetooth", "nfc"))
        self.hold.begin()
        self.lines.clear()
        self.hold.network_appeared()
        self.assertEqual([line for line in self.lines if "switched off once more" in line], [], self.lines)
        self.assertTrue([line for line in self.lines if "could not" in line], self.lines)

    def test_also_when_it_appears_after_the_hold_has_ended(self):
        self.radios.network = False
        self.hold.begin()
        self.run_out()
        self.radios.off["wifi"] = False
        self.hold.network_appeared()
        self.assertTrue(self.radios.off["wifi"])

    def test_not_where_it_was_there_from_the_start(self):
        self.hold.begin()                            # it was told then
        self.run_out()
        self.radios.off["wifi"] = False              # switched on by its owner
        self.hold.network_appeared()                 # NetworkManager was started again
        self.assertFalse(self.radios.off["wifi"])

    def test_not_after_a_radio_was_switched_on_through_the_service(self):
        self.radios.network = False
        self.hold.begin()
        self.hold.release()
        self.radios.off["wifi"] = False
        self.hold.network_appeared()
        self.assertFalse(self.radios.off["wifi"])

    def test_keys_that_are_no_names_do_not_break_it(self):
        # Found by the same read: a table with keys of mixed kinds raised, before any mode was enforced.
        hold = bootradios.BootRadios(self.radios, {"all": "off", 5: "off", None: "on", ("x",): "off"},
                                     clock=self.clock, say=self.lines.append)
        self.assertEqual(hold.begin(), ["bluetooth", "nfc", "wifi"])

    def test_while_it_holds_the_status_says_that_a_radio_switched_on_now_goes_off_again(self):
        self.hold.begin()
        self.assertIn("first seconds", self.hold.notice)
        self.run_out()
        self.assertNotIn("first seconds", self.hold.notice)

    def test_after_a_radio_that_could_not_be_switched_off_the_rest_of_the_notice_still_goes(self):
        # Found by the same read: with one failure the notice stayed for good, saying
        # Wi-Fi "stays off" after its owner had switched it on.
        self.radios.broken.add("nfc")
        self.hold.begin()
        self.run_out()
        self.radios.off["wifi"] = False              # switched on by its owner
        self.clock.now += 1
        self.hold.tick()
        self.assertNotIn("Radios were switched off", self.hold.notice)
        self.assertIn("nfc could not be switched off", self.hold.notice)

    def test_after_the_hold_nothing_is_told_any_more(self):
        self.hold.begin()
        for _ in range(int(bootradios.BootRadios.QUIET) + 1):
            self.clock.now += 1
            self.hold.tick()
        before = len(self.radios.calls)
        for _ in range(5):
            self.clock.now += 1
            self.hold.tick()
        self.assertEqual(self.radios.calls[before:], [])

    def test_a_radio_that_appears_later_in_the_hold_is_switched_off_too(self):
        self.radios.off = {"bluetooth": False}       # the Wi-Fi adapter is not there yet
        self.hold.begin()
        self.radios.off["wifi"] = False              # its driver has loaded
        self.clock.now += 1
        self.hold.tick()
        self.assertTrue(self.radios.off["wifi"])

    def test_the_hold_ends_when_nothing_has_come_back_for_a_while(self):
        self.hold.begin()
        for _ in range(int(bootradios.BootRadios.QUIET) + 1):
            self.clock.now += 1
            self.hold.tick()
        self.assertFalse(self.hold.active)
        self.radios.off["wifi"] = False              # switched on by its owner, in the system menu
        self.clock.now += 1
        self.hold.tick()
        self.assertFalse(self.radios.off["wifi"])

    def test_a_radio_that_came_back_starts_the_wait_again(self):
        self.hold.begin()
        self.clock.now += bootradios.BootRadios.QUIET - 1
        self.radios.off["wifi"] = False
        self.hold.tick()
        self.clock.now += bootradios.BootRadios.QUIET - 1
        self.hold.tick()
        self.assertTrue(self.hold.active)

    def test_it_never_lasts_longer_than_its_longest_whatever_keeps_switching_radios_on(self):
        self.hold.begin()
        started = self.clock.now
        while self.hold.active and self.clock.now - started < 120:
            self.radios.off["wifi"] = False
            self.clock.now += 1
            self.hold.tick()
        self.assertLessEqual(self.clock.now - started, bootradios.BootRadios.LONGEST + 1)
        self.assertFalse(self.hold.active)

    def test_a_radio_switched_on_through_the_service_ends_it_at_once(self):
        self.hold.begin()
        self.hold.release()
        self.radios.off["wifi"] = False
        self.clock.now += 1
        self.hold.tick()
        self.assertFalse(self.radios.off["wifi"])
        self.assertFalse(self.hold.active)

    def test_one_that_cannot_be_switched_off_does_not_keep_the_others_on(self):
        self.radios.broken.add("bluetooth")
        self.assertEqual(self.hold.begin(), ["nfc", "wifi"])
        self.assertTrue([line for line in self.lines if "bluetooth" in line and "rfkill failed" in line], self.lines)

    def named_as_switched_off(self) -> str:
        import re
        found = re.search(r"Radios were switched off when the computer started \(([^)]*)\)", self.hold.notice)
        return found.group(1) if found else ""

    def run_out(self):
        while self.hold.active:
            self.clock.now += 1
            self.hold.tick()

    def test_one_that_cannot_be_switched_off_is_said_once_and_not_at_every_look(self):
        """Found by the rehearsal: a container sees the machine's kill switches and cannot
        move them. The journal had the same three lines every second."""
        self.radios.broken.add("wifi")
        self.hold.begin()
        self.run_out()
        self.assertEqual(len([line for line in self.lines if "could not switch off wifi" in line]), 1, self.lines)

    def test_it_is_never_said_to_have_been_switched_off(self):
        self.radios.broken.add("wifi")
        self.hold.begin()
        self.run_out()
        self.assertEqual([line for line in self.lines if "wifi" in line and "switched off again" in line], [])
        self.assertNotIn("wifi", self.named_as_switched_off())

    def test_at_the_end_the_status_says_which_are_still_on(self):
        self.radios.broken.add("wifi")
        self.hold.begin()
        self.run_out()
        self.assertIn("wifi could not be switched off when the computer started", self.hold.notice)
        self.assertIn("rfkill failed", self.hold.notice)
        self.assertTrue([line for line in self.lines if "still on" in line and "wifi" in line], self.lines)
        self.assertEqual(self.named_as_switched_off(), "bluetooth, nfc")          # those that were, are named as that

    def test_that_stays_in_the_status_until_it_is_off_or_somebody_switched_one_on(self):
        self.radios.broken.add("wifi")
        self.hold.begin()
        self.run_out()
        self.clock.now += 60
        self.hold.tick()
        self.assertIn("could not be switched off", self.hold.notice)
        self.hold.release()
        self.assertEqual(self.hold.notice, "")

    def test_the_status_says_that_they_were_switched_off_until_one_is_on_again(self):
        self.hold.begin()
        self.assertIn("switched off when the computer started", self.hold.notice)
        for _ in range(int(bootradios.BootRadios.QUIET) + 2):
            self.clock.now += 1
            self.hold.tick()
        self.assertIn("switched off when the computer started", self.hold.notice)     # still all off
        self.radios.off["wifi"] = False
        self.clock.now += 1
        self.hold.tick()
        self.assertEqual(self.hold.notice, "")

    def test_with_no_radio_at_all_there_is_nothing_to_hold_or_to_say(self):
        self.radios.off = {}
        self.assertEqual(self.hold.begin(), [])
        self.assertEqual(self.hold.notice, "")


class AtTheStartOfTheComputer(StartCase):
    """startup.begin: only where the kernel still holds the rules loaded before the network
    started — the one thing that tells the start of the computer from a restart of the
    service."""

    def begin_after_boot(self, cfg=ALL_OFF):
        self.firewall.kernel_mode = "boot"
        return self.begin(cfg)

    def test_radios_go_off_before_the_mode_is_enforced(self):
        self.begin_after_boot()
        self.assertEqual(self.lines, ["radios switched off at start: bluetooth, wifi", "enforcing: controlled"])
        self.assertLess(self.log.index("radio:wifi:off"), self.log.index("firewall:controlled"))
        self.assertEqual(self.radios.blocked, {"wifi": True, "bluetooth": True})

    def test_the_engine_keeps_them_off_for_the_moment_after(self):
        self.begin_after_boot()
        self.radios.blocked["wifi"] = False          # put back by the system
        self.clock.now += 1
        self.engine.tick(verify=False)
        self.assertTrue(self.radios.blocked["wifi"])

    def test_a_radio_step_that_fails_does_not_keep_the_mode_from_being_enforced(self):
        self.firewall.kernel_mode = "boot"
        self.radios.kinds = lambda: (_ for _ in ()).throw(RuntimeError("no sysfs"))
        status = self.begin(ALL_OFF)
        self.assertEqual((status["mode"], status["enforced"]), ("controlled", True))
        self.assertTrue([line for line in self.lines if "radios" in line and "no sysfs" in line], self.lines)

    def test_also_with_no_mode_enforced_at_start(self):
        self.begin_after_boot({"network": {"boot_mode": "none", "radios_at_boot": {"all": "off"}}})
        self.radios.blocked["wifi"] = False
        self.clock.now += 1
        self.engine.tick(verify=False)
        self.assertTrue(self.radios.blocked["wifi"])

    def test_a_start_of_the_service_in_a_running_session_touches_no_radio(self):
        # The set-up command and every update restart the service. Wi-Fi is what the
        # session is on.
        self.begin(ALL_OFF)
        self.assertEqual([entry for entry in self.log if entry.startswith("radio:")], [])
        self.assertIsNone(self.engine.boot_radios)

    def test_nor_does_one_over_rules_of_an_earlier_run(self):
        self.firewall.kernel_mode = "controlled"
        self.begin(ALL_OFF)
        self.assertEqual([entry for entry in self.log if entry.startswith("radio:")], [])

    def test_a_profile_without_the_setting_touches_no_radio_at_the_start_of_the_computer(self):
        self.begin_after_boot({"network": {"boot_mode": "controlled"}})
        self.assertEqual([entry for entry in self.log if entry.startswith("radio:")], [])

    def test_the_status_says_it(self):
        status = self.begin_after_boot()
        self.assertIn("switched off when the computer started", status["notice"])


class ThroughTheEngine(Case):
    def hold(self):
        hold = bootradios.BootRadios(self.radios, {"all": "off"}, clock=self.clock, say=lambda line: None)
        hold.begin()
        self.engine.boot_radios = hold
        return hold

    def test_switching_a_radio_on_through_the_service_ends_the_hold(self):
        hold = self.hold()
        self.engine.set_radio_enabled("wifi", True)
        self.clock.now += 1
        self.engine.tick(verify=False)
        self.assertFalse(self.radios.blocked["wifi"])
        self.assertFalse(hold.active)

    def test_switching_one_off_does_not(self):
        hold = self.hold()
        self.engine.set_radio_enabled("bluetooth", False)
        self.assertTrue(hold.active)

    def test_a_hold_that_fails_does_not_stop_the_rest_of_the_tick(self):
        hold = self.hold()
        hold.tick = lambda: (_ for _ in ()).throw(RuntimeError("no rfkill"))
        self.engine.set_mode("controlled")
        self.engine.confirm_change()
        self.clock.now += 1
        self.engine.tick(verify=False)               # does not raise
        self.assertEqual(self.engine.status()["mode"], "controlled")


class WhatIsWanted(unittest.TestCase):
    def test_the_production_profile_wants_every_radio_off(self):
        from privacyos import config
        self.assertIn(settingslib.boot_radios(config.load_config("production")).get("all"), (False, "off"))

    def test_the_development_profile_wants_nothing(self):
        from privacyos import config
        self.assertEqual(settingslib.boot_radios(config.load_config("development")), {})

    def test_something_that_is_not_a_table_is_nothing(self):
        self.assertEqual(settingslib.boot_radios({"network": {"radios_at_boot": "off"}}), {})


if __name__ == "__main__":
    unittest.main()
