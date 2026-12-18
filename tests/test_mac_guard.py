"""Strict mode: a connection that comes up with the adapter's own address does not stay.

Its owner, after the first restart: "it should never connect to a network with its true
mac". Setting a policy is not enough for "never". NetworkManager 1.54 goes on with the
address the adapter has when a randomised one — asked for by a policy for every
connection, which is what ours is — cannot be set (nm-device.c,
nm_device_hw_addr_set_cloned: "ignore error changing the MAC address to globally
configured value"); and a saved network can ask for the adapter's own address itself.

So the service looks at what NetworkManager has brought up, and disconnects what is on
the adapter's own address where the policy has that kind of adapter randomised. That is
the one thing it does by itself, and it is judged from what is so at that moment:
nothing is remembered about a connection except — at a start of the service in a running
session — which ones were up already. Those are left: they are what somebody is working
on (the set-up command restarts the service). When the computer has just started,
nothing is from before.
"""

import unittest

from tests import ROOT  # noqa: F401
from privacyos_netpolicyd import macguard

OWN = "EC:4C:8C:00:00:01"
DRAWN = "3A:32:88:7B:3E:C4"
POLICY = {"wifi": "per-connection", "ethernet": "per-boot", "scan": True, "generations": {}}


class Port:
    """Stands for NetworkManager: answers at once, and writes down what it was asked."""

    def __init__(self):
        self.table = {}
        self.asked = []
        self.disconnected = []
        self.answers = True
        self.refuses = ""
        self.between_looks = None          # called before the second look at a device
        self._looks = {}
        self.state_handler = self.restart_handler = None

    def add(self, path="/d/1", interface="wlan0", type=2, state=100, managed=True, active="/a/1",
            permanent=OWN, external=False):
        self.table[path] = dict(interface=interface, type=type, state=state, managed=managed, active=active,
                                permanent=permanent, external=external)
        return path

    def devices(self, done):
        self.asked.append("devices")
        done(sorted(self.table) if self.answers else None)

    def device(self, path, done):
        self.asked.append(f"device {path}")
        self._looks[path] = self._looks.get(path, 0) + 1
        if self._looks[path] == 2 and self.between_looks:
            self.between_looks()
        entry = self.table.get(path)
        done({key: entry[key] for key in ("interface", "type", "state", "managed", "active")}
             if entry and self.answers else None)

    def permanent(self, path, kind, done):
        self.asked.append(f"permanent {path} {kind}")
        done(self.table[path]["permanent"] if self.answers else None)

    def external(self, active, done):
        self.asked.append(f"external {active}")
        entry = next((e for e in self.table.values() if e["active"] == active), None)
        done(entry["external"] if entry and self.answers else None)

    def disconnect(self, path, done):
        self.asked.append(f"disconnect {path}")
        if self.refuses is None or self.refuses:
            done(self.refuses)
            return
        self.disconnected.append(path)
        self.table[path].update(state=30, active="/")
        done("")

    def on_state_changed(self, handler):
        self.state_handler = handler

    def on_restart(self, handler):
        self.restart_handler = handler


class Case(unittest.TestCase):
    def setUp(self):
        self.port = Port()
        self.addresses = {"wlan0": OWN.lower(), "eth0": OWN.lower()}
        self.policy = dict(POLICY)
        self.lines = []

    def guard(self, judge_all=True):
        guard = macguard.MacGuard(self.port, policy=lambda: self.policy,
                                  address=lambda name: self.addresses.get(name),
                                  judge_all=judge_all, say=self.lines.append)
        guard.start()
        return guard


class WhenTheComputerHasJustStarted(Case):
    def test_a_connection_on_the_adapters_own_address_is_disconnected(self):
        path = self.port.add()
        guard = self.guard()
        self.assertEqual(self.port.disconnected, [path])
        self.assertIn("wlan0", guard.notices[0])
        self.assertIn("own address", guard.notices[0])
        self.assertTrue([line for line in self.lines if "wlan0" in line], self.lines)

    def test_ethernet_as_well(self):
        path = self.port.add(interface="eth0", type=1)
        self.guard()
        self.assertEqual(self.port.disconnected, [path])

    def test_one_on_a_drawn_address_is_left(self):
        self.port.add()
        self.addresses["wlan0"] = DRAWN.lower()
        guard = self.guard()
        self.assertEqual(self.port.disconnected, [])
        self.assertEqual(guard.notices, [])

    def test_the_address_is_compared_whatever_the_case_it_is_written_in(self):
        self.port.add(permanent=OWN.lower())
        self.addresses["wlan0"] = OWN.upper()
        self.guard()
        self.assertEqual(len(self.port.disconnected), 1)

    def test_a_kind_the_policy_does_not_randomise_is_left(self):
        self.port.add()
        self.policy["wifi"] = "off"
        self.guard()
        self.assertEqual(self.port.disconnected, [])

    def test_with_no_policy_set_nothing_is_disconnected(self):
        # Strict is on by default in the configuration; a computer nobody set a policy on
        # must not lose its network for that.
        self.port.add()
        self.policy = None
        self.guard()
        self.assertEqual(self.port.disconnected, [])

    def test_nor_with_a_policy_that_cannot_be_read(self):
        self.port.add()

        def unreadable():
            raise ValueError("not as Privacy OS writes it")
        guard = macguard.MacGuard(self.port, policy=unreadable, address=self.addresses.get,
                                  judge_all=True, say=self.lines.append)
        guard.start()
        self.assertEqual(self.port.disconnected, [])

    def test_an_adapter_whose_own_address_is_not_known_is_left(self):
        for unknown in ("", None, "not an address"):
            self.port.table.clear()
            self.port.add(permanent=unknown)
            self.guard()
            self.assertEqual(self.port.disconnected, [], unknown)

    def test_an_address_that_cannot_be_read_is_not_taken_for_the_adapters_own(self):
        self.port.add()
        del self.addresses["wlan0"]
        self.guard()
        self.assertEqual(self.port.disconnected, [])

    def test_what_networkmanager_did_not_bring_up_is_left(self):
        self.port.add(external=True)
        self.guard()
        self.assertEqual(self.port.disconnected, [])

    def test_and_so_is_one_of_which_that_cannot_be_told(self):
        self.port.add(external=None)
        self.guard()
        self.assertEqual(self.port.disconnected, [])

    def test_an_adapter_networkmanager_does_not_manage_is_left(self):
        # One in monitor mode, or run by a capture program.
        self.port.add(managed=False)
        self.guard()
        self.assertEqual(self.port.disconnected, [])

    def test_only_what_is_past_setting_its_address_is_judged(self):
        # In "prepare" (40) the address is still the one from before.
        for state in (10, 20, 30, 40, 110, 120):
            self.port.table.clear()
            self.port.add(state=state)
            self.guard()
            self.assertEqual(self.port.disconnected, [], state)
        for state in (50, 60, 70, 80, 90, 100):
            self.port.table.clear()
            self.port.disconnected.clear()
            self.port.add(state=state)
            self.guard()
            self.assertEqual(len(self.port.disconnected), 1, state)

    def test_bridges_tunnels_and_the_like_are_none_of_its_business(self):
        for other in (5, 13, 14, 16, 29, 30):
            self.port.table.clear()
            self.port.add(type=other)
            self.guard()
            self.assertEqual(self.port.disconnected, [], other)

    def test_every_adapter_is_looked_at(self):
        first = self.port.add("/d/1", "wlan0")
        second = self.port.add("/d/2", "eth0", type=1, active="/a/2")
        self.guard()
        self.assertEqual(sorted(self.port.disconnected), [first, second])


class JudgedFromWhatIsSoAtThatMoment(Case):
    def test_a_connection_that_changed_meanwhile_is_not_disconnected(self):
        path = self.port.add()
        for change in (lambda: self.port.table[path].update(active="/a/2"),            # another connection by now
                       lambda: self.port.table[path].update(state=30, active="/"),      # gone
                       lambda: self.port.table[path].update(state=40),                  # being brought up anew
                       lambda: self.port.table[path].update(managed=False),
                       lambda: self.addresses.update(wlan0=DRAWN.lower())):             # a drawn address by now
            self.port.table[path].update(state=100, active="/a/1", managed=True)
            self.addresses["wlan0"] = OWN.lower()
            self.port._looks.clear()
            self.port.between_looks = change
            self.guard()
            self.assertEqual(self.port.disconnected, [], change)

    def test_the_last_thing_asked_before_disconnecting_is_how_the_adapter_is(self):
        path = self.port.add()
        self.guard()
        where = self.port.asked.index(f"disconnect {path}")
        self.assertEqual(self.port.asked[where - 1], f"device {path}")

    def test_networkmanager_not_answering_disconnects_nothing(self):
        self.port.add()
        self.port.answers = False
        self.guard()
        self.assertEqual(self.port.disconnected, [])


class InARunningSession(Case):
    """A start of the service that is not the start of the computer: an update, the set-up
    command. What is up is what somebody is working on."""

    def test_what_is_up_already_is_left_even_on_the_adapters_own_address(self):
        self.port.add()
        guard = self.guard(judge_all=False)
        self.assertEqual(self.port.disconnected, [])
        self.assertNotIn("disconnect /d/1", self.port.asked)
        self.assertEqual(guard.notices, [])

    def test_it_is_left_at_every_later_look_too(self):
        path = self.port.add()
        guard = self.guard(judge_all=False)
        guard.sweep()
        self.port.state_handler(path, 100)
        self.assertEqual(self.port.disconnected, [])

    def test_the_next_connection_on_that_adapter_is_judged(self):
        path = self.port.add()
        self.guard(judge_all=False)
        self.port.table[path].update(active="/a/2", state=70)       # brought up anew
        self.port.state_handler(path, 70)
        self.assertEqual(self.port.disconnected, [path])

    def test_nothing_is_judged_before_it_is_known_what_was_up(self):
        path = self.port.add()
        self.port.answers = False
        guard = self.guard(judge_all=False)
        self.port.state_handler(path, 100)
        self.port.answers = True
        before = len(self.port.asked)
        self.port.state_handler(path, 100)                           # still not known what was up
        self.assertEqual(self.port.disconnected, [])
        self.assertEqual(len(self.port.asked), before)               # and nothing is even asked
        guard.sweep()                                                # now it is: and this one was
        self.port.state_handler(path, 100)
        self.assertEqual(self.port.disconnected, [])

    def test_after_networkmanager_was_started_again_what_is_up_then_is_left_as_well(self):
        path = self.port.add()
        guard = self.guard(judge_all=False)
        self.port.table[path].update(active="/a/7")                  # taken over by the new one, under a new number
        self.port.restart_handler()
        guard.sweep()                                                # learns what is up now
        guard.sweep()
        self.port.state_handler(path, 100)
        self.assertEqual(self.port.disconnected, [])

    def test_what_was_up_is_not_known_while_one_adapter_has_not_answered(self):
        first = self.port.add("/d/1", "wlan0", active="/a/1")
        second = self.port.add("/d/2", "eth0", type=1, active="/a/2")
        answers = {"skip": second}
        plain = self.port.device

        def device(path, done):
            if path == answers["skip"]:
                done(None)                                           # that one did not answer
            else:
                plain(path, done)
        self.port.device = device
        guard = self.guard(judge_all=False)
        answers["skip"] = None                                       # from here on both answer
        self.port.state_handler(second, 100)                         # not known yet whether it was up
        self.assertEqual(self.port.disconnected, [])
        guard.sweep()                                                # now it is known: both were
        guard.sweep()
        self.assertEqual(self.port.disconnected, [])
        self.assertIsNotNone(first)


class Signals(Case):
    def test_a_connection_coming_up_is_judged_when_it_is_past_setting_its_address(self):
        path = self.port.add(state=30, active="/")
        self.guard()
        self.port.table[path].update(state=40, active="/a/5")
        self.port.state_handler(path, 40)
        self.assertEqual(self.port.disconnected, [])
        self.port.table[path].update(state=50)
        self.port.state_handler(path, 50)
        self.assertEqual(self.port.disconnected, [path])

    def test_a_state_that_is_no_connection_asks_nothing(self):
        path = self.port.add(state=30, active="/")
        self.guard()
        before = len(self.port.asked)
        for state in (10, 20, 30, 40, 110, 120):
            self.port.state_handler(path, state)
        self.assertEqual(len(self.port.asked), before)

    def test_after_a_restart_of_networkmanager_at_boot_everything_is_still_judged(self):
        path = self.port.add(state=30, active="/")
        guard = self.guard()
        self.port.restart_handler()
        self.port.table[path].update(state=100, active="/a/1")
        guard.sweep()
        self.assertEqual(self.port.disconnected, [path])


class WhatIsSaid(Case):
    def test_the_notice_says_which_adapter_when_and_what_to_look_at(self):
        self.port.add()
        notice = self.guard().notices[0]
        self.assertRegex(notice, r"^wlan0 was disconnected at \d\d:\d\d")
        self.assertIn("MAC Randomization", notice)

    def test_one_that_could_not_be_disconnected_is_said_as_that(self):
        self.port.add()
        self.port.refuses = "the device is busy"
        notice = self.guard().notices[0]
        self.assertIn("could not be disconnected", notice)
        self.assertIn("the device is busy", notice)

    def test_only_the_last_few_are_kept_newest_first(self):
        guard = self.guard()
        for number in range(9):
            path = self.port.add(f"/d/{number}", f"wlan{number}", active=f"/a/{number}")
            self.addresses[f"wlan{number}"] = OWN.lower()
            self.port.state_handler(path, 100)
        self.assertEqual(len(guard.notices), macguard.MacGuard.KEPT)
        self.assertIn("wlan8", guard.notices[0])

    def test_the_latest_is_given_for_the_status_for_a_while_and_then_no_more(self):
        clock = [1000.0]
        self.port.add()
        guard = macguard.MacGuard(self.port, policy=lambda: self.policy, address=self.addresses.get,
                                  judge_all=True, say=self.lines.append, clock=lambda: clock[0])
        guard.start()
        self.assertIn("wlan0", guard.latest())
        clock[0] += macguard.MacGuard.SHOWN_SECONDS + 1
        self.assertEqual(guard.latest(), "")


class WhatTheReadFound(Case):
    """An independent read of 0.4.0-alpha.9, before it reached a machine."""

    def test_something_going_wrong_in_a_look_does_not_end_all_looking_at_that_adapter(self):
        # A notice that could not be written left the adapter marked as being looked at, for good.
        path = self.port.add()

        def broken(line):
            raise OSError("the journal is gone")
        guard = macguard.MacGuard(self.port, policy=lambda: self.policy, address=self.addresses.get,
                                  judge_all=True, say=broken)
        guard.start()                                    # disconnects; saying so fails
        self.assertEqual(self.port.disconnected, [path])
        self.port.table[path].update(state=100, active="/a/9")
        guard.say = self.lines.append
        self.port.state_handler(path, 100)
        self.assertEqual(self.port.disconnected, [path, path])

    def test_nor_does_an_answer_that_is_not_what_was_expected(self):
        path = self.port.add()
        plain = self.port.permanent
        self.port.permanent = lambda p, kind, done: done(object())
        guard = self.guard()
        self.port.permanent = plain
        self.port.state_handler(path, 100)
        self.assertEqual(self.port.disconnected, [path])
        self.assertIsNotNone(guard)

    def test_while_the_recovery_tool_has_said_nothing_is_enforced_nothing_is_disconnected(self):
        # "Give the computer its network back" has to hold for a network that comes up
        # on the adapter's own address too.
        path = self.port.add()
        held = [True]
        guard = macguard.MacGuard(self.port, policy=lambda: self.policy, address=self.addresses.get,
                                  judge_all=True, say=self.lines.append, enabled=lambda: not held[0])
        guard.start()
        self.assertEqual(self.port.disconnected, [])
        held[0] = False                                  # a mode was chosen: as before
        guard.sweep()
        self.assertEqual(self.port.disconnected, [path])

    def test_a_connection_that_was_gone_when_networkmanager_got_to_it_is_not_reported(self):
        self.port.add()
        self.port.refuses = None                         # "not active": nothing was there to disconnect
        guard = self.guard()
        self.assertEqual(guard.notices, [])


class OneLookAtATime(unittest.TestCase):
    """NetworkManager answers later, not at once: a second word about the same adapter
    while it is being looked at does not start a second look next to the first."""

    def test_a_second_word_meanwhile_is_one_more_look_afterwards(self):
        pending = []

        class Slow(Port):
            def device(self, path, done):
                pending.append(lambda: Port.device(self, path, done))

        port = Slow()
        path = port.add()
        guard = macguard.MacGuard(port, policy=lambda: dict(POLICY), address=lambda name: DRAWN.lower(),
                                  judge_all=True, say=lambda line: None)
        guard.start()                       # sweep: one look begun
        port.state_handler(path, 100)
        port.state_handler(path, 100)
        self.assertEqual(len(pending), 1)
        pending.pop(0)()                    # the first look ends (a drawn address: left)
        self.assertEqual(len(pending), 1)   # and the one more begins
        pending.pop(0)()
        self.assertEqual(pending, [])


class Settings(unittest.TestCase):
    def test_strict_is_on_unless_the_configuration_says_no(self):
        from privacyos_netpolicyd import settings
        self.assertTrue(settings.mac_strict({"mac_randomization": {"strict": True}}))
        self.assertTrue(settings.mac_strict({}))
        self.assertFalse(settings.mac_strict({"mac_randomization": {"strict": False}}))
        self.assertFalse(settings.mac_strict({"mac_randomization": {"strict": "no"}}))


class InTheStatus(unittest.TestCase):
    """What the front ends are told: whether strict mode is enforced by this service, and
    what it disconnected. Never "on" without a guard."""

    def setUp(self):
        from tests.test_engine import Case as EngineCase
        self.case = EngineCase("setUp")
        self.case.setUp()
        self.engine = self.case.engine

    def test_without_a_guard_it_is_not_on_and_nothing_is_listed(self):
        status = self.engine.status()
        self.assertIs(status["mac_strict"], False)
        self.assertEqual(status["mac_guard"], [])

    def test_with_one_it_is_on_and_what_it_did_is_listed_and_in_the_notice(self):
        port = Port()
        port.add()
        guard = macguard.MacGuard(port, policy=lambda: dict(POLICY), address=lambda name: OWN.lower(),
                                  judge_all=True, say=lambda line: None)
        self.engine.mac_guard = guard
        guard.start()
        status = self.engine.status()
        self.assertIs(status["mac_strict"], True)
        self.assertEqual(len(status["mac_guard"]), 1)
        self.assertIn("wlan0 was disconnected", status["notice"])

    def test_it_goes_over_the_bus_as_the_interface_describes_it(self):
        from privacyos_netpolicyd import service
        status = self.engine.status()
        self.assertEqual(service._variant(status["mac_guard"]).get_type_string(), "as")
        self.assertEqual(service._variant(status["mac_strict"]).get_type_string(), "b")


if __name__ == "__main__":
    unittest.main()
