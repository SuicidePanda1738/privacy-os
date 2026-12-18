"""The part of the service that writes the MAC policy file and talks to NetworkManager.

The file: one of ours in /etc/NetworkManager/conf.d, replaced as a whole, never through a
link, never leaving something behind that NetworkManager would read as configuration.
NetworkManager: asked to read its configuration again, asked about one interface, asked
to connect again what is connected — over the system bus, and never started by asking.
What NetworkManager answers was taken from version 1.54.3 running in the rehearsal
container (tests/container), where the same calls are made for real.
"""

import os
import shutil
import stat
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import gi
gi.require_version("Gio", "2.0")
from gi.repository import Gio, GLib  # noqa: E402

from tests import ROOT  # noqa: F401,E402
from tests.test_mac_policy import UBUNTU_EXCEPTION, UBUNTU_MAIN  # noqa: E402
from privacyos import macpolicy  # noqa: E402
from privacyos_netpolicyd.macctl import MacControl  # noqa: E402

POLICY = {"wifi": "per-connection", "ethernet": "random", "scan": True}
EXCEPTIONS = ["driver:eagle_sdio,driver:wl"]
TOKEN = "00000000000000a1"


class TheFile(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="pos-macctl-")
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.root = Path(self.tmp)
        for relative, text in {
            "usr/lib/NetworkManager/conf.d/no-mac-addr-change.conf": UBUNTU_EXCEPTION,
            "etc/NetworkManager/NetworkManager.conf": UBUNTU_MAIN,
            "etc/NetworkManager/conf.d/default-wifi-powersave-on.conf": "[connection]\nwifi.powersave = 3\n",
        }.items():
            path = self.root / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text)
        self.directory = self.root / "etc/NetworkManager/conf.d"
        self.path = self.directory / "99-privacy-os-mac.conf"
        self.control = MacControl(None, root=self.root)

    def listing(self) -> list[str]:
        return sorted(os.listdir(self.directory))

    def test_no_file_is_no_policy(self):
        self.assertIsNone(self.control.policy())

    def test_what_is_written_is_the_policy_with_the_distributions_exceptions_ahead_of_it(self):
        generations = {"wlan0": ("wifi", TOKEN)}
        self.control.write(POLICY, generations)
        self.assertEqual(self.path.read_text(), macpolicy.render(POLICY, EXCEPTIONS, generations))
        self.assertEqual(self.control.policy(), dict(POLICY, generations=generations))

    def test_the_file_is_one_everybody_may_read_and_only_its_owner_write(self):
        previous = os.umask(0o077)
        self.addCleanup(os.umask, previous)
        self.control.write(POLICY, {})
        self.assertEqual(stat.S_IMODE(self.path.stat().st_mode), 0o644)

    def test_nothing_else_appears_in_the_directory(self):
        self.control.write(POLICY, {})
        self.control.write(dict(POLICY, wifi="random"), {})
        self.assertEqual(self.listing(), ["99-privacy-os-mac.conf", "default-wifi-powersave-on.conf"])

    def test_while_it_is_written_nothing_half_done_is_where_networkmanager_reads(self):
        seen = []
        replace = os.replace

        def watching(source, target, *args, **kwargs):
            seen.append(self.listing())
            return replace(source, target, *args, **kwargs)

        with mock.patch("os.replace", watching):
            self.control.write(POLICY, {})
        [during] = seen
        self.assertEqual([name for name in during if name.endswith(".conf")],
                         ["default-wifi-powersave-on.conf"])
        self.assertEqual(len(during), 2)                # the other one is ours, on its way

    def test_what_an_interrupted_write_left_behind_does_not_stop_the_next_one(self):
        with mock.patch("os.replace", side_effect=KeyboardInterrupt):
            with self.assertRaises(KeyboardInterrupt):
                self.control.write(POLICY, {})
        for leftover in self.directory.iterdir():       # as a power cut would leave it
            if leftover.name.startswith(".99-privacy-os-mac"):
                break
        else:
            (self.directory / ".99-privacy-os-mac.conf.new").write_text("half")
        self.control.write(POLICY, {})
        self.assertEqual(self.listing(), ["99-privacy-os-mac.conf", "default-wifi-powersave-on.conf"])

    def test_a_write_that_fails_leaves_the_old_policy_and_nothing_else(self):
        self.control.write(POLICY, {})
        before = self.path.read_text()
        with mock.patch("os.replace", side_effect=OSError(28, "No space left on device")):
            with self.assertRaises(OSError):
                self.control.write(dict(POLICY, wifi="off"), {})
        self.assertEqual(self.path.read_text(), before)
        self.assertEqual(self.listing(), ["99-privacy-os-mac.conf", "default-wifi-powersave-on.conf"])
        self.assertEqual(self.control.policy()["wifi"], "per-connection")

    def test_a_link_in_its_place_is_somebodys_decision_and_is_left_alone(self):
        # NetworkManager.conf(5): a file is switched off by a link to /dev/null of the same name.
        os.symlink("/dev/null", self.path)
        with self.assertRaisesRegex(macpolicy.MacPolicyError, "not an ordinary file"):
            self.control.write(POLICY, {})
        self.assertTrue(self.path.is_symlink())
        with self.assertRaisesRegex(macpolicy.MacPolicyError, "not an ordinary file"):
            self.control.policy()

    def test_a_directory_in_its_place_is_not_a_policy(self):
        self.path.mkdir()
        with self.assertRaises(macpolicy.MacPolicyError):
            self.control.policy()
        with self.assertRaises(macpolicy.MacPolicyError):
            self.control.write(POLICY, {})

    def test_a_file_too_large_or_not_text_is_not_ours(self):
        self.path.write_bytes(b"[device-privacy-os-scan]\n" + b"#" * 70000)
        with self.assertRaisesRegex(macpolicy.MacPolicyError, "too large"):
            self.control.policy()
        self.path.write_bytes(b"\xff\xfe[device-privacy-os-scan]\n")
        with self.assertRaises(macpolicy.MacPolicyError):
            self.control.policy()

    def test_without_the_directory_nothing_is_created_in_its_place(self):
        shutil.rmtree(self.directory)
        with self.assertRaises(OSError):
            self.control.write(POLICY, {})
        self.assertFalse(self.directory.exists())

    def test_a_change_made_by_the_installer_is_seen(self):
        self.control.write(POLICY, {})
        self.assertEqual(self.control.policy()["ethernet"], "random")
        self.path.write_text(macpolicy.render(dict(POLICY, ethernet="per-boot"), EXCEPTIONS))
        self.assertEqual(self.control.policy()["ethernet"], "per-boot")
        self.path.unlink()
        self.assertIsNone(self.control.policy())

    def test_what_it_hands_out_cannot_be_changed_behind_its_back(self):
        self.control.write(POLICY, {"wlan0": ("wifi", TOKEN)})
        self.control.policy()["generations"]["wlan0"] = ("wifi", "ffffffffffffffff")
        self.control.policy()["wifi"] = "off"
        self.assertEqual(self.control.policy(), dict(POLICY, generations={"wlan0": ("wifi", TOKEN)}))

    def test_a_policy_that_cannot_be_written_down_never_reaches_the_directory(self):
        with self.assertRaises(macpolicy.MacPolicyError):
            self.control.write(dict(POLICY, wifi="permanent"), {})
        self.assertEqual(self.listing(), ["default-wifi-powersave-on.conf"])


NM = "org.freedesktop.NetworkManager"
DEVICE = "/org/freedesktop/NetworkManager/Devices/4"
ACTIVE = "/org/freedesktop/NetworkManager/ActiveConnection/16"
SAVED = "/org/freedesktop/NetworkManager/Settings/1"
EXTERNAL = 0x80                 # NM_ACTIVATION_STATE_FLAG_EXTERNAL; docker0 and lo carry it on this machine


def remote(name: str, text: str = "refused") -> GLib.Error:
    return Gio.DBusError.new_for_dbus_error(name, text)


class Bus:
    """A system bus on which NetworkManager answers what version 1.54.3 answered."""

    def __init__(self, device_type=2, managed=True, active=ACTIVE, flags=76, driver="iwlwifi"):
        self.calls, self.flags, self.timeouts = [], set(), []
        self.absent = False
        self.slow = 0.0                        # seconds each answer takes, on the clock below
        self.now = 1000.0
        self.errors: dict[str, GLib.Error] = {}
        self.device = {"DeviceType": GLib.Variant("u", device_type), "Managed": GLib.Variant("b", managed),
                       "ActiveConnection": GLib.Variant("o", active), "State": GLib.Variant("u", 100),
                       "Driver": GLib.Variant("s", driver)}
        self.active = {"Connection": GLib.Variant("o", SAVED), "StateFlags": GLib.Variant("u", flags)}
        # The saved connection, as GetSettings gave it for one that sets nothing of its own.
        self.saved = {"connection": {"id": GLib.Variant("s", "home"), "type": GLib.Variant("s", "802-11-wireless")},
                      "802-11-wireless": {"ssid": GLib.Variant("ay", b"home")}}

    def clock(self) -> float:
        return self.now

    def call_sync(self, name, path, interface, method, parameters, reply_type, flags, timeout, cancellable):
        arguments = parameters.unpack() if parameters is not None else ()
        self.calls.append((path, interface, method, arguments))
        self.flags.add(flags)
        self.timeouts.append(timeout)
        assert name == NM and timeout > 0
        self.now += self.slow
        if self.absent:
            raise remote("org.freedesktop.DBus.Error.ServiceUnknown",
                         'The name "org.freedesktop.NetworkManager" does not exist')
        if method in self.errors:
            raise self.errors[method]
        if method == "Reload":
            return GLib.Variant("()", ())
        if method == "GetDeviceByIpIface":
            if arguments[0] != "wlan0":
                raise remote("org.freedesktop.NetworkManager.UnknownDevice",
                             "No device found for the requested iface.")
            return GLib.Variant("(o)", (DEVICE,))
        if method == "GetAll":
            return GLib.Variant("(a{sv})", (self.active if arguments[0].endswith("Connection.Active") else self.device,))
        if method == "GetSettings":
            assert path == SAVED
            return GLib.Variant("(a{sa{sv}})", (self.saved,))
        if method == "ActivateConnection":
            return GLib.Variant("(o)", ("/org/freedesktop/NetworkManager/ActiveConnection/18",))
        raise AssertionError(f"not a call this part makes: {method}")

    def made(self, method: str) -> int:
        return len([call for call in self.calls if call[2] == method])


class NetworkManagerOverTheBus(unittest.TestCase):
    def control(self, **bus) -> MacControl:
        self.bus = Bus(**bus)
        return MacControl(self.bus, root="/nonexistent", clock=self.bus.clock)

    def test_it_is_asked_to_read_its_configuration_again_and_nothing_more(self):
        self.assertTrue(self.control().reload())
        self.assertEqual(self.bus.calls, [("/org/freedesktop/NetworkManager", NM, "Reload", (1,))])

    def test_asking_never_starts_it(self):
        control = self.control()
        control.reload()
        control.reactivate(control.device("wlan0"))
        self.assertEqual(self.bus.flags, {Gio.DBusCallFlags.NO_AUTO_START})

    def test_a_networkmanager_that_is_not_running_is_no_error(self):
        control = self.control()
        self.bus.absent = True
        self.assertIs(control.reload(), False)
        self.assertIsNone(control.device("wlan0"))
        self.bus.absent = False
        self.bus.errors["Reload"] = remote("org.freedesktop.DBus.Error.NameHasNoOwner")
        self.assertIs(control.reload(), False)

    def test_one_that_goes_away_between_two_questions_is_said_in_words(self):
        """Found by an independent read: the reason came out empty."""
        control = self.control()
        self.bus.errors["GetAll"] = remote("org.freedesktop.DBus.Error.ServiceUnknown", "gone")
        with self.assertRaisesRegex(RuntimeError, "NetworkManager is not running"):
            control.device("wlan0")

    def test_a_refusal_is_passed_on_in_words_without_the_bus_prefix(self):
        control = self.control()
        self.bus.errors["Reload"] = remote("org.freedesktop.NetworkManager.PermissionDenied",
                                           "Not authorized to reload configuration")
        with self.assertRaises(RuntimeError) as caught:
            control.reload()
        self.assertEqual(str(caught.exception), "Not authorized to reload configuration")

    def test_without_a_bus_there_is_nobody_to_ask(self):
        control = MacControl(None, root="/nonexistent")
        self.assertIs(control.reload(), False)
        self.assertIsNone(control.device("wlan0"))

    def test_what_kind_of_interface_it_is(self):
        # 1 Ethernet, 2 Wi-Fi; 20 is a virtual Ethernet pair, which "type:ethernet" in our
        # file matches as well (tried); 29 WireGuard, 13 bridge, 32 loopback.
        for number, kind in ((1, "ethernet"), (2, "wifi"), (20, "ethernet"), (29, "other"),
                             (13, "other"), (32, "other"), (0, "other")):
            self.assertEqual(self.control(device_type=number).device("wlan0")["kind"], kind, number)

    def test_whether_it_is_managed_and_connected(self):
        found = self.control().device("wlan0")
        self.assertEqual({key: found[key] for key in ("kind", "managed", "connected", "external", "connection",
                                                      "own_address", "own_stable_id", "user_only", "driver")},
                         {"kind": "wifi", "managed": True, "connected": True, "external": False,
                          "connection": "home", "own_address": "", "own_stable_id": False, "user_only": "",
                          "driver": "iwlwifi"})
        found = self.control(managed=False, active="/").device("wlan0")
        self.assertEqual((found["managed"], found["connected"], found["external"], found["connection"]),
                         (False, False, False, ""))

    def test_an_interface_something_else_configured_is_seen_as_that(self):
        """Found by an independent read. NetworkManager lists such an interface as managed
        and "connected (externally)"; asked to connect it again, it takes it over."""
        self.assertIs(self.control(device_type=1, flags=220).device("wlan0")["external"], True)
        self.assertIs(self.control(device_type=1, flags=221).device("wlan0")["external"], True)
        self.assertIs(self.control(flags=76).device("wlan0")["external"], False)

    def test_a_saved_connection_that_sets_its_own_address_is_seen(self):
        # As NetworkManager 1.54.3 gave it: "assigned-mac-address" for a word or an address,
        # and for an address the older "cloned-mac-address" as bytes as well. The older
        # switch for Wi-Fi (mac-address-randomization: 1 never, 2 always) decides it too.
        for setting, key, value, expected in (
                ("802-11-wireless", "assigned-mac-address", GLib.Variant("s", "permanent"), "permanent"),
                ("802-3-ethernet", "assigned-mac-address", GLib.Variant("s", "02:11:22:33:44:55"), "02:11:22:33:44:55"),
                ("802-3-ethernet", "cloned-mac-address", GLib.Variant("ay", bytes.fromhex("021122334455")),
                 "an address of its own"),
                ("802-11-wireless", "mac-address-randomization", GLib.Variant("u", 1), "never randomised"),
                ("802-11-wireless", "mac-address-randomization", GLib.Variant("u", 2), "always random")):
            control = self.control()
            self.bus.saved[setting] = {key: value}
            self.assertEqual(control.device("wlan0")["own_address"], expected, (setting, key))
        control = self.control()
        self.bus.saved["802-11-wireless"]["mac-address-randomization"] = GLib.Variant("u", 0)
        self.assertEqual(control.device("wlan0")["own_address"], "")

    def test_a_saved_connection_that_sets_what_addresses_are_derived_from_is_seen(self):
        control = self.control()
        self.bus.saved["connection"]["stable-id"] = GLib.Variant("s", "mine")
        self.assertIs(control.device("wlan0")["own_stable_id"], True)

    def test_a_connection_only_its_user_can_make_is_seen(self):
        """Found by a second independent read. This service is root: NetworkManager asks for a
        password that is kept in somebody's session only of that somebody, and a connection of
        one user's alone, made by root, is no longer bound to that user being logged in."""
        for setting, key, flags, word in (("802-11-wireless-security", "psk-flags", 1, "session"),
                                          ("802-11-wireless-security", "psk-flags", 2, "not saved"),
                                          ("802-11-wireless-security", "wep-key-flags", 1, "session"),
                                          ("802-11-wireless-security", "leap-password-flags", 1, "session"),
                                          ("802-1x", "password-flags", 1, "session"),
                                          ("802-1x", "private-key-password-flags", 3, "session"),
                                          ("802-1x", "pin-flags", 2, "not saved"),
                                          ("pppoe", "password-flags", 1, "session")):     # over Ethernet
            control = self.control()
            self.bus.saved[setting] = {key: GLib.Variant("u", flags)}
            self.assertIn(word, control.device("wlan0")["user_only"], (setting, key))
        # Not everything that ends in "-flags" is about a secret (found by a third read).
        for setting, key in (("802-1x", "phase1-auth-flags"), ("connection", "mptcp-flags")):
            control = self.control()
            self.bus.saved.setdefault(setting, {})[key] = GLib.Variant("u", 3)
            self.assertEqual(control.device("wlan0")["user_only"], "", (setting, key))
        control = self.control()
        self.bus.saved["connection"]["permissions"] = GLib.Variant("as", ["user:alex:"])
        self.assertIn("one user", control.device("wlan0")["user_only"])
        # A password NetworkManager keeps itself (0), or one that is not needed (4), is its own to use.
        for flags in (0, 4):
            control = self.control()
            self.bus.saved["802-11-wireless-security"] = {"psk-flags": GLib.Variant("u", flags),
                                                          "key-mgmt": GLib.Variant("s", "wpa-psk")}
            self.assertEqual(control.device("wlan0")["user_only"], "", flags)

    def test_such_a_connection_is_never_made_by_this_service(self):
        control = self.control()
        self.bus.saved["802-11-wireless-security"] = {"psk-flags": GLib.Variant("u", 1)}
        with self.assertRaisesRegex(RuntimeError, "only its user"):
            control.reactivate(control.device("wlan0"))
        self.assertEqual(self.bus.made("ActivateConnection"), 0)

    def test_a_connection_that_cannot_be_read_is_an_error_not_a_guess(self):
        control = self.control()
        self.bus.errors["GetSettings"] = remote("org.freedesktop.DBus.Error.AccessDenied", "no")
        with self.assertRaises(RuntimeError):
            control.device("wlan0")

    def test_an_interface_it_does_not_know(self):
        self.assertIsNone(self.control().device("mon0"))

    def test_an_answer_that_is_not_as_expected_is_an_error_not_a_guess(self):
        control = self.control()
        del self.bus.device["Managed"]
        with self.assertRaises(RuntimeError):
            control.device("wlan0")

    # ── connecting again ──
    def test_connecting_again_is_one_request_for_the_connection_that_was_looked_at(self):
        """Not looked up a second time: between the two looks it could be another one."""
        control = self.control()
        found = control.device("wlan0")
        asked = len(self.bus.calls)
        self.bus.active["Connection"] = GLib.Variant("o", "/org/freedesktop/NetworkManager/Settings/99")
        control.reactivate(found)
        self.assertEqual(self.bus.calls[asked:], [("/org/freedesktop/NetworkManager", NM, "ActivateConnection",
                                                   (SAVED, DEVICE, "/"))])

    def test_what_is_not_connected_managed_or_networkmanagers_own_is_not_connected_by_this(self):
        for changes, reason in (({"active": "/"}, "not connected"), ({"managed": False}, "not managed"),
                                ({"flags": 220}, "something other than NetworkManager")):
            control = self.control(**changes)
            with self.assertRaisesRegex(RuntimeError, reason):
                control.reactivate(control.device("wlan0"))
            self.assertEqual(self.bus.made("ActivateConnection"), 0, changes)

    def test_only_what_device_handed_out_is_taken(self):
        control = self.control()
        for odd in (None, {}, {"connected": True, "managed": True}, "wlan0"):
            with self.assertRaises(RuntimeError):
                control.reactivate(odd)
        self.assertEqual(self.bus.made("ActivateConnection"), 0)

    def test_a_refused_connection_is_passed_on(self):
        control = self.control()
        found = control.device("wlan0")
        self.bus.errors["ActivateConnection"] = remote(
            "org.freedesktop.NetworkManager.UnknownConnection", "Connection 'home' is not available on device wlan0")
        with self.assertRaisesRegex(RuntimeError, "^Connection 'home' is not available on device wlan0$"):
            control.reactivate(found)

    # ── the service has one thread ──
    def test_one_question_about_an_interface_is_few_requests(self):
        control = self.control()
        control.device("wlan0")
        self.assertLessEqual(len(self.bus.calls), 4)

    def test_no_request_waits_long_and_all_of_them_together_not_much_longer(self):
        """Found by an independent read: ten requests of five seconds each could hold the
        service — status for the panel, an emergency disconnect — for fifty seconds."""
        control = self.control()
        control.reload()
        control.reactivate(control.device("wlan0"))
        self.assertLessEqual(max(self.bus.timeouts), 1500)
        control = self.control()
        self.bus.slow = 1.4                     # a NetworkManager that answers, slowly
        started = self.bus.now
        with self.assertRaisesRegex(RuntimeError, "was not asked"):
            control.device("wlan0")
        self.assertLessEqual(self.bus.now - started, 4.5)
        asked = len(self.bus.calls)
        self.assertLess(asked, 4)               # it gave up; the rest was not asked

    def test_the_limit_is_for_everything_one_operation_asks_not_for_each_question(self):
        """Found by the second read: each of reload, device and reconnect had four seconds
        of its own, and one request for a new address held the service for seven."""
        control = self.control()
        self.bus.slow = 0.9
        started = self.bus.now
        with self.assertRaisesRegex(RuntimeError, "was not asked"):
            with control.operation():
                found = control.device("wlan0")             # four questions: 3.6 s
                control.reload()                            # the fifth would end at 4.5 s
                control.reactivate(found)
        self.assertLessEqual(self.bus.now - started, 4.6)
        self.assertEqual(self.bus.made("ActivateConnection"), 0)
        # ... and the next operation has its own.
        self.bus.slow = 0.0
        with control.operation():
            self.assertTrue(control.reload())
        self.assertTrue(control.reload())                   # outside one: an operation of its own

    def test_an_operation_inside_an_operation_does_not_start_the_time_again(self):
        control = self.control()
        self.bus.slow = 1.2
        started = self.bus.now
        with self.assertRaises(RuntimeError):
            with control.operation():
                with control.operation():
                    control.reload()
                control.reload()
                control.reload()
                control.reload()
                control.reload()                            # the fifth: there is no time left for it
        self.assertLessEqual(self.bus.now - started, 4.9)

    def test_what_was_not_asked_for_want_of_time_is_said_as_that(self):
        """Not as "did not answer": NetworkManager was never asked, and will not do it later."""
        control = self.control()
        with control.operation():
            found = control.device("wlan0")
            self.bus.now += 10                              # the time is used up
            asked = len(self.bus.calls)
            with self.assertRaisesRegex(RuntimeError, "was not asked"):
                control.reactivate(found)
            self.assertEqual(len(self.bus.calls), asked)


class WhatScanningIsWithoutAFileOfOurs(unittest.TestCase):
    """Read from NetworkManager's other files. Found by a fourth check: an earlier fix asked
    NetworkManager to print its configuration instead — a program run by the service, as
    root, at every request for its status."""

    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name)
        (self.root / "etc/NetworkManager/conf.d").mkdir(parents=True)
        (self.root / "etc/NetworkManager/NetworkManager.conf").write_text(UBUNTU_MAIN)

    def test_it_is_what_the_files_come_to(self):
        control = MacControl(None, root=self.root)
        self.assertIs(control.scan_default(), False)
        (self.root / "etc/NetworkManager/conf.d/50-mine.conf").write_text(
            "[device-mine]\nwifi.scan-rand-mac-address=yes\n")
        self.assertIs(control.scan_default(), True)

    def test_no_program_is_run_for_it_or_for_anything_else_here(self):
        import subprocess
        with mock.patch.object(subprocess, "run", side_effect=AssertionError("a program was run")), \
                mock.patch.object(subprocess, "Popen", side_effect=AssertionError("a program was run")):
            control = MacControl(None, root=self.root)
            control.scan_default()
            control.policy()
            control.exempt("wlan0", "wifi", "iwlwifi")
        source = (ROOT / "backend/privacyos_netpolicyd/macctl.py").read_text()
        self.assertNotIn("subprocess", source)


class WhereItCanWork(unittest.TestCase):
    def test_whether_the_place_for_the_file_is_there(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        control = MacControl(None, root=scratch.name)
        self.assertIs(control.usable(), False)
        (Path(scratch.name) / "etc/NetworkManager/conf.d").mkdir(parents=True)
        self.assertIs(control.usable(), True)


class Exemptions(unittest.TestCase):
    """Whether NetworkManager's other configuration takes an adapter out of address changes.
    Found by an independent read: for such an adapter a "new address" cut the connection
    and left the address as it was."""

    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name)
        (self.root / "usr/lib/NetworkManager/conf.d").mkdir(parents=True)
        (self.root / "etc/NetworkManager/conf.d").mkdir(parents=True)
        (self.root / "usr/lib/NetworkManager/conf.d/no-mac-addr-change.conf").write_text(UBUNTU_EXCEPTION)
        self.control = MacControl(None, root=self.root)

    def exempt(self, interface="wlan0", kind="wifi", driver="iwlwifi"):
        return self.control.exempt(interface, kind, driver)

    def also(self, spec: str) -> None:
        (self.root / "etc/NetworkManager/conf.d/50-mine.conf").write_text(
            f"[device-mine]\nmatch-device={spec}\nwifi.scan-rand-mac-address=no\n")

    def test_a_driver_the_distribution_exempts(self):
        self.assertIs(self.exempt(driver="wl"), True)
        self.assertIs(self.exempt(driver="eagle_sdio"), True)
        self.assertIs(self.exempt(driver="iwlwifi"), False)

    def test_a_driver_is_named_exactly_not_by_a_pattern(self):
        # NetworkManager compares driver names as they are.
        self.also("driver:iwl*")
        self.assertIs(self.exempt(driver="iwlwifi"), False)

    def test_an_interface_its_owner_exempted_by_name(self):
        for spec in ("interface-name:wlx*", "interface-name:~wlx*", "wlx00c0ca000001",
                     "interface-name:=wlx00c0ca000001", "interface-name:wlx00c0ca00000?"):
            self.also(spec)
            self.assertIs(self.exempt("wlx00c0ca000001", driver="rtl8812au"), True, spec)
            self.assertIs(self.exempt("wlan0"), False, spec)
        for literal in ("interface-name:=wlx*", "wlx*"):    # "=" and a bare name: the name itself, no pattern
            self.also(literal)
            self.assertIs(self.exempt("wlx00c0ca000001", driver="rtl8812au"), False, literal)

    def test_a_kind_of_interface_exempted_as_a_whole(self):
        self.also("type:wifi")
        self.assertIs(self.exempt("wlan0", "wifi"), True)
        self.assertIs(self.exempt("eth0", "ethernet", "e1000e"), False)

    def test_an_exception_with_an_exception_of_its_own(self):
        """Found by a second independent read: "driver:wl,except:interface-name:wlan1" was a
        refusal for wlan1 too, with a reason that was not true. The manual: an "except:" part
        that matches wins; a list of nothing but such parts is every other device."""
        self.also("driver:b43,except:interface-name:wlan1")
        self.assertIs(self.exempt("wlan1", driver="b43"), False)           # excepted again: not exempt
        self.assertIs(self.exempt("wlan0", driver="b43"), True)
        self.assertIs(self.exempt("wlan0", driver="iwlwifi"), False)       # nothing in it is about this one
        self.also("*,except:type:wifi")
        self.assertIs(self.exempt("wlan0", "wifi"), False)
        self.assertIs(self.exempt("eth0", "ethernet", "e1000e"), True)
        self.also("except:interface-name:wlan0")                           # only exceptions: everything else
        self.assertIs(self.exempt("wlan0"), False)
        self.assertIs(self.exempt("eth0", "ethernet", "e1000e"), True)
        self.also("driver:iwlwifi,except:mac:00:11:22:33:44:55")           # an exception that cannot be worked out
        self.assertIsNone(self.exempt("wlan0"))

    def test_a_way_of_matching_this_does_not_work_out_is_unknown_not_no(self):
        self.also("mac:00:11:22:33:44:55")
        self.assertIsNone(self.exempt())
        self.assertIs(self.exempt(driver="wl"), True)         # what can be told is told

    def test_an_address_written_bare_is_a_hardware_address_and_not_worked_out(self):
        self.also("00:11:22:33:44:55")
        self.assertIsNone(self.exempt())

    def test_exceptions_that_cannot_be_repeated_are_unknown_too(self):
        self.also("interface-name:wl(an|x)")
        self.assertIsNone(self.exempt())


if __name__ == "__main__":
    unittest.main()
