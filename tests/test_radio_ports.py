"""The service's radio switches, as it uses them on a real machine.

The kernel's kill switches (rfkill) — and NetworkManager's own switches for Wi-Fi and
mobile broadband, which have to be moved with them:

* off: NetworkManager saves what it is told, and puts the kernel's switch back to that
  when it starts (seen in the log of its owner's first restart). A radio switched off
  only in the kernel is back on when NetworkManager next starts.
* on: with its own switch off, NetworkManager does not use a radio the kernel allows.
  Before this, "on" through the service did nothing visible after Wi-Fi had been
  switched off in the system menu.
"""

import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from tests import ROOT  # noqa: F401
from privacyos_netpolicyd import ports


class Network:
    """Stands for NetworkManager's two switches."""

    def __init__(self):
        self.calls, self.fail = [], False

    def set(self, kind, enabled):
        self.calls.append((kind, enabled))
        if self.fail:
            raise RuntimeError("NetworkManager did not answer in time")


class Tree(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.sysfs = Path(scratch.name)
        self.ran = []
        self.network = Network()
        self.radios = ports.RfkillRadios(network=self.network, sysfs=self.sysfs)
        patch = mock.patch.object(ports, "_run", side_effect=self.run_rfkill)
        patch.start()
        self.addCleanup(patch.stop)
        self.code = 0

    def run_rfkill(self, argv, timeout=15):
        self.ran.append(argv)
        self.order.append(("rfkill", argv[1], argv[2])) if hasattr(self, "order") else None
        return subprocess.CompletedProcess(argv, self.code, "", "rfkill: cannot open /dev/rfkill" if self.code else "")

    def device(self, number, kind, soft="0", hard="0"):
        directory = self.sysfs / f"rfkill{number}"
        directory.mkdir()
        (directory / "type").write_text(kind + "\n")
        (directory / "soft").write_text(soft + "\n")
        (directory / "hard").write_text(hard + "\n")


class Kinds(Tree):
    def test_the_three_with_a_control_keep_their_names_and_the_rest_the_kernels(self):
        self.device(0, "wlan")
        self.device(1, "bluetooth")
        self.device(2, "nfc")
        self.device(3, "wwan")
        self.assertEqual(self.radios.kinds(), ["wifi", "bluetooth", "cellular"])
        self.assertEqual(self.radios.all_kinds(), ["bluetooth", "cellular", "nfc", "wifi"])

    def test_one_the_kernel_has_no_switch_for_is_not_there(self):
        self.device(0, "bluetooth")
        self.assertEqual(self.radios.kinds(), ["bluetooth"])
        self.assertEqual(self.radios.all_kinds(), ["bluetooth"])

    def test_a_kind_is_on_when_every_switch_of_it_allows_it(self):
        self.device(0, "wlan", soft="0")
        self.device(1, "wlan", soft="1")                 # the platform's switch for the same adapter
        self.device(2, "nfc", soft="0")
        self.assertFalse(self.radios.enabled("wifi"))
        self.assertTrue(self.radios.enabled("nfc"))

    def test_one_adapter_of_two_being_on_is_told_apart_from_the_kind_being_usable(self):
        self.device(0, "wlan", soft="1")                 # the platform's switch
        self.device(1, "wlan", soft="0")                 # an adapter put back by the system
        self.assertFalse(self.radios.enabled("wifi"))
        self.assertTrue(self.radios.any_on("wifi"))
        (self.sysfs / "rfkill0" / "soft").write_text("0\n")     # the other way round
        (self.sysfs / "rfkill1" / "soft").write_text("1\n")
        self.assertTrue(self.radios.any_on("wifi"))
        (self.sysfs / "rfkill0" / "soft").write_text("1\n")
        self.assertFalse(self.radios.any_on("wifi"))
        self.assertFalse(self.radios.any_on("bluetooth"))    # none there

    def test_whether_networkmanager_is_there_is_asked_of_it(self):
        self.network.present = lambda: False
        self.assertFalse(self.radios.network_present())
        self.network.present = lambda: True
        self.assertTrue(self.radios.network_present())
        self.assertTrue(ports.RfkillRadios(sysfs=self.sysfs).network_present())    # not part of it: nothing to wait for

    def test_something_that_is_not_a_kind_of_radio_is_refused(self):
        self.device(0, "wlan")
        for name in ("all", "../x", "", "wlan; reboot", "-h"):
            with self.assertRaises(ValueError, msg=name):
                self.radios.set_enabled(name, False)
        self.assertEqual(self.ran, [])


class Switching(Tree):
    def setUp(self):
        super().setUp()
        self.order = []
        self.network.set = self.told
        self.device(0, "wlan")
        self.device(1, "nfc")

    def told(self, kind, enabled):
        self.order.append(("network", kind, enabled))
        if self.network.fail:
            raise RuntimeError("NetworkManager did not answer in time")

    def test_off_tells_networkmanager_first_and_then_the_kernel(self):
        self.radios.set_enabled("wifi", False)
        self.assertEqual(self.order, [("network", "wifi", False), ("rfkill", "block", "wlan")])

    def test_on_frees_the_kernels_switch_and_then_networkmanagers(self):
        self.radios.set_enabled("wifi", True)
        self.assertEqual(self.order, [("rfkill", "unblock", "wlan"), ("network", "wifi", True)])

    def test_a_radio_networkmanager_has_no_switch_for_is_the_kernels_alone(self):
        self.radios.set_enabled("nfc", False)
        self.radios.set_enabled("bluetooth", True) if "bluetooth" in self.radios.all_kinds() else None
        self.assertEqual(self.order, [("rfkill", "block", "nfc")])

    def test_networkmanager_not_answering_does_not_keep_the_kernels_switch_from_moving(self):
        self.network.fail = True
        self.radios.set_enabled("wifi", False)
        self.assertIn(("rfkill", "block", "wlan"), self.order)

    def test_the_kernel_refusing_is_an_error(self):
        self.code = 1
        with self.assertRaisesRegex(RuntimeError, "cannot open /dev/rfkill"):
            self.radios.set_enabled("wifi", False)

    def test_without_networkmanager_it_is_the_kernels_switch_alone(self):
        radios = ports.RfkillRadios(sysfs=self.sysfs)
        radios.set_enabled("wifi", False)
        self.assertEqual(self.order, [("rfkill", "block", "wlan")])


class NetworkManagersSwitches(unittest.TestCase):
    """Properties.Set on its manager object; it is never started for this."""

    def setUp(self):
        self.calls = []
        outer = self

        class Connection:
            def call_sync(self, *arguments):
                outer.calls.append(arguments)
                if outer.error:
                    raise outer.error
        self.error = None
        self.switches = ports.NmSwitches(Connection())

    def test_wifi_and_mobile_broadband_are_its_two(self):
        self.switches.set("wifi", False)
        self.switches.set("cellular", True)
        sent = [(call[0], call[1], call[2], call[3], call[4].unpack()) for call in self.calls]
        self.assertEqual(sent, [
            ("org.freedesktop.NetworkManager", "/org/freedesktop/NetworkManager",
             "org.freedesktop.DBus.Properties", "Set",
             ("org.freedesktop.NetworkManager", "WirelessEnabled", False)),
            ("org.freedesktop.NetworkManager", "/org/freedesktop/NetworkManager",
             "org.freedesktop.DBus.Properties", "Set",
             ("org.freedesktop.NetworkManager", "WwanEnabled", True))])

    def test_it_is_not_started_for_it_and_is_given_a_bounded_time(self):
        from gi.repository import Gio
        self.switches.set("wifi", False)
        flags, timeout = self.calls[0][6], self.calls[0][7]
        self.assertTrue(flags & Gio.DBusCallFlags.NO_AUTO_START)
        self.assertTrue(0 < timeout <= 2000)

    def test_whether_it_is_there_is_asked_of_the_bus_and_an_error_is_a_no(self):
        from gi.repository import GLib
        outer = self

        class Connection:
            def call_sync(self, *arguments):
                outer.calls.append(arguments)
                if outer.error:
                    raise outer.error
                return GLib.Variant("(b)", (True,))
        switches = ports.NmSwitches(Connection())
        self.assertTrue(switches.present())
        self.assertEqual((self.calls[0][0], self.calls[0][3], self.calls[0][4].unpack()),
                         ("org.freedesktop.DBus", "NameHasOwner", ("org.freedesktop.NetworkManager",)))
        self.error = GLib.Error("no bus")
        self.assertFalse(switches.present())

    def test_bluetooth_is_none_of_its_business(self):
        self.switches.set("bluetooth", False)
        self.assertEqual(self.calls, [])

    def test_a_failure_is_an_error_with_the_reason(self):
        from gi.repository import GLib
        self.error = GLib.Error("The name is not activatable")
        with self.assertRaisesRegex(RuntimeError, "not activatable"):
            self.switches.set("wifi", False)


if __name__ == "__main__":
    unittest.main()
