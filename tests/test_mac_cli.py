"""privacy-os-netctl mac: the MAC policy and a new address, from a terminal.

    privacy-os-netctl mac                                  what the policy is
    privacy-os-netctl mac set [--wifi MODE] [--ethernet MODE] [--scan on|off]
    privacy-os-netctl mac new INTERFACE                    a new address for one interface

What is left out of `set` stays as it is — which needs the present policy to be known.
"""

import contextlib
import io
import unittest
from unittest import mock

import gi
gi.require_version("Gio", "2.0")
from gi.repository import Gio, GLib  # noqa: E402

from tests import ROOT  # noqa: F401,E402
from privacyos import netctl  # noqa: E402

STATUS = {"version": "0.4.0", "profile": "development", "mode": "none", "firewall": "inactive",
          "enforced": False, "internet": "open", "authorized_apps": 0, "local_subnets": [],
          "capabilities": ["set-mode", "mac"], "mac_randomization": "partial",
          "mac_wifi": "per-connection", "mac_ethernet": "off", "mac_scan": True}


class Service:
    def __init__(self, **status):
        self.status = dict(STATUS, **status)
        self.calls = []
        self.refusal = ""

    def call(self, method, parameters=None):
        arguments = parameters.unpack() if parameters is not None else ()
        if method == "GetStatus":
            return (self.status,)
        self.calls.append((method, arguments))
        if self.refusal:
            raise Gio.DBusError.new_for_dbus_error("org.privacyos.NetPolicy1.Error.Refused", self.refusal)
        if method == "SetMacPolicy":
            self.status.update(mac_wifi=arguments[0], mac_ethernet=arguments[1], mac_scan=arguments[2])
            return (["An interface uses the policy the next time it connects; nothing was reconnected."],)
        if method == "RegenerateMac":
            return ([f"{arguments[0]} is being reconnected to take a new address; connections open over it are interrupted."],)
        raise AssertionError(method)


class Case(unittest.TestCase):
    def run_it(self, *arguments, **status):
        self.service = Service(**status) if not hasattr(self, "service") or status else self.service
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.object(netctl, "Client", lambda: self.service), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                code = netctl.main(list(arguments))
            except SystemExit as exc:           # argparse
                code = exc.code
        return code, out.getvalue(), err.getvalue()


class Showing(Case):
    def test_the_policy_in_words_and_as_the_option_would_name_it(self):
        code, out, _err = self.run_it("mac")
        self.assertEqual(code, 0)
        self.assertRegex(out, r"Wi-Fi +one address per saved network +\(per-connection\)")
        self.assertRegex(out, r"Ethernet +off, the adapter's own address +\(off\)")
        self.assertRegex(out, r"scanning +randomised")
        self.assertEqual(self.service.calls, [])

    def test_it_says_that_this_is_the_policy_and_not_the_address_in_use(self):
        _code, out, _err = self.run_it("mac")
        self.assertIn("policy", out)
        self.assertIn("privacy-os-check --network", out)
        self.assertIn("does not make this computer anonymous", out)

    def test_a_policy_that_is_not_known_is_not_shown_as_off(self):
        code, out, err = self.run_it("mac", mac_randomization="unknown", mac_wifi="", mac_ethernet="")
        self.assertEqual(code, 1)
        self.assertNotIn("off", out)
        self.assertIn("changed by hand", err)

    def test_a_service_that_does_not_do_this_says_so_and_how_to_get_one_that_does(self):
        code, out, err = self.run_it("mac", capabilities=["set-mode"], version="0.4.0-alpha.1")
        self.assertEqual((code, out), (1, ""))
        self.assertIn("0.4.0-alpha.1", err)
        self.assertIn("sudo ./install.sh --network", err)
        self.assertEqual(self.service.calls, [])

    def test_the_status_carries_it_in_one_line(self):
        _code, out, _err = self.run_it("status")
        self.assertRegex(out, r"MAC address policy +Wi-Fi per-connection, Ethernet off, scanning randomised")

    def test_the_status_of_a_service_that_does_not_do_this_says_nothing_about_it(self):
        _code, out, _err = self.run_it("status", capabilities=["set-mode"])
        self.assertNotIn("MAC", out)


class Setting(Case):
    def test_what_is_given_is_changed_and_the_rest_stays(self):
        code, out, _err = self.run_it("mac", "set", "--ethernet", "random")
        self.assertEqual(code, 0)
        self.assertEqual(self.service.calls, [("SetMacPolicy", ("per-connection", "random", True))])
        self.assertIn("nothing was reconnected", out)
        self.assertRegex(out, r"Ethernet +a new address every time it connects +\(random\)")

    def test_all_three_at_once(self):
        self.run_it("mac", "set", "--wifi", "random", "--ethernet", "per-boot", "--scan", "off")
        self.assertEqual(self.service.calls, [("SetMacPolicy", ("random", "per-boot", False))])

    def test_nothing_to_change_is_a_usage_error(self):
        code, _out, err = self.run_it("mac", "set")
        self.assertEqual((code, self.service.calls), (2, []))
        self.assertIn("--wifi", err)

    def test_a_mode_that_does_not_exist_never_reaches_the_service(self):
        code, _out, _err = self.run_it("mac", "set", "--wifi", "permanent")
        self.assertEqual((code, self.service.calls), (2, []))

    def test_with_the_present_policy_unknown_everything_has_to_be_said(self):
        unknown = {"mac_randomization": "unknown", "mac_wifi": "", "mac_ethernet": ""}
        code, _out, err = self.run_it("mac", "set", "--wifi", "random", **unknown)
        self.assertEqual((code, self.service.calls), (2, []))
        self.assertIn("--wifi, --ethernet and --scan", err)
        code, _out, _err = self.run_it("mac", "set", "--wifi", "random", "--ethernet", "off", "--scan", "on",
                                       **unknown)
        self.assertEqual(self.service.calls, [("SetMacPolicy", ("random", "off", True))])

    def test_a_refusal_is_printed_as_the_service_worded_it(self):
        self.service = Service()
        self.service.refusal = "/etc/NetworkManager/conf.d/99-privacy-os-mac.conf was changed by hand (…)."
        code, out, err = self.run_it("mac", "set", "--wifi", "random")
        self.assertEqual(code, 1)
        self.assertEqual(err.strip(), self.service.refusal)

    def test_an_interface_is_not_an_argument_of_set(self):
        code, _out, _err = self.run_it("mac", "set", "wlan0", "--wifi", "random")
        self.assertEqual((code, self.service.calls), (2, []))


class ANewAddress(Case):
    def test_it_asks_for_that_interface_and_prints_what_the_service_says(self):
        code, out, _err = self.run_it("mac", "new", "wlp2s0")
        self.assertEqual(code, 0)
        self.assertEqual(self.service.calls, [("RegenerateMac", ("wlp2s0",))])
        self.assertIn("wlp2s0 is being reconnected", out)

    def test_without_an_interface_it_is_a_usage_error(self):
        code, _out, err = self.run_it("mac", "new")
        self.assertEqual((code, self.service.calls), (2, []))
        self.assertIn("interface", err)

    def test_options_of_set_given_to_another_command_are_not_silently_dropped(self):
        for arguments in (("mac", "new", "wlp2s0", "--wifi", "random"), ("mac", "--scan", "off"),
                          ("mac", "show", "--ethernet", "off")):
            code, _out, err = self.run_it(*arguments)
            self.assertEqual((code, self.service.calls), (2, []), arguments)
            self.assertIn("mac set", err)

    def test_it_does_not_print_the_whole_status_afterwards(self):
        _code, out, _err = self.run_it("mac", "new", "wlp2s0")
        self.assertNotIn("firewall", out)


class TheHelp(unittest.TestCase):
    def test_the_commands_are_in_it(self):
        for line in ("privacy-os-netctl mac ", "privacy-os-netctl mac set", "privacy-os-netctl mac new INTERFACE"):
            self.assertIn(line, netctl.__doc__)


class StrictModeInWords(unittest.TestCase):
    """privacy-os-netctl mac: whether strict mode is enforced, and what it did lately."""

    def lines(self, **more):
        from privacyos import netctl
        return "\n".join(netctl.mac_lines(dict(STATUS, mac_wifi="per-connection", mac_ethernet="per-boot",
                                               mac_scan=True, **more)))

    def test_enforced_it_is_said_with_what_it_means(self):
        text = self.lines(mac_strict=True, mac_guard=[])
        self.assertRegex(text, r"strict mode +on")
        self.assertIn("disconnected", text)

    def test_not_enforced_it_is_off(self):
        self.assertRegex(self.lines(mac_strict=False, mac_guard=[]), r"strict mode +off")

    def test_a_service_from_before_says_nothing_about_it_and_nothing_is_claimed(self):
        self.assertNotIn("strict mode", self.lines())

    def test_what_it_disconnected_is_listed(self):
        text = self.lines(mac_strict=True, mac_guard=["wlan0 was disconnected at 16:40: it came up …"])
        self.assertIn("wlan0 was disconnected at 16:40", text)


if __name__ == "__main__":
    unittest.main()
