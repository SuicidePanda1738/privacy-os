"""Logic behind the MAC Randomization page's controls (no toolkit needed).

The specification: controls without a working backend are disabled and say why; a control
never merely changes a label. So each control is usable exactly when the service would do
what it says, and otherwise carries the reason.
"""

import unittest
from types import SimpleNamespace

from tests import ROOT  # noqa: F401
from privacyos import macpolicy
from privacyos_control import addresses

STATUS = {"capabilities": ["set-mode", "mac"], "mode": "controlled", "mac_randomization": "partial",
          "mac_wifi": "per-connection", "mac_ethernet": "off", "mac_scan": True}
OLD_SERVICE = {"capabilities": ["set-mode"], "mode": "controlled", "mac_randomization": "unknown"}
EDITED = dict(STATUS, mac_randomization="unknown", mac_wifi="", mac_ethernet="", mac_scan=False)


def row(interface="wlp2s0", kind="wifi", source="global default", randomized=True) -> SimpleNamespace:
    """One line of the page's table, as privacyos.probe.mac.MacStatus carries it."""
    return SimpleNamespace(interface=interface, kind=kind, mode_source=source, randomized=randomized)


class ThePolicyAsTheServiceReportsIt(unittest.TestCase):
    def test_a_known_policy(self):
        self.assertEqual(addresses.policy(STATUS), ("per-connection", "off", True))

    def test_what_is_not_known_is_none_never_off(self):
        for status in (None, {}, OLD_SERVICE, EDITED, dict(STATUS, mac_wifi="sometimes"),
                       dict(STATUS, mac_scan="yes"), dict(STATUS, mac_randomization="unknown")):
            self.assertIsNone(addresses.policy(status), status)

    def test_every_mode_has_a_line_for_the_selector_in_one_order(self):
        self.assertEqual([mode for mode, _text in addresses.CHOICES], list(macpolicy.MODES))
        for _mode, text in addresses.CHOICES:
            self.assertTrue(text[0].isupper() and len(text) < 60, text)

    def test_the_selector_and_the_command_line_use_the_same_words(self):
        for mode, text in addresses.CHOICES:
            self.assertEqual(text.lower(), macpolicy.POLICY_TEXT[mode].lower())


class Applying(unittest.TestCase):
    def apply(self, status, chosen):
        return addresses.available(status, "development", None, chosen)["apply"]

    def test_a_choice_that_differs_from_the_policy_can_be_applied(self):
        self.assertEqual(self.apply(STATUS, ("random", "off", True)), (True, ""))
        self.assertEqual(self.apply(STATUS, ("per-connection", "off", False)), (True, ""))

    def test_the_policy_as_it_is_cannot_be_applied_again(self):
        enabled, reason = self.apply(STATUS, ("per-connection", "off", True))
        self.assertFalse(enabled)
        self.assertIn("already", reason)

    def test_no_service_no_button_and_the_reason_is_the_usual_one(self):
        enabled, reason = self.apply(None, ("random", "random", True))
        self.assertFalse(enabled)
        self.assertIn("not running", reason)

    def test_a_service_from_before_this_says_so(self):
        enabled, reason = self.apply(OLD_SERVICE, ("random", "random", True))
        self.assertEqual((enabled, reason), (False, "Not supported by the installed backend version."))

    def test_a_file_changed_by_hand_is_the_owners_to_sort_out(self):
        enabled, reason = self.apply(EDITED, ("random", "random", True))
        self.assertFalse(enabled)
        self.assertIn("99-privacy-os-mac.conf", reason)
        self.assertIn("by hand", reason)


class ANewAddress(unittest.TestCase):
    def new(self, selected, status=STATUS):
        return addresses.available(status, "development", selected, None)["regenerate"]

    def test_a_wifi_interface_under_a_policy_of_ours(self):
        self.assertEqual(self.new(row()), (True, ""))

    def test_nothing_selected(self):
        self.assertEqual(self.new(None), (False, "Select an interface."))

    def test_randomisation_off_for_its_kind(self):
        enabled, reason = self.new(row("enp3s0", "ethernet"))
        self.assertFalse(enabled)
        self.assertIn("off for Ethernet", reason)

    def test_an_adapter_networkmanager_does_not_manage_is_never_offered(self):
        # Monitor mode, or held by another program: the specification says hands off.
        enabled, reason = self.new(row("wlx00c0ca000001", source="not managed"))
        self.assertFalse(enabled)
        self.assertIn("not managed by NetworkManager", reason)

    def test_a_saved_connection_with_an_address_of_its_own_is_said_not_promised(self):
        enabled, reason = self.new(row(source="connection"))
        self.assertFalse(enabled)
        self.assertIn("saved connection sets its own address", reason)

    def test_something_that_is_neither_wifi_nor_ethernet(self):
        enabled, reason = self.new(row("wwan0", "cellular"))
        self.assertFalse(enabled)
        self.assertIn("Wi-Fi and Ethernet", reason)

    def test_radio_silence_keeps_everything_down_and_that_is_why(self):
        enabled, reason = self.new(row(), dict(STATUS, mode="silent"))
        self.assertFalse(enabled)
        self.assertIn("Radio Silence", reason)

    def test_no_service_an_old_one_or_an_edited_file(self):
        self.assertIn("not running", self.new(row(), None)[1])
        self.assertEqual(self.new(row(), OLD_SERVICE), (False, "Not supported by the installed backend version."))
        self.assertIn("by hand", self.new(row(), EDITED)[1])
        for status in (None, OLD_SERVICE, EDITED):
            self.assertFalse(self.new(row(), status)[0])


class TheQuestionBeforeIt(unittest.TestCase):
    def test_it_names_the_interface_and_what_it_costs(self):
        heading, body = addresses.question(row("wlp2s0"))
        self.assertIn("wlp2s0", heading)
        self.assertIn("interrupted", body)
        self.assertIn("new device", body)

    def test_it_promises_no_anonymity(self):
        _heading, body = addresses.question(row())
        self.assertNotIn("anonym", body.lower())
        self.assertNotIn("untraceable", body.lower())


class WhatTheServiceAnswered(unittest.TestCase):
    def test_notes_become_one_line(self):
        self.assertEqual(addresses.said(True, (["wlp2s0 reconnects with a new address.", "Second."],)),
                         ("wlp2s0 reconnects with a new address. Second.", None))

    def test_a_refusal_is_a_warning_in_the_services_words(self):
        self.assertEqual(addresses.said(False, "MAC randomisation is off for Wi-Fi: choose a policy for it first."),
                         ("Not done: MAC randomisation is off for Wi-Fi: choose a policy for it first.", "warning"))

    def test_an_answer_of_another_shape_does_not_break_the_page(self):
        for odd in ((), None, ([],), "text", (None,), ([1, 2],)):
            text, severity = addresses.said(True, odd)
            self.assertIsInstance(text, str)
            self.assertIsNone(severity)


if __name__ == "__main__":
    unittest.main()
