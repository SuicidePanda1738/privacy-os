"""The rule that decides every status label: nothing protective without proof."""

import re
import unittest
from pathlib import Path

from tests import ROOT  # noqa: F401  (adds lib/ to sys.path)
from privacyos import status

ENFORCED = {"mode": "local", "firewall": "active", "enforced": True, "error": ""}


class DisplayState(unittest.TestCase):
    def test_no_backend_in_preview_is_preview_not_secure(self):
        state = status.display_state(None, "preview")
        self.assertEqual((state.key, state.label, state.severity), ("preview", "PREVIEW", "warning"))
        self.assertFalse(state.enforced)

    def test_no_backend_outside_preview_is_an_error(self):
        for profile in (None, "development", "production"):
            state = status.display_state(None, profile)
            self.assertEqual((state.key, state.severity), ("no-backend", "error"))
            self.assertFalse(state.enforced)

    def test_verified_modes_are_secure(self):
        for mode, label in (("silent", "SILENT"), ("local", "LOCAL ONLY"),
                            ("controlled", "CONTROLLED"), ("vpn", "VPN ONLY")):
            state = status.display_state(dict(ENFORCED, mode=mode), "production")
            self.assertEqual((state.label, state.severity, state.enforced), (label, "secure", True))

    def test_maintenance_is_a_warning_even_when_enforced(self):
        state = status.display_state(dict(ENFORCED, mode="maintenance"), "production")
        self.assertEqual((state.label, state.severity), ("MAINTENANCE", "warning"))

    def test_unverified_enforcement_is_a_policy_error(self):
        for broken in ({"enforced": False}, {"firewall": "inactive"}, {"firewall": "error"},
                       {"error": "nft: rule validation failed"}, {"mode": "bogus"}):
            state = status.display_state(dict(ENFORCED, **broken), "production")
            self.assertEqual((state.label, state.severity), ("POLICY ERROR", "error"), broken)
            self.assertFalse(state.enforced)

    def test_missing_fields_never_read_as_secure(self):
        for partial in ({}, {"mode": "local"}, {"mode": "local", "enforced": True},
                        {"mode": "local", "firewall": "active"}):
            self.assertFalse(status.display_state(partial, "production").enforced, partial)

    def test_backend_without_a_mode_is_unenforced(self):
        state = status.display_state({"mode": "none", "firewall": "inactive"}, "development")
        self.assertEqual((state.key, state.severity), ("unenforced", "warning"))


class Capabilities(unittest.TestCase):
    def test_controls_need_an_advertised_capability(self):
        self.assertFalse(status.has_capability(None, "set-mode"))
        self.assertFalse(status.has_capability({"capabilities": []}, "set-mode"))
        self.assertTrue(status.has_capability({"capabilities": ["set-mode"]}, "set-mode"))

    def test_reason_is_given_whenever_a_control_is_disabled(self):
        self.assertIn("preview", status.unavailable_reason(None, "preview", "vpn"))
        self.assertIn("not running", status.unavailable_reason(None, "production", "vpn"))
        self.assertIn("Not supported", status.unavailable_reason({"capabilities": []}, "production", "vpn"))
        self.assertEqual(status.unavailable_reason({"capabilities": ["vpn"]}, "production", "vpn"), "")


class ShellExtensionParity(unittest.TestCase):
    """The extension re-implements the rule in JavaScript; labels must match."""

    def test_mode_labels_match_the_extension(self):
        source = (ROOT / "gnome-extension" / "lib" / "policy.js").read_text(encoding="utf-8")
        modes = source.split("export const MODES = [", 1)[1].split("];", 1)[0]
        found = dict(re.findall(r"\{\s*key: '(\w+)', label: '([A-Z ]+)'", modes))
        self.assertEqual(found, status.MODE_LABELS)

    def test_special_labels_exist_in_the_extension(self):
        source = (ROOT / "gnome-extension" / "lib" / "policy.js").read_text(encoding="utf-8")
        for label in ("PREVIEW", "NO BACKEND", "POLICY ERROR", "UNENFORCED"):
            self.assertIn(f"label: '{label}'", source)


class ChangeOnTrial(unittest.TestCase):
    def test_no_backend_means_nothing_is_on_trial(self):
        self.assertEqual(status.trial_remaining(None), 0)
        self.assertEqual(status.trial_remaining({}), 0)

    def test_the_backend_countdown_is_passed_through(self):
        self.assertEqual(status.trial_remaining({"rollback_remaining": 42}), 42)

    def test_nonsense_is_not_a_countdown(self):
        for value in (-3, "soon", None, True):
            self.assertEqual(status.trial_remaining({"rollback_remaining": value}), 0, repr(value))

    def test_the_sentence_says_what_happens_and_when(self):
        text = status.trial_text(42)
        self.assertIn("42 s", text)
        self.assertIn("undone", text)


CONFIRMED = {"mode": "controlled", "firewall": "active", "enforced": True, "error": "",
            "capabilities": ["app-permissions", "activity-log"], "authorized_apps": 0}
NO_MODE = dict(CONFIRMED, mode="none", firewall="inactive", enforced=False)
BROKEN = dict(CONFIRMED, enforced=False, error="The firewall could not be loaded")
VPN = dict(CONFIRMED, mode="vpn", vpn="home", kill_switch=True)


class OnlyWhatWasConfirmedIsShownAsSecure(unittest.TestCase):
    """The green colour and the word "blocked" are claims. They need the service's confirmation."""

    def test_blocked_is_green_only_under_a_verified_mode(self):
        self.assertEqual(status.permission_view(CONFIRMED, "development", "blocked"), ("Blocked", status.SECURE))

    def test_with_no_mode_enforced_nothing_is_blocked_and_it_is_not_green(self):
        text, severity = status.permission_view(NO_MODE, "development", "blocked")
        self.assertIn("not enforced", text.lower())
        self.assertEqual(severity, status.WARNING)

    def test_under_a_policy_error_blocked_is_not_a_fact(self):
        text, severity = status.permission_view(BROKEN, "development", "blocked")
        self.assertIn("not verified", text.lower())
        self.assertEqual(severity, status.ERROR)

    def test_without_the_service_nothing_is_enforced(self):
        self.assertEqual(status.permission_view(None, "preview", "blocked"), ("Not enforced", status.WARNING))

    def test_a_permission_is_never_green_and_a_temporary_one_is_marked(self):
        self.assertEqual(status.permission_view(CONFIRMED, "development", "internet"), ("Internet", None))
        self.assertEqual(status.permission_view(CONFIRMED, "development", "local", temporary=True)[1],
                         status.WARNING)

    def test_an_unknown_list_is_said_to_be_unknown(self):
        text, severity = status.permission_view(CONFIRMED, "development", None)
        self.assertEqual((text, severity), ("Unknown", status.WARNING))

    def test_the_count_of_authorised_applications(self):
        self.assertEqual(status.authorised_view(CONFIRMED, "development")[2], status.SECURE)
        text, detail, severity = status.authorised_view(NO_MODE, "development")
        self.assertEqual(severity, status.WARNING)
        self.assertIn("nothing is blocked", detail.lower())
        self.assertEqual(status.authorised_view(dict(CONFIRMED, authorized_apps=2), "development")[2],
                         status.WARNING)
        self.assertEqual(status.authorised_view(BROKEN, "development")[2], status.ERROR)

    def test_the_kill_switch_is_armed_only_when_vpn_only_is_verified(self):
        self.assertEqual(status.kill_switch_view(VPN, "development"), ("armed", status.SECURE))

    def test_it_is_not_called_armed_when_the_rules_could_not_be_verified(self):
        text, severity = status.kill_switch_view(dict(VPN, enforced=False, error="verification failed"),
                                                 "development")
        self.assertNotEqual(severity, status.SECURE)
        self.assertIn("not verified", text)

    def test_nor_while_a_maintenance_window_is_open(self):
        text, severity = status.kill_switch_view(
            dict(VPN, mode="maintenance", previous_mode="vpn", maintenance_remaining=120), "development")
        self.assertNotEqual(severity, status.SECURE)
        self.assertIn("maintenance", text)

    def test_outside_vpn_only_it_is_simply_not_armed(self):
        self.assertEqual(status.kill_switch_view(CONFIRMED, "development"), ("not armed", status.WARNING))
        self.assertEqual(status.kill_switch_view(None, "preview")[1], status.WARNING)

    def test_the_panel_follows_the_same_rule(self):
        source = (ROOT / "gnome-extension/lib/indicator.js").read_text()
        apps = source[source.index("    _syncApps() {"):source.index("    _onDestroy() {")]
        self.assertIn("enforced", apps)                     # the green "Blocked" line depends on it
        self.assertNotIn("add(granted.length ? 'Other applications' : 'All applications', 'Blocked', 'secure');",
                         apps)
        load = source[source.index("    _loadApps() {"):source.index("    // ── state → widgets")]
        self.assertNotIn("catch(() => {\n            this._apps = [];", load)   # a failed read is not "none"


class MacPolicyWords(unittest.TestCase):
    def test_every_mode_the_configuration_accepts_has_a_text(self):
        from privacyos import config, macpolicy
        self.assertEqual(set(macpolicy.POLICY_TEXT), set(config._MAC_MODES))


if __name__ == "__main__":
    unittest.main()
