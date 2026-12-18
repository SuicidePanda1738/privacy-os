"""Logic behind the VPN page's controls (no toolkit needed)."""

import unittest

from tests import ROOT  # noqa: F401
from privacyos import vpn
from privacyos_control import tunnels


def entry(name="home", **changes) -> dict:
    base = {"name": name, "usable": True, "active": False, "addresses": ["10.8.0.2/32"], "dns": ["10.8.0.1"],
            "endpoint": "203.0.113.7:51820", "peer_public_key": "qRWpTtQ0Xq6lmTwXhW8cJx0mT1fYB0k0u6l6p9uQ0nA=",
            "peers": 1, "allowed_ips": ["0.0.0.0/0", "::/0"], "routes_everything": True,
            "has_preshared_key": False, "ignored": []}
    base.update(changes)
    return base


CONTROLLED = {"mode": "controlled", "previous_mode": "", "vpn": ""}


class SuggestedNames(unittest.TestCase):
    def test_the_file_name_becomes_a_name_the_service_accepts(self):
        for path, expected in (("/home/u/Downloads/wg0.conf", "wg0"),
                               ("Mullvad SE (Stockholm).conf", "mullvad-se-stoc"),
                               ("office_vpn.CONF", "office_vpn"),
                               ("---x.conf", "x"),
                               ("_hidden.conf", "hidden"),
                               ("a..b  c.conf", "a-b-c")):
            self.assertEqual(tunnels.suggest_name(path), expected, path)

    def test_whatever_the_file_is_called_the_suggestion_is_valid(self):
        for path in ("ÅÄÖ.conf", ".conf", "", "lo.conf", "all.conf", "default.conf", "x" * 60 + ".conf",
                     "trailing-dash-----------.conf", "../../etc/passwd", "a/b\\c.conf", "wg0.conf.conf",
                     *(f"{name}.conf" for name in sorted(vpn.RESERVED_NAMES))):
            vpn.check_name(tunnels.suggest_name(path))          # raises if it is not

    def test_nothing_of_the_directory_enters_the_name(self):
        self.assertEqual(tunnels.suggest_name("/secret-project/clients/acme.conf"), "acme")


class WhatARowSays(unittest.TestCase):
    def test_state(self):
        self.assertEqual(tunnels.state_text(entry(active=True)), "connected")
        self.assertEqual(tunnels.state_text(entry()), "not connected")
        self.assertEqual(tunnels.state_text({"name": "broken", "usable": False}), "cannot be read")

    def test_what_goes_through_it(self):
        self.assertEqual(tunnels.route_text(entry()), "all traffic")
        self.assertEqual(tunnels.route_text(entry(routes_everything=False, allowed_ips=["10.8.0.0/24"])),
                         "10.8.0.0/24")
        many = [f"10.{n}.0.0/16" for n in range(6)]
        self.assertEqual(tunnels.route_text(entry(routes_everything=False, allowed_ips=many)), "6 networks")
        self.assertEqual(tunnels.route_text({"name": "broken", "usable": False}), "")

    def test_the_endpoint_or_that_there_is_none(self):
        self.assertEqual(tunnels.endpoint_text(entry()), "203.0.113.7:51820")
        self.assertEqual(tunnels.endpoint_text(entry(endpoint="")), "none: waits for the other side")

    def test_notes_name_what_was_left_out_and_never_a_key(self):
        note = tunnels.note_text(entry(peers=3, has_preshared_key=True, ignored=["PostUp", "PreDown"]))
        self.assertIn("3 peers", note)
        self.assertIn("pre-shared key", note)
        self.assertIn("PostUp, PreDown", note)
        self.assertIn("never run", note)
        self.assertEqual(tunnels.note_text(entry()), "")
        self.assertIn("import it again", tunnels.note_text({"name": "broken", "usable": False}))

    def test_a_public_key_is_shortened_and_an_absent_one_is_not_invented(self):
        self.assertEqual(tunnels.key_text(entry()), "qRWpTtQ0…")
        self.assertEqual(tunnels.key_text({"name": "broken", "usable": False}), "")


class WhatCanBeDone(unittest.TestCase):
    def can(self, selected, status=CONTROLLED):
        return tunnels.available(selected, status)

    def test_nothing_selected(self):
        can = self.can(None)
        self.assertEqual((can["connect"][0], can["remove"][0]), (False, False))
        self.assertIn("Select", can["connect"][1])

    def test_a_stored_tunnel_can_be_connected_or_removed(self):
        can = self.can(entry())
        self.assertEqual((can["connect"], can["remove"]), ((True, ""), (True, "")))
        self.assertFalse(can["disconnect"][0])                    # nothing is connected

    def test_the_connected_one_can_be_disconnected_not_removed_or_connected_again(self):
        can = self.can(entry(active=True), dict(CONTROLLED, vpn="home"))
        self.assertEqual(can["disconnect"], (True, ""))
        self.assertFalse(can["connect"][0])
        self.assertFalse(can["remove"][0])
        self.assertIn("Disconnect", can["remove"][1])

    def test_only_one_at_a_time(self):
        can = self.can(entry("work"), dict(CONTROLLED, vpn="home"))
        self.assertFalse(can["connect"][0])
        self.assertIn("home", can["connect"][1])
        self.assertTrue(can["disconnect"][0])                     # disconnect does not need a selection

    def test_in_vpn_only_the_tunnel_stays(self):
        for status in ({"mode": "vpn", "previous_mode": "", "vpn": "home"},
                       {"mode": "maintenance", "previous_mode": "vpn", "vpn": "home"}):
            allowed, reason = self.can(entry(active=True), status)["disconnect"]
            self.assertFalse(allowed, status)
            self.assertIn("VPN Only", reason)

    def test_an_unreadable_one_can_only_be_removed(self):
        can = self.can({"name": "broken", "usable": False, "active": False})
        self.assertFalse(can["connect"][0])
        self.assertTrue(can["remove"][0])

    def test_without_a_status_nothing_is_offered(self):
        can = self.can(entry(), None)
        self.assertFalse(any(allowed for allowed, _ in can.values()))


class WhenItLastAnswered(unittest.TestCase):
    """The latest handshake is evidence that the other side answered then — nothing more."""

    NOW = 1_800_000_000

    def said(self, **changes):
        item = entry(**changes)
        return tunnels.handshake_text(item, self.NOW), tunnels.handshake_severity(item, self.NOW)

    def test_nothing_is_said_about_a_tunnel_that_is_not_connected(self):
        self.assertEqual(self.said(handshake=self.NOW - 5), ("", None))

    def test_no_answer_yet_is_said_plainly_and_marked(self):
        text, severity = self.said(active=True, handshake=0)
        self.assertIn("nothing has come back", text)
        self.assertEqual(severity, "warning")

    def test_a_recent_answer(self):
        self.assertEqual(self.said(active=True, handshake=self.NOW - 42), ("42 s ago", None))

    def test_an_old_answer_is_not_presented_as_a_working_tunnel(self):
        text, severity = self.said(active=True, handshake=self.NOW - 600)
        self.assertIn("10 min ago", text)
        self.assertIn("no traffic since, or no answer", text)
        self.assertEqual(severity, "warning")

    def test_a_clock_step_never_gives_a_negative_age(self):
        self.assertEqual(self.said(active=True, handshake=self.NOW + 30)[0], "0 s ago")

    def test_a_service_that_does_not_report_it_is_not_given_a_made_up_value(self):
        item = entry(active=True)
        item.pop("handshake", None)
        self.assertEqual(tunnels.handshake_text(item, self.NOW), "not reported by the service")
        self.assertEqual(tunnels.handshake_severity(item, self.NOW), None)


class OnTheCommandLine(unittest.TestCase):
    """privacy-os-netctl vpn list says the same things in one line per tunnel."""

    NOW = 1_800_000_000

    def line(self, **changes) -> str:
        from privacyos import netctl
        return netctl.format_tunnel(entry(**changes), self.NOW)

    def test_a_stored_tunnel(self):
        line = self.line()
        self.assertTrue(line.startswith("home"))
        for part in ("not connected", "203.0.113.7:51820", "all traffic"):
            self.assertIn(part, line)
        self.assertNotIn("answer", line)

    def test_the_connected_one_says_when_the_other_side_last_answered(self):
        self.assertIn("last answer 42 s ago", self.line(active=True, handshake=self.NOW - 42))
        self.assertIn("nothing has come back", self.line(active=True, handshake=0))

    def test_an_older_service_that_reports_no_handshake_gets_no_made_up_line(self):
        from privacyos import netctl
        item = entry(active=True)
        self.assertNotIn("answer", netctl.format_tunnel(item, self.NOW))
        self.assertNotIn("reported", netctl.format_tunnel(item, self.NOW))

    def test_a_damaged_one(self):
        from privacyos import netctl
        self.assertIn("unusable", netctl.format_tunnel({"name": "broken", "usable": False}, self.NOW))

    def test_the_page_and_the_command_line_use_one_wording(self):
        from privacyos import status
        self.assertIs(tunnels.handshake_text, status.handshake_text)


class AfterImport(unittest.TestCase):
    def test_it_says_where_the_keys_are_and_what_was_dropped(self):
        plain = tunnels.imported_text("home", [])
        self.assertIn("home", plain)
        self.assertIn("only root", plain)
        self.assertNotIn("never run", plain)
        dropped = tunnels.imported_text("home", ["PostUp", "PostDown"])
        self.assertIn("PostUp, PostDown", dropped)
        self.assertIn("never run", dropped)


if __name__ == "__main__":
    unittest.main()
