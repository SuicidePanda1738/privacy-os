"""The logic behind the permission controls of the Applications page (no toolkit needed)."""

import unittest

from tests import ROOT  # noqa: F401
from privacyos import status as statuslib
from privacyos_control import permissions


class Index(unittest.TestCase):
    def test_entries_are_found_whatever_the_case_of_the_id(self):
        index = permissions.index([{"app_id": "org.gnome.Nautilus", "level": "local"}])
        self.assertEqual(index["org.gnome.nautilus"]["level"], "local")

    def test_the_entry_that_holds_a_permission_wins_over_a_blocked_twin(self):
        # the service lists an installed id and, in lower case, the running one
        index = permissions.index([{"app_id": "org.chromium.Chromium", "level": "internet"},
                                   {"app_id": "org.chromium.chromium", "level": "blocked"}])
        self.assertEqual(index["org.chromium.chromium"]["level"], "internet")
        index = permissions.index([{"app_id": "org.chromium.chromium", "level": "blocked"},
                                   {"app_id": "org.chromium.Chromium", "level": "internet"}])
        self.assertEqual(index["org.chromium.chromium"]["level"], "internet")

    def test_entries_without_an_id_are_ignored(self):
        self.assertEqual(permissions.index([{"level": "internet"}, {"app_id": ""}]), {})


class AfterARestartOfTheComputer(unittest.TestCase):
    """Seen on the first real installation: after a restart no permission was on record.
    The Settings page had said "reset (preferences remembered, not active)" — nothing is
    remembered — and, with the setting switched on, "kept active", which nothing did then.
    What is said now is the running service's word, never the configuration's."""

    def test_a_service_that_does_not_keep_them_all_end(self):
        for status in ({"keeps_permissions": False}, {}):              # {}: a service from before keeping
            text = statuslib.after_restart_text(status)
            self.assertIn("all end", text)
            for claim in ("remembered", "kept", "preferences"):
                self.assertNotIn(claim, text)

    def test_a_service_that_keeps_them_says_which(self):
        text = statuslib.after_restart_text({"keeps_permissions": True})
        self.assertIn("kept", text)
        self.assertIn("without an end", text)
        self.assertIn("terminal tabs never", text)

    def test_a_configuration_that_asks_for_it_is_not_taken_for_the_service_doing_it(self):
        text = statuslib.after_restart_text({"keeps_permissions": False}, configured=True)
        self.assertIn("all end", text)
        self.assertIn("is not doing it", text)

    def test_without_the_service_nothing_is_known(self):
        text = statuslib.after_restart_text(None, configured=True)
        self.assertIn("unknown", text)
        self.assertNotIn("kept", text)


class Durations(unittest.TestCase):
    PRESETS = [5, 15, 60]

    def test_the_choices_start_with_no_limit_and_end_with_the_two_events(self):
        self.assertEqual(permissions.duration_labels(self.PRESETS),
                         ["Until revoked", "For 5 minutes", "For 15 minutes", "For 1 hour",
                          "Until it exits", "Until the computer restarts"])

    def test_no_limit_sends_no_option(self):
        self.assertEqual(permissions.options_for(0, self.PRESETS), {})

    def test_a_preset_sends_its_minutes(self):
        self.assertEqual(permissions.options_for(2, self.PRESETS), {"duration_minutes": 15})
        self.assertEqual(permissions.options_for(3, self.PRESETS), {"duration_minutes": 60})

    def test_the_last_two_end_with_the_application_and_with_the_restart(self):
        self.assertEqual(permissions.options_for(4, self.PRESETS), {"until": "exit"})
        # Where the service keeps permissions, this is how to give one that is not kept.
        self.assertEqual(permissions.options_for(5, self.PRESETS), {"until": "reboot"})

    def test_a_selection_that_is_none_of_the_choices_is_not_taken_for_no_limit(self):
        """No limit is the kind of permission that is kept across a restart, where keeping
        is on: it has to be chosen, not fallen into. (An empty selection in the toolkit is
        a very large number.)"""
        for odd in (99, -1, 4294967295):
            self.assertEqual(permissions.options_for(odd, self.PRESETS), {"until": "reboot"}, odd)

    def test_blocking_never_carries_a_duration(self):
        self.assertEqual(permissions.request("firefox", "blocked", 2, self.PRESETS),
                         ("firefox", "blocked", {}))
        self.assertEqual(permissions.request("firefox", "internet", 2, self.PRESETS),
                         ("firefox", "internet", {"duration_minutes": 15}))


class WhenItEnds(unittest.TestCase):
    """The "Ends" column: what the service says about the entry, in one short word."""
    NOW = 1_000_000

    def test_nothing_held_nothing_ends(self):
        self.assertEqual(permissions.ends_text({"level": "blocked"}, self.NOW), "—")
        self.assertEqual(permissions.ends_text({}, self.NOW), "—")
        self.assertEqual(permissions.ends_text(None, self.NOW), "—")

    def test_a_time_limit_counts_down(self):
        entry = {"level": "internet", "temporary": True, "expires": self.NOW + 754}
        self.assertEqual(permissions.ends_text(entry, self.NOW), "12:34")
        self.assertEqual(permissions.ends_text(entry, self.NOW + 9999), "00:00")

    def test_until_it_exits(self):
        self.assertEqual(permissions.ends_text({"level": "internet", "temporary": True, "expires": 0}, self.NOW),
                         "exit")

    def test_kept_only_on_the_services_word(self):
        self.assertEqual(permissions.ends_text({"level": "internet", "kept": True}, self.NOW), "kept")

    def test_everything_else_ends_with_the_restart(self):
        for entry in ({"level": "internet", "kept": False}, {"level": "local"},        # an older service
                      {"level": "vpn", "temporary": False, "expires": 0}):
            self.assertEqual(permissions.ends_text(entry, self.NOW), "restart", entry)


class ExtraRows(unittest.TestCase):
    ENTRIES = [
        {"app_id": "firefox_firefox", "name": "Firefox", "level": "blocked", "running": True},
        {"app_id": "unit:ptyxis-spawn-0a0b0c0d-1111.scope", "name": "Terminal tab 0a0b0c0d",
         "level": "internet", "running": True},
        {"app_id": "unit:tailscaled.service", "name": "unit:tailscaled.service", "level": "internet",
         "running": True},
        {"app_id": "some.session.helper", "name": "some.session.helper", "level": "blocked",
         "running": True},
        {"app_id": "gone.app", "name": "gone.app", "level": "blocked", "running": False},
    ]

    def test_scopes_and_services_the_service_knows_get_their_own_rows(self):
        extra = permissions.extra_entries(self.ENTRIES, installed={"firefox_firefox"})
        self.assertEqual([e["app_id"] for e in extra],
                         ["some.session.helper", "unit:ptyxis-spawn-0a0b0c0d-1111.scope",
                          "unit:tailscaled.service"])

    def test_installed_applications_are_not_duplicated(self):
        extra = permissions.extra_entries(self.ENTRIES, installed={"Firefox_Firefox"})
        self.assertNotIn("firefox_firefox", [e["app_id"] for e in extra])

    def test_what_is_neither_running_nor_permitted_is_left_out(self):
        extra = permissions.extra_entries(self.ENTRIES, installed=set())
        self.assertNotIn("gone.app", [e["app_id"] for e in extra])

    def test_kind_of_row(self):
        self.assertEqual(permissions.kind_of("unit:ptyxis-spawn-0a0b.scope"), "terminal tab")
        self.assertEqual(permissions.kind_of("unit:tailscaled.service"), "system service")
        self.assertEqual(permissions.kind_of("unit:app-thing-1.scope"), "scope")
        self.assertEqual(permissions.kind_of("some.session.helper"), "session")


class TakingEverythingBack(unittest.TestCase):
    """What "reset permissions" asks the service to block — the same list on both pages."""

    def test_only_those_that_hold_something_are_named(self):
        entries = [{"app_id": "firefox", "level": "internet"}, {"app_id": "org.gnome.Nautilus", "level": "local"},
                   {"app_id": "gedit", "level": "blocked"}, {"app_id": "unit:x.scope"}]
        self.assertEqual(permissions.holders(entries), ["firefox", "org.gnome.Nautilus"])

    def test_an_application_listed_twice_is_named_once(self):
        entries = [{"app_id": "firefox", "level": "internet"}, {"app_id": "firefox", "level": "internet"}]
        self.assertEqual(permissions.holders(entries), ["firefox"])

    def test_nothing_held_means_nothing_to_ask(self):
        self.assertEqual(permissions.holders([]), [])
        self.assertEqual(permissions.holders([{"app_id": "", "level": "internet"}]), [])

    def test_the_result_is_put_into_words(self):
        self.assertEqual(permissions.reset_text(0, []), "No application holds a permission.")
        self.assertEqual(permissions.reset_text(1, []), "1 permission taken back.")
        self.assertEqual(permissions.reset_text(3, []), "3 permissions taken back.")
        text = permissions.reset_text(1, ["firefox: not authorised"])
        self.assertIn("1 permission taken back", text)
        self.assertIn("firefox: not authorised", text)


if __name__ == "__main__":
    unittest.main()
