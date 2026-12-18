"""What the application's pages say after something failed, or before an answer is in.

The pages' own classes need a display; what they decide does not. The decisions are tested
here, on the functions the pages call, and on the pages' methods with stand-ins for widgets.
"""

import unittest
from types import SimpleNamespace

from tests import ROOT  # noqa: F401
from privacyos import backend_client, macpolicy
from privacyos_control import permissions

ENFORCED = {"mode": "controlled", "enforced": True, "firewall": "active", "internet": "controlled"}


class TheResultOfWhatTheUserDid(unittest.TestCase):
    """It was overwritten by the page's next periodic refresh — within two seconds at most."""

    def setUp(self):
        self.now = [100.0]
        self.outcome = permissions.Outcome(seconds=20, clock=lambda: self.now[0])

    def test_it_stays_while_the_page_refreshes(self):
        self.outcome.say("Firefox: not changed — Not authorised.")
        for _ in range(5):
            self.now[0] += 2
            self.assertEqual(self.outcome.current(), "Firefox: not changed — Not authorised.")

    def test_it_goes_after_a_while(self):
        self.outcome.say("2 permissions taken back.")
        self.now[0] += 21
        self.assertEqual(self.outcome.current(), "")

    def test_the_next_thing_the_user_does_replaces_it(self):
        self.outcome.say("first")
        self.outcome.say("")
        self.assertEqual(self.outcome.current(), "")


class ResetWithoutAList(unittest.TestCase):
    """"Reset permissions" said "No application holds a permission." when it simply had no list."""

    HELD = [{"app_id": "firefox", "level": "internet"}, {"app_id": "x", "level": "blocked"}]

    def test_with_a_list_it_names_who_to_block(self):
        self.assertEqual(permissions.reset_request(self.HELD, known=True, error=""), (["firefox"], ""))

    def test_a_list_with_nobody_in_it_is_said_so(self):
        holders, message = permissions.reset_request([], known=True, error="")
        self.assertEqual(holders, [])
        self.assertEqual(message, "No application holds a permission.")

    def test_a_list_that_could_not_be_read_is_not_an_empty_list(self):
        holders, message = permissions.reset_request([], known=False, error="Not authorised.")
        self.assertEqual(holders, [])
        self.assertNotIn("No application holds", message)
        self.assertIn("could not be read", message)
        self.assertIn("Nothing was taken back", message)

    def test_neither_is_a_list_that_has_not_arrived(self):
        holders, message = permissions.reset_request([], known=False, error="")
        self.assertEqual(holders, [])
        self.assertNotIn("No application holds", message)
        self.assertIn("Nothing was taken back", message)


class ApplicationsBeforeTheListIsThere(unittest.TestCase):
    def view(self, known: bool, error: str = ""):
        from privacyos_control.pages.applications import ApplicationsPage
        page = SimpleNamespace(_permissions_error=error, _permissions_known=known, _entry=lambda app: None,
                               ctx=SimpleNamespace(status=ENFORCED, profile="development"))
        return ApplicationsPage._view(page, SimpleNamespace(app_id="firefox"))

    def test_a_row_is_not_called_blocked_before_the_service_has_said_anything(self):
        self.assertEqual(self.view(known=False)[0], "Unknown")

    def test_with_the_list_read_an_application_not_in_it_is_blocked(self):
        self.assertEqual(self.view(known=True)[0], "Blocked")

    def test_a_refused_list_is_unknown(self):
        self.assertEqual(self.view(known=False, error="Not authorised.")[0], "Unknown")


class TheTrialBar(unittest.TestCase):
    def test_a_problem_of_one_trial_is_not_shown_with_the_next(self):
        from privacyos_control.window import Window
        shown = []
        window = SimpleNamespace(ctx=SimpleNamespace(status=dict(ENFORCED)), _trial_left=12, _trial_timer=0,
                                 _trial_problem="Undoing the change failed: busy", _trial_show=lambda: shown.append(1))
        Window._trial_sync(window)                     # the status says: no trial any more
        self.assertEqual(window._trial_left, 0)
        self.assertEqual(window._trial_problem, "")


class TheRecordAfterAFailedRead(unittest.TestCase):
    def test_an_empty_record_read_later_is_not_still_called_unreadable(self):
        from privacyos_control.pages.activity import ActivityPage
        texts = []
        table = SimpleNamespace(update=lambda entries: None, set_empty_text=texts.append)
        page = SimpleNamespace(_blocked=table, _blocked_entries=[])
        ActivityPage._blocked_ready(page, False, backend_client.CallError("Timeout was reached"))
        self.assertIn("could not be read", texts[-1])
        ActivityPage._blocked_ready(page, True, ([],))
        self.assertNotIn("could not be read", texts[-1])
        self.assertEqual(texts[-1], ActivityPage.NOTHING_BLOCKED)


    def test_a_record_that_could_not_be_cleared_is_said_where_it_can_be_seen(self):
        # It was written into the text for "no entries" — which is hidden exactly when there
        # are entries, that is, whenever clearing failed.
        from privacyos_control.pages.activity import ActivityPage
        from privacyos_control import permissions as permlogic
        pending, note = [], {"text": "", "visible": False}
        label = SimpleNamespace(set_text=lambda text: note.update(text=text),
                                set_visible=lambda visible: note.update(visible=visible))
        page = SimpleNamespace(
            ctx=SimpleNamespace(backend=SimpleNamespace(call=lambda method, parameters, done: pending.append(done)),
                                why_not=lambda what: ""),
            _blocked=SimpleNamespace(update=lambda entries: None, set_empty_text=lambda text: None),
            _blocked_entries=[{"id": 1}], _log_note=label, _outcome=permlogic.Outcome())
        page._sync_note = lambda: ActivityPage._sync_note(page)
        ActivityPage._clear_log(page)
        pending.pop()(False, backend_client.CallError("Not authorised."))
        self.assertTrue(note["visible"])
        self.assertIn("was not cleared", note["text"])
        self.assertIn("Not authorised.", note["text"])


class WhatAnErrorReadsAs(unittest.TestCase):
    def test_the_bus_prefix_is_not_shown_to_the_user(self):
        self.assertEqual(backend_client.plain_message(
            "GDBus.Error:org.privacyos.NetPolicy1.Error.Failed: tunnel home: no such tunnel"),
            "tunnel home: no such tunnel")
        self.assertEqual(backend_client.plain_message(
            "GDBus.Error:org.freedesktop.DBus.Error.AccessDenied: Not authorised: SetMode"),
            "Not authorised: SetMode")

    def test_any_other_message_is_left_as_it_is(self):
        for text in ("Timeout was reached", "The network policy service is not running.", ""):
            self.assertEqual(backend_client.plain_message(text), text)


class StrictMode(unittest.TestCase):
    """It is the service that enforces it. The page calls it on when the running service
    says it is — not because a configuration file asks for it."""

    def test_enforced_by_the_running_service_it_is_on_and_says_what_that_means(self):
        text = macpolicy.strict_text(True, True)
        self.assertTrue(text.startswith("on"))
        self.assertIn("disconnected", text)

    def test_wanted_and_not_enforced_is_not_called_on(self):
        for enforced in (False, None):
            text = macpolicy.strict_text(True, enforced)
            self.assertFalse(text.startswith("on:"), text)
            self.assertIn("not enforced", text)

    def test_a_service_that_enforces_it_counts_whatever_this_users_files_say(self):
        self.assertTrue(macpolicy.strict_text(False, True).startswith("on"))

    def test_switched_off_it_is_just_off(self):
        self.assertEqual(macpolicy.strict_text(False, False), "off")
        self.assertEqual(macpolicy.strict_text(False, None), "off")


if __name__ == "__main__":
    unittest.main()
