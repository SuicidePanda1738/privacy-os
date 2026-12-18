"""Permissions across a restart of the computer.

The specification: "Internet permissions should reset after reboot by default. Saved
permission preferences may be retained, but must not automatically become active unless
explicitly configured." So nothing is kept — and nothing written — unless
network.permissions_persist_across_reboot is switched on. Then the permissions given
without an end, to something whose name means the same after a restart (an application,
a system service — never a terminal tab), are written to a file of root's and taken up
again at the next start, before a mode is enforced. Whatever is wrong with that file, the
answer is the default: no permission.
"""

import json
import os
import stat
import tempfile
import unittest
from pathlib import Path

from tests import ROOT  # noqa: F401
from tests.test_engine import Case, FIREFOX, SETTINGS
from privacyos import config
from privacyos.policy.engine import Engine, EngineError
from privacyos_netpolicyd import kept as keptlib, settings as settingslib
from privacyos_netpolicyd.kept import KeptError, KeptPermissions, OtherProfile

TIMESYNC = "unit:systemd-timesyncd.service"
TAB = "unit:ptyxis-spawn-0a0b0c0d-1111-2222-3333-444455556666.scope"


class WhichPermissionsLast(Case):
    def test_one_given_without_an_end_to_an_application_or_a_system_service(self):
        self.engine.set_app_permission("firefox", "internet", {})
        self.engine.set_app_permission(TIMESYNC, "local", {})
        self.assertEqual(self.engine.lasting_permissions(), {"firefox": "internet", TIMESYNC: "local"})

    def test_not_one_with_an_end(self):
        self.engine.set_app_permission("firefox", "internet", {"duration_minutes": 15})
        self.engine.set_app_permission("org.gnome.Nautilus", "internet", {"until": "exit"})
        self.engine.set_app_permission("org.gnome.TextEditor", "internet", {"until": "reboot"})
        self.assertEqual(self.engine.lasting_permissions(), {})

    def test_never_a_terminal_tab_or_any_other_scope(self):
        """Its name is made up at every start: after a restart it would name nothing, or
        whatever happened to get the same name."""
        self.engine.set_app_permission(TAB, "internet", {})
        self.engine.set_app_permission("unit:run-u1234.scope", "internet", {})
        self.assertEqual(self.engine.lasting_permissions(), {})

    def test_taken_back_it_is_gone(self):
        self.engine.set_app_permission("firefox", "internet", {})
        self.engine.set_app_permission("firefox", "blocked", {})
        self.assertEqual(self.engine.lasting_permissions(), {})

    def test_only_a_service_among_the_units_and_not_one_whose_name_was_made_up_when_it_started(self):
        """`systemd-run` without --scope starts a service called run-u1234.service, and an
        application started over D-Bus one called dbus-:1.42-org.example@0.service: found by
        the review. After a restart such a name is nobody's, or somebody else's."""
        from privacyos.policy.engine import outlasts_a_restart
        for name in ("unit:tailscaled.service", "unit:systemd-timesyncd.service", "unit:my-sync.service",
                     "unit:gnome-session-manager@ubuntu.service", "org.gnome.Nautilus", "firefox_firefox"):
            self.assertTrue(outlasts_a_restart(name), name)
        for name in ("unit:run-u1234.service", "unit:run-p4321-i5432.service", "unit:run-r0a1b2c3d.service",
                     "unit:dbus-:1.42-org.gnome.Nautilus@0.service", "unit:user.slice", "unit:cups.socket",
                     "unit:fstrim.timer", "unit:home.mount", "unit:vte-spawn-0a0b.scope", "unit:session-3.scope"):
            self.assertFalse(outlasts_a_restart(name), name)

    def test_a_transient_service_can_hold_a_permission_but_it_is_not_kept(self):
        self.engine.set_app_permission("unit:run-u1234.service", "internet", {})
        self.assertEqual(self.engine.status()["authorized_apps"], 1)
        self.assertEqual(self.engine.lasting_permissions(), {})

    def test_until_the_restart_is_still_until_the_restart_after_the_service_restarted(self):
        self.engine.set_app_permission("firefox", "internet", {"until": "reboot"})
        state = json.loads(json.dumps(self.engine.export_state()))
        again = Engine(firewall=self.firewall, links=self.links, radios=self.radios, apps=self.apps,
                       settings=self.settings, clock=self.clock)
        again.import_state(state)
        self.assertEqual(again.list_app_permissions()[0]["level"], "internet")      # still held
        self.assertEqual(again.lasting_permissions(), {})                             # and still not kept


class TakingThemUpAgain(Case):
    def test_they_are_on_record_and_in_the_rules_once_a_mode_is_enforced(self):
        self.assertEqual(self.engine.adopt_permissions({"firefox": "internet"}), 1)
        self.assertEqual(self.engine.status()["authorized_apps"], 1)
        self.engine.set_mode("controlled")
        self.assertEqual(self.grants()[FIREFOX], ("internet", None))

    def test_with_a_mode_enforced_they_go_into_the_rules_at_once(self):
        self.engine.set_mode("controlled")
        self.engine.adopt_permissions({"firefox": "internet"})
        self.assertEqual(self.grants()[FIREFOX], ("internet", None))

    def test_one_bad_entry_and_none_is_taken(self):
        for bad in ({"firefox": "internet", "../../etc": "internet"},
                    {"firefox": "internet", TAB: "internet"},                 # a name that does not last
                    {"firefox": "internet", "org.gnome.Nautilus": "blocked"},
                    {"firefox": "internet", "org.gnome.Nautilus": "everything"},
                    {"firefox": ["internet"]}, {"firefox": None}, {7: "internet"},
                    ["firefox"], "firefox", None):
            with self.assertRaises(EngineError, msg=repr(bad)):
                self.engine.adopt_permissions(bad)
            self.assertEqual(self.engine.status()["authorized_apps"], 0, repr(bad))

    def test_if_the_rules_cannot_be_loaded_with_them_none_stays_on_record(self):
        self.engine.set_mode("controlled")
        self.firewall.fail = True
        with self.assertRaises(EngineError):
            self.engine.adopt_permissions({"firefox": "internet"})
        self.firewall.fail = False
        self.assertEqual(self.engine.status()["authorized_apps"], 0)
        self.assertEqual(self.engine.lasting_permissions(), {})

    def test_a_permission_this_run_already_holds_is_not_replaced(self):
        self.engine.set_app_permission("firefox", "local", {"duration_minutes": 5})
        self.assertEqual(self.engine.adopt_permissions({"firefox": "internet"}), 0)
        entry = next(e for e in self.engine.list_app_permissions() if e["app_id"] == "firefox")
        self.assertEqual((entry["level"], entry["temporary"]), ("local", True))

    def test_listeners_hear_of_it(self):
        heard = []
        self.engine.on_change(lambda: heard.append(1))
        self.engine.adopt_permissions({"firefox": "internet"})
        self.assertTrue(heard)


class WhatIsSaidAboutIt(Case):
    def entry(self, app_id="firefox") -> dict:
        return next(e for e in self.engine.list_app_permissions() if e["app_id"] == app_id)

    def test_nothing_is_called_kept_while_nothing_keeps_it(self):
        self.engine.set_app_permission("firefox", "internet", {})
        self.assertFalse(self.engine.status()["keeps_permissions"])
        self.assertFalse(self.entry()["kept"])

    def test_kept_is_said_of_what_is_on_disk_not_of_what_ought_to_be(self):
        self.engine.keeps_permissions = True
        self.engine.set_app_permission("firefox", "internet", {})
        self.assertFalse(self.entry()["kept"])                       # nobody has written it yet
        self.engine.kept_on_disk = {"firefox": "local"}              # an older level is what is there
        self.assertFalse(self.entry()["kept"])
        self.engine.kept_on_disk = {"firefox": "internet"}
        self.assertTrue(self.entry()["kept"])

    def test_with_keeping_on_a_lasting_permission_is_called_kept_and_the_others_are_not(self):
        self.engine.keeps_permissions = True
        self.engine.kept_on_disk = {"firefox": "internet"}
        self.engine.set_app_permission("firefox", "internet", {})
        self.engine.set_app_permission("org.gnome.Nautilus", "internet", {"until": "reboot"})
        self.apps.running[TAB] = ["user.slice/tab.scope"]
        self.engine.set_app_permission(TAB, "internet", {})
        self.assertTrue(self.engine.status()["keeps_permissions"])
        self.assertTrue(self.entry()["kept"])
        self.assertFalse(self.entry("org.gnome.Nautilus")["kept"])
        self.assertFalse(self.entry(TAB)["kept"])
        self.assertFalse(self.entry("org.gnome.TextEditor")["kept"])          # holds none

    def test_a_problem_with_keeping_is_part_of_the_notice(self):
        self.engine.keeping_notice = "Permissions could not be saved."
        self.assertIn("could not be saved", self.engine.status()["notice"])


class TheFile(unittest.TestCase):
    def setUp(self):
        self.scratch = tempfile.TemporaryDirectory()
        self.addCleanup(self.scratch.cleanup)
        self.path = Path(self.scratch.name) / "permissions.json"
        self.kept = KeptPermissions(self.path, "production")

    def test_what_is_saved_comes_back(self):
        self.kept.save({"firefox": "internet", TIMESYNC: "local"})
        self.assertEqual(self.kept.load(), {"firefox": "internet", TIMESYNC: "local"})

    def test_only_its_owner_can_read_it(self):
        self.kept.save({"firefox": "internet"})
        self.assertEqual(stat.S_IMODE(self.path.stat().st_mode), 0o600)

    def test_nothing_to_keep_means_no_file(self):
        self.kept.save({"firefox": "internet"})
        self.kept.save({})
        self.assertFalse(self.path.exists())
        self.assertIsNone(self.kept.load())

    def test_no_file_no_permissions_no_complaint(self):
        self.assertIsNone(self.kept.load())

    def test_saving_leaves_nothing_else_behind(self):
        self.kept.save({"firefox": "internet"})
        self.assertEqual(os.listdir(self.scratch.name), ["permissions.json"])

    def test_nor_does_a_save_that_fails(self):
        self.path.mkdir()                                  # the new file cannot take this one's place
        with self.assertRaises(OSError):
            self.kept.save({"firefox": "internet"})
        self.assertEqual(os.listdir(self.scratch.name), ["permissions.json"])

    def test_an_unfinished_file_left_by_a_crash_is_replaced_and_what_is_written_is_private(self):
        unfinished = Path(str(self.path) + ".new")
        unfinished.write_text("half of a")
        unfinished.chmod(0o644)
        self.kept.save({"firefox": "internet"})
        self.assertEqual(self.kept.load(), {"firefox": "internet"})
        self.assertEqual(stat.S_IMODE(self.path.stat().st_mode), 0o600)
        self.assertFalse(unfinished.exists())

    def test_a_link_in_the_place_of_the_unfinished_file_is_not_written_through(self):
        elsewhere = Path(self.scratch.name) / "elsewhere"
        elsewhere.write_text("somebody's file\n")
        Path(str(self.path) + ".new").symlink_to(elsewhere)
        self.kept.save({"firefox": "internet"})
        self.assertEqual(elsewhere.read_text(), "somebody's file\n")
        self.assertFalse(self.path.is_symlink())
        self.assertEqual(self.kept.load(), {"firefox": "internet"})

    def test_more_than_could_be_read_back_is_not_written(self):
        """Otherwise: called kept today, refused as too large at the next start."""
        many = {f"unit:{'x' * 180}-{number}.service": "internet" for number in range(2000)}
        with self.assertRaises(OSError):
            self.kept.save(many)
        self.assertFalse(self.path.exists())
        fewer = dict(list(many.items())[:200])
        self.kept.save(fewer)
        self.assertEqual(self.kept.load(), fewer)

    def test_a_write_that_takes_several_goes_is_finished(self):
        from unittest import mock
        real = os.write
        with mock.patch.object(keptlib.os, "write", lambda descriptor, data: real(descriptor, data[:7])):
            self.kept.save({"firefox": "internet", TIMESYNC: "local"})
        self.assertEqual(self.kept.load(), {"firefox": "internet", TIMESYNC: "local"})

    def synced(self, action) -> list[str]:
        """What was forced to disk while `action` ran: "file" and "directory" entries."""
        from unittest import mock
        seen = []
        real = os.fsync

        def recording(descriptor):
            seen.append("directory" if stat.S_ISDIR(os.fstat(descriptor).st_mode) else "file")
            return real(descriptor)
        with mock.patch.object(keptlib.os, "fsync", recording):
            action()
        return seen

    def test_a_save_is_forced_to_disk_file_first_then_its_name(self):
        self.assertEqual(self.synced(lambda: self.kept.save({"firefox": "internet"})), ["file", "directory"])

    def test_taking_the_last_one_back_is_forced_to_disk_too(self):
        """An unlink that is lost in a power cut would bring the permission back."""
        self.kept.save({"firefox": "internet"})
        self.assertEqual(self.synced(lambda: self.kept.save({})), ["directory"])
        self.kept.save({"firefox": "internet"})
        self.assertEqual(self.synced(self.kept.discard), ["directory"])

    def test_everything_of_it_can_be_removed(self):
        self.kept.save({"firefox": "internet"})
        for suffix in (".new", ".unreadable"):
            Path(str(self.path) + suffix).write_text("x")
        self.assertTrue(self.kept.discard_all())
        self.assertEqual(os.listdir(self.scratch.name), [])
        self.assertFalse(self.kept.discard_all())

    def test_everything_is_tried_even_if_one_of_them_cannot_be_removed(self):
        self.kept.save({"firefox": "internet"})
        Path(str(self.path) + ".new").mkdir()                 # unlink cannot remove a directory
        Path(str(self.path) + ".unreadable").write_text("x")
        with self.assertRaises(OSError):
            self.kept.discard_all()
        self.assertEqual(os.listdir(self.scratch.name), ["permissions.json.new"])

    def test_put_aside_is_put_aside_even_if_it_could_not_be_made_private(self):
        from unittest import mock
        self.path.write_text("not json")
        with mock.patch.object(keptlib.os, "fchmod", side_effect=OSError(1, "Operation not permitted")):
            self.assertIn("put aside", self.kept.set_aside())
        self.assertFalse(self.path.exists())

    def test_what_cannot_be_moved_or_removed_is_said_to_be_still_there(self):
        self.path.write_text("not json")
        os.chmod(self.scratch.name, 0o500)
        self.addCleanup(os.chmod, self.scratch.name, 0o700)
        if os.access(self.scratch.name, os.W_OK):
            self.skipTest("this user can write anywhere")
        self.assertIn("could not be moved", self.kept.set_aside())
        self.assertTrue(self.path.exists())

    def test_what_is_put_aside_is_private_whatever_it_was(self):
        self.path.write_text("not json")
        self.path.chmod(0o644)
        self.assertIn("put aside", self.kept.set_aside())
        aside = Path(str(self.path) + ".unreadable")
        self.assertEqual(stat.S_IMODE(aside.stat().st_mode), 0o600)
        self.assertFalse(self.path.exists())

    def test_a_link_is_removed_not_put_aside(self):
        elsewhere = Path(self.scratch.name) / "elsewhere.json"
        elsewhere.write_text("{}")
        self.path.symlink_to(elsewhere)
        self.assertIn("removed", self.kept.set_aside())
        self.assertEqual(os.listdir(self.scratch.name), ["elsewhere.json"])

    def refused(self) -> str:
        with self.assertRaises(KeptError) as caught:
            self.kept.load()
        self.assertNotIsInstance(caught.exception, OtherProfile)
        return str(caught.exception)

    def test_a_link_is_not_followed(self):
        elsewhere = Path(self.scratch.name) / "elsewhere.json"
        self.kept.save({"firefox": "internet"})
        self.path.rename(elsewhere)
        self.path.symlink_to(elsewhere)
        self.refused()

    def test_a_file_others_can_write_is_not_believed(self):
        self.kept.save({"firefox": "internet"})
        for mode in (0o620, 0o602, 0o666):
            self.path.chmod(mode)
            self.assertIn("written by others", self.refused())

    def test_a_file_of_another_owner_is_not_believed(self):
        self.kept.save({"firefox": "internet"})
        stranger = KeptPermissions(self.path, "production", owner=os.geteuid() + 1)
        with self.assertRaises(KeptError):
            stranger.load()

    def test_something_that_is_not_a_file_is_not_read(self):
        self.path.mkdir(mode=0o700)
        self.assertIn("not an ordinary file", self.refused())
        self.path.rmdir()
        os.mkfifo(self.path, 0o600)                    # opening it must not wait for a writer either
        self.assertIn("not an ordinary file", self.refused())

    def test_a_huge_file_is_not_read(self):
        self.path.write_text('{"version": 1, "profile": "production", "permissions": {}}' + " " * (1 << 20))
        self.path.chmod(0o600)
        self.assertIn("large", self.refused())

    def test_damage_of_any_kind(self):
        for text in ("", "not json", "[]", "null", '{"version": 2, "profile": "production", "permissions": {}}',
                     '{"version": true, "profile": "production", "permissions": {}}',
                     '{"profile": "production", "permissions": {}}',
                     '{"version": 1, "profile": "production"}',
                     '{"version": 1, "profile": "production", "permissions": ["firefox"]}',
                     '{"version": 1, "profile": "production", "permissions": {"firefox": 1}}',
                     '{"version": 1, "profile": 7, "permissions": {}}', "\xff\xfe"):
            self.path.write_bytes(text.encode("latin-1"))
            self.path.chmod(0o600)
            self.refused()

    def test_what_another_profile_saved_is_told_apart_from_damage(self):
        KeptPermissions(self.path, "development").save({"firefox": "internet"})
        with self.assertRaises(OtherProfile):
            self.kept.load()

    def test_discarding_says_whether_there_was_anything(self):
        self.assertFalse(self.kept.discard())
        self.kept.save({"firefox": "internet"})
        self.assertTrue(self.kept.discard())
        self.assertFalse(self.path.exists())


class AtStart(Case):
    def setUp(self):
        super().setUp()
        self.scratch = tempfile.TemporaryDirectory()
        self.addCleanup(self.scratch.cleanup)
        self.path = Path(self.scratch.name) / "permissions.json"
        self.kept = KeptPermissions(self.path, "development")

    def on_disk(self) -> dict | None:
        return json.loads(self.path.read_text())["permissions"] if self.path.exists() else None

    # ── the default: nothing is kept ─────────────────────────────────────
    def test_by_default_nothing_is_taken_up_and_nothing_is_written(self):
        self.kept.save({"firefox": "internet"})                     # left by a time when it was on
        note = keptlib.start(self.engine, self.kept, keep=False, resumed=False)
        self.assertEqual(self.engine.status()["authorized_apps"], 0)
        self.assertFalse(self.path.exists())                        # and it does not lie in wait
        self.assertIn("removed", note)
        self.engine.set_app_permission("firefox", "internet", {})
        self.assertFalse(self.path.exists())
        self.assertFalse(self.engine.status()["keeps_permissions"])

    def test_by_default_what_was_put_aside_or_left_unfinished_goes_too(self):
        for suffix in (".new", ".unreadable"):
            Path(str(self.path) + suffix).write_text("x")
        note = keptlib.start(self.engine, self.kept, keep=False, resumed=False)
        self.assertEqual(os.listdir(self.scratch.name), [])
        self.assertIn("removed", note)

    def test_by_default_and_with_nothing_there_nothing_is_said(self):
        self.assertEqual(keptlib.start(self.engine, self.kept, keep=False, resumed=False), "")

    # ── switched on ──────────────────────────────────────────────────────
    def test_after_a_restart_of_the_computer_they_are_in_force_again(self):
        self.kept.save({"firefox": "internet", TIMESYNC: "internet"})
        note = keptlib.start(self.engine, self.kept, keep=True, resumed=False)
        self.assertEqual(self.engine.lasting_permissions(), {"firefox": "internet", TIMESYNC: "internet"})
        self.assertTrue(self.engine.status()["keeps_permissions"])
        self.assertIn("2", note)
        self.engine.set_mode("controlled")
        self.assertEqual(self.grants()[FIREFOX], ("internet", None))

    def test_every_change_is_on_disk_at_once(self):
        keptlib.start(self.engine, self.kept, keep=True, resumed=False)
        self.assertIsNone(self.on_disk())
        self.engine.set_app_permission("firefox", "internet", {})
        self.assertEqual(self.on_disk(), {"firefox": "internet"})
        self.engine.set_app_permission("firefox", "local", {})
        self.assertEqual(self.on_disk(), {"firefox": "local"})
        self.engine.set_app_permission(TIMESYNC, "internet", {})
        self.assertEqual(self.on_disk(), {"firefox": "local", TIMESYNC: "internet"})
        self.engine.set_app_permission("firefox", "blocked", {})
        self.assertEqual(self.on_disk(), {TIMESYNC: "internet"})
        self.engine.set_app_permission(TIMESYNC, "blocked", {})
        self.assertIsNone(self.on_disk())

    def test_what_has_an_end_never_reaches_the_disk(self):
        keptlib.start(self.engine, self.kept, keep=True, resumed=False)
        self.engine.set_app_permission("firefox", "internet", {"duration_minutes": 5})
        self.engine.set_app_permission("org.gnome.Nautilus", "internet", {"until": "exit"})
        self.engine.set_app_permission("org.gnome.TextEditor", "internet", {"until": "reboot"})
        self.engine.set_app_permission(TAB, "internet", {})
        self.assertIsNone(self.on_disk())

    def test_a_lasting_permission_made_temporary_leaves_the_disk(self):
        keptlib.start(self.engine, self.kept, keep=True, resumed=False)
        self.engine.set_app_permission("firefox", "internet", {})
        self.engine.set_app_permission("firefox", "internet", {"duration_minutes": 5})
        self.assertIsNone(self.on_disk())

    def test_after_a_restart_of_the_service_only_what_it_resumed_counts(self):
        """The service's own state (under /run) is newer than the file: a permission taken
        back since must not come back from it."""
        self.kept.save({"firefox": "internet", "org.gnome.Nautilus": "internet"})
        self.engine.set_app_permission("firefox", "local", {})        # what the resumed state held
        note = keptlib.start(self.engine, self.kept, keep=True, resumed=True)
        self.assertEqual(self.engine.lasting_permissions(), {"firefox": "local"})
        self.assertEqual(self.on_disk(), {"firefox": "local"})
        self.assertEqual(note, "")

    def test_after_a_restart_of_the_service_a_file_nothing_stands_for_any_more_is_removed(self):
        """What the file holds is not known then — it may be older than the state that was
        resumed. With nothing lasting in force, nothing may be left on disk."""
        self.kept.save({"firefox": "internet"})
        keptlib.start(self.engine, self.kept, keep=True, resumed=True)
        self.assertFalse(self.path.exists())
        self.assertEqual(self.restarted().status()["authorized_apps"], 0)

    def test_switched_on_while_permissions_are_held_they_are_written_at_start(self):
        self.engine.set_app_permission("firefox", "internet", {})
        keptlib.start(self.engine, self.kept, keep=True, resumed=True)
        self.assertEqual(self.on_disk(), {"firefox": "internet"})

    # ── whatever is wrong, the answer is no permission ───────────────────
    def test_a_file_that_cannot_be_believed_gives_no_permission_and_is_put_aside(self):
        self.path.write_text("not json")
        self.path.chmod(0o600)
        note = keptlib.start(self.engine, self.kept, keep=True, resumed=False)
        self.assertEqual(self.engine.status()["authorized_apps"], 0)
        self.assertIn("could not be", note)
        self.assertIn("could not be", self.engine.status()["notice"])        # the owner is told why
        self.assertFalse(self.path.exists())
        self.assertEqual(Path(str(self.path) + ".unreadable").read_text(), "not json")
        self.assertIn("put aside", note)

    def test_one_entry_that_cannot_be_believed_and_none_is_taken(self):
        self.path.write_text(json.dumps({"version": 1, "profile": "development",
                                         "permissions": {"firefox": "internet", TAB: "internet"}}))
        self.path.chmod(0o600)
        keptlib.start(self.engine, self.kept, keep=True, resumed=False)
        self.assertEqual(self.engine.status()["authorized_apps"], 0)
        self.assertIn("could not be", self.engine.status()["notice"])

    def test_after_that_keeping_works_again(self):
        self.path.write_text("not json")
        self.path.chmod(0o600)
        keptlib.start(self.engine, self.kept, keep=True, resumed=False)
        self.engine.set_app_permission("firefox", "internet", {})
        self.assertEqual(self.on_disk(), {"firefox": "internet"})
        self.assertTrue(self.engine.status()["keeps_permissions"])

    def unwritable(self) -> None:
        os.chmod(self.scratch.name, 0o500)                    # as on a file system that went read-only
        self.addCleanup(os.chmod, self.scratch.name, 0o700)
        if os.access(self.scratch.name, os.W_OK):
            self.skipTest("this user can write anywhere")

    def test_a_file_that_can_neither_be_used_nor_moved_is_not_taken_for_gone(self):
        """Found by the second review: it was assumed to hold nothing. Refused today, it may
        be readable at the next start — with everything in it, whatever was blocked since."""
        self.path.write_text("not json")
        self.path.chmod(0o600)
        self.unwritable()
        note = keptlib.start(self.engine, self.kept, keep=True, resumed=False)
        self.assertIn("could not be moved", note)
        status = self.engine.status()
        self.assertFalse(status["keeps_permissions"])
        self.assertIn("could not be used", status["notice"])
        self.assertIn("could not be removed", status["notice"])
        self.assertIn("if it can be read at the next start", status["notice"])

    def test_what_another_profile_saved_and_cannot_be_removed_is_said_to_be_still_there(self):
        KeptPermissions(self.path, "production").save({"firefox": "internet"})
        self.unwritable()
        note = keptlib.start(self.engine, self.kept, keep=True, resumed=False)
        self.assertNotIn(": removed", note)
        self.assertIn("could not be removed", note)
        self.assertIn("refused", note)                        # under this profile, at every start
        self.assertEqual(self.engine.status()["authorized_apps"], 0)

    def test_something_unforeseen_while_taking_them_up_gives_none_and_does_not_stop_the_start(self):
        """Found by the second review: only the engine's own refusals were caught. Anything
        else left the start half done, with what the file held on record and nobody saving."""
        self.kept.save({"firefox": "internet"})
        self.engine.set_mode("controlled")
        real = self.links.names

        def failing():
            raise RuntimeError("the ip tool did not answer")
        self.links.names = failing
        note = keptlib.start(self.engine, self.kept, keep=True, resumed=False)        # must not raise
        self.links.names = real
        self.assertIn("could not be used", note)
        self.assertEqual(self.engine.lasting_permissions(), {})
        self.engine.set_app_permission(TIMESYNC, "internet", {})                      # and saving goes on
        self.assertEqual(self.on_disk(), {TIMESYNC: "internet"})

    def test_a_save_that_cannot_be_made_durable_is_a_save_that_failed(self):
        keptlib.start(self.engine, self.kept, keep=True, resumed=False)
        from unittest import mock
        with mock.patch.object(KeptPermissions, "_settle", side_effect=OSError(5, "Input/output error")):
            self.engine.set_app_permission("firefox", "internet", {})
        status = self.engine.status()
        self.assertFalse(status["keeps_permissions"])
        self.assertIn("None is kept now", status["notice"])
        self.assertFalse(self.path.exists())

    def test_by_default_a_file_that_cannot_be_removed_is_in_the_notice_not_only_in_the_log(self):
        self.kept.save({"firefox": "internet"})
        self.unwritable()
        note = keptlib.start(self.engine, self.kept, keep=False, resumed=False)
        self.assertIn("could not be removed", note)
        status = self.engine.status()
        self.assertIn("could not be removed", status["notice"])
        self.assertEqual((status["authorized_apps"], status["keeps_permissions"]), (0, False))

    def test_what_another_profile_saved_is_dropped_without_alarm(self):
        KeptPermissions(self.path, "production").save({"firefox": "internet"})
        note = keptlib.start(self.engine, self.kept, keep=True, resumed=False)
        self.assertEqual(self.engine.status()["authorized_apps"], 0)
        self.assertFalse(self.path.exists())
        self.assertIn("production", note)
        self.assertEqual(self.engine.status()["notice"], "")

    def restarted(self) -> Engine:
        """The computer restarted: a new engine, and the file as it was left."""
        again = Engine(firewall=self.firewall, links=self.links, radios=self.radios, apps=self.apps,
                       settings=self.settings, clock=self.clock)
        keptlib.start(again, KeptPermissions(self.path, "development"), keep=True, resumed=False)
        return again

    def test_a_save_that_fails_takes_the_older_file_away_so_that_nothing_taken_back_returns(self):
        """Found by the review: the disk fills up, a permission is taken back, the save fails —
        and after the restart the older file said that it was still there."""
        keptlib.start(self.engine, self.kept, keep=True, resumed=False)
        self.engine.set_app_permission("firefox", "internet", {})
        self.engine.set_app_permission("org.gnome.Nautilus", "internet", {})
        Path(str(self.path) + ".new").mkdir()                 # the new file cannot be created
        self.engine.set_app_permission("firefox", "blocked", {})
        status = self.engine.status()
        self.assertFalse(status["keeps_permissions"])
        self.assertIn("could not be saved", status["notice"])
        self.assertIn("None is kept now", status["notice"])
        self.assertFalse(self.path.exists())
        self.assertFalse(next(e for e in self.engine.list_app_permissions()
                              if e["app_id"] == "org.gnome.Nautilus")["kept"])
        self.assertEqual(self.restarted().status()["authorized_apps"], 0)

    def test_when_the_older_file_cannot_be_removed_either_the_owner_is_told_what_would_return(self):
        keptlib.start(self.engine, self.kept, keep=True, resumed=False)
        self.engine.set_app_permission("firefox", "internet", {})
        self.engine.set_app_permission("org.gnome.Nautilus", "internet", {})
        os.chmod(self.scratch.name, 0o500)                    # as on a file system that went read-only
        self.addCleanup(os.chmod, self.scratch.name, 0o700)
        if os.access(self.scratch.name, os.W_OK):
            self.skipTest("this user can write anywhere")
        self.engine.set_app_permission("firefox", "blocked", {})
        status = self.engine.status()
        self.assertFalse(status["keeps_permissions"])
        self.assertIn("could not be saved", status["notice"])
        self.assertIn("would be on record again", status["notice"])
        self.assertIn("firefox", status["notice"])            # the one that would come back, by name
        self.assertNotIn("would end with it", status["notice"])
        listed = {e["app_id"]: e for e in self.engine.list_app_permissions()}
        self.assertTrue(listed["org.gnome.Nautilus"]["kept"])           # it is on disk: that is true
        os.chmod(self.scratch.name, 0o700)
        self.engine.set_app_permission(TIMESYNC, "internet", {})        # the next change gets through
        status = self.engine.status()
        self.assertTrue(status["keeps_permissions"])
        self.assertEqual(status["notice"], "")
        self.assertEqual(set(self.on_disk()), {"org.gnome.Nautilus", TIMESYNC})

    def test_a_file_that_already_holds_what_is_in_force_is_not_written_again(self):
        """A state directory that cannot be written at start is no reason for alarm while
        nothing has to be written."""
        self.kept.save({"firefox": "internet"})
        os.chmod(self.scratch.name, 0o500)
        self.addCleanup(os.chmod, self.scratch.name, 0o700)
        keptlib.start(self.engine, self.kept, keep=True, resumed=False)
        status = self.engine.status()
        self.assertEqual((status["authorized_apps"], status["keeps_permissions"], status["notice"]), (1, True, ""))
        self.assertTrue(next(e for e in self.engine.list_app_permissions() if e["app_id"] == "firefox")["kept"])

    def test_after_a_failure_the_next_change_of_any_kind_tries_again(self):
        keptlib.start(self.engine, self.kept, keep=True, resumed=False)
        blocker = Path(str(self.path) + ".new")
        blocker.mkdir()
        self.engine.set_app_permission("firefox", "internet", {})
        self.assertFalse(self.engine.status()["keeps_permissions"])
        blocker.rmdir()
        self.engine.set_app_permission("org.gnome.Nautilus", "internet", {"duration_minutes": 5})   # nothing lasting changed
        self.assertTrue(self.engine.status()["keeps_permissions"])
        self.assertEqual(self.on_disk(), {"firefox": "internet"})

    def test_once_nothing_needs_saving_any_more_the_complaint_goes(self):
        keptlib.start(self.engine, self.kept, keep=True, resumed=False)
        Path(str(self.path) + ".new").mkdir()                 # no new file can be created, for good
        self.engine.set_app_permission("firefox", "internet", {})
        self.assertIn("could not be saved", self.engine.status()["notice"])
        self.engine.set_app_permission("firefox", "blocked", {})      # nothing lasting is left to save
        status = self.engine.status()
        self.assertEqual((status["notice"], status["keeps_permissions"]), ("", True))

    def test_the_note_about_a_file_that_could_not_be_used_goes_once_a_permission_is_given(self):
        self.path.write_text("not json")
        self.path.chmod(0o600)
        keptlib.start(self.engine, self.kept, keep=True, resumed=False)
        self.assertIn("could not be used", self.engine.status()["notice"])
        self.engine.set_app_permission("firefox", "internet", {"duration_minutes": 5})   # nothing to save: it stays
        self.assertIn("could not be used", self.engine.status()["notice"])
        self.engine.set_app_permission("firefox", "internet", {})
        self.assertEqual(self.engine.status()["notice"], "")

    def test_what_the_log_is_told(self):
        self.kept.save({"firefox": "internet"})
        self.engine.set_app_permission("firefox", "local", {"duration_minutes": 5})      # held by this run already
        note = keptlib.start(self.engine, self.kept, keep=True, resumed=False)
        self.assertNotIn("0 permissions", note)
        self.assertIn("already", note)

    def test_whoever_is_told_of_a_change_already_sees_whether_it_was_saved(self):
        """The service announces every change to the panel and the application. What it
        announces must not be the state from before the save was tried."""
        seen = []
        self.engine.on_change(lambda: seen.append(self.engine.status()["keeps_permissions"]))   # as the service does, first
        keptlib.start(self.engine, self.kept, keep=True, resumed=False)
        self.path.mkdir()                                                     # a save cannot replace this
        del seen[:]
        self.engine.set_app_permission("firefox", "internet", {})
        self.assertEqual(seen, [False])
        self.path.rmdir()
        self.engine.set_app_permission(TIMESYNC, "internet", {})
        self.assertEqual(seen, [False, True])

    def test_a_failure_of_any_kind_while_saving_is_a_notice_not_a_crash(self):
        keptlib.start(self.engine, self.kept, keep=True, resumed=False)

        def broken(_permissions):
            raise RuntimeError("something nobody foresaw")
        self.kept.save = broken
        self.engine.set_mode("controlled")
        self.engine.set_app_permission("firefox", "internet", {})             # must not raise
        self.assertEqual(self.grants()[FIREFOX], ("internet", None))
        self.assertFalse(self.engine.status()["keeps_permissions"])
        self.assertIn("could not be saved", self.engine.status()["notice"])

    def test_a_problem_while_saving_never_stops_the_change_itself(self):
        keptlib.start(self.engine, self.kept, keep=True, resumed=False)
        self.path.mkdir()                                                     # a save cannot replace this
        self.engine.set_mode("controlled")
        self.engine.set_app_permission("firefox", "internet", {})             # must not raise
        self.assertEqual(self.grants()[FIREFOX], ("internet", None))


class TheSetting(unittest.TestCase):
    def test_it_is_off_in_every_profile_as_shipped(self):
        """The shipped files, not this machine's own /etc/privacy-os/local.yaml — where its
        owner may well have switched it on."""
        from privacyos import paths
        defaults = config.read_yaml(paths.CONFIG_DIR / "defaults.yaml")
        self.assertIs(defaults["network"]["permissions_persist_across_reboot"], False)
        for profile in ("development", "production"):
            shipped = config.deep_merge(defaults, config.read_yaml(paths.CONFIG_DIR / f"{profile}.yaml"))
            self.assertIs(settingslib.from_config(shipped, dns_source=list)["keep_permissions"], False, profile)

    def test_only_a_plain_yes_switches_it_on(self):
        for value in (1, "true", "yes", [True], None):
            self.assertIs(settingslib.from_config({"network": {"permissions_persist_across_reboot": value}},
                                                  dns_source=list)["keep_permissions"], False, repr(value))

    def test_switched_on_it_reaches_the_service(self):
        cfg = config.load_config("production")
        cfg["network"]["permissions_persist_across_reboot"] = True
        self.assertIs(settingslib.from_config(cfg, dns_source=list)["keep_permissions"], True)

    def test_anything_but_yes_or_no_is_a_configuration_error(self):
        for value in ("sometimes", 1, 0, None, ["yes"]):
            cfg = config.load_config("production")
            cfg["network"]["permissions_persist_across_reboot"] = value
            with self.assertRaises(config.ConfigError, msg=repr(value)):
                config.validate_config(cfg)

    def test_the_settings_shipped_with_it_do_not_ask_for_it(self):
        self.assertNotIn("keep_permissions", SETTINGS)       # the engine tests run as the default does


class OnTheCommandLine(unittest.TestCase):
    ENTRY = {"app_id": "firefox", "level": "internet", "running": True, "enforcement": "enforced"}
    STATUS = {"mode": "controlled", "firewall": "active", "enforced": True, "internet": "controlled",
              "authorized_apps": 1, "profile": "development"}

    def status_text(self, **more) -> str:
        import contextlib
        import io
        from privacyos import netctl
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            netctl._show_status(dict(self.STATUS, **more))
        return out.getvalue()

    def test_a_kept_permission_is_marked_in_the_list_and_only_that(self):
        from privacyos import netctl
        self.assertIn("kept across restarts", netctl.format_app(dict(self.ENTRY, kept=True)))
        self.assertNotIn("kept", netctl.format_app(dict(self.ENTRY, kept=False)))
        self.assertNotIn("kept", netctl.format_app(self.ENTRY))                 # an older service

    def test_the_status_says_what_a_restart_does_to_permissions(self):
        self.assertRegex(self.status_text(keeps_permissions=False), r"permissions after restart\s+all end")
        kept = self.status_text(keeps_permissions=True)
        self.assertRegex(kept, r"permissions after restart\s+kept")
        self.assertIn("terminal tabs never", kept)

    def test_about_a_service_that_does_not_say_nothing_is_claimed(self):
        self.assertNotIn("after restart", self.status_text())

    def options(self, *arguments) -> dict:
        from privacyos import netctl
        args = netctl.build_parser().parse_args(["grant", "firefox", "internet", *arguments])
        return {key: value.unpack() for key, value in netctl.grant_options(args).items()}

    def test_a_permission_can_be_given_until_the_restart_or_until_the_application_exits(self):
        self.assertEqual(self.options(), {})
        self.assertEqual(self.options("--until", "restart"), {"until": "reboot"})
        self.assertEqual(self.options("--until", "exit"), {"until": "exit"})
        self.assertEqual(self.options("--minutes", "15"), {"duration_minutes": 15})

    def test_zero_minutes_is_refused_not_taken_for_no_end(self):
        """It used to send no option at all — a permission without an end, which is now
        the kind that is kept."""
        import contextlib
        import io
        from privacyos import netctl
        for bad in ("0", "-5", "soon"):
            with self.assertRaises(SystemExit), contextlib.redirect_stderr(io.StringIO()):
                netctl.build_parser().parse_args(["grant", "firefox", "internet", "--minutes", bad])

    def test_an_end_is_one_thing_not_two(self):
        import contextlib
        import io
        from privacyos import netctl
        with self.assertRaises(SystemExit), contextlib.redirect_stderr(io.StringIO()):
            netctl.build_parser().parse_args(["grant", "firefox", "internet", "--minutes", "5", "--until", "exit"])


if __name__ == "__main__":
    unittest.main()
