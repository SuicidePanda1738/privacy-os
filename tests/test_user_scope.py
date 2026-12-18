"""The audit must describe the desktop user's session, whoever runs it.

Under sudo the process is root: root has no session bus, no user units and
its own (empty) dconf database, so user-scope facts have to come from the
invoking user. Without such a user nothing in that scope may be called
closed.
"""

import json
import unittest

from tests import ROOT  # noqa: F401  (puts lib/ on the path)
from privacyos import util
from privacyos.probe import services

CATALOG = {"components": [{
    "id": "x", "name": "X",
    "user_units": ["x.service"],
    "checks": [
        {"type": "gsettings", "schema": "org.example.x", "key": "enabled", "want": False},
        {"type": "file_absent_or_empty", "path": "~/.config/x/accounts.conf"},
    ],
}]}

STOPPED = {"LoadState": "loaded", "ActiveState": "inactive", "SubState": "dead",
           "UnitFileState": "disabled"}
RUNNING = {"LoadState": "loaded", "ActiveState": "active", "SubState": "running",
           "UnitFileState": "enabled"}


def facts(unit=STOPPED, setting_ok=True, **extra) -> dict:
    data = {
        "available": True, "user": "alice",
        "units": {"x.service": unit},
        "dbus": {}, "autostart_hidden": {}, "extensions": {},
        "checks": {
            "x/0": {"description": "org.example.x enabled = False", "ok": setting_ok,
                    "found": str(not setting_ok)},
            "x/1": {"description": "~/.config/x/accounts.conf has no entries", "ok": True,
                    "found": "absent"},
        },
        "timers": [],
    }
    data.update(extra)
    return data


class AuditUsesSessionFacts(unittest.TestCase):
    def test_a_running_user_unit_is_reported_running(self):
        [status] = services.audit(CATALOG, facts=facts(unit=RUNNING))
        self.assertEqual(status.state, services.RUNNING)

    def test_a_failing_user_setting_keeps_the_component_enabled(self):
        [status] = services.audit(CATALOG, facts=facts(setting_ok=False))
        self.assertEqual(status.state, services.ENABLED)
        self.assertIs(status.checks[0].ok, False)

    def test_everything_closed_in_the_session_is_disabled(self):
        [status] = services.audit(CATALOG, facts=facts())
        self.assertEqual(status.state, services.DISABLED)
        self.assertTrue(status.verified)

    def test_without_a_desktop_user_nothing_is_called_disabled(self):
        [status] = services.audit(CATALOG, facts=services.NO_USER)
        self.assertEqual(status.state, services.UNKNOWN)
        self.assertFalse(status.verified)
        self.assertIsNone(status.paths[0].open)
        self.assertEqual([c.ok for c in status.checks], [None, None])

    def test_a_check_missing_from_the_facts_is_unknown(self):
        partial = facts()
        del partial["checks"]["x/1"]
        [status] = services.audit(CATALOG, facts=partial)
        self.assertIsNone(status.checks[1].ok)
        self.assertEqual(status.state, services.UNKNOWN)

    def test_a_users_unit_is_placed_below_that_users_manager(self):
        manager = "/user.slice/user-1000.slice/user@1000.service"
        [status] = services.audit(CATALOG, facts=facts(unit=dict(STOPPED, UnitFileState="enabled", Slice="app.slice"),
                                                       manager_cgroup=manager))
        self.assertEqual(status.cgroups, ["user.slice/user-1000.slice/user@1000.service/app.slice/x.service"])
        self.assertEqual(status.unattributed, [])

    def test_without_knowing_the_manager_a_stopped_unit_is_placed_nowhere(self):
        # "app.slice/x.service" at the top of the tree would be somebody else's cgroup, or nobody's.
        [status] = services.audit(CATALOG, facts=facts(unit=dict(STOPPED, UnitFileState="enabled", Slice="app.slice")))
        self.assertEqual((status.cgroups, status.unattributed), ([], ["x.service"]))

    def test_a_running_unit_is_where_systemd_says_whatever_else_is_known(self):
        place = "/user.slice/user-1000.slice/user@1000.service/app.slice/x.service"
        [status] = services.audit(CATALOG, facts=facts(unit=dict(RUNNING, Slice="app.slice", ControlGroup=place)))
        self.assertEqual(status.cgroups, [place.strip("/")])

    def test_what_a_session_says_about_a_unit_is_data_not_a_path_to_trust(self):
        manager = "/user.slice/user-1000.slice/user@1000.service"
        for props in (dict(RUNNING, ControlGroup="/user.slice/../../etc/x.service"),
                      dict(RUNNING, ControlGroup="/a b/x.service"),
                      dict(STOPPED, UnitFileState="enabled", Slice="../up.slice"),
                      dict(STOPPED, UnitFileState="enabled", Slice="a b.slice")):
            [status] = services.audit(CATALOG, facts=facts(unit=props, manager_cgroup=manager))
            self.assertEqual(status.cgroups, [], props)

    def test_a_place_that_is_not_a_cgroup_path_is_not_taken_from_the_session(self):
        for bad in ("/user.slice/../../etc", "a b", 7, "/" + "x/" * 40):
            [status] = services.audit(CATALOG, facts=facts(
                unit=dict(STOPPED, UnitFileState="enabled", Slice="app.slice"), manager_cgroup=bad))
            self.assertEqual(status.cgroups, [], repr(bad))

    def test_user_timers_come_from_the_session_facts(self):
        found = services.unclassified_units(CATALOG, facts=facts(timers=["stray.timer"]))
        self.assertIn(("user", "stray.timer"), found)

    def test_known_user_timers_are_not_reported(self):
        catalog = {"components": [], "known_local_units": ["mine.timer"]}
        found = services.unclassified_units(catalog, facts=facts(timers=["mine.timer"]))
        self.assertNotIn(("user", "mine.timer"), found)

    def test_collected_facts_are_plain_json(self):
        collected = services.user_facts(CATALOG)
        self.assertEqual(collected, json.loads(json.dumps(collected)))
        self.assertTrue(collected["available"])
        self.assertEqual(set(collected["checks"]), {"x/0", "x/1"})

    def test_system_checks_are_never_delegated(self):
        catalog = {"components": [{"id": "y", "name": "Y", "checks": [
            {"type": "file_exists", "path": "/"}]}]}
        self.assertEqual(services.user_facts(catalog)["checks"], {})
        [status] = services.audit(catalog, facts=services.NO_USER)
        self.assertIs(status.checks[0].ok, True)


class InvokingUser(unittest.TestCase):
    def test_sudo_names_the_desktop_user(self):
        self.assertEqual(util.invoking_user({"SUDO_USER": "alice", "SUDO_UID": "1000"}),
                         ("alice", 1000))

    def test_root_running_sudo_is_not_a_desktop_user(self):
        self.assertIsNone(util.invoking_user({"SUDO_USER": "root", "SUDO_UID": "0"}))

    def test_a_plain_root_login_has_no_desktop_user(self):
        self.assertIsNone(util.invoking_user({}))

    def test_a_malformed_uid_is_rejected(self):
        self.assertIsNone(util.invoking_user({"SUDO_USER": "alice", "SUDO_UID": "1000; id"}))

    def test_pkexec_names_the_desktop_user_by_number(self):
        import os, pwd
        me = pwd.getpwuid(os.getuid())
        if me.pw_uid == 0:
            self.skipTest("needs an ordinary user")
        self.assertEqual(util.invoking_user({"PKEXEC_UID": str(me.pw_uid)}), (me.pw_name, me.pw_uid))

    def test_sudo_is_believed_before_pkexec(self):
        self.assertEqual(util.invoking_user({"SUDO_USER": "alice", "SUDO_UID": "1000", "PKEXEC_UID": "0"}),
                         ("alice", 1000))

    def test_what_sudo_says_is_not_overruled_by_a_pkexec_number(self):
        import os
        for sudo in ({"SUDO_USER": "root", "SUDO_UID": "0"}, {"SUDO_USER": "alice", "SUDO_UID": "x"},
                     {"SUDO_UID": "0"}):
            self.assertIsNone(util.invoking_user(dict(sudo, PKEXEC_UID=str(os.getuid() or 1000))), sudo)

    def test_a_pkexec_number_that_names_nobody_or_root_is_no_desktop_user(self):
        for value in ("0", "4294967294", "1000; id", "", "-1"):
            self.assertIsNone(util.invoking_user({"PKEXEC_UID": value}), value)

    def test_commands_for_the_session_drop_privileges_and_name_the_user_bus(self):
        argv = util.session_argv("alice", 1000, ["python3", "-m", "x"], extra_env={"A": "b"})
        self.assertEqual(argv[:4], ["runuser", "-u", "alice", "--"])
        self.assertIn("XDG_RUNTIME_DIR=/run/user/1000", argv)
        self.assertIn("DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1000/bus", argv)
        self.assertIn("A=b", argv)
        self.assertEqual(argv[-3:], ["python3", "-m", "x"])


if __name__ == "__main__":
    unittest.main()
