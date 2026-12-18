"""Which control groups an application id or a unit name stands for.

Found on the first real installation, once its owner used GNOME Terminal instead of Ptyxis:
a GNOME Terminal tab is a scope inside the terminal's own slice
(app.slice/app-org.gnome.Terminal.slice/vte-spawn-….scope), one level below where the
service looked. Two things followed. `grant-this-terminal` recorded a permission that
matched nothing, so the tab stayed blocked. And a permission for the terminal itself was
given to that slice — to every tab in it and every command in every tab, which is exactly
what must not happen.

The tree is a scratch directory standing in for /sys/fs/cgroup.
"""

import tempfile
import unittest
from pathlib import Path
from unittest import mock

from tests import ROOT  # noqa: F401
from privacyos_netpolicyd import ports
from privacyos_netpolicyd.ports import ScopeApps

APP = "user.slice/user-1000.slice/user@1000.service/app.slice"
TERMINAL = "app-org.gnome.Terminal.slice"
TAB = "vte-spawn-319dc455-6c79-4321-9a68-42a4e1b70ca5.scope"
OTHER_TAB = "vte-spawn-00000000-1111-2222-3333-444444444444.scope"
SERVER = "gnome-terminal-server.service"


class Tree(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name)
        self.units = self.root / "unit-files"
        self.units.mkdir()
        for patch in (mock.patch.object(ports, "CGROUP_ROOT", self.root),
                      mock.patch.object(ports, "SYSTEM_UNIT_DIRS", (self.units,))):
            patch.start()
            self.addCleanup(patch.stop)
        (self.root / APP).mkdir(parents=True)
        (self.root / "system.slice").mkdir()
        self.apps = ScopeApps(cache_seconds=0)

    def running(self, *parts: str) -> str:
        """A unit below the user's app.slice; returns its path as the firewall is given it."""
        path = self.root / APP / Path(*parts)
        path.mkdir(parents=True)
        return str(path.relative_to(self.root))

    def system(self, *parts: str) -> str:
        """A running unit of the system's, directly in system.slice or in a slice inside it."""
        path = self.root / "system.slice" / Path(*parts)
        path.mkdir(parents=True)
        return str(path.relative_to(self.root))


class TerminalTabsInTheTerminalsOwnSlice(Tree):
    def setUp(self):
        super().setUp()
        self.server = self.running(TERMINAL, SERVER)
        self.tab = self.running(TERMINAL, TAB)
        self.other = self.running(TERMINAL, OTHER_TAB)

    def test_a_tab_is_found_by_its_unit_name(self):
        self.assertEqual(self.apps.cgroups(f"unit:{TAB}"), [self.tab])

    def test_a_permission_for_the_terminal_is_for_the_terminal_not_for_its_tabs(self):
        """Not the slice: everything in it would be covered, every command in every tab."""
        self.assertEqual(self.apps.cgroups("org.gnome.Terminal"), [self.server])

    def test_each_tab_is_listed_so_that_it_can_be_authorised(self):
        known = self.apps.known()
        self.assertIn(f"unit:{TAB}", known)
        self.assertIn(f"unit:{OTHER_TAB}", known)
        self.assertTrue(known[f"unit:{TAB}"].startswith("Terminal tab"), known[f"unit:{TAB}"])

    def test_one_tab_is_not_another(self):
        self.assertEqual(self.apps.cgroups(f"unit:{OTHER_TAB}"), [self.other])

    def test_a_tab_that_was_closed_is_gone_at_the_next_look(self):
        (self.root / self.tab).rmdir()
        self.assertEqual(self.apps.cgroups(f"unit:{TAB}"), [])


class TheTabsThatAreOpen(Tree):
    """For the installer: the terminal tabs somebody has open now, so that it can name
    them — and keep them online, if asked — before a mode cuts them off."""

    def setUp(self):
        super().setUp()
        self.running(TERMINAL, SERVER)
        self.running(TERMINAL, TAB)
        self.running("ptyxis-spawn-0a0b0c0d-1111-2222-3333-444455556666.scope")
        self.running("app-gnome-firefox-10.scope")
        other = self.root / "user.slice/user-1001.slice/user@1001.service/app.slice" / TERMINAL / OTHER_TAB
        other.mkdir(parents=True)

    def test_tabs_and_only_tabs(self):
        self.assertEqual(self.apps.terminal_tabs(1000),
                         ["ptyxis-spawn-0a0b0c0d-1111-2222-3333-444455556666.scope", TAB])

    def test_of_that_user_and_nobody_else(self):
        self.assertEqual(self.apps.terminal_tabs(1001), [OTHER_TAB])
        self.assertEqual(self.apps.terminal_tabs(4242), [])

    def test_of_everybody_where_no_user_is_named(self):
        self.assertEqual(len(self.apps.terminal_tabs()), 3)


class WhatWasFoundBefore(Tree):
    def test_a_ptyxis_tab_directly_below_the_applications(self):
        tab = self.running("ptyxis-spawn-5b9885ed-9405-490d-a4ec-01c4947eba69.scope")
        self.assertEqual(self.apps.cgroups("unit:ptyxis-spawn-5b9885ed-9405-490d-a4ec-01c4947eba69.scope"), [tab])

    def test_an_application_started_by_the_desktop_a_snap_and_two_windows_of_one(self):
        first = self.running("app-gnome-org.gnome.Nautilus-4321.scope")
        second = self.running("app-gnome-org.gnome.Nautilus-9876.scope")
        snap = self.running("snap.firefox.firefox-0a1b2c3d-0000-4000-8000-000000000000.scope")
        self.assertEqual(sorted(self.apps.cgroups("org.gnome.Nautilus")), sorted([first, second]))
        self.assertEqual(self.apps.cgroups("firefox_firefox"), [snap])

    def test_ids_are_matched_whatever_their_case(self):
        scope = self.running("app-gnome-org.gnome.Nautilus-4321.scope")
        self.assertEqual(self.apps.cgroups("ORG.GNOME.nautilus"), [scope])


class ElectronCompanionScopes(Tree):
    def setUp(self):
        super().setUp()
        self.proc = self.root / "proc"
        patch = mock.patch.object(ports, "PROC_ROOT", self.proc)
        patch.start()
        self.addCleanup(patch.stop)
        self.original = self.running("app-gnome-chatgpt-120.scope")
        self.companion = self.running("app-org.chromium.Chromium-120.scope")
        (self.root / self.original / "cgroup.procs").write_text("121\n")
        (self.root / self.companion / "cgroup.procs").write_text("120\n122\n")
        self.parent(121, 120)

    def parent(self, pid, parent):
        directory = self.proc / str(pid)
        directory.mkdir(parents=True, exist_ok=True)
        (directory / "stat").write_text(f"{pid} (app (helper)) S {parent} 0 0\n")

    def test_the_application_permission_covers_both_live_scopes(self):
        self.assertEqual(set(self.apps.cgroups("chatgpt")), {self.original, self.companion})

    def test_an_unrelated_chromium_instance_is_not_given_the_permission(self):
        other = self.running("app-org.chromium.Chromium-900.scope")
        (self.root / other / "cgroup.procs").write_text("900\n")
        self.assertNotIn(other, self.apps.cgroups("chatgpt"))
        self.assertEqual(self.apps.cgroups("org.chromium.Chromium"), [other])

    def test_a_reused_pid_without_live_ancestry_is_not_an_association(self):
        self.parent(121, 1)
        self.assertEqual(self.apps.cgroups("chatgpt"), [self.original])

    def test_the_leader_must_still_run_in_the_companion(self):
        (self.root / self.companion / "cgroup.procs").write_text("122\n")
        self.assertEqual(self.apps.cgroups("chatgpt"), [self.original])

    def test_a_missing_or_empty_original_scope_is_not_an_association(self):
        (self.root / self.original / "cgroup.procs").unlink()
        self.assertEqual(self.apps.cgroups("chatgpt"), [self.original])

    def test_ambiguous_launch_scopes_are_not_guessed(self):
        self.running("app-gnome-something-else-120.scope")
        self.assertEqual(self.apps.cgroups("chatgpt"), [self.original])

    def test_descendants_can_be_more_than_one_generation_away(self):
        self.parent(121, 119)
        self.parent(119, 120)
        self.assertIn(self.companion, self.apps.cgroups("chatgpt"))

    def test_cycles_and_missing_processes_fail_closed(self):
        self.parent(121, 119)
        self.assertEqual(self.apps.cgroups("chatgpt"), [self.original])
        self.parent(119, 121)
        self.assertEqual(self.apps.cgroups("chatgpt"), [self.original])

    def test_explicit_unit_permissions_still_name_exactly_one_scope(self):
        self.assertEqual(self.apps.cgroups("unit:app-org.chromium.Chromium-120.scope"),
                         [self.companion])


class ApplicationsInASliceOfTheirOwn(Tree):
    def test_one_is_found_by_what_runs_in_its_slice(self):
        inner = self.running("app-gnome\\x2dsession\\x2dmanager.slice", "gnome-session-manager@ubuntu.service")
        self.assertEqual(self.apps.cgroups("gnome-session-manager"), [inner])

    def test_slices_inside_slices_are_followed(self):
        inner = self.running("app-org.example.Deep.slice", "app-org.example.Deep-part.slice", "worker.service")
        self.assertEqual(self.apps.cgroups("unit:worker.service"), [inner])

    def test_a_slice_is_not_a_unit_that_can_be_authorised_as_a_whole(self):
        self.running(TERMINAL, TAB)
        self.assertEqual(self.apps.cgroups(f"unit:{TERMINAL}"), [])

    def test_an_empty_slice_stands_for_nothing(self):
        self.running("app-org.example.Empty.slice")
        self.assertEqual(self.apps.cgroups("org.example.Empty"), [])

    def test_slices_are_followed_only_so_far(self):
        deep = ["app-a.slice", "app-a-b.slice", "app-a-b-c.slice", "app-a-b-c-d.slice", "app-a-b-c-d-e.slice",
                "app-a-b-c-d-e-f.slice"]
        self.running(*deep, "bottom.service")
        self.assertEqual(self.apps.cgroups("unit:bottom.service"), [])
        within = self.running(*deep[:ports.SLICE_DEPTH], "reachable.service")
        self.assertEqual(self.apps.cgroups("unit:reachable.service"), [within])

    def test_a_link_is_not_a_unit(self):
        elsewhere = self.root / "elsewhere.scope"
        elsewhere.mkdir()
        (self.root / APP / "vte-spawn-linked.scope").symlink_to(elsewhere)
        (self.root / APP / "app-linked.slice").symlink_to(self.root / "system.slice")
        self.system("inside.service")
        self.assertEqual(self.apps.cgroups("unit:vte-spawn-linked.scope"), [])
        self.assertNotIn("unit:vte-spawn-linked.scope", self.apps.known())


class AServiceNameIsTheSystemsFirst(Tree):
    """`unit:NAME.service` names a system service — a name that is root's to give. A unit of
    the same name in somebody's session must not be able to take the permission meant for it
    (and, where permissions are kept, keep taking it after every restart)."""

    def test_the_system_service_is_the_one_that_is_meant(self):
        system = self.system("systemd-timesyncd.service")
        self.running("systemd-timesyncd.service")                     # started in a session under that name
        self.assertEqual(self.apps.cgroups("unit:systemd-timesyncd.service"), [system])

    def test_also_while_the_system_service_is_not_running(self):
        (self.units / "systemd-timesyncd.service").write_text("[Service]\n")
        self.running("systemd-timesyncd.service")
        self.assertEqual(self.apps.cgroups("unit:systemd-timesyncd.service"), [])

    def test_a_service_of_the_users_own_that_the_system_does_not_have_is_found(self):
        own = self.running("my-sync.service")
        self.assertEqual(self.apps.cgroups("unit:my-sync.service"), [own])

    def test_a_system_service_that_runs_is_found_as_before(self):
        system = self.system("tailscaled.service")
        self.assertEqual(self.apps.cgroups("unit:tailscaled.service"), [system])

    def test_a_name_nobody_has_is_nothing(self):
        self.assertEqual(self.apps.cgroups("unit:no-such-thing.service"), [])

    def test_a_system_service_in_a_slice_of_its_own_is_found(self):
        """Found by the second review on the owner's machine: cups.service runs in
        system.slice/system-cups.slice — a permission for it matched nothing."""
        cups = self.system("system-cups.slice", "cups.service")
        self.running("cups.service")                                  # and one in a session does not get it
        self.assertEqual(self.apps.cgroups("unit:cups.service"), [cups])

    def test_an_instance_of_a_system_template_is_the_systems_too(self):
        (self.units / "postgresql@.service").write_text("[Service]\n")
        self.running("app-postgresql.slice", "postgresql@18-main.service")     # in a session, under that name
        self.assertEqual(self.apps.cgroups("unit:postgresql@18-main.service"), [])
        real = self.system("system-postgresql.slice", "postgresql@18-main.service")
        self.assertEqual(self.apps.cgroups("unit:postgresql@18-main.service"), [real])

    def test_an_instance_name_of_the_users_own_template_is_still_found(self):
        own = self.running("app-org.example.Tool.slice", "org.example.Tool@7.service")
        self.assertEqual(self.apps.cgroups("unit:org.example.Tool@7.service"), [own])


class WhereTheSystemDefinesItsUnits(unittest.TestCase):
    def test_every_place_systemd_reads_system_units_from_is_looked_at(self):
        """Not only the two everybody knows: a service written by a generator, or defined at
        run time, is the system's as well."""
        have = {str(path) for path in ports.SYSTEM_UNIT_DIRS}
        for directory in ("/etc/systemd/system", "/run/systemd/system", "/usr/lib/systemd/system",
                          "/usr/local/lib/systemd/system", "/run/systemd/generator", "/run/systemd/generator.early",
                          "/run/systemd/generator.late", "/run/systemd/transient", "/etc/systemd/system.control",
                          "/run/systemd/system.control", "/etc/systemd/system.attached",
                          "/run/systemd/system.attached"):
            self.assertIn(directory, have)


if __name__ == "__main__":
    unittest.main()
