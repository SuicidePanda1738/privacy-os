"""The backend as it would be installed, staged into a scratch directory.

Nothing here needs root or touches the system: the installer's file-copying
step is pointed at a temporary directory and the result is inspected.
"""

import importlib.machinery
import importlib.util
import io
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest import mock
import xml.etree.ElementTree as ET
from pathlib import Path

from tests import ROOT
from privacyos import config
from privacyos.policy import ruleset
from privacyos_netpolicyd import authz, settings as settingslib


def load_script(path: Path):
    """Import a script as a module, leaving no bytecode cache next to it (the staged tree is checked)."""
    loader = importlib.machinery.SourceFileLoader(path.name.replace("-", "_"), str(path))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    module = importlib.util.module_from_spec(spec)
    previous, sys.dont_write_bytecode = sys.dont_write_bytecode, True
    try:
        loader.exec_module(module)
    finally:
        sys.dont_write_bytecode = previous
    return module


class Settings(unittest.TestCase):
    def test_development_profile_enforces_nothing_at_start_and_puts_changes_on_trial(self):
        cfg = config.load_config("development")
        settings = settingslib.from_config(cfg)
        self.assertEqual(settingslib.boot_mode(cfg), "none")
        self.assertGreaterEqual(settings["rollback"]["confirm_timeout_seconds"], 30)

    def test_no_local_subnet_is_approved_out_of_the_box(self):
        for profile in ("development", "production"):
            self.assertEqual(settingslib.from_config(config.load_config(profile))["approved_local_subnets"], [])

    def test_production_changes_are_final(self):
        settings = settingslib.from_config(config.load_config("production"))
        self.assertEqual(settings["rollback"]["confirm_timeout_seconds"], 0)

    def test_dns_servers_follow_the_resolver(self):
        settings = settingslib.from_config(config.load_config("development"), dns_source=lambda: ["192.0.2.53"])
        self.assertEqual(settings["dns_servers"](), ["192.0.2.53"])

    def test_only_what_holds_a_permission_may_ask_the_resolver_in_every_profile(self):
        for profile in ("development", "production"):
            settings = settingslib.from_config(config.load_config(profile))
            self.assertEqual(settings["resolver_stubs"], ["127.0.0.53", "127.0.0.54"], profile)

    def test_the_resolvers_addresses_can_be_taken_away_in_the_configuration(self):
        settings = settingslib.from_config({"network": {"resolver_stubs": []}})
        self.assertEqual(settings["resolver_stubs"], [])
        # ... and what is not a list of them is none, said in the log, not a crash.
        with mock.patch("sys.stderr", new_callable=io.StringIO) as said:
            settings = settingslib.from_config({"network": {"resolver_stubs": "127.0.0.53"}})
        self.assertEqual(settings["resolver_stubs"], [])
        self.assertIn("resolver_stubs", said.getvalue())

    def test_blocked_attempts_are_logged_unless_switched_off(self):
        cfg = config.load_config("development")
        self.assertEqual(settingslib.from_config(cfg)["log_group"], cfg["monitoring"]["nflog_group"])
        cfg["monitoring"]["enabled"] = False
        self.assertIsNone(settingslib.from_config(cfg)["log_group"])

    def test_an_unknown_boot_mode_means_radio_silence(self):
        self.assertEqual(settingslib.boot_mode({"network": {"boot_mode": "wide-open"}}), "silent")

    def test_vpn_cannot_be_a_boot_mode_yet(self):
        self.assertEqual(settingslib.boot_mode({"network": {"boot_mode": "vpn"}}), "silent")


class StartUp(unittest.TestCase):
    def test_nothing_enforced_and_nothing_configured_stays_off(self):
        self.assertEqual(settingslib.startup_mode("none", {"present": False, "mode": None}), "none")

    def test_the_configured_boot_mode_is_applied(self):
        self.assertEqual(settingslib.startup_mode("local", {"present": False, "mode": None}), "local")

    def test_rules_left_by_a_previous_run_are_taken_over_not_abandoned(self):
        self.assertEqual(settingslib.startup_mode("none", {"present": True, "mode": "controlled"}), "controlled")

    def test_leftover_rules_of_unknown_shape_mean_radio_silence(self):
        self.assertEqual(settingslib.startup_mode("none", {"present": True, "mode": None}), "silent")
        self.assertEqual(settingslib.startup_mode("none", {"present": True, "mode": "vpn"}), "silent")

    def test_the_boot_placeholder_gives_way_to_the_configured_mode(self):
        boot = {"present": True, "mode": "boot"}
        self.assertEqual(settingslib.startup_mode("local", boot), "local")
        self.assertEqual(settingslib.startup_mode("controlled", boot), "controlled")
        self.assertEqual(settingslib.startup_mode("silent", boot), "silent")

    def test_a_boot_placeholder_without_a_configured_mode_stays_closed(self):
        self.assertEqual(settingslib.startup_mode("none", {"present": True, "mode": "boot"}), "silent")

    def test_a_restart_never_loosens_what_is_in_force(self):
        self.assertEqual(settingslib.startup_mode("controlled", {"present": True, "mode": "silent"}), "silent")
        self.assertEqual(settingslib.startup_mode("local", {"present": True, "mode": "controlled"}), "local")


class Authorisation(unittest.TestCase):
    def action(self, method, args=(), mode="controlled"):
        return authz.action_for(method, args, mode, physical=lambda name: name in ("enp3s0", "wlp2s0"))

    def test_switching_off_a_tunnel_or_virtual_interface_is_not_a_restriction(self):
        # Taking tailscale0 or a hand-started wg0 down sends traffic back to the physical link.
        for name in ("tailscale0", "wg0", "docker0", "nosuchdevice"):
            self.assertEqual(self.action("SetInterfaceEnabled", (name, False)), "manage-interfaces", name)
        self.assertEqual(self.action("SetInterfaceEnabled", ("wlp2s0", False)), "restrict")
        # and without knowing what a device is, nothing is assumed to be harmless
        self.assertEqual(authz.action_for("SetInterfaceEnabled", ("enp3s0", False), "controlled"),
                         "manage-interfaces")

    def test_what_other_users_did_is_not_part_of_the_state_everyone_may_read(self):
        self.assertEqual(self.action("GetStatus"), "read")
        for method in ("GetActivity", "ListAppPermissions", "ListTunnels"):
            self.assertEqual(self.action(method, (100,)), "read-details", method)

    def test_tightening_needs_no_password_loosening_does(self):
        self.assertEqual(self.action("SetMode", ("silent",)), "restrict")
        self.assertEqual(self.action("SetMode", ("local",)), "restrict")
        self.assertEqual(self.action("SetMode", ("controlled",), mode="local"), "set-mode")
        self.assertEqual(self.action("SetMode", ("local",), mode="silent"), "set-mode")
        self.assertEqual(self.action("SetMode", ("vpn",), mode="controlled"), "set-mode")

    def test_a_change_that_opens_anything_is_not_tightening(self):
        # Leaving VPN Only for Local Network Only takes the internet away but gives applications
        # the local network directly, outside the tunnel. That is not a restriction.
        self.assertEqual(self.action("SetMode", ("local",), mode="vpn"), "set-mode")
        self.assertEqual(self.action("SetMode", ("controlled",), mode="vpn"), "set-mode")
        self.assertEqual(self.action("SetMode", ("silent",), mode="vpn"), "restrict")
        self.assertEqual(self.action("SetMode", ("silent",), mode="local"), "restrict")
        self.assertEqual(self.action("SetMode", ("local",), mode="controlled"), "restrict")
        for mode in ("silent", "local", "controlled", "vpn"):
            self.assertEqual(self.action("SetMode", (mode,), mode=mode), "set-mode", mode)   # no change

    def test_turning_enforcement_on_counts_as_tightening(self):
        for mode in ("silent", "local", "controlled"):
            self.assertEqual(self.action("SetMode", (mode,), mode="none"), "restrict")

    def test_an_unknown_mode_is_treated_as_loosening(self):
        self.assertEqual(self.action("SetMode", ("bogus",)), "set-mode")
        self.assertEqual(self.action("SetMode", ()), "set-mode")

    def test_blocking_an_application_needs_no_password_granting_does(self):
        self.assertEqual(self.action("SetAppPermission", ("firefox", "blocked", {})), "restrict")
        self.assertEqual(self.action("SetAppPermission", ("firefox", "internet", {})), "manage-app-permissions")
        self.assertEqual(self.action("SetAppPermission", ("firefox",)), "manage-app-permissions")

    def test_switching_hardware_off_needs_no_password(self):
        self.assertEqual(self.action("SetRadioEnabled", ("wifi", False)), "restrict")
        self.assertEqual(self.action("SetRadioEnabled", ("wifi", True)), "manage-interfaces")
        self.assertEqual(self.action("SetInterfaceEnabled", ("enp3s0", False)), "restrict")

    def test_confirming_keeps_restrictions_reverting_lifts_them(self):
        self.assertEqual(self.action("ConfirmChange"), "restrict")
        self.assertEqual(self.action("RevertChange"), "set-mode")
        self.assertEqual(self.action("StopMaintenance"), "restrict")
        self.assertEqual(self.action("StartMaintenance", (15,)), "maintenance")
        self.assertEqual(self.action("Deactivate"), "deactivate")
        self.assertEqual(self.action("EmergencyDisconnect"), "emergency-disconnect")

    def test_clearing_the_activity_log_is_its_own_action(self):
        self.assertEqual(self.action("ClearActivity"), "clear-activity")

    def test_tunnels_are_changed_only_with_a_password(self):
        for method in ("ImportTunnel", "RemoveTunnel", "ConnectTunnel", "DisconnectTunnel"):
            self.assertEqual(self.action(method, ("home",)), "manage-vpn", method)

    def test_the_mac_policy_is_changed_only_with_a_password(self):
        # Towards more randomisation as well: networks that know this computer by its
        # address (a filter, a fixed lease) stop knowing it.
        for policy in (("random", "random", True), ("off", "off", False)):
            self.assertEqual(self.action("SetMacPolicy", policy), "manage-mac", policy)

    def test_a_new_address_for_one_interface_needs_it_too(self):
        """Found by an independent read: it was free for the session, as switching an interface
        on is. But it rewrites NetworkManager's configuration, has it read again and changes
        what the network takes this computer for — and could be asked for over and over."""
        self.assertEqual(self.action("RegenerateMac", ("wlp2s0",)), "manage-mac")

    def test_what_the_firewall_gives_a_cgroup_is_for_the_person_at_the_keyboard(self):
        # It tells which services hold a permission: as much as the permission list does.
        self.assertEqual(self.action("Reach", (["system.slice/avahi-daemon.service"],)), "read-details")

    def test_unknown_methods_have_no_action(self):
        self.assertIsNone(self.action("Reboot"))


class SavedState(unittest.TestCase):
    def setUp(self):
        from privacyos_netpolicyd.statefile import StateFile
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name) / "run" / "state.json"
        self.file = StateFile(self.path)

    def test_what_is_saved_is_what_is_loaded(self):
        state = {"version": 1, "mode": "controlled", "permissions": {"firefox": {"level": "internet"}}}
        self.assertTrue(self.file.save(state))
        self.assertEqual(self.file.load(), state)

    def test_the_file_is_private_to_root(self):
        self.file.save({"version": 1})
        self.assertEqual(self.path.stat().st_mode & 0o777, 0o600)

    def test_no_file_means_no_state(self):
        self.assertIsNone(self.file.load())

    def test_a_damaged_file_is_ignored_not_fatal(self):
        self.path.parent.mkdir(parents=True)
        for junk in ("{not json", "[1, 2]", ""):
            self.path.write_text(junk)
            self.assertIsNone(self.file.load(), repr(junk))

    def test_a_directory_that_cannot_be_written_is_reported_not_fatal(self):
        from privacyos_netpolicyd.statefile import StateFile
        self.assertFalse(StateFile("/proc/privacy-os-nonexistent/state.json").save({"version": 1}))

    def test_saved_state_of_any_shape_never_stops_the_service_from_starting(self):
        from privacyos.policy.engine import Engine
        from privacyos_netpolicyd.statefile import resume

        class Nothing:
            def __getattr__(self, name):
                return lambda *args, **kwargs: []
        for odd in ({"version": 1, "mode": "controlled", "permissions": {}, "trial": {"restore": {"mode": "none", "links": 7}, "deadline": 1}},
                    {"version": 1, "mode": "controlled", "permissions": {"firefox": {"level": "internet", "expires": []}}},
                    {"version": 1, "mode": "controlled", "permissions": {}, "local_subnets": 5},
                    {"version": 1, "mode": ["controlled"], "permissions": {}}):
            self.file.save(odd)
            engine = Engine(firewall=Nothing(), links=Nothing(), radios=Nothing(), apps=Nothing(), settings={})
            resumed, message = resume(engine, self.file)        # must not raise, whatever is in the file
            self.assertFalse(resumed, odd)
            self.assertIn("not used", message, odd)
            self.assertEqual(engine.mode, "none", odd)

    def resumed_with(self, firewall):
        from privacyos.policy.engine import Engine
        from privacyos_netpolicyd.statefile import resume
        from tests.test_engine import Apps, Links, Radios
        log = []
        self.file.save({"version": 1, "profile": "development", "mode": "controlled",
                        "permissions": {"firefox": {"level": "internet", "expires": None}}})
        engine = Engine(firewall=firewall, links=Links(log), radios=Radios(log), apps=Apps(), settings={})
        return engine, resume(engine, self.file)

    def test_resuming_says_that_it_resumed(self):
        from tests.test_engine import Firewall
        engine, (resumed, message) = self.resumed_with(Firewall([]))
        self.assertTrue(resumed)
        self.assertEqual(message, "resumed saved state: mode controlled")

    def test_a_state_that_was_taken_over_is_not_called_unused_because_its_rules_did_not_load(self):
        """What follows a start "without saved state" — the boot mode, the permissions kept
        for after a restart of the computer — must not follow this."""
        from tests.test_engine import Firewall
        firewall = Firewall([])
        firewall.fail = True
        engine, (resumed, message) = self.resumed_with(firewall)
        self.assertTrue(resumed)
        self.assertEqual(engine.mode, "controlled")
        self.assertIn("resumed", message)
        self.assertIn("no ruleset could be loaded", message)          # the error, in the firewall's words
        self.assertNotIn("not used", message)

    def test_removing_the_backend_removes_what_it_would_resume(self):
        # Otherwise a reinstall in the same boot re-enforces the old mode at once,
        # with no trial — and after "It loads no firewall rule".
        text = (ROOT / "modules/network.sh").read_text()
        removal = text[text.index("network_remove() {"):]
        removal = removal[:removal.index("\n}\n")]
        self.assertIn("/run/privacy-os/state.json", removal)
        self.assertIn("/run/privacy-os/restore.json", removal)
        # Nor may it begin, after the next restart, with the permissions this one kept
        # (the rehearsal removes a real installation and looks for the file).
        for name in ("permissions.json", "permissions.json.new", "permissions.json.unreadable"):
            self.assertIn(f"/var/lib/privacy-os/{name}", removal)
        # Nor start the way --enforce-from-boot set this one up. The administrator's own
        # local.yaml is not ours to remove.
        self.assertIn("/etc/privacy-os/installer.yaml", removal)
        self.assertNotIn("local.yaml", removal.replace("administrator's\n    # local.yaml", ""))

    def test_clearing_removes_it(self):
        self.file.save({"version": 1})
        self.file.clear()
        self.assertFalse(self.path.exists())
        self.file.clear()                                   # and can be repeated


class AFirstInstallation(unittest.TestCase):
    """A first installation does not begin with the permissions an earlier one kept. This
    version's own removal deletes them — but an earlier version's does not know the file,
    and the administrator's /etc/privacy-os/local.yaml, which may ask for keeping, is never
    removed by anything."""

    def forgotten(self, installed: bool, dry_run: bool = False) -> tuple[list[str], str]:
        with tempfile.TemporaryDirectory() as scratch:
            kept = Path(scratch) / "permissions.json"
            for name in ("permissions.json", "permissions.json.new", "permissions.json.unreadable"):
                (Path(scratch) / name).write_text("{}")
            if installed:
                (Path(scratch) / "system-files.list").write_text("/usr/lib/privacy-os/x\n")
            script = '''
                POS_ROOT="$1"; POS_DRY_RUN="$4"; POS_ASSUME_YES=1
                . "$POS_ROOT/modules/lib.sh"; . "$POS_ROOT/modules/network.sh"
                POS_SYSTEM_LIST="$2"; POS_NETWORK_KEPT="$3"
                network_forget_kept_of_an_earlier_installation
            '''
            done = subprocess.run(["bash", "-c", script, "forget", str(ROOT), f"{scratch}/system-files.list",
                                   str(kept), "1" if dry_run else "0"], capture_output=True, text=True)
            self.assertEqual(done.returncode, 0, done.stderr)
            return sorted(p.name for p in Path(scratch).glob("permissions.json*")), done.stdout

    def test_what_an_earlier_installation_kept_is_removed_and_said(self):
        left, said = self.forgotten(installed=False)
        self.assertEqual(left, [])
        self.assertIn("earlier installation", said)

    def test_over_an_existing_installation_nothing_is_removed(self):
        """An upgrade: the running service's permissions are its own."""
        left, said = self.forgotten(installed=True)
        self.assertEqual(left, ["permissions.json", "permissions.json.new", "permissions.json.unreadable"])
        self.assertEqual(said.strip(), "")

    def test_a_dry_run_removes_nothing_and_says_what_it_would(self):
        left, said = self.forgotten(installed=False, dry_run=True)
        self.assertEqual(len(left), 3)
        self.assertIn("dry-run", said)

    def staged_over(self, installed_before: bool) -> bool:
        """Is a kept file still there after the real staging step ran into a scratch root?"""
        with tempfile.TemporaryDirectory() as scratch:
            if installed_before:
                done = subprocess.run(["bash", "-c", STAGE, "stage", str(ROOT), scratch], capture_output=True, text=True)
                self.assertIn("STAGED", done.stdout, done.stderr)
            kept = Path(scratch) / "var/lib/privacy-os/permissions.json"
            kept.parent.mkdir(parents=True, exist_ok=True)
            kept.write_text("{}")
            done = subprocess.run(["bash", "-c", STAGE, "stage", str(ROOT), scratch], capture_output=True, text=True)
            self.assertIn("STAGED", done.stdout, done.stderr)
            return kept.exists()

    def test_installing_does_it_itself_whichever_installer_calls_it(self):
        self.assertFalse(self.staged_over(installed_before=False))

    def test_and_leaves_the_file_of_the_installation_it_is_upgrading(self):
        self.assertTrue(self.staged_over(installed_before=True))


class SystemUnits(unittest.TestCase):
    def test_a_running_system_service_is_found_by_its_unit_name(self):
        from privacyos_netpolicyd.ports import ScopeApps
        if not Path("/sys/fs/cgroup/system.slice/systemd-journald.service").is_dir():
            self.skipTest("no systemd-journald cgroup here")
        apps = ScopeApps(roots=[])
        self.assertEqual(apps.cgroups("unit:systemd-journald.service"),
                         ["system.slice/systemd-journald.service"])

    def test_a_unit_that_is_not_running_has_no_cgroup(self):
        from privacyos_netpolicyd.ports import ScopeApps
        self.assertEqual(ScopeApps(roots=[]).cgroups("unit:no-such-thing.service"), [])


STAGE = ('set -euo pipefail; POS_ROOT="$1"; POS_DRY_RUN=0; POS_ASSUME_YES=1; '
         '. "$POS_ROOT/modules/lib.sh"; . "$POS_ROOT/modules/network.sh"; '
         'network_stage_files "$2" development; echo STAGED')


class Reinstall(unittest.TestCase):
    """Installing over an existing installation (found on the second real install:
    the installer stopped silently after copying files)."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="pos-restage-")
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.root = Path(self.tmp)
        self.list = self.root / "var/lib/privacy-os/system-files.list"

    def stage(self, locale: str = "en_US.UTF-8") -> subprocess.CompletedProcess:
        env = dict(os.environ, LANG=locale, LC_ALL=locale)
        return subprocess.run(["bash", "-c", STAGE, "stage", str(ROOT), self.tmp],
                              capture_output=True, text=True, env=env)

    def test_installing_over_an_older_one_clears_the_cache_files_it_left(self):
        # An older version's commands wrote __pycache__ next to the modules when root ran them.
        # Nobody listed those files; installing over them must not leave them (found when the
        # upgrade from 0.2.1 was rehearsed on a real system).
        with tempfile.TemporaryDirectory() as tmp:
            first = subprocess.run(["bash", "-c", STAGE, "stage", str(ROOT), tmp], capture_output=True, text=True)
            self.assertIn("STAGED", first.stdout, first.stderr)
            stale = Path(tmp) / "usr/lib/privacy-os/lib/privacyos/__pycache__"
            stale.mkdir()
            (stale / "netctl.cpython-314.pyc").write_bytes(b"old")
            second = subprocess.run(["bash", "-c", STAGE, "stage", str(ROOT), tmp], capture_output=True, text=True)
            self.assertIn("STAGED", second.stdout, second.stderr)
            self.assertEqual([str(p) for p in Path(tmp).rglob("__pycache__")], [])

    def test_a_second_installation_runs_to_the_end(self):
        for locale in ("en_US.UTF-8", "C"):
            first, second = self.stage(locale), self.stage(locale)
            self.assertEqual(first.returncode, 0, first.stderr)
            self.assertEqual(second.returncode, 0, f"{locale}: {second.stderr}")
            self.assertIn("STAGED", second.stdout, locale)
            self.assertEqual(second.stderr, "", locale)

    def test_the_file_list_stays_complete_and_no_scratch_file_is_left(self):
        self.stage()
        before = self.list.read_text()
        self.stage()
        self.assertEqual(self.list.read_text(), before)
        self.assertFalse(self.list.with_name(self.list.name + ".new").exists())

    def test_files_of_an_older_version_are_removed_on_upgrade(self):
        self.stage()
        stale = self.root / "usr/lib/privacy-os/lib/privacyos/retired_module.py"
        stale.write_text("# shipped by an older version\n")
        with self.list.open("a") as handle:
            handle.write("/usr/lib/privacy-os/lib/privacyos/retired_module.py\n")
        self.assertEqual(self.stage().returncode, 0)
        self.assertFalse(stale.exists())
        self.assertNotIn("retired_module", self.list.read_text())

    def test_an_entry_outside_our_directories_is_never_deleted(self):
        self.stage()
        outsider = self.root / "home/someone/notes.txt"
        outsider.parent.mkdir(parents=True)
        outsider.write_text("not ours\n")
        with self.list.open("a") as handle:
            handle.write("/home/someone/notes.txt\n")
        self.assertEqual(self.stage().returncode, 0)
        self.assertTrue(outsider.exists())


class InstallerFailures(unittest.TestCase):
    def test_a_failing_step_is_named_instead_of_ending_in_silence(self):
        script = ('POS_ROOT="$1"; . "$POS_ROOT/modules/lib.sh"; POS_DRY_RUN=0; pos_trap; '
                  'broken() { POS_CURRENT_STEP="copying files"; false; echo unreachable; }; broken')
        done = subprocess.run(["bash", "-c", script, "fail", str(ROOT)], capture_output=True, text=True)
        self.assertNotEqual(done.returncode, 0)
        self.assertNotIn("unreachable", done.stdout)
        self.assertIn("copying files", done.stderr)
        self.assertIn("--rollback", done.stdout + done.stderr)


class PrivacyMode(unittest.TestCase):
    """./install.sh --privacy as an ordinary user: everything short of changing the system."""

    def install(self, *arguments: str) -> subprocess.CompletedProcess:
        return subprocess.run([str(ROOT / "install.sh"), "--privacy", *arguments],
                              capture_output=True, text=True)

    @unittest.skipIf(os.geteuid() == 0, "these check what an ordinary user may do")
    def test_without_a_selection_it_lists_and_changes_nothing(self):
        done = self.install()
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn("motd-news", done.stdout)
        self.assertIn("--only", done.stdout)

    def test_a_dry_run_shows_the_plan_without_root(self):
        done = self.install("--dry-run", "--only", "motd-news")
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn("motd-news — ", done.stdout)
        self.assertIn("Nothing was changed.", done.stdout)

    @unittest.skipIf(os.geteuid() == 0, "these check what an ordinary user may do")
    def test_applying_needs_root(self):
        done = self.install("--only", "motd-news", "--yes")
        self.assertEqual(done.returncode, 5)
        done = self.install("--revert", "--yes")
        self.assertEqual(done.returncode, 5)

    def test_an_unknown_component_or_level_is_refused(self):
        self.assertEqual(self.install("--dry-run", "--only", "nonsense").returncode, 2)
        self.assertEqual(self.install("--dry-run", "--level", "extreme").returncode, 2)

    @unittest.skipIf(os.geteuid() == 0, "the per-user part never runs as root")
    def test_the_per_user_part_can_be_planned_on_its_own(self):
        done = self.install("--user-part", "--dry-run", "--only", "search-providers,geoclue")
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn("search-providers — ", done.stdout)
        self.assertNotIn("mask", done.stdout)               # no system change in this part
        self.assertIn("Nothing was changed.", done.stdout)

    def test_the_per_user_part_needs_to_be_told_what(self):
        self.assertEqual(self.install("--user-part").returncode, 2)

    def test_only_and_level_cannot_be_combined(self):
        self.assertEqual(self.install("--dry-run", "--only", "motd-news", "--level", "standard").returncode, 2)


class HandOffToTheInvokingUser(unittest.TestCase):
    """What a root run passes on when it does the per-user part (runuser is replaced by a recorder)."""

    def handoff(self) -> str:
        import pwd
        me = pwd.getpwuid(os.getuid())
        script = '''
            POS_ROOT="$1"; . "$POS_ROOT/modules/lib.sh"; POS_DRY_RUN=0; POS_ASSUME_YES=1
            runuser() { shift 3; "$@"; }                    # drop "-u USER --", run the rest as we are
            export XDG_CONFIG_HOME=/root/.config XDG_STATE_HOME=/root/.local/state HOME=/root
            SUDO_USER="$2" SUDO_UID="$3" as_invoking_user sh -c \
                'echo "HOME=$HOME"; echo "CONFIG=${XDG_CONFIG_HOME:-unset}"; echo "STATE=${XDG_STATE_HOME:-unset}"; echo "RUNTIME=$XDG_RUNTIME_DIR"; echo "YES=$POS_ASSUME_YES"'
        '''
        done = subprocess.run(["bash", "-c", script, "handoff", str(ROOT), me.pw_name, str(me.pw_uid)],
                              capture_output=True, text=True)
        self.assertEqual(done.returncode, 0, done.stderr)
        self.home = me.pw_dir
        self.uid = me.pw_uid
        return done.stdout

    def test_the_users_own_home_is_used_whatever_root_had_set(self):
        out = self.handoff()
        self.assertIn(f"HOME={self.home}\n", out)
        self.assertIn("CONFIG=unset", out)
        self.assertIn("STATE=unset", out)

    def test_the_users_session_and_the_answers_given_are_passed_on(self):
        out = self.handoff()
        self.assertIn(f"RUNTIME=/run/user/{self.uid}", out)
        self.assertIn("YES=1", out)

    def test_without_a_user_behind_sudo_there_is_no_hand_off(self):
        script = 'POS_ROOT="$1"; . "$POS_ROOT/modules/lib.sh"; SUDO_USER=root SUDO_UID=0 as_invoking_user true'
        self.assertNotEqual(subprocess.run(["bash", "-c", script, "x", str(ROOT)]).returncode, 0)


class Activation(unittest.TestCase):
    """The installer must not say the service runs when it does not.

    systemctl is replaced by a shell function, so nothing is started.
    """

    def activate(self, restart_status: int, active_status: int) -> subprocess.CompletedProcess:
        script = f'''
            POS_ROOT="$1"; POS_DRY_RUN=0; POS_ASSUME_YES=1
            . "$POS_ROOT/modules/lib.sh"; . "$POS_ROOT/modules/network.sh"
            sleep() {{ :; }}
            # Not this machine's service and kernel: a first installation, nothing in force.
            network_running_state() {{ echo "none no"; }}
            network_trial_seconds() {{ echo 60; }}
            nft() {{ :; }}
            systemctl() {{
                case "$1" in
                    restart)   return {restart_status} ;;
                    is-active) return {active_status} ;;
                    *)         return 0 ;;
                esac
            }}
            if network_activate; then network_next_steps; else exit 1; fi
        '''
        return subprocess.run(["bash", "-c", script, "activate", str(ROOT)],
                              capture_output=True, text=True)

    def boot_unit_calls(self, boot_mode: str) -> list[str]:
        script = f'''
            POS_ROOT="$1"; POS_DRY_RUN=0; POS_ASSUME_YES=1
            . "$POS_ROOT/modules/lib.sh"; . "$POS_ROOT/modules/network.sh"
            sleep() {{ :; }}
            network_boot_mode() {{ echo {boot_mode}; }}
            systemctl() {{ echo "CALL $*"; return 0; }}
            network_activate >/dev/null 2>&1; network_activate | grep "^CALL" || true
        '''
        done = subprocess.run(["bash", "-c", script, "activate", str(ROOT)], capture_output=True, text=True)
        return [line[5:] for line in done.stdout.splitlines() if "privacy-os-firewall" in line]

    def test_the_boot_firewall_stays_off_where_nothing_is_enforced_at_boot(self):
        calls = self.boot_unit_calls("none")
        self.assertIn("disable privacy-os-firewall.service", calls)
        self.assertFalse([c for c in calls if c.startswith(("enable", "start", "restart"))])

    def test_the_boot_firewall_is_enabled_for_the_next_boot_not_started_now(self):
        calls = self.boot_unit_calls("local")
        self.assertIn("enable privacy-os-firewall.service", calls)
        self.assertFalse([c for c in calls if c.startswith(("start", "restart"))])

    def test_the_configured_boot_mode_of_the_development_profile_is_none(self):
        # As shipped: the machine's own /etc/privacy-os is not where the tests look.
        script = ('POS_ROOT="$1"; . "$POS_ROOT/modules/lib.sh"; . "$POS_ROOT/modules/network.sh"; '
                  'network_boot_mode development')
        done = subprocess.run(["bash", "-c", script, "mode", str(ROOT)], capture_output=True, text=True)
        self.assertEqual(done.stdout.strip(), "none")

    def test_a_running_service_is_reported_with_the_next_steps(self):
        done = self.activate(0, 0)
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn("enforces NOTHING yet", done.stdout)

    def test_a_service_that_fails_to_start_is_reported_as_such(self):
        done = self.activate(1, 3)
        self.assertEqual(done.returncode, 1)
        self.assertIn("did not start", done.stderr)
        self.assertNotIn("The service is running", done.stdout)
        self.assertIn("journalctl", done.stdout)

    def test_a_service_that_starts_and_dies_at_once_is_not_called_running(self):
        done = self.activate(0, 3)
        self.assertEqual(done.returncode, 1)
        self.assertNotIn("The service is running", done.stdout)

    # ── installed over a service that enforces a mode (the upgrade) ──

    def said(self, body: str, status: str = "", tables: str = "", **env) -> subprocess.CompletedProcess:
        """Run `body` with a service that answers `status` and a kernel that lists `tables`."""
        script = f'''
            POS_ROOT="$1"; POS_DRY_RUN=0; POS_ASSUME_YES=1
            . "$POS_ROOT/modules/lib.sh"; . "$POS_ROOT/modules/network.sh"
            sleep() {{ :; }}
            # What the service answers (given here the way the command line prints it).
            network_running_state() {{
                printf '%s\\n' "$STATUS" | awk '$1 == "mode" {{ m = $2 }} $1 == "enforced" {{ e = $2 }} END {{ if (m != "") print m, e }}'
            }}
            nft() {{ printf '%s\\n' "$TABLES"; }}
            network_boot_mode() {{ echo "${{BOOT:-none}}"; }}
            network_trial_seconds() {{ echo "${{TRIAL-60}}"; }}
            POS_NETWORK_STATE="${{STATE_FILE:-/nonexistent/state.json}}"
            POS_NETWORK_PROFILE_FILE="${{PROFILE_FILE:-/nonexistent/profile}}"
            {body}
        '''
        return subprocess.run(["bash", "-c", script, "said", str(ROOT)], capture_output=True, text=True,
                              env={**os.environ, "STATUS": status, "TABLES": tables, **env})

    CONTROLLED = ("CONTROLLED  —  Internet for explicitly authorised applications only.\n"
                  "  mode                      controlled\n  firewall                  active\n"
                  "  enforced                  yes\n  authorised applications   1")
    NOTHING = "UNENFORCED\n  mode                      none\n  enforced                  no"

    def test_the_closing_text_says_what_the_service_took_up_again(self):
        done = self.said("network_next_steps", self.CONTROLLED)
        self.assertNotIn("NOTHING", done.stdout)
        self.assertNotIn("unchanged", done.stdout)
        self.assertIn("controlled", done.stdout)
        self.assertIn("enforced: yes", done.stdout)
        self.assertIn("privacy-os-rollback", done.stdout)

    def test_a_mode_that_was_taken_up_but_is_not_verified_is_said_so(self):
        done = self.said("network_next_steps", self.CONTROLLED.replace("enforced                  yes",
                                                                       "enforced                  no"))
        self.assertIn("enforced: no", done.stdout)
        self.assertIn("NOT confirmed", done.stdout)

    def test_with_nothing_in_force_the_closing_text_is_the_first_time_one(self):
        done = self.said("network_next_steps", self.NOTHING)
        self.assertIn("enforces NOTHING yet", done.stdout)

    def test_a_service_that_does_not_answer_is_not_described(self):
        done = self.said("network_next_steps", "")
        self.assertNotIn("NOTHING", done.stdout)
        self.assertNotIn("has taken up", done.stdout)
        self.assertIn("does not answer", done.stdout)

    def test_before_installing_over_a_mode_in_force_it_says_so(self):
        done = self.said("network_intro development", self.CONTROLLED)
        self.assertNotIn("NO firewall rule", done.stdout)
        self.assertIn("in force now: controlled", done.stdout)
        self.assertIn("same mode", done.stdout)

    def test_before_a_first_installation_it_says_that_nothing_is_enforced(self):
        for status in ("", self.NOTHING):
            done = self.said("network_intro development", status)
            self.assertIn("NO firewall rule", done.stdout, status)

    def test_a_profile_that_enforces_at_once_is_not_introduced_as_harmless(self):
        done = self.said("BOOT=local network_intro production", "")
        self.assertNotIn("NO firewall rule", done.stdout)
        self.assertIn("local", done.stdout)

    def introduced(self, profile: str) -> str:
        """network_intro with the REAL look-up of the profile's boot mode, and no service running."""
        script = '''
            POS_ROOT="$1"; POS_DRY_RUN=0; POS_ASSUME_YES=1
            . "$POS_ROOT/modules/lib.sh"; . "$POS_ROOT/modules/network.sh"
            network_running_state() { :; }                 # no service answers
            nft() { :; }
            POS_NETWORK_STATE=/nonexistent/state.json; POS_NETWORK_PROFILE_FILE=/nonexistent/profile
            network_intro "$2"
        '''
        done = subprocess.run(["bash", "-c", script, "intro", str(ROOT), profile], capture_output=True, text=True)
        self.assertEqual(done.returncode, 0, done.stderr)
        return done.stdout

    def test_what_a_profile_enforces_at_start_is_that_profiles_not_the_installed_ones(self):
        # Found in the rehearsal: on a first installation nothing is installed yet, the
        # look-up fell back to the defaults and announced that the development profile
        # enforces Local Network Only at once. (On a machine with another profile installed
        # it would have answered for that one.)
        self.assertIn("NO firewall rule", self.introduced("development"))
        production = self.introduced("production")
        self.assertNotIn("NO firewall rule", production)
        self.assertIn("as soon as the service starts: local", production)

    def test_the_boot_mode_of_a_named_profile_can_be_asked_for(self):
        script = ('POS_ROOT="$1"; . "$POS_ROOT/modules/lib.sh"; . "$POS_ROOT/modules/network.sh"; '
                  'echo "development=$(network_boot_mode development) production=$(network_boot_mode production)"')
        done = subprocess.run(["bash", "-c", script, "mode", str(ROOT)], capture_output=True, text=True)
        self.assertEqual(done.stdout.strip(), "development=none production=local")

    def test_a_boot_mode_that_cannot_be_determined_is_not_introduced_as_harmless(self):
        done = self.said("network_boot_mode() { echo; }; network_intro development", "")
        self.assertNotIn("NO firewall rule", done.stdout)
        self.assertIn("could not be determined", done.stdout)

    # ── no service answers, but one has been here ──

    def test_no_answer_is_not_nothing_in_force_when_rules_are_loaded(self):
        # A service that was stopped, or failed, leaves its rules in the kernel; the new one
        # takes them up. "It loads NO firewall rule" was the announcement for that too.
        done = self.said("network_intro development", "", "table inet privacyos")
        self.assertNotIn("NO firewall rule", done.stdout)
        self.assertNotIn("not touched", done.stdout)
        self.assertIn("firewall rules", done.stdout)
        self.assertIn("takes up what it finds", done.stdout)

    def test_nor_when_an_earlier_service_left_its_saved_decisions(self):
        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp) / "state.json"
            state.write_text("{}")
            done = self.said("network_intro development", "", "", STATE_FILE=str(state))
        self.assertNotIn("NO firewall rule", done.stdout)
        self.assertIn("saved decisions", done.stdout)

    def test_with_nothing_left_behind_it_is_a_first_installation(self):
        done = self.said("network_intro development", "", "table inet filter")
        self.assertIn("NO firewall rule", done.stdout)

    # ── installed over another profile ──

    def test_decisions_of_another_profile_are_not_promised_to_carry_over(self):
        with tempfile.TemporaryDirectory() as tmp:
            profile = Path(tmp) / "profile"
            profile.write_text("production\n")
            done = self.said("network_intro development", self.CONTROLLED, PROFILE_FILE=str(profile))
        self.assertIn("in force now: controlled", done.stdout)
        self.assertNotIn("same permissions", done.stdout)
        self.assertIn("'production' profile", done.stdout)
        self.assertIn("not carried", done.stdout)

    def test_within_one_profile_they_are(self):
        with tempfile.TemporaryDirectory() as tmp:
            profile = Path(tmp) / "profile"
            profile.write_text("development\n")
            done = self.said("network_intro development", self.CONTROLLED, PROFILE_FILE=str(profile))
        self.assertIn("same permissions", done.stdout)

    # ── the closing text says only what holds for this installation ──

    def test_taken_up_again_is_said_only_when_that_mode_was_in_force_before(self):
        upgrade = self.said("network_intro development >/dev/null; network_next_steps development", self.CONTROLLED)
        self.assertIn("has taken up what was in force before", upgrade.stdout)
        first = self.said("POS_NETWORK_MODE_BEFORE=; network_next_steps production", self.CONTROLLED, TRIAL="0")
        self.assertNotIn("in force before", first.stdout)
        self.assertIn("mode controlled, enforced: yes", first.stdout)

    def test_a_profile_without_a_trial_is_not_told_that_changes_undo_themselves(self):
        done = self.said("network_next_steps production", self.CONTROLLED, TRIAL="0")
        self.assertNotIn("on trial", done.stdout)
        self.assertNotIn("undoes itself", done.stdout)
        self.assertIn("at once", done.stdout)

    def test_the_length_of_the_trial_is_the_configured_one(self):
        for status in (self.CONTROLLED, self.NOTHING):
            done = self.said("network_next_steps development", status, TRIAL="8")
            self.assertIn("8 seconds", done.stdout)
            self.assertNotIn("60 seconds", done.stdout)
            self.assertNotIn("a minute", done.stdout)

    def test_a_trial_length_that_cannot_be_determined_is_not_made_up(self):
        done = self.said("network_next_steps development", self.NOTHING, TRIAL="")
        self.assertNotIn("60 seconds", done.stdout)
        self.assertIn("privacy-os-netctl status", done.stdout)

    def test_the_real_look_up_of_the_trial_length(self):
        script = ('POS_ROOT="$1"; . "$POS_ROOT/modules/lib.sh"; . "$POS_ROOT/modules/network.sh"; '
                  'echo "production=$(network_trial_seconds production)"')
        done = subprocess.run(["bash", "-c", script, "trial", str(ROOT)], capture_output=True, text=True)
        self.assertEqual(done.stdout.strip(), "production=0")

    # ── a dry run before anything is installed ──

    def test_starting_asks_about_the_profile_being_installed(self):
        # In a dry run the profile is not written; asking about "the installed one" answered
        # for the defaults and announced that everything is blocked from the next boot.
        script = '''
            POS_ROOT="$1"; POS_DRY_RUN=1; POS_ASSUME_YES=1
            . "$POS_ROOT/modules/lib.sh"; . "$POS_ROOT/modules/network.sh"
            network_boot_mode() { if [ "${1:-}" = development ]; then echo none; else echo local; fi; }
            systemctl() { :; }
            network_activate development
        '''
        done = subprocess.run(["bash", "-c", script, "dry", str(ROOT)], capture_output=True, text=True)
        self.assertNotIn("everything is blocked", done.stdout)
        self.assertIn("disable privacy-os-firewall.service", done.stdout)
        self.assertNotIn("systemctl enable privacy-os-firewall.service", done.stdout)


    # ── found by the sixth read ──

    def test_over_another_profile_it_names_the_mode_the_new_service_will_start_in(self):
        # Over VPN Only that is Radio Silence — every adapter and radio off — and the text
        # had promised "the mode whose rules it finds loaded".
        with tempfile.TemporaryDirectory() as tmp:
            profile = Path(tmp) / "profile"
            profile.write_text("production\n")
            vpn = self.CONTROLLED.replace("controlled", "vpn")
            done = self.said('network_start_mode() { echo silent; }; network_intro development', vpn,
                             PROFILE_FILE=str(profile))
        self.assertIn("Radio Silence", done.stdout)
        self.assertIn("adapter", done.stdout)
        self.assertNotIn("the mode whose rules it finds loaded", done.stdout)

    def test_the_real_answer_to_what_a_service_starts_in_over_loaded_rules(self):
        script = ('POS_ROOT="$1"; . "$POS_ROOT/modules/lib.sh"; . "$POS_ROOT/modules/network.sh"; '
                  'echo "$(network_start_mode development vpn) $(network_start_mode development controlled) '
                  '$(network_start_mode production silent)"')
        done = subprocess.run(["bash", "-c", script, "start", str(ROOT)], capture_output=True, text=True)
        self.assertEqual(done.stdout.split(), ["silent", "controlled", "silent"])

    def test_rules_that_cannot_be_looked_for_are_not_reported_as_no_rules(self):
        # Without root the kernel's tables cannot be listed. A dry run by a user took that for
        # "none are loaded" and announced a first installation.
        done = self.said('nft() { echo "Operation not permitted" >&2; return 1; }; network_intro development', "")
        self.assertIn("could not be read", done.stdout)
        self.assertIn("If none are loaded", done.stdout)

    def test_spaces_or_a_carriage_return_in_the_profile_file_do_not_make_it_another_profile(self):
        with tempfile.TemporaryDirectory() as tmp:
            profile = Path(tmp) / "profile"
            profile.write_bytes(b"  development  \r\n")
            done = self.said("network_intro development", self.CONTROLLED, PROFILE_FILE=str(profile))
        self.assertIn("same permissions", done.stdout)
        self.assertNotIn("not carried", done.stdout)

    def test_where_nothing_is_on_trial_no_command_to_keep_or_undo_a_trial_is_offered(self):
        done = self.said("network_next_steps development", self.NOTHING, TRIAL="0")
        self.assertNotIn("privacy-os-netctl confirm", done.stdout)
        self.assertNotIn("privacy-os-netctl revert", done.stdout)
        self.assertIn("privacy-os-netctl mode controlled", done.stdout)
        with_trial = self.said("network_next_steps development", self.NOTHING, TRIAL="60")
        self.assertIn("privacy-os-netctl confirm", with_trial.stdout)

    def test_a_new_service_that_fails_over_loaded_rules_is_not_called_nothing_enforced(self):
        body = '''systemctl() { case "$1" in restart) return 1 ;; is-active) return 3 ;; *) return 0 ;; esac; }
                  network_activate'''
        done = self.said(body, "", "table inet privacyos")
        self.assertEqual(done.returncode, 1)
        self.assertNotIn("Nothing is enforced", done.stderr)
        self.assertNotIn("no firewall rule was loaded", done.stderr)
        self.assertIn("still loaded", done.stderr)
        self.assertIn("/usr/lib/privacy-os/privacy-os-rollback", done.stdout)

    def test_a_service_that_fails_where_the_rules_cannot_be_listed_claims_nothing_about_them(self):
        body = '''systemctl() { case "$1" in restart) return 1 ;; is-active) return 3 ;; *) return 0 ;; esac; }
                  nft() { return 1; }
                  network_activate'''
        done = self.said(body, "", "")
        self.assertEqual(done.returncode, 1)
        self.assertNotIn("no firewall rule was loaded", done.stderr)
        self.assertNotIn("Nothing is enforced", done.stderr)
        self.assertIn("could not be read", done.stderr + done.stdout)

    def test_a_first_service_that_fails_with_no_rules_says_so(self):
        body = '''systemctl() { case "$1" in restart) return 1 ;; is-active) return 3 ;; *) return 0 ;; esac; }
                  network_activate'''
        done = self.said(body, "", "table inet filter")
        self.assertIn("no firewall rule was loaded", done.stderr)

    def test_the_installer_uses_the_introduction_that_looks_first(self):
        text = (ROOT / "install.sh").read_text()
        self.assertIn('network_intro "$1"', text)
        self.assertNotIn("It loads NO firewall rule", text)


class CommandLine(unittest.TestCase):
    def test_a_terminal_tab_is_found_from_its_cgroup(self):
        from privacyos import netctl
        with tempfile.NamedTemporaryFile("w", suffix=".cgroup") as handle:
            handle.write("0::/user.slice/user-1000.slice/user@1000.service/app.slice/"
                         "ptyxis-spawn-6f1c2d3e-0000-4000-8000-000000000000.scope\n")
            handle.flush()
            self.assertEqual(netctl.own_unit(handle.name),
                             "ptyxis-spawn-6f1c2d3e-0000-4000-8000-000000000000.scope")

    def test_a_permission_that_is_not_being_enforced_is_shown_as_such(self):
        from privacyos import netctl
        entry = {"app_id": "firefox", "level": "blocked", "running": True, "temporary": False}
        self.assertNotIn("not enforced", netctl.format_app(dict(entry, enforcement="enforced")))
        for state in ("inactive", "unsupported"):
            self.assertIn("not enforced", netctl.format_app(dict(entry, enforcement=state)), state)
        self.assertNotIn("not enforced", netctl.format_app(entry))          # an older service: no claim either way

    def test_long_application_ids_do_not_run_into_the_next_column(self):
        from privacyos import netctl
        line = netctl.format_app({"app_id": "unit:ptyxis-spawn-6f1c2d3e-0000-4000-8000-000000000000.scope",
                                  "level": "blocked", "running": True, "temporary": False})
        self.assertIn(".scope  running", line)
        short = netctl.format_app({"app_id": "firefox", "level": "internet", "running": False,
                                   "temporary": True})
        self.assertRegex(short, r"^internet\s+firefox\s+not running \(temporary\)$")

    def status_text(self, **changes) -> str:
        import contextlib
        import io
        from privacyos import netctl
        status = {"profile": "development", "mode": "none", "firewall": "inactive", "enforced": False,
                  "error": "", "internet": "open", "authorized_apps": 1, "local_subnets": []}
        status.update(changes)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            netctl._show_status(status)
        return out.getvalue()

    def test_a_connected_tunnel_is_part_of_the_status(self):
        text = self.status_text(mode="controlled", firewall="active", enforced=True, vpn="home", kill_switch=False)
        self.assertRegex(text, r"tunnel\s+home \(kill switch not armed\)")
        armed = self.status_text(mode="vpn", firewall="active", enforced=True, vpn="home", kill_switch=True)
        self.assertRegex(armed, r"tunnel\s+home \(kill switch armed\)")
        self.assertNotIn("tunnel ", self.status_text())

    def test_permissions_given_before_a_mode_is_on_are_shown_as_waiting(self):
        text = self.status_text()
        self.assertRegex(text, r"permissions on record\s+1 \(take effect when a mode is switched on\)")
        self.assertNotIn("authorised applications", text)

    def test_with_a_mode_on_they_are_shown_as_authorised(self):
        text = self.status_text(mode="controlled", firewall="active", enforced=True, internet="controlled")
        self.assertRegex(text, r"authorised applications\s+1\n")

    def test_a_process_outside_any_unit_has_none(self):
        from privacyos import netctl
        with tempfile.NamedTemporaryFile("w") as handle:
            handle.write("0::/\n")
            handle.flush()
            self.assertIsNone(netctl.own_unit(handle.name))
        self.assertIsNone(netctl.own_unit("/nonexistent/cgroup"))


class Staged(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="pos-stage-")
        script = ('set -euo pipefail; POS_ROOT="$1"; POS_DRY_RUN=0; POS_ASSUME_YES=1; '
                  '. "$POS_ROOT/modules/lib.sh"; . "$POS_ROOT/modules/network.sh"; '
                  'network_stage_files "$2" development')
        done = subprocess.run(["bash", "-c", script, "stage", str(ROOT), cls.tmp],
                              capture_output=True, text=True)
        assert done.returncode == 0, done.stdout + done.stderr
        cls.root = Path(cls.tmp)
        cls.lib = cls.root / "usr/lib/privacy-os"

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def test_everything_the_service_needs_is_there(self):
        for relative in ("usr/lib/privacy-os/lib/privacyos/policy/engine.py",
                         "usr/lib/privacy-os/backend/privacyos_netpolicyd/service.py",
                         "usr/lib/privacy-os/backend/dbus/org.privacyos.NetPolicy1.xml",
                         "usr/lib/privacy-os/config/defaults.yaml",
                         "usr/lib/privacy-os/privacy-os-netpolicyd",
                         "usr/lib/privacy-os/privacy-os-rollback",
                         "usr/bin/privacy-os-netctl",
                         "usr/lib/systemd/system/privacy-os-netpolicy.service",
                         "usr/share/dbus-1/system.d/org.privacyos.NetPolicy1.conf",
                         "usr/share/polkit-1/actions/org.privacyos.netpolicy.policy",
                         "etc/privacy-os/profile"):
            self.assertTrue((self.root / relative).exists(), relative)
        self.assertEqual((self.root / "etc/privacy-os/profile").read_text().strip(), "development")

    def test_the_helper_behind_the_restrict_switch_is_installed_with_its_rule(self):
        helper = self.root / "usr/lib/privacy-os/privacy-os-harden"
        self.assertTrue(helper.is_file())
        self.assertEqual(helper.stat().st_mode & 0o777, 0o755)
        tree = ET.parse(self.root / "usr/share/polkit-1/actions/org.privacyos.harden.policy")
        [action] = list(tree.getroot().iter("action"))
        self.assertEqual(action.get("id"), "org.privacyos.harden.manage")
        # pkexec runs this one program under this action, and no other.
        paths = [a.text for a in action.iter("annotate")
                 if a.get("key") == "org.freedesktop.policykit.exec.path"]
        self.assertEqual(paths, ["/usr/lib/privacy-os/privacy-os-harden"])
        # Switching a part of the system off, or back on, is an administrator's decision —
        # at the keyboard as well, and software running as the user cannot make it. Asked
        # every time: an authorisation that is kept ("auth_admin_keep") would let the program
        # that started pkexec go on restricting and restoring without a dialog for minutes.
        for who in ("allow_any", "allow_inactive", "allow_active"):
            self.assertEqual(action.find(f"defaults/{who}").text, "auth_admin", who)

    def test_browser_helper_is_current_non_setuid_and_profile_is_tracked(self):
        helper = self.lib / "privacy-os-browser-bwrap"
        self.assertEqual(helper.read_bytes(), Path("/usr/bin/bwrap").read_bytes())
        self.assertEqual(helper.stat().st_mode & 0o7777, 0o755)
        profile = self.root / "etc/apparmor.d/privacy-os-browser"
        self.assertIn("/usr/lib/privacy-os/privacy-os-browser-bwrap", profile.read_text())
        self.assertIn("/etc/apparmor.d/privacy-os-browser",
                      (self.root / "var/lib/privacy-os/system-files.list").read_text().splitlines())
        self.assertTrue((self.lib / "docs/BROWSERS.md").exists())

    def test_ipv6_helper_is_isolated_installed_and_requires_authentication_each_time(self):
        helper = self.root / "usr/lib/privacy-os/privacy-os-ipv6"
        self.assertEqual(helper.stat().st_mode & 0o777, 0o755)
        self.assertTrue((self.lib / "lib/privacyos/ipv6.py").is_file())
        rule = ET.parse(self.root / "usr/share/polkit-1/actions/org.privacyos.ipv6.policy")
        [action] = list(rule.getroot().iter("action"))
        self.assertEqual(action.get("id"), "org.privacyos.ipv6.configure")
        self.assertEqual([node.text for node in action.iter("annotate")
                          if node.get("key") == "org.freedesktop.policykit.exec.path"],
                         ["/usr/lib/privacy-os/privacy-os-ipv6"])
        for who in ("allow_any", "allow_inactive", "allow_active"):
            self.assertEqual(action.find(f"defaults/{who}").text, "auth_admin")
        flags = helper.read_text().splitlines()[0].split()[1]
        self.assertIn("I", flags)
        self.assertIn("B", flags)
        for args, code in ((["disable"], 5), (["restore"], 5), (["disable", "/tmp"], 2)):
            done = subprocess.run([sys.executable, flags, str(helper), *args],
                                  capture_output=True, text=True, cwd="/", env={"PATH": os.environ["PATH"]})
            self.assertEqual(done.returncode, code, done.stderr)
        self.assertFalse((self.root / "etc/default/grub.d/99-privacy-os-ipv6.cfg").exists())

    def test_boot_helper_is_installed_and_authenticates_each_change(self):
        helper = self.root / "usr/lib/privacy-os/privacy-os-boot"
        self.assertEqual(helper.stat().st_mode & 0o777, 0o755)
        self.assertTrue((self.lib / "lib/privacyos/boot.py").is_file())
        rule = ET.parse(self.root / "usr/share/polkit-1/actions/org.privacyos.boot.policy")
        [action] = list(rule.getroot().iter("action"))
        self.assertEqual(action.get("id"), "org.privacyos.boot.configure")
        self.assertEqual(action.find('annotate').text, '/usr/lib/privacy-os/privacy-os-boot')
        for who in ('allow_any', 'allow_inactive', 'allow_active'):
            self.assertEqual(action.find(f'defaults/{who}').text, 'auth_admin')
        flags = helper.read_text().splitlines()[0].split()[1]
        self.assertIn('I', flags)
        for args, code in ((['enable'], 5), (['disable'], 5), (['enable-if-unset'], 5), (['enable', '/tmp'], 2)):
            done = subprocess.run([sys.executable, flags, str(helper), *args],
                                  capture_output=True, text=True, cwd='/', env={'PATH': os.environ['PATH']})
            self.assertEqual(done.returncode, code, done.stderr)

    def test_the_installed_helper_takes_no_option_and_changes_nothing_as_a_user(self):
        helper = self.root / "usr/lib/privacy-os/privacy-os-harden"
        flags = helper.read_text().splitlines()[0].split()[1]
        for arguments, code in ((["apply", "motd-news"], 5), (["apply", "--root=/tmp", "motd-news"], 2),
                                (["apply", "no-such-component"], 5), ([], 2), (["plan", "motd-news"], 2)):
            done = subprocess.run([sys.executable, flags, str(helper), *arguments], capture_output=True,
                                  text=True, cwd="/", env={"PATH": os.environ["PATH"]})
            self.assertEqual(done.returncode, code, (arguments, done.stderr))

    def test_every_installed_file_is_listed_for_removal(self):
        listed = set((self.root / "var/lib/privacy-os/system-files.list").read_text().split("\n")) - {""}
        present = {"/" + str(p.relative_to(self.root)) for p in self.root.rglob("*")
                   if p.is_file() and "var/lib/privacy-os" not in str(p)}
        self.assertEqual(present - listed, set())

    def test_nothing_is_writable_by_group_or_others(self):
        for path in self.root.rglob("*"):
            mode = path.lstat().st_mode
            if stat.S_ISLNK(mode):
                continue
            self.assertFalse(mode & (stat.S_IWGRP | stat.S_IWOTH), str(path))

    def test_no_test_code_or_caches_are_installed(self):
        names = [str(p.relative_to(self.root)) for p in self.root.rglob("*")]
        self.assertFalse([n for n in names if "__pycache__" in n or "/tests/" in n or "labd" in n])

    def test_running_the_installed_commands_leaves_no_cache_files_in_the_installation(self):
        # Root runs them. A cache written next to the modules is a file nobody listed: it is
        # not removed with the rest, and the directory then cannot be removed either.
        for launcher, argument in (("usr/bin/privacy-os-netctl", "--help"),
                                   ("usr/lib/privacy-os/privacy-os-netpolicyd", "--check"),
                                   ("usr/lib/privacy-os/privacy-os-rollback", "--help"),
                                   ("usr/lib/privacy-os/privacy-os-harden", "apply"),
                                   ("usr/lib/privacy-os/privacy-os-ipv6", "disable")):
            path = self.root / launcher
            first = path.read_text().splitlines()[0]
            self.assertRegex(first, r"^#!/usr/bin/python3 -\S*B", launcher)       # -B: no bytecode
            flags = first.split()[1]
            subprocess.run([sys.executable, flags, str(path), argument], capture_output=True, text=True, cwd="/",
                           env={"PATH": os.environ["PATH"]})
        caches = [str(p.relative_to(self.root)) for p in self.root.rglob("__pycache__")]
        self.assertEqual(caches, [])
        removal = (ROOT / "modules/network.sh").read_text()
        removal = removal[removal.index("network_remove() {"):]
        self.assertIn("__pycache__", removal[:removal.index("\n}\n")])           # and older ones are cleared

    def test_the_staged_service_starts_far_enough_to_check_itself(self):
        done = subprocess.run([sys.executable, "-I", str(self.lib / "privacy-os-netpolicyd"), "--check"],
                              capture_output=True, text=True, cwd="/")
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn("development", done.stdout)         # no profile is installed where the tests look

    def test_the_service_refuses_to_run_without_root(self):
        if os.geteuid() == 0:
            self.skipTest("running as root")
        done = subprocess.run([sys.executable, "-I", str(self.lib / "privacy-os-netpolicyd")],
                              capture_output=True, text=True, cwd="/")
        self.assertNotEqual(done.returncode, 0)
        self.assertIn("root", done.stderr)

    def test_the_command_line_client_runs_from_the_staged_tree(self):
        done = subprocess.run([sys.executable, "-I", str(self.root / "usr/bin/privacy-os-netctl"), "--help"],
                              capture_output=True, text=True, cwd="/",
                              env={"PATH": "/usr/bin:/bin", "POS_LIBDIR": str(self.lib)})
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn("emergency", done.stdout)

    def test_systemd_accepts_the_unit(self):
        if not shutil.which("systemd-analyze"):
            self.skipTest("systemd-analyze is not installed")
        # Verified against this system's units; only the program path points at the staged copy.
        unit = (self.root / "usr/lib/systemd/system/privacy-os-netpolicy.service").read_text()
        copy = self.root / "verify" / "privacy-os-netpolicy.service"
        copy.parent.mkdir()
        copy.write_text(unit.replace("ExecStart=/usr/lib/privacy-os/",
                                     f"ExecStart={self.lib}/"))
        try:
            done = subprocess.run(["systemd-analyze", "verify", str(copy)],
                                  capture_output=True, text=True)
            problems = [line for line in (done.stdout + done.stderr).splitlines()
                        if "privacy-os-netpolicy" in line]
            self.assertEqual(problems, [])
        finally:
            shutil.rmtree(copy.parent)

    def test_the_unit_denies_the_service_all_ip_traffic_and_new_privileges(self):
        unit = (self.root / "usr/lib/systemd/system/privacy-os-netpolicy.service").read_text()
        for line in ("IPAddressDeny=any", "NoNewPrivileges=yes", "ProtectSystem=strict",
                     "ProtectHome=yes", "BusName=org.privacyos.NetPolicy1"):
            self.assertIn(line, unit)

    def test_the_one_place_outside_its_own_directories_the_service_may_write(self):
        # NetworkManager's directory for additional configuration: the MAC policy file.
        # "-": a system without that directory still starts the service.
        unit = (self.root / "usr/lib/systemd/system/privacy-os-netpolicy.service").read_text()
        writable = [line for line in unit.splitlines() if line.startswith("ReadWritePaths=")]
        self.assertEqual(writable, ["ReadWritePaths=-/etc/NetworkManager/conf.d"])

    def test_the_record_of_the_hardening_is_out_of_the_services_reach(self):
        """Found by an independent read: that record lies below the service's own state
        directory, and the helper behind the Restrict switch — which runs unconfined — does
        what its entries say when it puts a component back. A service that had been taken
        over could have left its confinement through it."""
        unit = (self.root / "usr/lib/systemd/system/privacy-os-netpolicy.service").read_text()
        self.assertIn("InaccessiblePaths=-/var/lib/privacy-os/privacy\n", unit)
        # It exists before the service first starts: a path that is not there is not hidden.
        record = self.root / "var/lib/privacy-os/privacy"
        self.assertTrue(record.is_dir())
        self.assertEqual(record.stat().st_mode & 0o777, 0o755)

    def run_open(self, tree: Path) -> subprocess.CompletedProcess:
        script = ('set -euo pipefail; POS_ROOT="$1"; POS_DRY_RUN=0; POS_ASSUME_YES=1; '
                  '. "$POS_ROOT/modules/lib.sh"; . "$POS_ROOT/modules/network.sh"; '
                  'network_open_privacy_record "$2"')
        return subprocess.run(["bash", "-c", script, "open", str(ROOT), str(tree)], capture_output=True, text=True)

    def test_a_record_an_older_version_kept_for_root_only_is_opened_for_reading(self):
        """The Privacy Services page plans from it, as the user. The copies of what was
        there before stay root's."""
        with tempfile.TemporaryDirectory() as tmp:
            record = Path(tmp) / "var/lib/privacy-os/privacy"
            (record / "backups/motd-news").mkdir(parents=True)
            (record / "manifest.json").write_text("{}")
            os.chmod(record / "manifest.json", 0o600)
            os.chmod(record / "backups", 0o755)
            os.chmod(record, 0o700)
            done = self.run_open(Path(tmp))
            self.assertEqual(done.returncode, 0, done.stderr)
            modes = [path.stat().st_mode & 0o777 for path in (record, record / "manifest.json", record / "backups")]
            self.assertEqual(modes, [0o755, 0o644, 0o700])

    def test_it_changes_nothing_through_a_link_somebody_put_there(self):
        with tempfile.TemporaryDirectory() as tmp:
            record = Path(tmp) / "var/lib/privacy-os/privacy"
            record.mkdir(parents=True)
            secret = Path(tmp) / "secret"
            secret.write_text("x")
            os.chmod(secret, 0o600)
            os.symlink(secret, record / "manifest.json")
            elsewhere = Path(tmp) / "elsewhere"
            elsewhere.mkdir(mode=0o755)
            os.symlink(elsewhere, record / "backups")
            done = self.run_open(Path(tmp))
            self.assertEqual(done.returncode, 0, done.stderr)
            self.assertEqual(secret.stat().st_mode & 0o777, 0o600)
            self.assertEqual(elsewhere.stat().st_mode & 0o777, 0o755)
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "target"
            target.mkdir(mode=0o700)
            (Path(tmp) / "var/lib/privacy-os").mkdir(parents=True)
            os.symlink(target, Path(tmp) / "var/lib/privacy-os/privacy")
            self.run_open(Path(tmp))
            self.assertEqual(target.stat().st_mode & 0o777, 0o700)

    def test_every_method_of_the_interface_has_an_action_and_the_other_way_round(self):
        xml = ET.parse(self.root / "usr/lib/privacy-os/backend/dbus/org.privacyos.NetPolicy1.xml")
        methods = {method.get("name") for method in xml.getroot().iter("method")}
        self.assertIn("SetMacPolicy", methods)
        self.assertIn("RegenerateMac", methods)
        for method in methods:
            self.assertIsNotNone(authz.action_for(method, (), "controlled"), method)

    def test_the_mac_methods_take_and_return_what_the_engine_does(self):
        xml = ET.parse(self.root / "usr/lib/privacy-os/backend/dbus/org.privacyos.NetPolicy1.xml")
        shapes = {method.get("name"): [(arg.get("direction"), arg.get("type")) for arg in method.iter("arg")]
                  for method in xml.getroot().iter("method")}
        self.assertEqual(shapes["SetMacPolicy"], [("in", "s"), ("in", "s"), ("in", "b"), ("out", "as")])
        self.assertEqual(shapes["RegenerateMac"], [("in", "s"), ("out", "as")])
        self.assertEqual(shapes["Reach"], [("in", "as"), ("out", "as")])

    def test_polkit_defines_every_action_the_service_asks_about(self):
        tree = ET.parse(self.root / "usr/share/polkit-1/actions/org.privacyos.netpolicy.policy")
        actions = {a.get("id"): a for a in tree.getroot().iter("action")}
        wanted = {authz.PREFIX + name for name in authz.ALL_ACTIONS}
        self.assertEqual(set(actions), wanted)

    def test_polkit_defaults_match_the_security_model(self):
        tree = ET.parse(self.root / "usr/share/polkit-1/actions/org.privacyos.netpolicy.policy")
        active = {a.get("id").rsplit(".", 1)[1]: a.find("defaults/allow_active").text
                  for a in tree.getroot().iter("action")}
        anyone = {a.get("id").rsplit(".", 1)[1]: a.find("defaults/allow_any").text
                  for a in tree.getroot().iter("action")}
        self.assertEqual(active["restrict"], "yes")
        self.assertEqual(active["emergency-disconnect"], "yes")
        self.assertEqual(active["deactivate"], "auth_admin")
        self.assertTrue(active["set-mode"].startswith("auth_admin"))
        self.assertTrue(active["maintenance"].startswith("auth_admin"))
        self.assertTrue(active["manage-app-permissions"].startswith("auth_"))
        self.assertTrue(active["manage-mac"].startswith("auth_admin"))
        self.assertEqual(anyone["manage-mac"], "auth_admin")
        for action in ("set-mode", "maintenance", "deactivate", "manage-app-permissions", "manage-interfaces"):
            self.assertNotEqual(anyone[action], "yes", action)
        # The bare state is for everyone (every session's panel shows it). What applications
        # were blocked from, which hold permissions and which tunnels exist is for the person
        # at the keyboard; anyone else has to be an administrator.
        inactive = {a.get("id").rsplit(".", 1)[1]: a.find("defaults/allow_inactive").text
                    for a in tree.getroot().iter("action")}
        self.assertEqual((anyone["read"], inactive["read"], active["read"]), ("yes", "yes", "yes"))
        self.assertEqual((anyone["read-details"], inactive["read-details"], active["read-details"]),
                         ("auth_admin", "auth_admin", "yes"))
        # Erasing the record of blocked attempts is not something a program may do for its user.
        self.assertTrue(active["clear-activity"].startswith("auth_admin"))

    def test_only_root_may_own_the_bus_name(self):
        tree = ET.parse(self.root / "usr/share/dbus-1/system.d/org.privacyos.NetPolicy1.conf")
        owners = [(p.get("user"), a.get("own")) for p in tree.getroot().iter("policy")
                  for a in p.iter("allow") if a.get("own")]
        self.assertEqual(owners, [("root", "org.privacyos.NetPolicy1")])

    def test_the_boot_ruleset_is_installed_as_generated(self):
        self.assertEqual((self.lib / "firewall/boot.nft").read_text(), ruleset.render_boot())

    def test_the_boot_unit_runs_before_the_network_and_never_opens_on_stop(self):
        unit = (self.root / "usr/lib/systemd/system/privacy-os-firewall.service").read_text()
        for line in ("DefaultDependencies=no", "Before=network-pre.target", "Wants=network-pre.target",
                     "ExecStart=/usr/sbin/nft -f /usr/lib/privacy-os/firewall/boot.nft",
                     "RemainAfterExit=yes"):
            self.assertIn(line, unit)
        self.assertNotIn("ExecStop", unit)
        self.assertNotIn("flush", unit)

    def test_systemd_accepts_the_boot_unit(self):
        if not shutil.which("systemd-analyze"):
            self.skipTest("systemd-analyze is not installed")
        unit = (self.root / "usr/lib/systemd/system/privacy-os-firewall.service").read_text()
        copy = self.root / "verify-boot" / "privacy-os-firewall.service"
        copy.parent.mkdir()
        copy.write_text(unit.replace("/usr/lib/privacy-os/", f"{self.lib}/"))
        try:
            done = subprocess.run(["systemd-analyze", "verify", str(copy)], capture_output=True, text=True)
            problems = [line for line in (done.stdout + done.stderr).splitlines()
                        if "privacy-os-firewall" in line]
            self.assertEqual(problems, [])
        finally:
            shutil.rmtree(copy.parent)

    def test_our_rules_are_loaded_after_a_ruleset_that_starts_by_flushing_everything(self):
        # Ubuntu's /etc/nftables.conf begins with "flush ruleset". Where nftables.service is
        # enabled it must run before our units, or it removes the default deny again.
        for name in ("privacy-os-firewall.service", "privacy-os-netpolicy.service"):
            unit = (self.root / "usr/lib/systemd/system" / name).read_text()
            after = " ".join(line.split("=", 1)[1] for line in unit.splitlines() if line.startswith("After="))
            self.assertIn("nftables.service", after.split(), name)
            self.assertNotIn("nftables.service", " ".join(
                line for line in unit.splitlines() if line.startswith(("Requires=", "Wants=", "BindsTo="))), name)

    def test_the_rollback_tool_removes_exactly_our_tables(self):
        tool = load_script(self.lib / "privacy-os-rollback")
        self.assertEqual(tool.REMOVAL, ruleset.render_removal())

    def test_the_rollback_tool_also_discards_the_saved_decisions(self):
        # Otherwise the restarted service would put the mode straight back.
        tool = load_script(self.lib / "privacy-os-rollback")
        self.assertEqual(tool.STATE_FILE, "/run/privacy-os/state.json")
        state = self.root / "state.json"
        state.write_text("{}")
        tool.forget(str(state))
        self.assertFalse(state.exists())
        tool.forget(str(state))                             # nothing to forget is fine

    def test_the_rollback_tool_rejects_tampered_restore_data(self):
        tool = load_script(self.lib / "privacy-os-rollback")
        clean = tool.sanitise({"mode": "none", "links": ["enp3s0", "wl; rm -rf /", 7, "a" * 40],
                               "radios": ["wifi", "microwave"], "state": "not a mapping"})
        self.assertEqual(clean, {"links": ["enp3s0"], "radios": ["wifi"], "state": None})

    def recorded_tool(self):
        """The tool with its commands recorded instead of run, and a scratch directory of its own."""
        tool = load_script(self.lib / "privacy-os-rollback")
        ran = []
        tool.run = lambda argv, script=None: ran.append(argv) or True
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.scratch = Path(scratch.name)
        # Whatever a test calls, the tool's own files are in the scratch directory, never in /run.
        tool.STATE_FILE = str(self.scratch / "state.json")
        tool.RESTORE_FILE = str(self.scratch / "restore.json")
        tool.HOLD_FILE = str(self.scratch / "run" / "recovered")
        return tool, ran

    # ── "give the computer its network back" also where a mode is enforced at every start ──
    # Found by an independent read before the first real run: on a computer set up to
    # enforce from boot the tool removed the rules and started the service again — which
    # enforced the start mode at once, now without a single permission.

    def test_by_hand_the_tool_leaves_word_that_nothing_is_to_be_enforced(self):
        tool, ran = self.recorded_tool()
        there = []
        tool.run = lambda argv, script=None: (there.append((argv[:2], os.path.exists(tool.HOLD_FILE))),
                                              ran.append(argv))[1] or True
        self.assertEqual(tool.main([]), 0)
        hold = Path(tool.HOLD_FILE)
        self.assertTrue(hold.is_file())
        self.assertEqual(stat.S_IMODE(hold.stat().st_mode), 0o600)
        # ... and it is there before the service is started again, not after.
        self.assertIn((["systemctl", "start"], True), there)
        self.assertIn((["systemctl", "stop"], False), there)

    def test_it_is_where_the_service_looks(self):
        tool = load_script(self.lib / "privacy-os-rollback")
        from privacyos_netpolicyd import startup
        self.assertEqual(tool.HOLD_FILE, "/run/privacy-os/recovered")
        self.assertEqual(Path(tool.HOLD_FILE).name, startup.HOLD_NAME)

    def test_the_timer_leaves_that_word_only_where_nothing_was_enforced_before_the_trial(self):
        # "An unconfirmed change ends where it started." Where it started with a mode, the
        # service resumes that mode. Where it started with none, the start mode must not
        # take its place.
        tool, _ran = self.recorded_tool()
        hold = Path(tool.HOLD_FILE)
        enforced = {"version": 1, "mode": "controlled", "permissions": {}, "trial": None}
        Path(tool.RESTORE_FILE).write_text(json.dumps({"links": [], "radios": [], "state": enforced}))
        self.assertEqual(tool.main([tool.RESTORE_FILE]), 0)
        self.assertFalse(hold.exists())
        for before in ({"version": 1, "mode": "none", "permissions": {}, "trial": None},
                       {"version": 1, "mode": "none", "trial": None,
                        "permissions": {"unit:tab.scope": {"level": "internet", "expires": None}}},
                       None):
            hold.unlink(missing_ok=True)
            Path(tool.RESTORE_FILE).write_text(json.dumps({"links": [], "radios": [], "state": before}))
            self.assertEqual(tool.main([tool.RESTORE_FILE]), 0)
            self.assertTrue(hold.is_file(), before)

    def test_the_timer_finding_no_record_leaves_no_word_either(self):
        tool, _ran = self.recorded_tool()
        self.assertEqual(tool.main([tool.RESTORE_FILE]), 0)
        self.assertFalse(Path(tool.HOLD_FILE).exists())

    def test_a_word_that_cannot_be_left_is_said_and_the_network_still_comes_back(self):
        tool, ran = self.recorded_tool()
        said = []
        tool.say = said.append
        tool.HOLD_FILE = "/proc/privacy-os-nonexistent/recovered"
        self.assertEqual(tool.main([]), 0)
        self.assertIn("nft", [argv[0] for argv in ran])
        self.assertTrue(any("start" in line and "enforce" in line for line in said), said)

    def test_rules_that_could_not_be_removed_leave_no_word(self):
        # The service then takes them over as at any start; it must not be told to call
        # that "nothing enforced".
        tool, ran = self.recorded_tool()
        tool.run = lambda argv, script=None: ran.append(argv) or argv[0] != "nft"
        self.assertEqual(tool.main([]), 1)
        self.assertFalse(Path(tool.HOLD_FILE).exists())

    def test_it_says_what_the_service_will_do(self):
        tool, _ran = self.recorded_tool()
        said = []
        tool.say = said.append
        tool.main([])
        self.assertTrue(any("nothing is enforced until" in line for line in said), said)

    def test_the_rollback_tool_unblocks_radios_before_it_brings_links_up(self):
        # `ip link set wlan0 up` fails while the radio is blocked.
        tool, ran = self.recorded_tool()
        tool.restore({"links": ["wlp2s0", "enp3s0"], "radios": ["wifi"]}, state_file=str(self.scratch / "state.json"))
        commands = [argv[0] for argv in ran]
        self.assertLess(commands.index("rfkill"), commands.index("ip"))
        self.assertLess(commands.index("nft"), commands.index("rfkill"))          # the firewall first of all

    def test_a_radio_it_puts_back_is_switched_on_in_networkmanager_too(self):
        """Found by an independent read of 0.4.0-alpha.9: since the service moves
        NetworkManager's own switch when it switches Wi-Fi off (Radio Silence, emergency
        disconnect, the start of the computer), freeing the kernel's switch alone gives
        nothing back — NetworkManager leaves the radio unused."""
        tool, ran = self.recorded_tool()
        tool.restore({"links": [], "radios": ["wifi", "bluetooth", "cellular"]}, state_file=str(self.scratch / "state.json"))
        self.assertIn(["nmcli", "radio", "wifi", "on"], ran)
        self.assertIn(["nmcli", "radio", "wwan", "on"], ran)
        self.assertEqual([argv for argv in ran if argv[0] == "nmcli" and "bluetooth" in argv], [])
        self.assertLess(ran.index(["rfkill", "unblock", "wlan"]), ran.index(["nmcli", "radio", "wifi", "on"]))

    def test_networkmanager_not_being_there_does_not_stop_the_rest(self):
        tool, ran = self.recorded_tool()
        tool.run = lambda argv, script=None: ran.append(argv) or argv[0] != "nmcli"
        self.assertTrue(tool.restore({"links": ["enp3s0"], "radios": ["wifi"]}, state_file=str(self.scratch / "state.json")))
        self.assertIn(["ip", "link", "set", "dev", "enp3s0", "up"], ran)

    def test_by_hand_it_says_which_radio_is_off_and_how_to_switch_it_on(self):
        """Where radios are off after every restart, "the network is back" is not true
        until one is switched on. The tool does not do that itself: it says how."""
        tool, _ran = self.recorded_tool()
        said = []
        tool.say = said.append
        sysfs = self.scratch / "rfkill"
        for number, (kind, soft) in enumerate((("wlan", "1"), ("bluetooth", "1"), ("wwan", "0"))):
            (sysfs / f"rfkill{number}").mkdir(parents=True)
            (sysfs / f"rfkill{number}" / "type").write_text(kind + "\n")
            (sysfs / f"rfkill{number}" / "soft").write_text(soft + "\n")
        tool.RFKILL = str(sysfs)
        tool.main([])
        text = " ".join(said)
        self.assertIn("nmcli radio wifi on", text)
        self.assertIn("rfkill unblock bluetooth", text)
        self.assertNotIn("wwan", text)

    def test_with_every_radio_on_it_says_nothing_about_radios(self):
        tool, _ran = self.recorded_tool()
        said = []
        tool.say = said.append
        tool.RFKILL = str(self.scratch / "no-such-directory")
        tool.main([])
        self.assertEqual([line for line in said if "radio" in line.lower() or "rfkill" in line], [])

    def test_the_timers_rollback_puts_the_previous_decisions_back_for_the_service(self):
        # A change on trial was not confirmed and the service could not undo it itself:
        # the machine gets its network back, and the service restarts into what was in force
        # before the trial — not into nothing.
        tool, _ran = self.recorded_tool()
        state = self.scratch / "state.json"
        state.write_text('{"mode": "silent"}')
        before = {"version": 1, "mode": "controlled", "permissions": {}, "trial": None}
        tool.restore({"links": [], "radios": [], "state": before}, state_file=str(state), resume=True)
        self.assertEqual(json.loads(state.read_text()), before)
        self.assertEqual(stat.S_IMODE(state.stat().st_mode), 0o600)

    def test_by_hand_the_rollback_tool_leaves_nothing_to_resume(self):
        tool, _ran = self.recorded_tool()
        state = self.scratch / "state.json"
        before = {"version": 1, "mode": "controlled", "permissions": {}, "trial": None}
        for record, resume in (({}, False), ({"state": before}, False),      # by hand: the network back, no more
                               ({"state": {"version": 1, "mode": "none"}}, True)):   # nothing was in force
            state.write_text('{"mode": "silent"}')
            tool.restore(record, state_file=str(state), resume=resume)
            self.assertFalse(state.exists(), (record, resume))

    def test_permissions_given_before_a_first_mode_are_kept_by_the_timers_rollback_too(self):
        # No mode was on before the trial, but a terminal had been authorised for it. The
        # service's own undo keeps that; the timer's must as well, or the next attempt
        # starts with the terminal cut off.
        tool, _ran = self.recorded_tool()
        state = self.scratch / "state.json"
        state.write_text('{"mode": "controlled"}')
        for before in ({"version": 1, "mode": "none", "trial": None, "local_subnets": [],
                        "permissions": {"unit:tab.scope": {"level": "internet", "expires": None}}},
                       {"version": 1, "mode": "none", "trial": None, "permissions": {},
                        "local_subnets": ["192.168.1.0/24"]}):
            tool.restore({"links": [], "radios": [], "state": before}, state_file=str(state), resume=True)
            self.assertEqual(json.loads(state.read_text()), before)

    def test_only_the_timer_makes_the_tool_resume_anything(self):
        tool, _ran = self.recorded_tool()
        before = {"version": 1, "mode": "controlled", "permissions": {}, "trial": None}
        record = {"mode": "controlled", "links": [], "radios": [], "state": before}
        Path(tool.RESTORE_FILE).write_text(json.dumps(record))
        self.assertEqual(tool.main([]), 0)                          # typed at a console
        self.assertFalse(Path(tool.STATE_FILE).exists())
        Path(tool.RESTORE_FILE).write_text(json.dumps(record))
        self.assertEqual(tool.main([tool.RESTORE_FILE]), 0)         # what the timer runs
        self.assertEqual(json.loads(Path(tool.STATE_FILE).read_text()), before)

    def test_the_timer_finding_no_record_does_nothing(self):
        # The record is removed when a trial ends. A timer that fires afterwards (it could not
        # be stopped, or the tool was already run by hand) must not take the firewall away.
        tool, ran = self.recorded_tool()
        Path(tool.STATE_FILE).write_text('{"mode": "controlled"}')
        self.assertEqual(tool.main([tool.RESTORE_FILE]), 0)          # as the timer runs it; no such file
        self.assertEqual(ran, [])
        self.assertTrue(Path(tool.STATE_FILE).exists())
        Path(tool.RESTORE_FILE).write_text("not a record")
        self.assertEqual(tool.main([tool.RESTORE_FILE]), 0)
        self.assertEqual(ran, [])

    def test_by_hand_it_acts_whether_or_not_there_is_a_record(self):
        tool, ran = self.recorded_tool()
        self.assertEqual(tool.main([]), 0)
        self.assertIn("nft", [argv[0] for argv in ran])

    def test_the_timers_record_is_never_readable_by_others_not_even_for_a_moment(self):
        from privacyos_netpolicyd import ports
        tool, _ran = self.recorded_tool()
        seen = []
        real_replace = os.replace

        def watching(source, target):
            seen.append(stat.S_IMODE(os.stat(source).st_mode))
            return real_replace(source, target)
        watchdog = ports.SystemdWatchdog(restore_file=str(self.scratch / "restore.json"))
        previous = os.umask(0o022)
        try:
            with mock.patch.object(ports, "_run", return_value=subprocess.CompletedProcess([], 0, "", "")), \
                    mock.patch.object(ports.os, "chmod", side_effect=AssertionError("too late: it already existed")), \
                    mock.patch.object(ports.os, "replace", side_effect=watching):
                watchdog.arm(60, {"mode": "none", "links": [], "radios": [], "state": {"permissions": {"x": 1}}})
                watchdog.update({"mode": "none", "links": [], "radios": [], "state": {"permissions": {}}})
        finally:
            os.umask(previous)
        self.assertEqual(seen, [0o600, 0o600])
        self.assertEqual(json.loads((self.scratch / "restore.json").read_text())["state"]["permissions"], {})

    def test_the_rollback_tool_takes_no_option_for_a_file_name(self):
        tool, ran = self.recorded_tool()
        for arguments in (["--dry-run"], ["-n"], ["--restore", "x"], ["a", "b"]):
            self.assertEqual(tool.main(arguments), 2, arguments)
        self.assertEqual(ran, [])                                   # and did nothing

    def test_the_rollback_tool_never_deletes_a_file_that_is_not_its_record(self):
        tool, _ran = self.recorded_tool()
        bystander = self.scratch / "fstab"
        bystander.write_text("UUID=1234 / ext4 defaults 0 1\n")
        tool.main([str(bystander)])
        self.assertTrue(bystander.exists())
        record = self.scratch / "restore.json"
        record.write_text('{"links": [], "radios": []}')
        tool.main([str(record)])
        self.assertFalse(record.exists())                           # its own record is used up


if __name__ == "__main__":
    unittest.main()


@unittest.skipUnless(shutil.which("dbus-daemon"), "dbus-daemon is not installed")
class AskingTheServiceItself(unittest.TestCase):
    """network_running_state for real: a private bus, the test double of the service."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.bus = subprocess.Popen(["dbus-daemon", "--session", "--nofork", "--print-address"],
                                    stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
        self.addCleanup(self._stop, self.bus)
        self.address = self.bus.stdout.readline().strip()
        self.assertTrue(self.address)
        # An installed command that must never be asked: it only notes that it was.
        self.fake = Path(self.tmp.name) / "bin"
        self.fake.mkdir()
        (self.fake / "privacy-os-netctl").write_text(f'#!/bin/sh\necho called >> "{self.tmp.name}/netctl.log"\n')
        (self.fake / "privacy-os-netctl").chmod(0o755)

    @staticmethod
    def _stop(process):
        process.terminate()
        try:
            process.wait(5)
        except subprocess.TimeoutExpired:
            process.kill()
        if process.stdout:
            process.stdout.close()

    def service(self, **env) -> None:
        import time
        stub = subprocess.Popen(
            [sys.executable, str(ROOT / "tests/headless/stub-backend.py"), str(Path(self.tmp.name) / "calls"), "0"],
            env={**os.environ, "DBUS_SESSION_BUS_ADDRESS": self.address, **env},
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.addCleanup(self._stop, stub)
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:                    # until it owns its name
            asked = subprocess.run(["gdbus", "call", "--address", self.address, "--dest", "org.freedesktop.DBus",
                                    "--object-path", "/org/freedesktop/DBus", "--method",
                                    "org.freedesktop.DBus.NameHasOwner", "org.privacyos.NetPolicy1"],
                                   capture_output=True, text=True)
            if "true" in asked.stdout:
                return
            time.sleep(0.1)
        self.fail("the test double did not appear on the private bus")

    def asked(self, timeout_ms: int = 4000) -> tuple[str, float]:
        import time
        script = 'POS_ROOT="$1"; . "$POS_ROOT/modules/lib.sh"; . "$POS_ROOT/modules/network.sh"; network_running_state'
        started = time.monotonic()
        done = subprocess.run(["bash", "-c", script, "state", str(ROOT)], capture_output=True, text=True, timeout=60,
                              env={**os.environ, "DBUS_SESSION_BUS_ADDRESS": self.address,
                                   "PRIVACY_OS_TEST_BUS": "session", "POS_STATUS_TIMEOUT_MS": str(timeout_ms),
                                   "PATH": f"{self.fake}:{os.environ['PATH']}"})
        self.assertEqual(done.returncode, 0, done.stderr)
        return done.stdout.strip(), time.monotonic() - started

    @unittest.skipUnless(shutil.which("gdbus"), "gdbus is not installed")
    def test_a_service_that_enforces_a_mode_says_so(self):
        self.service()
        self.assertEqual(self.asked()[0], "controlled yes")

    @unittest.skipUnless(shutil.which("gdbus"), "gdbus is not installed")
    def test_a_service_that_enforces_nothing_says_that(self):
        self.service(POS_STUB_MODE="none")
        self.assertEqual(self.asked()[0], "none no")

    def test_with_no_service_there_is_no_answer_and_no_wait(self):
        answer, seconds = self.asked()
        self.assertEqual(answer, "")
        self.assertLess(seconds, 3)

    @unittest.skipUnless(shutil.which("gdbus"), "gdbus is not installed")
    def test_a_service_that_holds_its_name_and_says_nothing_is_not_waited_for_for_minutes(self):
        # The installed 0.2.1 command would wait five minutes here; the installer sat silent.
        self.service(POS_STUB_DELAY="GetStatus=40")
        answer, seconds = self.asked(timeout_ms=1500)
        self.assertEqual(answer, "")
        self.assertLess(seconds, 8)

    @unittest.skipUnless(shutil.which("gdbus"), "gdbus is not installed")
    def test_a_time_limit_from_the_environment_cannot_make_it_wait_for_ever(self):
        # -1 means "no limit" to the bus library, 0 "at once": neither is passed on as it is.
        self.service(POS_STUB_DELAY="GetStatus=40")
        for inherited in (-1, 0):
            answer, seconds = self.asked(timeout_ms=inherited)
            self.assertEqual(answer, "")
            self.assertLess(seconds, 8, inherited)

    @unittest.skipUnless(shutil.which("gdbus") and os.environ.get("POS_SLOW_TESTS"), "half a minute: POS_SLOW_TESTS=1")
    def test_nor_can_a_huge_one(self):
        self.service(POS_STUB_DELAY="GetStatus=50")
        answer, seconds = self.asked(timeout_ms=99999999)
        self.assertEqual(answer, "")
        self.assertLess(seconds, 40)

    @unittest.skipUnless(shutil.which("gdbus"), "gdbus is not installed")
    def test_the_installed_command_is_not_what_is_asked(self):
        # Run by root, an older one writes cache files next to its modules — in a dry run too.
        self.service()
        self.asked()
        self.assertFalse((Path(self.tmp.name) / "netctl.log").exists())
