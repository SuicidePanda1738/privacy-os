"""Privacy hardening against a scratch root directory.

The real `systemctl --root=DIR` masks and unmasks units in a throw-away tree;
files are edited there too. Nothing on the running system is touched, and no
test needs root.
"""

import json
import os
import sys
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from tests import ROOT  # noqa: F401
from privacyos import config, harden

CATALOG = {"components": [
    {"id": "motd-news", "name": "Message of the day news", "level": "standard",
     "units": ["motd-news.timer", "motd-news.service", "not-installed.service"],
     "checks": [{"type": "keyfile", "path": "/etc/default/motd-news", "key": "ENABLED", "want": "0",
                 "missing_ok": True}]},
    {"id": "insights", "name": "Insights", "level": "standard",
     "user_units": ["insights-upload.timer"],
     "checks": [{"type": "insights_consent", "want": False}]},
    {"id": "location", "name": "Location", "level": "standard",
     "units": [], "dbus_system": ["org.example.Geo", "org.example.ExecOnly"],
     "autostart": ["geo-agent.desktop"],
     "checks": [{"type": "gsettings", "schema": "org.gnome.system.location", "key": "enabled", "want": False}]},
    {"id": "apt-lists", "name": "APT lists", "level": "strict",
     "checks": [{"type": "apt_config", "key": "APT::Periodic::Update-Package-Lists", "want": "0"}]},
    {"id": "apt-upgrades", "name": "APT upgrades", "level": "strict",
     "checks": [{"type": "apt_config", "key": "APT::Periodic::Unattended-Upgrade", "want": "0"}]},
    {"id": "cloud", "name": "cloud-init", "level": "standard",
     "checks": [{"type": "file_exists", "path": "/etc/cloud/cloud-init.disabled"}]},
    {"id": "connectivity", "name": "Connectivity check", "level": "standard",
     "checks": [{"type": "nm_connectivity_disabled"}]},
    {"id": "docker", "name": "Docker", "level": "manual", "units": ["docker.service"]},
]}
MOTD = "# Enable/disable the dynamic MOTD news service\n# This is a useful way to provide dynamic, informative\nENABLED=1\n\nURLS=\"https://motd.ubuntu.com\"\n"
UNIT = "[Unit]\nDescription=test\n[Service]\nExecStart=/bin/true\n"
TIMER = "[Timer]\nOnCalendar=daily\n[Install]\nWantedBy=timers.target\n"


@unittest.skipUnless(shutil.which("systemctl"), "systemctl is needed")
class Case(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="pos-harden-")
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.root = Path(self.tmp) / "root"
        self.state = Path(self.tmp) / "state"
        for relative, text in {
            "usr/lib/systemd/system/motd-news.timer": TIMER,
            "usr/lib/systemd/system/motd-news.service": UNIT,
            "usr/lib/systemd/system/geo.service": UNIT,
            "usr/lib/systemd/system/docker.service": UNIT,
            "usr/lib/systemd/user/insights-upload.timer": TIMER,
            "usr/share/dbus-1/system-services/org.example.Geo.service":
                "[D-BUS Service]\nName=org.example.Geo\nExec=/bin/false\nSystemdService=geo.service\n",
            "usr/share/dbus-1/system-services/org.example.ExecOnly.service":
                "[D-BUS Service]\nName=org.example.ExecOnly\nExec=/usr/bin/geo-helper\n",
            "etc/xdg/autostart/geo-agent.desktop": "[Desktop Entry]\nType=Application\nExec=geo-agent\n",
            "etc/default/motd-news": MOTD,
            "etc/apt/apt.conf.d/20auto-upgrades": 'APT::Periodic::Update-Package-Lists "1";\n',
            "etc/cloud/cloud.cfg": "",
            "etc/NetworkManager/NetworkManager.conf": "[main]\n",
        }.items():
            path = self.root / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text)
        subprocess.run(["systemctl", f"--root={self.root}", "enable", "motd-news.timer"],
                       check=True, capture_output=True)
        self.hardener = self.new()

    def new(self) -> "harden.Hardener":
        return harden.Hardener(CATALOG, root=str(self.root), state_dir=self.state)

    def enabled(self, unit: str, scope: str = "system") -> str:
        argv = ["systemctl", f"--root={self.root}"] + (["--global"] if scope == "user" else [])
        return subprocess.run(argv + ["is-enabled", unit], capture_output=True, text=True).stdout.strip()

    def kinds(self, component: str) -> list[str]:
        return [a["kind"] for a in self.hardener.plan(component)]


class Planning(Case):
    def test_only_units_that_exist_are_planned(self):
        units = [a["unit"] for a in self.hardener.plan("motd-news") if a["kind"] == "mask"]
        self.assertEqual(units, ["motd-news.timer", "motd-news.service"])

    def test_a_setting_that_differs_is_planned_with_its_value(self):
        [setting] = [a for a in self.hardener.plan("motd-news") if a["kind"] == "keyfile"]
        self.assertEqual((setting["path"], setting["key"], setting["value"]),
                         ("/etc/default/motd-news", "ENABLED", "0"))

    def test_nothing_is_planned_for_what_already_holds(self):
        self.hardener.apply("motd-news")
        self.assertEqual(self.new().plan("motd-news"), [])

    def test_a_unit_started_over_dbus_is_masked_as_well(self):
        masks = [a["unit"] for a in self.hardener.plan("location") if a["kind"] == "mask"]
        self.assertEqual(masks, ["geo.service"])

    def test_what_this_part_does_not_do_is_said_not_dropped(self):
        plan = self.hardener.plan("location")
        manual = " | ".join(a["text"] for a in plan if a["kind"] == "manual")
        per_user = " | ".join(a["text"] for a in plan if a["kind"] == "user")
        self.assertIn("org.example.ExecOnly", manual)          # bus activation without a unit: nobody can
        self.assertIn("geo-agent.desktop", per_user)           # autostart: the per-user part does it
        self.assertIn("org.gnome.system.location", per_user)   # desktop setting: likewise
        self.assertIn("consent", " ".join(a["text"] for a in self.hardener.plan("insights")
                                          if a["kind"] == "user"))

    def test_planning_changes_nothing(self):
        before = sorted(str(p) for p in self.root.rglob("*"))
        for component in CATALOG["components"]:
            self.hardener.plan(component["id"])
        self.assertEqual(sorted(str(p) for p in self.root.rglob("*")), before)
        self.assertFalse(self.state.exists())

    def test_an_unknown_component_is_refused(self):
        with self.assertRaises(harden.HardenError):
            self.hardener.plan("no-such-component")


class GeneratedUnits(Case):
    def test_a_unit_made_by_a_generator_is_found_and_masked(self):
        # e.g. services generated from /etc/init.d scripts
        path = self.root / "run/systemd/generator.late/not-installed.service"
        path.parent.mkdir(parents=True)
        path.write_text(UNIT)
        units = [a["unit"] for a in self.hardener.plan("motd-news") if a["kind"] == "mask"]
        self.assertIn("not-installed.service", units)
        self.hardener.apply("motd-news")
        self.assertEqual(self.enabled("not-installed.service"), "masked")


class CommandLine(Case):
    def run_tool(self, *arguments: str) -> subprocess.CompletedProcess:
        import sys
        catalog = Path(self.tmp) / "catalog.json"          # YAML reads JSON
        catalog.write_text(json.dumps(CATALOG))
        env = dict(os.environ, PYTHONPATH=str(ROOT / "lib"))
        return subprocess.run([sys.executable, "-m", "privacyos.harden", "--root", str(self.root),
                               "--state", str(self.state), "--catalog", str(catalog), *arguments],
                              capture_output=True, text=True, env=env)

    def test_plan_prints_every_step_and_changes_nothing(self):
        done = self.run_tool("plan", "--only", "motd-news,location")
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn("+ mask motd-news.timer", done.stdout)
        self.assertIn("+ set ENABLED=0 in /etc/default/motd-news", done.stdout)
        self.assertIn("> per user: set org.gnome.system.location enabled to False", done.stdout)
        self.assertIn("~ bus name org.example.ExecOnly", done.stdout)
        self.assertEqual(self.enabled("motd-news.timer"), "enabled")
        self.assertFalse(self.state.exists())

    def test_apply_then_revert_round_trip(self):
        self.assertEqual(self.run_tool("apply", "--only", "motd-news").returncode, 0)
        self.assertEqual(self.enabled("motd-news.timer"), "masked")
        listing = self.run_tool("list").stdout
        self.assertRegex(listing, r"motd-news\s+standard\s+applied")
        self.assertEqual(self.run_tool("revert", "--only", "motd-news").returncode, 0)
        self.assertEqual(self.enabled("motd-news.timer"), "enabled")

    def test_a_level_selects_its_components_and_never_the_manual_ones(self):
        done = self.run_tool("plan", "--level", "strict")
        self.assertIn("apt-lists", done.stdout)
        self.assertIn("motd-news", done.stdout)
        self.assertNotIn("docker", done.stdout)

    def test_nothing_is_applied_without_saying_what(self):
        done = self.run_tool("apply")
        self.assertEqual(done.returncode, 2)
        self.assertEqual(self.enabled("motd-news.timer"), "enabled")

    def test_an_unknown_component_is_an_error_before_anything_changes(self):
        done = self.run_tool("apply", "--only", "motd-news,nonsense")
        self.assertEqual(done.returncode, 2)
        self.assertIn("nonsense", done.stderr)
        self.assertEqual(self.enabled("motd-news.timer"), "enabled")

    def test_revert_all(self):
        self.run_tool("apply", "--level", "standard")
        self.assertEqual(self.enabled("motd-news.timer"), "masked")
        self.assertEqual(self.run_tool("revert", "--all").returncode, 0)
        self.assertEqual(self.enabled("motd-news.timer"), "enabled")
        self.assertIn("nothing is applied", self.run_tool("list").stdout)


class TheRecordCanBeReadByEveryone(Case):
    """What was changed system-wide is no secret, and whoever plans as an ordinary user —
    the Privacy Services page — has to see it: an independent read found the page planning
    without it, offering changes root's own plan would not make. So the record is for
    everyone to read and for root alone to write; the copies of what was there before stay
    root's."""

    def another(self):
        """A second tool reading the same record, as the page does."""
        return harden.Hardener(CATALOG, root=str(self.root), state_dir=self.state)

    def test_before_anything_was_applied_there_is_nothing_and_no_problem(self):
        self.assertEqual(self.another().applied(), {})
        self.assertEqual(self.another().record_problem(), "")

    def test_what_one_applied_another_reads(self):
        self.hardener.apply("motd-news")
        self.hardener.apply("cloud")
        self.assertEqual(set(self.another().applied()), {"motd-news", "cloud"})
        self.hardener.revert("motd-news")
        self.assertEqual(set(self.another().applied()), {"cloud"})

    def test_it_is_readable_by_everyone_and_writable_by_its_owner_only(self):
        self.hardener.apply("motd-news")                 # changes a settings file: a copy is kept
        self.assertEqual(self.state.stat().st_mode & 0o777, 0o755)
        self.assertEqual((self.state / "manifest.json").stat().st_mode & 0o777, 0o644)
        self.assertEqual((self.state / "backups").stat().st_mode & 0o777, 0o700)

    def test_so_the_plan_of_someone_else_is_the_plan_of_whoever_applied(self):
        """The case that was found: one file holds every package-manager setting, and which
        of them are ours is known from the record."""
        self.hardener.apply("apt-lists")
        self.assertEqual(self.another().plan("apt-lists"), [])
        self.assertEqual(self.hardener.plan("apt-lists"), [])

    def test_a_record_that_cannot_be_read_is_said_not_taken_for_an_empty_one(self):
        """As an older version left it: for root only."""
        self.hardener.apply("motd-news")
        os.chmod(self.state, 0o000)
        self.addCleanup(os.chmod, self.state, 0o755)
        if os.access(self.state / "manifest.json", os.R_OK):
            self.skipTest("this user reads everything")
        other = self.another()
        self.assertEqual(other.applied(), {})
        self.assertIn("cannot be read", other.record_problem())

    def test_the_user_part_keeps_its_own_record_to_itself(self):
        home = Path(self.tmp) / "home"
        home.mkdir()
        state = Path(self.tmp) / "userstate"
        user = harden.Hardener(USER_CATALOG, root=str(self.root), state_dir=state, user=True, home=home,
                               running_system=False)
        user.apply("location")
        self.assertEqual(state.stat().st_mode & 0o777, 0o700)
        self.assertEqual((state / "manifest.json").stat().st_mode & 0o777, 0o600)


class WhatSomebodyLeftWhereTheRecordGoes(Case):
    """The second independent read: the record's place lay inside the policy service's
    own directory until this version. Whatever stands there that is not what this tool
    makes is not followed — and is found before anything is changed, not after."""

    def test_a_link_in_place_of_the_directory_is_refused_before_anything_changes(self):
        elsewhere = Path(self.tmp) / "elsewhere"
        elsewhere.mkdir(mode=0o700)
        os.symlink(elsewhere, self.state)
        with self.assertRaises(harden.HardenError) as refused:
            self.hardener.apply("motd-news")
        self.assertIn("link", str(refused.exception))
        self.assertEqual(self.enabled("motd-news.timer"), "enabled")
        self.assertEqual(list(elsewhere.iterdir()), [])
        self.assertEqual(elsewhere.stat().st_mode & 0o777, 0o700)

    def test_a_link_in_place_of_the_record_or_of_the_copies_is_refused_too(self):
        for name in ("manifest.json", "backups"):
            with self.subTest(name):
                shutil.rmtree(self.state, ignore_errors=True)
                self.state.mkdir()
                target = Path(self.tmp) / f"target-{name}"
                target.mkdir() if name == "backups" else target.write_text("{}")
                os.symlink(target, self.state / name)
                with self.assertRaises(harden.HardenError):
                    self.new().apply("motd-news")
                with self.assertRaises(harden.HardenError):
                    self.new().revert("motd-news")
                self.assertEqual(self.enabled("motd-news.timer"), "enabled")

    def test_a_link_under_the_name_of_the_temporary_file_does_not_cost_the_record(self):
        """It made the save fail after the change had been made: a change nobody had on
        record, and so nobody could take back."""
        self.state.mkdir()
        target = Path(self.tmp) / "target"
        os.symlink(target, self.state / "manifest.json.tmp")
        self.hardener.apply("motd-news")
        self.assertIn("motd-news", self.new().applied())
        self.assertFalse(target.exists())
        self.assertFalse((self.state / "manifest.json").is_symlink())

    def test_a_users_own_record_may_be_kept_wherever_that_user_likes(self):
        """Found by the third independent read: the check refused a link there as well. In a
        user's own directories a link is that user's arrangement (a state directory kept
        on another disk), and whoever could plant one could do everything else as that
        user anyway."""
        home, kept = Path(self.tmp) / "home", Path(self.tmp) / "kept-elsewhere"
        home.mkdir()
        kept.mkdir()
        state = Path(self.tmp) / "userstate"
        os.symlink(kept, state)
        user = harden.Hardener(USER_CATALOG, root=str(self.root), state_dir=state, user=True, home=home,
                               running_system=False)
        user.apply("location")
        self.assertIn("location", user.applied())
        self.assertTrue((kept / "manifest.json").is_file())
        user.revert("location")
        self.assertEqual(user.applied(), {})

    def test_the_helper_reports_it_and_changes_nothing(self):
        elsewhere = Path(self.tmp) / "elsewhere"
        elsewhere.mkdir()
        os.symlink(elsewhere, self.state)
        import contextlib, io
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = harden.helper_main(["apply", "motd-news"], catalog=CATALOG, euid=lambda: 0,
                                      hardener=lambda catalog: self.new())
        self.assertEqual(code, 1)
        self.assertIn("link", out.getvalue())
        self.assertEqual(self.enabled("motd-news.timer"), "enabled")


class TheHelperBehindTheSwitch(Case):
    """What pkexec runs for the Privacy Services page: two operations on named components
    of the installed catalogue, and nothing else — no other tree, no other catalogue."""

    def run_helper(self, *arguments, euid=0):
        import contextlib, io
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = harden.helper_main(list(arguments), catalog=CATALOG, euid=lambda: euid,
                                      hardener=lambda catalog: harden.Hardener(
                                          catalog, root=str(self.root), state_dir=self.state))
        return code, out.getvalue(), err.getvalue()

    def test_restrict_then_restore(self):
        code, out, _ = self.run_helper("apply", "motd-news")
        self.assertEqual(code, 0, out)
        self.assertEqual(self.enabled("motd-news.timer"), "masked")
        self.assertIn("mask motd-news.timer", out)
        code, out, _ = self.run_helper("revert", "motd-news")
        self.assertEqual(code, 0, out)
        self.assertEqual(self.enabled("motd-news.timer"), "enabled")

    def test_several_components_in_one_go(self):
        code, out, _ = self.run_helper("apply", "motd-news,cloud")
        self.assertEqual(code, 0, out)
        self.assertEqual(set(self.new().applied()), {"motd-news", "cloud"})

    def test_it_runs_as_root_or_not_at_all(self):
        code, _, err = self.run_helper("apply", "motd-news", euid=1000)
        self.assertEqual(code, 5)
        self.assertIn("root", err)
        self.assertEqual(self.enabled("motd-news.timer"), "enabled")

    def test_a_name_the_catalogue_does_not_have_stops_everything_before_any_change(self):
        code, _, err = self.run_helper("apply", "motd-news,nonsense")
        self.assertEqual(code, 2)
        self.assertIn("nonsense", err)
        self.assertEqual(self.enabled("motd-news.timer"), "enabled")

    def test_it_takes_two_words_and_no_options(self):
        for arguments in ((), ("apply",), ("apply", "motd-news", "cloud"), ("plan", "motd-news"),
                          ("list",), ("apply", "--only", "motd-news"), ("apply", "--root=/tmp/x"),
                          ("--root", "/tmp/x", "apply", "motd-news"), ("apply", ""), ("apply", "motd-news,"),
                          ("apply", "motd-news,motd-news"), ("revert", "--all"), ("apply", "a/../b"),
                          ("apply", ",".join(["motd-news"] * 500))):
            code, _, err = self.run_helper(*arguments)
            self.assertEqual(code, 2, arguments)
            self.assertTrue(err.strip(), arguments)
        self.assertEqual(self.enabled("motd-news.timer"), "enabled")
        self.assertFalse(self.state.exists())

    def test_what_root_creates_is_never_writable_by_others_whatever_the_callers_mask(self):
        """pkexec keeps the file-creation mask of whoever started it, and nothing on Ubuntu
        resets it for root. Found by an independent read: started from a process with a
        mask of 0, the helper made /etc/systemd/resolved.conf.d and /etc/firefox/policies
        writable by everyone, for good."""
        self.addCleanup(os.umask, os.umask(0))
        code, out, _ = self.run_helper("apply", "motd-news,cloud,connectivity,apt-lists")
        self.assertEqual(code, 0, out)
        loose = sorted(str(path.relative_to(self.tmp)) for path in Path(self.tmp).rglob("*")
                       if not path.is_symlink() and path.stat().st_mode & 0o022)
        self.assertEqual(loose, [])
        self.assertTrue((self.root / "etc/NetworkManager/conf.d").is_dir())      # it did create something
        mask = os.umask(0)
        os.umask(mask)
        self.assertEqual(mask, 0o022)

    def test_it_does_not_run_under_a_callers_limit_on_file_sizes(self):
        """Inherited the same way: a small limit would stop it between a change and the
        record of that change."""
        import resource
        soft, hard = resource.getrlimit(resource.RLIMIT_FSIZE)
        self.addCleanup(resource.setrlimit, resource.RLIMIT_FSIZE, (soft, hard))
        low = 64 * 1024 * 1024
        if hard != resource.RLIM_INFINITY and hard < low:
            self.skipTest("this session's own limit is lower still")
        resource.setrlimit(resource.RLIMIT_FSIZE, (low, hard))
        code, out, _ = self.run_helper("apply", "cloud")
        self.assertEqual(code, 0, out)
        self.assertEqual(resource.getrlimit(resource.RLIMIT_FSIZE)[0], hard)

    def test_a_refused_request_leaves_the_callers_mask_alone_too_it_changed_nothing(self):
        self.addCleanup(os.umask, os.umask(0o027))
        code, _, _ = self.run_helper("apply", "motd-news", euid=1000)
        self.assertEqual(code, 5)

    def test_what_is_not_a_name_is_refused_before_it_is_even_asked_who_runs_it(self):
        for names in ("a/../b", "motd-news,", "Motd-News", "motd news", "-x"):
            code, _, err = self.run_helper("apply", names, euid=1000)
            self.assertEqual(code, 2, names)
            self.assertIn("usage", err)

    def test_one_that_fails_does_not_stop_the_others_and_the_failure_is_the_result(self):
        settings = self.root / "etc/default/motd-news"
        settings.rename(settings.with_name("motd-news.real"))
        os.symlink("motd-news.real", settings)              # a file it does not write through
        code, out, err = self.run_helper("apply", "motd-news,cloud")
        self.assertEqual(code, 1)
        self.assertIn("FAILED", out)
        self.assertIn("motd-news", err)
        self.assertEqual(set(self.new().applied()), {"cloud"})
        self.assertEqual(self.enabled("motd-news.timer"), "enabled")

    def test_restoring_what_was_never_restricted_says_so_and_is_no_failure(self):
        code, out, _ = self.run_helper("revert", "motd-news")
        self.assertEqual(code, 0)
        self.assertIn("nothing was applied", out)

    def test_the_installed_helper_reads_the_installed_catalogue_only(self):
        launcher = (ROOT / "packaging/launchers/privacy-os-harden").read_text()
        self.assertTrue(launcher.startswith("#!/usr/bin/python3 -IB\n"))
        self.assertIn("helper_main(sys.argv[1:])", launcher)
        self.assertNotIn("catalog=", launcher)
        self.assertNotIn("environ", launcher)


USER_CATALOG = {"components": [
    {"id": "search", "name": "Search providers", "level": "standard",
     "checks": [{"type": "gsettings", "schema": "org.gnome.desktop.search-providers",
                 "key": "disable-external", "want": True}]},
    {"id": "location", "name": "Location", "level": "standard", "units": ["geo.service"],
     "autostart": ["geo-agent.desktop"]},
    {"id": "insights", "name": "Insights", "level": "standard", "user_units": ["insights-upload.timer"],
     "checks": [{"type": "insights_consent", "want": False}]},
    {"id": "proxy", "name": "Proxy discovery", "level": "standard",
     "checks": [{"type": "gsettings_not", "schema": "org.gnome.system.proxy", "key": "mode",
                 "value": "auto", "set": "none"}]},
]}


def schema_installed(name: str) -> bool:
    return subprocess.run(["gsettings", "list-keys", name], capture_output=True).returncode == 0


class PerUser(Case):
    """The per-user part. Settings are written through a private key-file backend in a
    subprocess: the real desktop settings of whoever runs the tests are never touched."""

    def setUp(self):
        super().setUp()
        self.home = Path(self.tmp) / "home"
        (self.home / ".config").mkdir(parents=True)
        self.env = {"PATH": os.environ["PATH"], "PYTHONPATH": str(ROOT / "lib"), "HOME": str(self.home),
                    "XDG_CONFIG_HOME": str(self.home / ".config"), "GSETTINGS_BACKEND": "keyfile",
                    "XDG_DATA_DIRS": os.environ.get("XDG_DATA_DIRS", "/usr/local/share:/usr/share")}
        self.catalog = Path(self.tmp) / "user-catalog.json"
        self.catalog.write_text(json.dumps(USER_CATALOG))

    def tool(self, *arguments: str) -> subprocess.CompletedProcess:
        import sys
        return subprocess.run([sys.executable, "-m", "privacyos.harden", "--user", "--root", str(self.root),
                               "--home", str(self.home), "--state", str(self.home / "state"),
                               "--catalog", str(self.catalog), *arguments],
                              capture_output=True, text=True, env=self.env)

    def setting(self, schema: str, key: str) -> str:
        return subprocess.run(["gsettings", "get", schema, key], capture_output=True, text=True,
                              env=self.env).stdout.strip()

    def test_the_system_part_names_per_user_items_as_such(self):
        hardener = harden.Hardener(USER_CATALOG, root=str(self.root), state_dir=self.state)
        kinds = {a["kind"] for a in hardener.plan("location") + hardener.plan("search")}
        self.assertIn("user", kinds)
        self.assertNotIn("manual", kinds)

    def test_the_user_part_plans_no_system_change(self):
        done = self.tool("plan", "--only", "location,insights")
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertNotIn("mask", done.stdout)
        self.assertIn("geo-agent.desktop", done.stdout)

    @unittest.skipUnless(schema_installed("org.gnome.desktop.search-providers"), "schema not installed")
    def test_a_setting_is_changed_and_put_back(self):
        self.assertEqual(self.setting("org.gnome.desktop.search-providers", "disable-external"), "false")
        self.assertEqual(self.tool("apply", "--only", "search").returncode, 0)
        self.assertEqual(self.setting("org.gnome.desktop.search-providers", "disable-external"), "true")
        self.assertTrue((self.home / ".config/glib-2.0/settings/keyfile").exists())     # the private backend
        self.assertEqual(self.tool("revert", "--only", "search").returncode, 0)
        self.assertEqual(self.setting("org.gnome.desktop.search-providers", "disable-external"), "false")

    @unittest.skipUnless(schema_installed("org.gnome.system.proxy"), "schema not installed")
    def test_a_forbidden_value_is_replaced_and_the_users_own_value_comes_back(self):
        subprocess.run(["gsettings", "set", "org.gnome.system.proxy", "mode", "auto"], env=self.env, check=True)
        self.assertEqual(self.tool("apply", "--only", "proxy").returncode, 0)
        self.assertEqual(self.setting("org.gnome.system.proxy", "mode"), "'none'")
        self.tool("revert", "--only", "proxy")
        self.assertEqual(self.setting("org.gnome.system.proxy", "mode"), "'auto'")

    @unittest.skipUnless(schema_installed("org.gnome.system.proxy"), "schema not installed")
    def test_a_value_that_is_already_fine_is_left_alone(self):
        self.assertIn("nothing to do", self.tool("plan", "--only", "proxy").stdout)

    def test_an_autostart_entry_is_hidden_for_this_user_and_shown_again(self):
        override = self.home / ".config/autostart/geo-agent.desktop"
        self.assertEqual(self.tool("apply", "--only", "location").returncode, 0)
        self.assertRegex(override.read_text(), r"(?m)^Hidden=true$")
        self.assertEqual(self.tool("plan", "--only", "location").stdout.count("+ "), 0)
        self.tool("revert", "--only", "location")
        self.assertFalse(override.exists())

    def test_the_users_own_autostart_file_is_restored(self):
        override = self.home / ".config/autostart/geo-agent.desktop"
        override.parent.mkdir(parents=True)
        override.write_text("[Desktop Entry]\nType=Application\nExec=geo-agent --mine\n")
        self.tool("apply", "--only", "location")
        self.assertIn("Hidden=true", override.read_text())
        self.tool("revert", "--only", "location")
        self.assertEqual(override.read_text(), "[Desktop Entry]\nType=Application\nExec=geo-agent --mine\n")

    def test_a_file_the_user_wrote_after_the_first_apply_is_not_deleted_either(self):
        # There was no file; applying created one. The user then replaced it with their own,
        # and it was applied again: the older record says "this file is ours, delete it" —
        # about a file that is not the one it created any more.
        override = self.home / ".config/autostart/geo-agent.desktop"
        self.tool("apply", "--only", "location")
        mine = "[Desktop Entry]\nType=Application\nExec=geo-agent --mine\n"
        override.write_text(mine)                                   # the user's own, written later
        self.tool("apply", "--only", "location")
        self.assertIn("Hidden=true", override.read_text())
        self.tool("revert", "--only", "location")
        self.assertTrue(override.exists(), "a file the user wrote was deleted")
        self.assertEqual(override.read_text(), mine)

    def test_a_file_this_tool_created_and_the_user_then_edited_is_left_for_the_user(self):
        override = self.home / ".config/autostart/geo-agent.desktop"
        self.tool("apply", "--only", "location")
        override.write_text(override.read_text() + "X-Mine=1\n")     # no second apply: one record
        done = self.tool("revert", "--only", "location")
        self.assertTrue(override.exists())
        self.assertIn("left as it is", done.stdout)

    def test_a_file_the_user_had_is_never_deleted_however_often_it_was_applied(self):
        # Applied, the user takes the line out again by hand, applied again: two records for
        # one file and one backup. Reverting used the backup up for the newer record and then,
        # finding none for the older one, deleted the user's file.
        override = self.home / ".config/autostart/geo-agent.desktop"
        override.parent.mkdir(parents=True)
        mine = "[Desktop Entry]\nType=Application\nExec=geo-agent --mine\n"
        override.write_text(mine)
        self.tool("apply", "--only", "location")
        override.write_text(mine)                                   # the user undoes it by hand
        self.tool("apply", "--only", "location")
        self.assertIn("Hidden=true", override.read_text())
        self.tool("revert", "--only", "location")
        self.assertTrue(override.exists(), "the user's own file was deleted")
        self.assertEqual(override.read_text(), mine)

    def test_consent_is_withdrawn_in_every_recorded_file_and_restored(self):
        directory = self.home / ".config/ubuntu-insights"
        directory.mkdir(parents=True)
        (directory / "linux-consent.toml").write_text("consent_state = true\n")
        (directory / "other-consent.toml").write_text("consent_state = false\n")
        self.assertEqual(self.tool("apply", "--only", "insights").returncode, 0)
        self.assertEqual((directory / "linux-consent.toml").read_text(), "consent_state = false\n")
        self.tool("revert", "--only", "insights")
        self.assertEqual((directory / "linux-consent.toml").read_text(), "consent_state = true\n")
        self.assertEqual((directory / "other-consent.toml").read_text(), "consent_state = false\n")

    def test_without_a_recorded_consent_the_plan_says_what_to_run(self):
        self.assertIn("ubuntu-insights consent --state=false", self.tool("plan", "--only", "insights").stdout)

    def test_the_user_part_refuses_to_run_as_root(self):
        from unittest import mock
        with mock.patch("os.geteuid", return_value=0):
            with self.assertRaises(harden.HardenError):
                harden.Hardener(USER_CATALOG, user=True, home=str(self.home), state_dir=self.state)


FIREFOX_CATALOG = {"components": [{"id": "firefox-policy", "name": "Firefox policy", "level": "standard",
                                   "checks": [{"type": "firefox_policies"}]}]}
POLICY_FILE = "etc/firefox/policies/policies.json"


class Firefox(Case):
    def fx(self) -> "harden.Hardener":
        return harden.Hardener(FIREFOX_CATALOG, root=str(self.root), state_dir=self.state)

    def installed(self) -> dict:
        return json.loads((self.root / POLICY_FILE).read_text())["policies"]

    def test_the_policy_file_is_created_with_the_configured_set(self):
        [action] = self.fx().plan("firefox-policy")
        self.assertEqual((action["kind"], action["path"]), ("json", "/etc/firefox/policies/policies.json"))
        self.fx().apply("firefox-policy")
        policies = self.installed()
        self.assertIs(policies["DisableTelemetry"], True)
        self.assertIs(policies["FirefoxHome"]["SponsoredTopSites"], False)
        self.assertEqual(policies["Preferences"]["network.prefetch-next"], {"Value": False, "Status": "default"})
        self.assertEqual(self.fx().plan("firefox-policy"), [])

    def test_reverting_removes_what_was_created_including_empty_directories(self):
        self.fx().apply("firefox-policy")
        self.fx().revert("firefox-policy")
        self.assertFalse((self.root / "etc/firefox").exists())

    def test_policies_already_set_by_the_administrator_are_kept(self):
        original = json.dumps({"policies": {"Homepage": {"URL": "https://intranet.example"},
                                            "DisableTelemetry": False,
                                            "FirefoxHome": {"Search": False}}}, indent=1)
        target = self.root / POLICY_FILE
        target.parent.mkdir(parents=True)
        target.write_text(original)
        self.fx().apply("firefox-policy")
        policies = self.installed()
        self.assertEqual(policies["Homepage"], {"URL": "https://intranet.example"})
        self.assertIs(policies["DisableTelemetry"], True)
        self.assertEqual(policies["FirefoxHome"]["Search"], False)             # theirs
        self.assertEqual(policies["FirefoxHome"]["SponsoredTopSites"], False)  # ours
        self.fx().revert("firefox-policy")
        self.assertEqual(target.read_text(), original)

    def test_a_file_that_is_not_valid_json_is_left_alone_and_said_so(self):
        target = self.root / POLICY_FILE
        target.parent.mkdir(parents=True)
        target.write_text("{ policies: broken")
        [note] = self.fx().plan("firefox-policy")
        self.assertEqual(note["kind"], "manual")
        self.fx().apply("firefox-policy")
        self.assertEqual(target.read_text(), "{ policies: broken")


class FirefoxPolicySet(unittest.TestCase):
    """config/firefox.yaml against what Mozilla's policy documentation lists (read 2026-12-10)."""
    DOCUMENTED = {
        "DisableTelemetry": None, "DisableFirefoxStudies": None, "CaptivePortal": None,
        "NetworkPrediction": None,
        "FirefoxHome": {"Search", "TopSites", "SponsoredTopSites", "Highlights", "Pocket", "Stories",
                        "SponsoredPocket", "SponsoredStories", "Snippets", "Locked"},
        "FirefoxSuggest": {"WebSuggestions", "SponsoredSuggestions", "ImproveSuggest", "Locked"},
        "UserMessaging": {"ExtensionRecommendations", "FeatureRecommendations", "UrlbarInterventions",
                          "SkipOnboarding", "MoreFromMozilla", "FirefoxLabs", "Locked"},
        "Preferences": None,
    }

    def setUp(self):
        self.wanted = harden.firefox_policies()

    def test_only_documented_policies_and_keys_are_used(self):
        for name, value in self.wanted.items():
            self.assertIn(name, self.DOCUMENTED, name)
            if self.DOCUMENTED[name] is not None:
                self.assertLessEqual(set(value), self.DOCUMENTED[name], name)
            elif name != "Preferences":
                self.assertIsInstance(value, bool, name)

    def test_preferences_use_the_documented_form_and_allowed_names(self):
        for name, entry in self.wanted["Preferences"].items():
            self.assertTrue(name.startswith(("network.", "browser.")), name)
            self.assertEqual(set(entry), {"Value", "Status"}, name)
            self.assertIn(entry["Status"], ("default", "locked", "user", "clear"), name)

    def test_no_protection_is_weakened(self):
        text = json.dumps(self.wanted).lower()
        for forbidden in ("safebrowsing", "disablesecuritybypass", "certificate", "security.", "ocsp",
                          "disableappupdate", "tls"):
            self.assertNotIn(forbidden, text)

    def test_nothing_is_locked(self):
        text = json.dumps(self.wanted)
        self.assertNotIn('"Locked": true', text)
        self.assertNotIn('"locked"', text)


SNAP_CATALOG = {"components": [
    {"id": "app-center", "name": "App Center", "level": "strict",
     "units": ["motd-news.timer"],
     "user_units": ["snap.store.notifier.timer", "insights-upload.timer"]},
]}


class UnitsThatCannotBeMasked(Case):
    """snapd writes its units as regular files into /etc/systemd; `systemctl mask` refuses those."""

    def setUp(self):
        super().setUp()
        unit = self.root / "etc/systemd/user/snap.store.notifier.timer"
        unit.parent.mkdir(parents=True, exist_ok=True)
        unit.write_text(TIMER)
        self.hardener = harden.Hardener(SNAP_CATALOG, root=str(self.root), state_dir=self.state)

    def test_systemd_really_refuses_such_a_unit(self):
        done = subprocess.run(["systemctl", f"--root={self.root}", "--global", "mask", "snap.store.notifier.timer"],
                              capture_output=True, text=True)
        self.assertNotEqual(done.returncode, 0)

    def test_the_plan_says_so_instead_of_planning_a_mask_that_will_fail(self):
        plan = self.hardener.plan("app-center")
        masks = [a["unit"] for a in plan if a["kind"] == "mask"]
        self.assertEqual(sorted(masks), ["insights-upload.timer", "motd-news.timer"])
        manual = [a["text"] for a in plan if a["kind"] == "manual"]
        self.assertEqual(len(manual), 1)
        self.assertIn("snap.store.notifier.timer", manual[0])
        self.assertIn("/etc/systemd/user", manual[0])

    def test_a_unit_that_is_a_link_in_etc_cannot_be_masked_either(self):
        # `systemctl link` and aliases put a symlink there; systemd refuses those as well.
        linked = self.root / "etc/systemd/system/motd-news.timer"
        linked.parent.mkdir(parents=True, exist_ok=True)
        if linked.exists() or linked.is_symlink():
            linked.unlink()
        linked.symlink_to("/usr/lib/systemd/system/motd-news.timer")
        plan = self.hardener.plan("app-center")
        self.assertNotIn("motd-news.timer", [a.get("unit") for a in plan if a["kind"] == "mask"])
        self.assertTrue(any("motd-news.timer" in a["text"] for a in plan if a["kind"] == "manual"))

    def test_a_unit_someone_already_masked_is_not_mistaken_for_that(self):
        masked = self.root / "etc/systemd/system/motd-news.timer"
        masked.parent.mkdir(parents=True, exist_ok=True)
        if masked.exists() or masked.is_symlink():
            masked.unlink()
        masked.symlink_to("/dev/null")
        plan = self.hardener.plan("app-center")
        self.assertFalse(any("motd-news.timer" in a.get("text", "") for a in plan if a["kind"] == "manual"))

    def test_the_rest_of_the_component_is_still_applied(self):
        log = self.hardener.apply("app-center")
        self.assertEqual(self.enabled("motd-news.timer"), "masked")
        self.assertEqual(self.enabled("insights-upload.timer", "user"), "masked")
        self.assertTrue(any("not done" in line and "snap.store.notifier.timer" in line for line in log))


class ARootThatLeadsElsewhere(Case):
    """--root names a tree to work in. A link inside it must not take the work somewhere else."""

    def test_a_linked_etc_is_not_followed(self):
        outside = Path(self.tmp) / "the-real-system"
        shutil.copytree(self.root / "etc", outside / "etc")
        shutil.rmtree(self.root / "etc")
        (self.root / "etc").symlink_to(outside / "etc")
        def everything() -> dict:
            return {str(path.relative_to(outside)): (os.readlink(path) if path.is_symlink() else
                                                     path.read_bytes() if path.is_file() else None)
                    for path in sorted(outside.rglob("*"))}
        before = everything()
        with self.assertRaises(harden.HardenError) as caught:
            self.new().apply("motd-news")
        self.assertIn("leads out", str(caught.exception))
        self.assertEqual(everything(), before)        # no edited file and no mask link over there


class ARootThatLeadsElsewhereInOneFile(Case):
    def test_a_settings_file_that_is_a_link_out_of_the_tree_is_not_edited(self):
        outside = Path(self.tmp) / "the-real-system" / "motd-news"
        outside.parent.mkdir()
        outside.write_text(MOTD)
        inside = self.root / "etc/default/motd-news"
        inside.unlink()
        inside.symlink_to(outside)
        with self.assertRaises(harden.HardenError) as caught:
            self.new().apply("motd-news")
        self.assertIn("leads out", str(caught.exception))
        self.assertEqual(outside.read_text(), MOTD)



class ARootThatLeadsElsewhereForUnits(Case):
    """Taking a mask away edits no file through this tool: `systemctl --root` removes the link,
    and follows whatever it finds on the way. Only the check of the whole tree stands in between."""

    def link_out(self) -> Path:
        outside = Path(self.tmp) / "the-real-system"
        outside.mkdir()
        (self.root / "etc/systemd").rename(outside / "systemd")
        (self.root / "etc/systemd").symlink_to(outside / "systemd")
        return outside / "systemd"

    def test_a_mask_is_not_taken_away_through_a_link_out_of_the_tree(self):
        self.new().apply("docker")
        self.assertEqual(self.enabled("docker.service"), "masked")
        outside = self.link_out()
        mask = outside / "system/docker.service"
        self.assertTrue(mask.is_symlink())
        with self.assertRaises(harden.HardenError) as caught:
            self.new().revert("docker")
        self.assertIn("leads out", str(caught.exception))
        self.assertTrue(mask.is_symlink(), "systemctl was let loose on a tree outside the root")
        self.assertIn("docker", self.new().applied())                 # and it is still on record

    def test_nor_is_one_made_through_it(self):
        outside = self.link_out()
        before = sorted(str(path) for path in outside.rglob("*"))
        with self.assertRaises(harden.HardenError) as caught:
            self.new().apply("docker")
        self.assertIn("leads out", str(caught.exception))
        self.assertEqual(sorted(str(path) for path in outside.rglob("*")), before)


class ARevertThatStopsHalfway(Case):
    def test_what_was_undone_before_the_failure_still_takes_effect_on_the_running_system(self):
        # A mask is taken away, then a record raises. Without the reload and the start that
        # follow a revert, the unit would stay stopped and systemd would not know it is unmasked.
        commands: list[list[str]] = []
        hardener = harden.Hardener(CATALOG, root=str(self.root), state_dir=self.state, running_system=True,
                                   live=commands.append, query=lambda argv: (1, ""), command=lambda argv: True)
        hardener._systemctl = lambda scope, *arguments: subprocess.CompletedProcess([], 0, "", "")
        manifest = hardener._load()
        manifest["components"]["motd-news"] = {"actions": [
            {"kind": "file", "path": "/etc/shadow"},                              # processed second: refused
            {"kind": "mask", "scope": "system", "unit": "motd-news.timer", "was_active": True},
        ]}
        hardener._save(manifest)
        with self.assertRaises(harden.HardenError):
            hardener.revert("motd-news")
        self.assertIn(["systemctl", "daemon-reload"], commands)
        self.assertIn(["systemctl", "start", "motd-news.timer"], commands)


class WhenAStepFails(Case):
    """What was already changed must still be put into effect and recorded."""

    def test_a_unit_that_could_not_be_unmasked_stays_on_record(self):
        self.hardener.apply("motd-news")
        hardener = self.new()
        real = hardener._systemctl

        def systemctl(scope, *arguments):
            if arguments[:2] == ("unmask", "motd-news.timer"):
                return subprocess.CompletedProcess([], 1, "", "Failed to unmask unit: boom")
            return real(scope, *arguments)
        hardener._systemctl = systemctl
        log = hardener.revert("motd-news")
        self.assertTrue(any("could not unmask motd-news.timer" in line for line in log))
        self.assertEqual(self.enabled("motd-news.timer"), "masked")
        self.assertNotEqual(self.enabled("motd-news.service"), "masked")         # the rest was undone
        again = self.new()
        self.assertIn("motd-news", again.applied())                              # so it can be tried again
        again.revert("motd-news")
        self.assertNotEqual(self.enabled("motd-news.timer"), "masked")
        self.assertNotIn("motd-news", self.new().applied())

    def test_a_revert_that_leaves_something_undone_does_not_report_success(self):
        self.hardener.apply("motd-news")
        import yaml
        catalog = Path(self.tmp) / "catalog.yaml"
        catalog.write_text(yaml.safe_dump(CATALOG))
        fake = Path(self.tmp) / "bin"
        fake.mkdir()
        (fake / "systemctl").write_text(
            '#!/bin/sh\ncase "$*" in *unmask*motd-news.timer*) echo "Failed to unmask unit: boom" >&2; exit 1;; esac\n'
            'exec /usr/bin/systemctl "$@"\n')
        (fake / "systemctl").chmod(0o755)
        done = subprocess.run(
            [sys.executable, "-P", "-m", "privacyos.harden", "--root", str(self.root), "--state", str(self.state),
             "--catalog", str(catalog), "revert", "--only", "motd-news"], capture_output=True, text=True,
            env=dict(os.environ, PYTHONPATH=str(ROOT / "lib"), PATH=f"{fake}:{os.environ['PATH']}"))
        self.assertIn("could not unmask", done.stdout + done.stderr)
        self.assertNotEqual(done.returncode, 0)

    def test_a_backup_that_is_gone_is_said_not_skipped_in_silence(self):
        self.hardener.apply("motd-news")
        for backup in (self.state / "backups" / "motd-news").iterdir():
            backup.unlink()
        log = self.new().revert("motd-news")
        self.assertTrue(any("/etc/default/motd-news" in line and "not restored" in line for line in log), log)

    def test_the_running_system_is_brought_in_line_with_what_was_done_before_the_failure(self):
        hardener = self.new()
        hardener.running = True                      # as on a real system; commands are recorded below
        ran = []
        hardener._live = lambda argv: ran.append(argv)
        real = hardener._systemctl

        def systemctl(scope, *arguments):
            if arguments[:2] == ("mask", "motd-news.service"):
                return subprocess.CompletedProcess([], 1, "", "Failed to mask unit: boom")
            return real(scope, *arguments)
        hardener._systemctl = systemctl
        with self.assertRaises(harden.HardenError):
            hardener.apply("motd-news")
        self.assertEqual(self.enabled("motd-news.timer"), "masked")           # this one had been done
        self.assertIn(["systemctl", "daemon-reload"], ran)
        self.assertTrue(any(argv[:2] == ["systemctl", "stop"] and "motd-news.timer" in argv for argv in ran), ran)
        applied = self.new().applied()
        self.assertIn("motd-news", applied)                                   # and is on record

    def test_one_component_that_fails_does_not_stop_the_ones_after_it(self):
        (self.root / "opt").mkdir()
        (self.root / "opt/thing.conf").write_text("X=1\n")
        done = subprocess.run(
            [sys.executable, "-P", "-m", "privacyos.harden", "--root", str(self.root), "--state", str(self.state),
             "--catalog", str(self.catalog_file(FAILING_THEN_FINE)), "apply", "--only", "broken,motd-news"],
            capture_output=True, text=True, env=dict(os.environ, PYTHONPATH=str(ROOT / "lib")))
        self.assertNotEqual(done.returncode, 0)                               # the run does not claim success
        self.assertIn("broken", done.stdout + done.stderr)
        self.assertEqual(self.enabled("motd-news.timer"), "masked", done.stdout + done.stderr)

    def catalog_file(self, catalog: dict) -> Path:
        import yaml
        path = Path(self.tmp) / "catalog.yaml"
        path.write_text(yaml.safe_dump(catalog))
        return path


# A component whose settings file is one this tool refuses to edit, followed by a normal one.
FAILING_THEN_FINE = {"components": [
    {"id": "broken", "name": "Broken", "level": "standard",
     "checks": [{"type": "keyfile", "path": "/opt/thing.conf", "key": "X", "want": "0"}]},
    CATALOG["components"][0],
]}


class Applying(Case):
    def test_units_are_masked(self):
        self.hardener.apply("motd-news")
        self.assertEqual(self.enabled("motd-news.timer"), "masked")
        self.assertEqual(self.enabled("motd-news.service"), "masked")

    def test_user_units_are_masked_for_every_user(self):
        self.hardener.apply("insights")
        self.assertEqual(self.enabled("insights-upload.timer", "user"), "masked")

    def test_only_the_one_key_changes_in_a_settings_file(self):
        self.hardener.apply("motd-news")
        self.assertEqual((self.root / "etc/default/motd-news").read_text(), MOTD.replace("ENABLED=1", "ENABLED=0"))

    def test_file_mode_is_kept(self):
        target = self.root / "etc/default/motd-news"
        os.chmod(target, 0o640)
        self.hardener.apply("motd-news")
        self.assertEqual(target.stat().st_mode & 0o777, 0o640)

    def test_package_manager_settings_go_into_one_file_of_ours(self):
        self.hardener.apply("apt-lists")
        self.hardener.apply("apt-upgrades")
        ours = (self.root / "etc/apt/apt.conf.d/99privacy-os").read_text()
        self.assertIn('APT::Periodic::Update-Package-Lists "0";', ours)
        self.assertIn('APT::Periodic::Unattended-Upgrade "0";', ours)
        self.assertEqual((self.root / "etc/apt/apt.conf.d/20auto-upgrades").read_text(),
                         'APT::Periodic::Update-Package-Lists "1";\n')     # theirs is untouched

    def test_marker_files_and_drop_ins_are_created(self):
        self.hardener.apply("cloud")
        self.hardener.apply("connectivity")
        self.assertTrue((self.root / "etc/cloud/cloud-init.disabled").exists())
        dropin = (self.root / "etc/NetworkManager/conf.d/99-privacy-os-connectivity.conf").read_text()
        self.assertIn("[connectivity]", dropin)
        self.assertIn("enabled=false", dropin)

    def test_applying_twice_is_the_same_as_once(self):
        self.hardener.apply("motd-news")
        first = json.loads((self.state / "manifest.json").read_text())
        self.new().apply("motd-news")
        self.assertEqual(json.loads((self.state / "manifest.json").read_text()), first)

    def test_a_component_marked_manual_needs_to_be_asked_for_by_name(self):
        self.assertNotIn("docker", self.hardener.components_for("strict"))
        self.hardener.apply("docker")                       # explicit: allowed
        self.assertEqual(self.enabled("docker.service"), "masked")


class Reverting(Case):
    def test_everything_returns_to_what_it_was(self):
        self.hardener.apply("motd-news")
        self.new().revert("motd-news")                      # a later run: only the manifest is known
        self.assertEqual(self.enabled("motd-news.timer"), "enabled")
        self.assertEqual(self.enabled("motd-news.service"), "static")
        self.assertEqual((self.root / "etc/default/motd-news").read_text(), MOTD)
        self.assertEqual(self.new().applied(), {})

    def test_a_unit_the_administrator_had_masked_stays_masked(self):
        subprocess.run(["systemctl", f"--root={self.root}", "mask", "motd-news.service"],
                       check=True, capture_output=True)
        self.hardener.apply("motd-news")
        self.hardener.revert("motd-news")
        self.assertEqual(self.enabled("motd-news.service"), "masked")
        self.assertEqual(self.enabled("motd-news.timer"), "enabled")

    def test_one_components_package_settings_leave_the_others_in_place(self):
        self.hardener.apply("apt-lists")
        self.hardener.apply("apt-upgrades")
        self.hardener.revert("apt-lists")
        ours = (self.root / "etc/apt/apt.conf.d/99privacy-os").read_text()
        self.assertNotIn("Update-Package-Lists", ours)
        self.assertIn("Unattended-Upgrade", ours)
        self.hardener.revert("apt-upgrades")
        self.assertFalse((self.root / "etc/apt/apt.conf.d/99privacy-os").exists())

    def test_created_files_are_removed_existing_ones_are_kept(self):
        self.hardener.apply("cloud")
        self.hardener.revert("cloud")
        self.assertFalse((self.root / "etc/cloud/cloud-init.disabled").exists())
        (self.root / "etc/cloud/cloud-init.disabled").write_text("put there by the administrator\n")
        self.hardener.apply("cloud")
        self.hardener.revert("cloud")
        self.assertTrue((self.root / "etc/cloud/cloud-init.disabled").exists())

    def test_reverting_twice_or_what_was_never_applied_is_harmless(self):
        self.hardener.revert("motd-news")
        self.hardener.apply("motd-news")
        self.hardener.revert("motd-news")
        self.hardener.revert("motd-news")
        self.assertEqual(self.enabled("motd-news.timer"), "enabled")

    def test_revert_all_undoes_every_component(self):
        for component in ("motd-news", "insights", "cloud", "connectivity", "apt-lists"):
            self.hardener.apply(component)
        self.new().revert_all()
        self.assertEqual(self.new().applied(), {})
        self.assertEqual(self.enabled("motd-news.timer"), "enabled")
        self.assertEqual(self.enabled("insights-upload.timer", "user"), "disabled")
        self.assertFalse((self.root / "etc/NetworkManager/conf.d/99-privacy-os-connectivity.conf").exists())


class Safety(Case):
    def test_a_path_outside_the_known_configuration_directories_is_refused(self):
        catalog = {"components": [{"id": "evil", "name": "x", "level": "standard", "checks": [
            {"type": "keyfile", "path": "/home/someone/.bashrc", "key": "X", "want": "1"}]}]}
        (self.root / "home/someone").mkdir(parents=True)
        (self.root / "home/someone/.bashrc").write_text("X=0\n")
        hardener = harden.Hardener(catalog, root=str(self.root), state_dir=self.state)
        with self.assertRaises(harden.HardenError):
            hardener.apply("evil")
        self.assertEqual((self.root / "home/someone/.bashrc").read_text(), "X=0\n")

    def test_a_scratch_root_never_touches_running_services(self):
        commands = []
        hardener = harden.Hardener(CATALOG, root=str(self.root), state_dir=self.state,
                                   live=commands.append)
        hardener.apply("motd-news")
        hardener.revert("motd-news")
        self.assertEqual(commands, [])

    def test_on_a_running_system_units_are_stopped_and_systemd_reloaded(self):
        commands = []
        hardener = harden.Hardener(CATALOG, root=str(self.root), state_dir=self.state,
                                   live=commands.append, running_system=True)
        hardener.apply("motd-news")
        self.assertIn(["systemctl", "daemon-reload"], commands)
        self.assertIn(["systemctl", "stop", "motd-news.timer", "motd-news.service"], commands)


class RestrictedNotBroken(Case):
    """Some components list units so the audit can see them, but restricting the
    component must not stop the thing itself (found when the plan for this
    machine would have masked snapd, all of CUPS and the firmware daemon)."""

    def populate(self, *units: str) -> None:
        for unit in units:
            path = self.root / "usr/lib/systemd/system" / unit
            path.write_text(TIMER if unit.endswith(".timer") else UNIT)

    def test_only_the_units_named_for_hardening_are_masked(self):
        catalog = {"components": [{"id": "printing", "name": "Printer discovery", "level": "strict",
                                   "units": ["finder.service", "printd.service", "printd.socket"],
                                   "harden_units": ["finder.service"],
                                   "harden_note": "printing itself is not restricted"}]}
        self.populate("finder.service", "printd.service", "printd.socket")
        hardener = harden.Hardener(catalog, root=str(self.root), state_dir=self.state)
        plan = hardener.plan("printing")
        self.assertEqual([a["unit"] for a in plan if a["kind"] == "mask"], ["finder.service"])
        kept = [a["text"] for a in plan if a["kind"] == "kept"]
        self.assertEqual(len(kept), 1)
        self.assertIn("printd.service", kept[0])
        self.assertIn("printing itself is not restricted", kept[0])
        hardener.apply("printing")
        self.assertEqual(self.enabled("printd.service"), "static")

    def test_a_unit_started_over_the_bus_is_kept_too_unless_named(self):
        catalog = {"components": [{"id": "firmware", "name": "Firmware", "level": "strict",
                                   "units": ["fw-refresh.timer", "geo.service"],
                                   "dbus_system": ["org.example.Geo"],
                                   "harden_units": ["fw-refresh.timer"]}]}
        self.populate("fw-refresh.timer")
        hardener = harden.Hardener(catalog, root=str(self.root), state_dir=self.state)
        self.assertEqual([a["unit"] for a in hardener.plan("firmware") if a["kind"] == "mask"],
                         ["fw-refresh.timer"])

    def test_an_empty_list_means_settings_only(self):
        catalog = {"components": [{"id": "store", "name": "Store daemon", "level": "manual",
                                   "units": ["stored.service"], "harden_units": []}]}
        self.populate("stored.service")
        hardener = harden.Hardener(catalog, root=str(self.root), state_dir=self.state)
        self.assertEqual([a for a in hardener.plan("store") if a["kind"] == "mask"], [])

    def test_the_real_catalogue_never_masks_what_its_own_text_says_is_kept(self):
        catalog = config.load_services()
        by_id = {c["id"]: c for c in catalog["components"]}
        for component in by_id.values():
            self.populate(*[u for u in component.get("units", []) if "@" not in u])
        hardener = harden.Hardener(catalog, root=str(self.root), state_dir=self.state)

        def masked(component: str) -> set[str]:
            return {a["unit"] for a in hardener.plan(component) if a["kind"] == "mask"}

        self.assertEqual(masked("snapd"), set())                      # Firefox and others are snaps
        self.assertEqual(masked("printer-discovery"), {"cups-browsed.service"})
        self.assertNotIn("fwupd.service", masked("fwupd"))
        self.assertIn("fwupd-refresh.timer", masked("fwupd"))
        for kept in ("harden_units",):
            for component in ("snapd", "printer-discovery", "fwupd"):
                self.assertIn(kept, by_id[component], component)
                self.assertTrue(by_id[component].get("harden_note"), component)


class RunningSystem(Case):
    """Steps that only exist on a running system. Every command goes to a recorder;
    nothing is run."""
    CATALOG = {"components": [
        {"id": "snapd", "name": "snapd", "level": "manual", "checks": [{"type": "snap_refresh_held"}]},
        {"id": "wifi", "name": "Wi-Fi autoconnect", "level": "manual",
         "checks": [{"type": "nm_no_autoconnect", "connection_type": "802-11-wireless"}]},
        {"id": "insights", "name": "Insights", "level": "standard", "user_units": ["insights-upload.timer"]},
    ]}
    NMCLI = ("11111111-1111-4111-8111-111111111111:802-11-wireless:yes\n"
             "22222222-2222-4222-8222-222222222222:802-11-wireless:no\n"
             "33333333-3333-4333-8333-333333333333:802-3-ethernet:yes\n"
             "44444444-4444-4444-8444-444444444444:802-11-wireless:yes\n")

    def setUp(self):
        super().setUp()
        self.commands: list[list[str]] = []
        self.held = False
        self.failing = False
        self.user_active: set[str] = set()

    def query(self, argv):
        if "is-active" in argv:                               # asked in the invoking user's session
            return (0 if argv[-1] in self.user_active else 3), ""
        if argv[:2] == ["snap", "refresh"]:
            return 0, "timer: 00:00~24:00/4\n" + ("hold: forever\n" if self.held else "") + "next: today\n"
        if argv[0] == "nmcli":
            return 0, self.NMCLI
        return 1, ""

    def command(self, argv):
        self.commands.append(list(argv))
        return not self.failing

    def live(self, running=True) -> "harden.Hardener":
        return harden.Hardener(self.CATALOG, root=str(self.root), state_dir=self.state,
                               running_system=running, live=self.commands.append,
                               query=self.query, command=self.command)

    def test_snap_refreshes_are_held_and_released_again(self):
        hardener = self.live()
        [action] = hardener.plan("snapd")
        self.assertEqual(action["kind"], "snap-hold")
        hardener.apply("snapd")
        self.assertIn(["snap", "refresh", "--hold"], self.commands)
        self.live().revert("snapd")
        self.assertEqual(self.commands[-1], ["snap", "refresh", "--unhold"])

    def test_a_hold_that_was_already_there_is_not_ours_to_release(self):
        self.held = True
        hardener = self.live()
        self.assertEqual(hardener.plan("snapd"), [])
        hardener.apply("snapd")
        hardener.revert("snapd")
        self.assertEqual(self.commands, [])

    def test_only_connections_that_connect_on_their_own_are_changed_and_only_those_are_restored(self):
        hardener = self.live()
        [action] = hardener.plan("wifi")
        self.assertIn("2 saved", action["text"])
        self.assertNotIn("1111", action["text"])             # no identifiers in what is shown
        hardener.apply("wifi")
        modified = [c for c in self.commands if c[:3] == ["nmcli", "connection", "modify"]]
        self.assertEqual([c[3] for c in modified], ["11111111-1111-4111-8111-111111111111",
                                                    "44444444-4444-4444-8444-444444444444"])
        self.assertTrue(all(c[4:] == ["connection.autoconnect", "no"] for c in modified))
        del self.commands[:]
        self.live().revert("wifi")
        self.assertEqual([c[3:] for c in self.commands],
                         [["44444444-4444-4444-8444-444444444444", "connection.autoconnect", "yes"],
                          ["11111111-1111-4111-8111-111111111111", "connection.autoconnect", "yes"]])

    def test_a_command_that_fails_stops_the_component_and_says_so(self):
        self.failing = True
        with self.assertRaises(harden.HardenError):
            self.live().apply("snapd")
        self.assertEqual(self.live().applied(), {})

    def test_in_a_directory_tree_these_steps_are_named_as_impossible_not_attempted(self):
        hardener = self.live(running=False)
        for component in ("snapd", "wifi"):
            [note] = hardener.plan(component)
            self.assertEqual(note["kind"], "manual")
            hardener.apply(component)
        self.assertEqual(self.commands, [])

    def test_the_invoking_users_session_follows_masks_and_their_removal(self):
        from unittest import mock
        with mock.patch.object(harden, "invoking_user", return_value=("alice", 1000)):
            self.live().apply("insights")
            applied = [" ".join(c) for c in self.commands if c and c[0] == "runuser"]
            self.assertTrue(any("systemctl --user daemon-reload" in c for c in applied))
            self.assertTrue(any("systemctl --user stop insights-upload.timer" in c for c in applied))
            del self.commands[:]
            self.live().revert("insights")
            reverted = [" ".join(c) for c in self.commands if c and c[0] == "runuser"]
            self.assertTrue(any("systemctl --user daemon-reload" in c for c in reverted))


    def session_commands(self) -> list[str]:
        return [" ".join(c[c.index("systemctl"):]) for c in self.commands if c and c[0] == "runuser"]

    def test_a_user_timer_that_was_running_runs_again_after_the_revert(self):
        # Found on a real session: the two Ubuntu Insights timers run in the user's session;
        # masking stopped them, and the revert unmasked them and left them stopped until the
        # next login.
        from unittest import mock
        self.user_active = {"insights-upload.timer"}
        with mock.patch.object(harden, "invoking_user", return_value=("alice", 1000)):
            self.live().apply("insights")
            del self.commands[:]
            self.live().revert("insights")
            reverted = self.session_commands()
            self.assertIn("systemctl --user start insights-upload.timer", reverted)
            self.assertLess(reverted.index("systemctl --user daemon-reload"),
                            reverted.index("systemctl --user start insights-upload.timer"))

    def test_what_is_started_again_is_said_and_that_a_timer_may_run_at_once(self):
        # Ubuntu's two Insights timers are "8 minutes after boot": started again hours after
        # boot they fire at that moment. Reverting may do that; it must not do it silently.
        from unittest import mock
        self.user_active = {"insights-upload.timer"}
        with mock.patch.object(harden, "invoking_user", return_value=("alice", 1000)):
            self.live().apply("insights")
            log = "\n".join(self.live().revert("insights"))
        self.assertIn("insights-upload.timer", log)
        # What was done, not what came of it: the result of the start is not known here.
        self.assertIn("asked to start it again", log)
        self.assertNotIn("and is started again", log)
        self.assertIn("runs at once", log)

    def test_a_user_timer_that_was_not_running_is_not_started(self):
        from unittest import mock
        with mock.patch.object(harden, "invoking_user", return_value=("alice", 1000)):
            self.live().apply("insights")
            del self.commands[:]
            self.live().revert("insights")
            self.assertFalse([c for c in self.session_commands() if " start " in c])

    def test_it_is_started_only_in_the_session_it_was_stopped_in(self):
        from unittest import mock
        self.user_active = {"insights-upload.timer"}
        with mock.patch.object(harden, "invoking_user", return_value=("alice", 1000)):
            self.live().apply("insights")
        del self.commands[:]
        with mock.patch.object(harden, "invoking_user", return_value=("bob", 1001)):
            self.live().revert("insights")
        self.assertFalse([c for c in self.session_commands() if " start " in c])

    def test_without_a_user_behind_the_run_nothing_is_asked_of_a_session(self):
        from unittest import mock
        self.user_active = {"insights-upload.timer"}
        with mock.patch.object(harden, "invoking_user", return_value=None):
            self.live().apply("insights")
            self.live().revert("insights")
        self.assertEqual(self.session_commands(), [])


class Catalogue(unittest.TestCase):
    def test_every_component_says_how_far_hardening_may_go(self):
        for component in config.load_services()["components"]:
            self.assertIn(component.get("level"), ("standard", "strict", "manual"), component["id"])

    def test_tools_the_user_installed_are_never_restricted_by_a_level(self):
        hardener = harden.Hardener(config.load_services(), root="/nonexistent-root")
        chosen = set(hardener.components_for("strict"))
        for own in ("docker", "tailscale", "xrdp", "bluetooth", "penguins-eggs", "snapd",
                    "wifi-autoconnect", "vpn-autoconnect", "mac-randomization"):
            self.assertNotIn(own, chosen)

    def test_strict_includes_standard(self):
        hardener = harden.Hardener(config.load_services(), root="/nonexistent-root")
        self.assertLess(set(hardener.components_for("standard")), set(hardener.components_for("strict")))
        self.assertIn("ubuntu-insights", hardener.components_for("standard"))
        self.assertNotIn("unattended-upgrades", hardener.components_for("standard"))


if __name__ == "__main__":
    unittest.main()
