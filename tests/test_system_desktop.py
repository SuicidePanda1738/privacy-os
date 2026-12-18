"""The desktop for every user of the machine: system-wide files and defaults.

Everything is staged into a scratch directory; the defaults are compiled with
the real `dconf` and read back as a brand-new user would see them, through a
private dconf profile. Nothing on the system is written.
"""

import os
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from tests import ROOT
from privacyos import config, system_desktop

UUID = config.load_config()["branding"]["extension_uuid"]
APP_ID = config.load_config()["branding"]["app_id"]


def build() -> Path:
    subprocess.run([sys.executable, str(ROOT / "tools/build.py")], check=True, capture_output=True)
    return ROOT / "build"


class Staged(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.build = build()

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="pos-sysdesk-")
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.dest = Path(self.tmp) / "root"
        self.dest.mkdir()

    def stage(self) -> list[str]:
        return system_desktop.stage(self.dest, self.build)

    def test_everything_a_new_user_needs_is_installed_system_wide(self):
        self.stage()
        for relative in (
                f"usr/share/gnome-shell/extensions/{UUID}/metadata.json",
                f"usr/share/gnome-shell/extensions/{UUID}/extension.js",
                f"usr/share/applications/{APP_ID}.desktop",
                f"usr/share/icons/hicolor/scalable/apps/{APP_ID}.svg",
                "usr/share/backgrounds/privacy-os/privacy-os-grid.png",
                "usr/lib/privacy-os-desktop/frontend/privacyos_control/app.py",
                "usr/lib/privacy-os-desktop/tools/privacy-os-control",
                "etc/dconf/db/privacy-os.d/00-privacy-os",
                "etc/dconf/profile/user",
                "etc/skel/.config/gtk-4.0/gtk.css",
                "etc/skel/.config/gtk-4.0/privacy-os.css",
                "var/lib/privacy-os/system-desktop.json"):
            self.assertTrue((self.dest / relative).exists(), relative)
        self.assertEqual(os.readlink(self.dest / "usr/bin/privacy-os-control"),
                         "/usr/lib/privacy-os-desktop/tools/privacy-os-control")

    def test_the_menu_entry_starts_the_installed_command(self):
        self.stage()
        entry = (self.dest / f"usr/share/applications/{APP_ID}.desktop").read_text()
        self.assertIn("Exec=privacy-os-control", entry)
        self.assertNotIn("@", entry)

    def test_browser_menu_entries_and_commands_are_separate_and_removable(self):
        self.stage()
        from privacyos.browser import APP_IDS
        for mode, app_id in APP_IDS.items():
            entry = self.dest / f"usr/share/applications/{app_id}.desktop"
            command = f"privacy-os-{'web' if mode == 'web' else 'private'}"
            self.assertIn(f"Exec={command}", entry.read_text())
            self.assertIn(f"StartupWMClass={app_id}", entry.read_text())
            self.assertEqual(os.readlink(self.dest / f"usr/bin/{command}"),
                             f"/usr/lib/privacy-os-desktop/tools/{command}")
        system_desktop.remove(self.dest)
        for app_id in APP_IDS.values():
            self.assertFalse((self.dest / f"usr/share/applications/{app_id}.desktop").exists())

    def test_nothing_is_writable_by_group_or_others_and_no_cache_is_shipped(self):
        self.stage()
        for path in self.dest.rglob("*"):
            if path.is_symlink():
                continue
            self.assertFalse(path.stat().st_mode & 0o022, str(path))
            self.assertNotIn("__pycache__", str(path))

    # Directories that exist on a real system with modes that matter, among them
    # ones the installation writes into.
    THERE_BEFORE = {
        "etc/ssl/private": 0o710, "etc/polkit-1/rules.d": 0o750, "etc/wireguard": 0o700,
        "etc/credstore": 0o700, "usr/share/ppd/custom": 0o3775, "usr/local/share/fonts": 0o2775,
        "etc/dconf/db": 0o750, "usr/share/backgrounds": 0o775, "usr/share/gnome-shell": 0o711,
    }

    def existing_system(self) -> None:
        for relative, mode in self.THERE_BEFORE.items():
            path = self.dest / relative
            path.mkdir(parents=True)
            os.chmod(path, mode)

    def modes(self) -> dict:
        return {relative: stat.S_IMODE((self.dest / relative).stat().st_mode) for relative in self.THERE_BEFORE}

    def test_no_directory_that_was_there_before_has_its_permissions_changed(self):
        self.existing_system()
        self.stage()
        self.assertEqual(self.modes(), self.THERE_BEFORE)
        system_desktop.remove(self.dest)
        self.assertEqual(self.modes(), self.THERE_BEFORE)

    def test_what_it_creates_is_readable_whatever_the_callers_umask(self):
        previous = os.umask(0o077)
        try:
            self.stage()
        finally:
            os.umask(previous)
        for relative in ("usr/lib/privacy-os-desktop", "usr/lib/privacy-os-desktop/frontend",
                         f"usr/share/gnome-shell/extensions/{UUID}", "etc/dconf/db/privacy-os.d", "etc/skel/.config"):
            self.assertEqual(stat.S_IMODE((self.dest / relative).stat().st_mode), 0o755, relative)

    def test_removal_takes_only_the_directories_it_created(self):
        before = ("etc/xdg/autostart", "usr/share/backgrounds", "etc/dconf/profile", "etc/dconf/db",
                  "etc/skel/.config", "usr/share/applications", "usr/bin", "var/lib")
        for relative in before:
            (self.dest / relative).mkdir(parents=True)             # there before, and empty
        system_desktop.stage(self.dest, self.build, first_run=True)
        system_desktop.remove(self.dest)
        for relative in before:
            self.assertTrue((self.dest / relative).is_dir(), f"{relative} was there before and is gone")
        for relative in ("usr/lib/privacy-os-desktop", "usr/share/backgrounds/privacy-os",
                         "etc/dconf/db/privacy-os.d", "var/lib/privacy-os"):
            self.assertFalse((self.dest / relative).exists(), f"{relative} was created here and is left")

    def test_a_run_that_fails_midway_has_recorded_what_it_did(self):
        with mock.patch.object(system_desktop, "keyfile", side_effect=RuntimeError("the defaults cannot be built")):
            with self.assertRaises(RuntimeError):
                self.stage()
        self.assertTrue((self.dest / "usr/bin/privacy-os-control").is_symlink())     # it had got this far
        self.assertTrue((self.dest / "var/lib/privacy-os/system-desktop.json").is_file())
        system_desktop.remove(self.dest)
        self.assertEqual(list(self.dest.iterdir()), [], "a failed run left something that removal does not know")

    def test_a_run_that_stopped_before_writing_a_file_it_had_noted_can_be_repeated(self):
        self.stage()
        (self.dest / "etc/dconf/profile/user").unlink()      # noted as ours, then the run stopped
        self.stage()                                          # must not fail on the missing file
        self.assertIn("privacy-os", (self.dest / "etc/dconf/profile/user").read_text())

    def test_a_destination_that_does_not_exist_yet_is_created(self):
        fresh = Path(self.tmp) / "not-there-yet"
        system_desktop.stage(fresh, self.build)
        self.assertTrue((fresh / "usr/bin/privacy-os-control").is_symlink())
        system_desktop.remove(fresh)

    def test_a_run_after_a_failed_one_still_knows_the_real_original(self):
        profile = self.dest / "etc/dconf/profile/user"
        profile.parent.mkdir(parents=True)
        profile.write_text("user-db:user\nsystem-db:site\n")
        real_copy = system_desktop._Recorder.copy

        def failing(recorder, source, absolute, mode=0o644):
            if absolute.startswith("/etc/skel/"):
                raise OSError("no space left on device")
            return real_copy(recorder, source, absolute, mode)
        with mock.patch.object(system_desktop._Recorder, "copy", failing):
            with self.assertRaises(OSError):
                self.stage()
        self.assertIn("privacy-os", profile.read_text())          # the first run had already changed it
        self.stage()
        system_desktop.remove(self.dest)
        self.assertEqual(profile.read_text(), "user-db:user\nsystem-db:site\n")

    def test_every_default_has_the_type_its_key_expects(self):
        # dconf ignores a value of the wrong type without saying so.
        import gi
        gi.require_version("Gio", "2.0")
        from gi.repository import Gio, GLib
        from privacyos import desktop_apply
        source = Gio.SettingsSchemaSource.get_default()

        def wrong(plan) -> list[str]:
            found = []
            for setting in plan:
                schema = source.lookup(setting.schema, True) if setting.path is None else None
                if schema is None or not schema.has_key(setting.key):
                    continue
                value = setting.value if setting.value is not None else GLib.Variant("as", list(setting.items))
                expected = schema.get_key(setting.key).get_value_type().dup_string()
                if value.get_type_string() != expected:
                    found.append(f"{setting.schema} {setting.key}: {value.get_type_string()} for {expected}")
            return found
        plan = desktop_apply.build_plan(config.load_theme(), config.load_config(),
                                        Path("/usr/share/backgrounds/privacy-os/privacy-os-grid.png"))
        self.assertGreater(len(plan), 20)
        self.assertEqual(wrong(plan), [])
        # and the comparison does notice a wrong type
        one = next(s for s in plan if s.path is None and s.value is not None and s.value.get_type_string() == "b")
        import dataclasses
        self.assertEqual(len(wrong([dataclasses.replace(one, value=GLib.Variant("i", 1))])), 1)

    def test_the_defaults_hold_nothing_that_belongs_to_one_user(self):
        self.stage()
        keyfile = (self.dest / "etc/dconf/db/privacy-os.d/00-privacy-os").read_text()
        self.assertIn("[org/gnome/desktop/interface]", keyfile)
        self.assertNotIn("/Profiles/", keyfile)              # terminal profiles are per user
        self.assertNotIn(str(Path.home()), keyfile)
        self.assertIn("/usr/share/backgrounds/privacy-os/", keyfile)

    @unittest.skipUnless(shutil.which("dconf") and shutil.which("gsettings"), "dconf tools are needed")
    def test_a_brand_new_user_gets_the_desktop_from_the_defaults(self):
        self.stage()
        compiled = Path(self.tmp) / "compiled-db"
        done = subprocess.run(["dconf", "compile", str(compiled), str(self.dest / "etc/dconf/db/privacy-os.d")],
                              capture_output=True, text=True)
        self.assertEqual(done.returncode, 0, done.stderr)
        profile = Path(self.tmp) / "profile"
        profile.write_text(f"user-db:user\nfile-db:{compiled}\n")
        home = Path(self.tmp) / "newuser"
        (home / "run").mkdir(parents=True)
        os.chmod(home / "run", 0o700)
        env = {"PATH": os.environ["PATH"], "HOME": str(home), "XDG_CONFIG_HOME": str(home / ".config"),
               "XDG_RUNTIME_DIR": str(home / "run"), "DCONF_PROFILE": str(profile),
               "XDG_DATA_DIRS": os.environ.get("XDG_DATA_DIRS", "/usr/local/share:/usr/share")}

        def setting(schema: str, key: str) -> str:
            return subprocess.run(["gsettings", "get", schema, key], env=env, capture_output=True,
                                  text=True).stdout.strip()

        self.assertEqual(setting("org.gnome.desktop.interface", "color-scheme"), "'prefer-dark'")
        self.assertIn("/usr/share/backgrounds/privacy-os/", setting("org.gnome.desktop.background", "picture-uri-dark"))
        self.assertIn(UUID, setting("org.gnome.shell", "enabled-extensions"))
        self.assertEqual(setting("org.gnome.shell", "disable-user-extensions"), "false")

    def test_an_existing_dconf_profile_keeps_its_lines_and_gains_ours_once(self):
        profile = self.dest / "etc/dconf/profile/user"
        profile.parent.mkdir(parents=True)
        profile.write_text("user-db:user\nsystem-db:site\n")
        self.stage()
        self.stage()
        self.assertEqual(profile.read_text(), "user-db:user\nsystem-db:site\nsystem-db:privacy-os\n")
        system_desktop.remove(self.dest)
        self.assertEqual(profile.read_text(), "user-db:user\nsystem-db:site\n")

    def test_an_existing_skeleton_stylesheet_is_kept(self):
        css = self.dest / "etc/skel/.config/gtk-4.0/gtk.css"
        css.parent.mkdir(parents=True)
        css.write_text("window { border-radius: 0; }\n")
        self.stage()
        self.assertTrue(css.read_text().startswith('@import url("privacy-os.css");\n'))
        self.assertIn("border-radius", css.read_text())
        system_desktop.remove(self.dest)
        self.assertEqual(css.read_text(), "window { border-radius: 0; }\n")

    def test_removal_takes_away_exactly_what_was_installed(self):
        bystander = self.dest / "usr/share/applications/other.desktop"
        bystander.parent.mkdir(parents=True)
        bystander.write_text("[Desktop Entry]\n")
        self.stage()
        system_desktop.remove(self.dest)
        left = sorted(str(p.relative_to(self.dest)) for p in self.dest.rglob("*") if not p.is_dir())
        self.assertEqual(left, ["usr/share/applications/other.desktop"])
        self.assertFalse((self.dest / f"usr/share/gnome-shell/extensions/{UUID}").exists())
        self.assertFalse((self.dest / "etc/dconf/profile/user").exists())

    def test_staging_twice_is_the_same_as_once(self):
        self.stage()
        first = sorted(str(p) for p in self.dest.rglob("*"))
        self.stage()
        self.assertEqual(sorted(str(p) for p in self.dest.rglob("*")), first)
        system_desktop.remove(self.dest)
        self.assertEqual([p for p in self.dest.rglob("*") if not p.is_dir()], [])

    def test_the_first_run_assistant_starts_at_login_only_where_the_profile_asks_for_it(self):
        system_desktop.stage(self.dest, self.build, first_run=False)
        entry = self.dest / "etc/xdg/autostart/org.privacyos.FirstRun.desktop"
        self.assertFalse(entry.exists())
        system_desktop.stage(self.dest, self.build, first_run=True)
        self.assertIn("Exec=privacy-os-control --first-run", entry.read_text())
        system_desktop.remove(self.dest)
        self.assertFalse(entry.exists())

    def test_it_shares_no_file_with_the_network_backend(self):
        self.stage()
        self.assertFalse((self.dest / "usr/lib/privacy-os").exists())
        backend = self.dest / "usr/lib/privacy-os/lib/privacyos/paths.py"
        backend.parent.mkdir(parents=True)
        backend.write_text("# the backend's own copy\n")
        system_desktop.remove(self.dest)
        self.assertTrue(backend.exists())

    def test_the_installed_application_finds_its_own_code(self):
        self.stage()
        tool = self.dest / "usr/lib/privacy-os-desktop/tools/privacy-os-check"
        done = subprocess.run([sys.executable, str(tool), "--help"], capture_output=True, text=True, cwd="/")
        self.assertEqual(done.returncode, 0, done.stderr)

    def test_removing_what_was_never_installed_is_harmless(self):
        self.assertEqual(system_desktop.remove(self.dest), [])


class ProfileFile(unittest.TestCase):
    def test_a_new_profile_reads_the_users_own_settings_first(self):
        self.assertEqual(system_desktop.profile_text(None), "user-db:user\nsystem-db:privacy-os\n")

    def test_our_database_is_added_once_after_what_is_there(self):
        self.assertEqual(system_desktop.profile_text("user-db:user\nsystem-db:local\n"),
                         "user-db:user\nsystem-db:local\nsystem-db:privacy-os\n")
        again = system_desktop.profile_text("user-db:user\nsystem-db:privacy-os\n")
        self.assertEqual(again, "user-db:user\nsystem-db:privacy-os\n")


if __name__ == "__main__":
    unittest.main()
