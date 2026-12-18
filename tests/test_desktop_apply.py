"""Recording and restoring desktop settings and files.

Every scenario runs in a process of its own with GSettings' in-memory backend
and a scratch home: the real session's settings cannot be read or written
from here, whatever the code under test does.
"""

import json
import os
import subprocess
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path

from tests import ROOT

PRELUDE = '''
import json, os, sys
from pathlib import Path
assert os.environ["GSETTINGS_BACKEND"] == "memory"
import gi
gi.require_version("Gio", "2.0")
from gi.repository import Gio, GLib
from privacyos import desktop_apply as d
IFACE, SHELL = "org.gnome.desktop.interface", "org.gnome.shell"
manifest = {"settings": [], "files": []}
log = []
def settings(schema): return Gio.Settings.new(schema)
def user_value(schema, key):
    value = settings(schema).get_user_value(key)
    return None if value is None else value.unpack()
def out(**values): print("RESULT " + json.dumps(values))
'''


def scenario(body: str, home: str | None = None) -> dict:
    with tempfile.TemporaryDirectory() as scratch:
        home = home or scratch
        env = {"PATH": os.environ["PATH"], "HOME": home, "GSETTINGS_BACKEND": "memory",
               "XDG_CONFIG_HOME": f"{home}/.config", "XDG_STATE_HOME": f"{home}/.local/state",
               "XDG_DATA_HOME": f"{home}/.local/share", "PYTHONPATH": str(ROOT / "lib"),
               "PYTHONDONTWRITEBYTECODE": "1", "XDG_DATA_DIRS": os.environ.get("XDG_DATA_DIRS", "/usr/share")}
        done = subprocess.run([sys.executable, "-P", "-c", PRELUDE + textwrap.dedent(body)], env=env,
                              capture_output=True, text=True, timeout=60)
        lines = [line for line in done.stdout.splitlines() if line.startswith("RESULT ")]
        if done.returncode != 0 or not lines:
            raise AssertionError(f"scenario failed ({done.returncode}):\n{done.stdout}\n{done.stderr[-2000:]}")
        return json.loads(lines[-1][len("RESULT "):])


class SettingsThatWereSet(unittest.TestCase):
    def test_a_key_at_its_default_goes_back_to_having_no_value_of_the_users(self):
        result = scenario('''
            plan = [d.Setting(IFACE, "color-scheme", GLib.Variant("s", "prefer-dark"))]
            d.apply_settings(plan, manifest, dry_run=False, log=log.append)
            applied = user_value(IFACE, "color-scheme")
            d.restore_settings(manifest, dry_run=False, log=log.append)
            out(applied=applied, after=user_value(IFACE, "color-scheme"))
        ''')
        self.assertEqual(result, {"applied": "prefer-dark", "after": None})

    def test_a_value_the_user_had_comes_back(self):
        result = scenario('''
            settings(IFACE).set_string("color-scheme", "prefer-light")
            plan = [d.Setting(IFACE, "color-scheme", GLib.Variant("s", "prefer-dark"))]
            d.apply_settings(plan, manifest, dry_run=False, log=log.append)
            d.restore_settings(manifest, dry_run=False, log=log.append)
            out(after=user_value(IFACE, "color-scheme"))
        ''')
        self.assertEqual(result["after"], "prefer-light")

    def test_what_the_user_changed_after_installing_is_left_as_they_set_it(self):
        result = scenario('''
            plan = [d.Setting(IFACE, "color-scheme", GLib.Variant("s", "prefer-dark")),
                    d.Setting(IFACE, "clock-format", GLib.Variant("s", "12h"))]
            d.apply_settings(plan, manifest, dry_run=False, log=log.append)
            settings(IFACE).set_string("color-scheme", "prefer-light")      # the user's own later choice
            d.restore_settings(manifest, dry_run=False, log=log.append)
            out(scheme=user_value(IFACE, "color-scheme"), clock=user_value(IFACE, "clock-format"),
                said=[line for line in log if "color-scheme" in line][-1])
        ''')
        self.assertEqual(result["scheme"], "prefer-light")           # not put back to the pre-install state
        self.assertIsNone(result["clock"])                           # the untouched one is undone as usual
        self.assertIn("changed since", result["said"])

    def test_applying_twice_keeps_the_first_record_and_the_latest_written_value(self):
        result = scenario('''
            settings(IFACE).set_string("color-scheme", "prefer-light")
            d.apply_settings([d.Setting(IFACE, "color-scheme", GLib.Variant("s", "prefer-dark"))],
                             manifest, dry_run=False, log=log.append)
            d.apply_settings([d.Setting(IFACE, "color-scheme", GLib.Variant("s", "default"))],
                             manifest, dry_run=False, log=log.append)
            entry = manifest["settings"][0]
            d.restore_settings(manifest, dry_run=False, log=log.append)
            out(records=len(manifest["settings"]), previous=entry["previous"], applied=entry["applied"],
                after=user_value(IFACE, "color-scheme"))
        ''')
        self.assertEqual(result["records"], 1)
        self.assertIn("prefer-light", result["previous"])
        self.assertIn("default", result["applied"])
        self.assertEqual(result["after"], "prefer-light")


class ListsThatWereAddedTo(unittest.TestCase):
    def test_a_list_at_its_default_has_no_value_of_the_users_afterwards(self):
        result = scenario('''
            before = user_value(SHELL, "disabled-extensions")
            d.apply_settings([d.Setting(SHELL, "disabled-extensions", items=("ding@rastersoft.com",))],
                             manifest, dry_run=False, log=log.append)
            during = user_value(SHELL, "disabled-extensions")
            d.restore_settings(manifest, dry_run=False, log=log.append)
            out(before=before, during=during, after=user_value(SHELL, "disabled-extensions"))
        ''')
        self.assertIsNone(result["before"])
        self.assertEqual(result["during"], ["ding@rastersoft.com"])
        self.assertIsNone(result["after"], "the key was left pinned to an explicit value")

    def test_a_list_the_user_had_keeps_their_items_and_loses_only_ours(self):
        result = scenario('''
            settings(SHELL).set_strv("disabled-extensions", ["mine@example.org"])
            d.apply_settings([d.Setting(SHELL, "disabled-extensions", items=("ding@rastersoft.com",))],
                             manifest, dry_run=False, log=log.append)
            settings(SHELL).set_strv("disabled-extensions",
                                     ["mine@example.org", "ding@rastersoft.com", "later@example.org"])
            d.restore_settings(manifest, dry_run=False, log=log.append)
            out(after=user_value(SHELL, "disabled-extensions"))
        ''')
        self.assertEqual(result["after"], ["mine@example.org", "later@example.org"])


class TheRecordComesFirst(unittest.TestCase):
    def test_each_change_is_on_disk_before_it_is_made(self):
        result = scenario('''
            seen = []
            def save(current):
                # at the moment the record is saved, the key still has its old value
                seen.append([entry["key"] for entry in current["settings"]] +
                            [user_value(IFACE, "color-scheme"), user_value(IFACE, "clock-format")])
            plan = [d.Setting(IFACE, "color-scheme", GLib.Variant("s", "prefer-dark")),
                    d.Setting(IFACE, "clock-format", GLib.Variant("s", "12h"))]
            d.apply_settings(plan, manifest, dry_run=False, log=log.append, save=save)
            out(seen=seen)
        ''')
        self.assertEqual(result["seen"], [["color-scheme", None, None],
                                          ["color-scheme", "clock-format", "prefer-dark", None]])

    BUILD = '''
        from privacyos import config
        build = Path(os.environ["HOME"]) / "build"
        variant = config.load_theme()["wallpaper"]["variant"]
        for relative in ("theme/gtk-4.0/privacy-os.css", "theme/gtk-3.0/privacy-os.css",
                         "theme/ptyxis/privacy-os.palette", f"wallpapers/privacy-os-{variant}.png"):
            (build / relative).parent.mkdir(parents=True, exist_ok=True)
            (build / relative).write_text("/* built */")
    '''

    def test_a_whole_run_that_is_killed_at_its_first_setting_has_left_its_record(self):
        # The real apply(), killed outright (no "finally" runs) the moment it writes its first
        # setting: the files it installed and that very setting must be on disk already.
        with tempfile.TemporaryDirectory() as home:
            with self.assertRaises(AssertionError):                # the scenario dies, as intended
                scenario(self.BUILD + '''
        def killed(self, key, value):
            os._exit(3)
        Gio.Settings.set_value = killed
        d.apply(build, log=log.append)
        out(reached=True)
    ''', home=home)
            result = scenario('''
        saved = d.load_manifest()
        out(files=[entry["path"] for entry in saved["files"]],
            settings=[[entry["key"], entry.get("applied")] for entry in saved["settings"]])
    ''', home=home)
        self.assertTrue([path for path in result["files"] if path.endswith("privacy-os.css")], result)
        self.assertEqual(len(result["settings"]), 1, result)          # exactly the one that was about to be written
        self.assertIsNotNone(result["settings"][0][1])


    def test_killed_while_writing_the_users_stylesheet_the_record_already_names_it(self):
        with tempfile.TemporaryDirectory() as home:
            with self.assertRaises(AssertionError):
                scenario(self.BUILD + '''
        real = Path.write_bytes
        def killed(self, data):
            if self.name == "gtk.css":
                os._exit(3)
            return real(self, data)
        Path.write_bytes = killed
        d.apply(build, log=log.append)
        out(reached=True)
    ''', home=home)
            result = scenario('''
        saved = d.load_manifest()
        out(imports=[entry["path"] for entry in saved["files"] if entry["op"] == "import-line"])
    ''', home=home)
        self.assertEqual(len(result["imports"]), 1, result)
        self.assertTrue(result["imports"][0].endswith("gtk-4.0/gtk.css"), result)


class AnInstallOverAnInstallThatDidNotFinish(unittest.TestCase):
    """The record says what is being written before it is written. Over an earlier
    installation that leaves a moment in which the record names the new value and the key
    still holds the one installed before — both are this installer's, not the user's."""

    BODY = '''
        settings(IFACE).set_string("accent-color", "red")                    # the user's own
        teal = [d.Setting(IFACE, "accent-color", GLib.Variant("s", "teal"))]
        purple = [d.Setting(IFACE, "accent-color", GLib.Variant("s", "purple"))]
        d.apply_settings(teal, manifest, dry_run=False, log=log.append)
        class Killed(Exception): pass
        def killed_here(current): raise Killed()
        try:
            d.apply_settings(purple, manifest, dry_run=False, log=log.append, save=%s)
        except Killed:
            pass
        middle = user_value(IFACE, "accent-color")
        %s
        failed = d.restore_settings(manifest, dry_run=False, log=log.append)
        out(middle=middle, after=user_value(IFACE, "accent-color"), failed=failed, log=log)
    '''

    def test_killed_between_record_and_write_the_users_value_still_comes_back(self):
        result = scenario(self.BODY % ("killed_here", ""))
        self.assertEqual(result["middle"], "teal")                 # the second write never happened
        self.assertEqual(result["after"], "red", result["log"])
        self.assertFalse([line for line in result["log"] if "kept" in line])

    def test_once_the_new_value_is_in_place_the_old_one_is_no_longer_ours(self):
        # The second install finished; then the user chose what happens to be the first
        # installed value. That is a choice of theirs like any other.
        result = scenario(self.BODY % ("None", 'settings(IFACE).set_string("accent-color", "teal")'))
        self.assertEqual(result["middle"], "purple")
        self.assertEqual(result["after"], "teal", result["log"])


    def test_two_installs_in_a_row_that_did_not_finish_still_leave_the_way_back(self):
        result = scenario('''
            settings(IFACE).set_string("accent-color", "red")
            class Killed(Exception): pass
            def killed_here(current): raise Killed()
            d.apply_settings([d.Setting(IFACE, "accent-color", GLib.Variant("s", "teal"))], manifest,
                             dry_run=False, log=log.append)
            for colour in ("purple", "green"):                  # two attempts, neither gets to write
                try:
                    d.apply_settings([d.Setting(IFACE, "accent-color", GLib.Variant("s", colour))], manifest,
                                     dry_run=False, log=log.append, save=killed_here)
                except Killed:
                    pass
            middle = user_value(IFACE, "accent-color")
            d.restore_settings(manifest, dry_run=False, log=log.append)
            out(middle=middle, after=user_value(IFACE, "accent-color"), log=log)
        ''')
        self.assertEqual(result["middle"], "teal")
        self.assertEqual(result["after"], "red", result["log"])


class SettingsTheConfigurationNoLongerAsksFor(unittest.TestCase):
    def test_an_undo_that_cannot_be_written_stays_on_record_and_is_reported(self):
        result = scenario('''
            settings(IFACE).set_string("color-scheme", "prefer-light")
            d.apply_settings([d.Setting(IFACE, "color-scheme", GLib.Variant("s", "prefer-dark"))],
                             manifest, dry_run=False, log=log.append)
            real = Gio.Settings.set_value
            Gio.Settings.set_value = lambda self, key, value: False        # as when the key is locked down
            try:
                d.prune_settings([], manifest, dry_run=False, log=log.append)   # the theme dropped it
            finally:
                Gio.Settings.set_value = real
            out(records=[e["key"] for e in manifest["settings"]], log=log,
                value=user_value(IFACE, "color-scheme"))
        ''')
        self.assertEqual(result["value"], "prefer-dark")           # it is still as installed …
        self.assertEqual(result["records"], ["color-scheme"],      # … so the way back must still be known
                         "the record of a change that is still in place was dropped")
        self.assertTrue([line for line in result["log"] if "FAILED" in line and "color-scheme" in line])


class WritesThatDoNotLand(unittest.TestCase):
    def test_a_restore_that_could_not_write_says_so_and_keeps_its_record(self):
        result = scenario('''
            settings(IFACE).set_string("color-scheme", "prefer-light")
            d.apply_settings([d.Setting(IFACE, "color-scheme", GLib.Variant("s", "prefer-dark"))],
                             manifest, dry_run=False, log=log.append)
            d.save_manifest(manifest)
            real = Gio.Settings.set_value
            Gio.Settings.set_value = lambda self, key, value: False        # as when the key is locked down
            try:
                failed = d.restore_settings(manifest, dry_run=False, log=log.append)
                try:
                    d.restore(dry_run=False, log=log.append)
                    raised = False
                except d.DesktopError:
                    raised = True
            finally:
                Gio.Settings.set_value = real
            out(failed=failed, raised=raised, record_kept=d.manifest_path().exists())
        ''')
        self.assertEqual(len(result["failed"]), 1)
        self.assertIn("color-scheme", result["failed"][0])
        self.assertTrue(result["record_kept"], "the record was archived although the restore did not work")
        self.assertTrue(result["raised"])


class ShortcutsThatCollide(unittest.TestCase):
    @unittest.skipUnless(Path("/usr/share/glib-2.0/schemas").is_dir(), "no schemas")
    def test_the_docks_own_use_of_the_close_shortcut_is_cleared_and_comes_back(self):
        # Ubuntu Dock binds <Super>q itself. Adding the same key for "close window" would
        # leave two things answering one key.
        result = scenario('''
            from privacyos import config
            dock = d._settings(d.DOCK_SCHEMA, None)
            if dock is None or not dock.props.settings_schema.has_key("shortcut"):
                out(skip=True)
                raise SystemExit(0)
            dock.set_strv("shortcut", ["<Super>q", "<Super>a"])
            theme, cfg = config.load_theme(), config.load_config()
            plan = d.build_plan(theme, cfg, Path("/x.png"))
            mine = [s for s in plan if s.schema == d.DOCK_SCHEMA and s.key == "shortcut"]
            d.apply_settings(mine, manifest, dry_run=False, log=log.append)
            during = user_value(d.DOCK_SCHEMA, "shortcut")
            # a second install: the plan is built again from what is there now
            again_plan = [s for s in d.build_plan(theme, cfg, Path("/x.png"))
                          if s.schema == d.DOCK_SCHEMA and s.key == "shortcut"]
            d.prune_settings(again_plan, manifest, dry_run=False, log=log.append)
            d.apply_settings(again_plan, manifest, dry_run=False, log=log.append)
            again = user_value(d.DOCK_SCHEMA, "shortcut")
            records = len([e for e in manifest["settings"] if e["key"] == "shortcut"])
            d.restore_settings(manifest, dry_run=False, log=log.append)
            out(skip=False, planned=len(mine), during=during, again=again, records=records,
                after=user_value(d.DOCK_SCHEMA, "shortcut"),
                close=cfg["desktop"]["shortcuts"]["close_window"])
        ''')
        if result.get("skip"):
            self.skipTest("the dock's schema is not installed here")
        self.assertEqual(result["again"], ["<Super>a"], "a second install gave the key back to the dock")
        self.assertEqual(result["records"], 1)
        self.assertEqual(result["close"], "<Super>q")
        self.assertEqual(result["planned"], 1)
        self.assertEqual(result["during"], ["<Super>a"])                 # only the colliding key is taken out
        self.assertEqual(result["after"], ["<Super>q", "<Super>a"])

    @unittest.skipUnless(Path("/usr/share/glib-2.0/schemas").is_dir(), "no schemas")
    def test_when_another_key_is_chosen_for_closing_the_dock_gets_its_own_back_at_once(self):
        # Not only at a full rollback: nothing uses <Super>q any more once the theme says <Super>w.
        result = scenario('''
            from privacyos import config
            dock = d._settings(d.DOCK_SCHEMA, None)
            if dock is None or not dock.props.settings_schema.has_key("shortcut"):
                out(skip=True)
                raise SystemExit(0)
            dock.set_strv("shortcut", ["<Super>q", "<Super>a"])
            theme, cfg = config.load_theme(), config.load_config()
            def dock_part(plan): return [s for s in plan if s.schema == d.DOCK_SCHEMA and s.key == "shortcut"]
            first = dock_part(d.build_plan(theme, cfg, Path("/x.png"), manifest))
            d.apply_settings(first, manifest, dry_run=False, log=log.append)
            during = user_value(d.DOCK_SCHEMA, "shortcut")
            cfg["desktop"]["shortcuts"]["close_window"] = "<Super>w"
            second = dock_part(d.build_plan(theme, cfg, Path("/x.png"), manifest))
            d.prune_settings(second, manifest, dry_run=False, log=log.append)
            d.apply_settings(second, manifest, dry_run=False, log=log.append)
            changed = user_value(d.DOCK_SCHEMA, "shortcut")
            # … and a key the user took away from the dock themselves stays away
            dock.set_strv("shortcut", ["<Super>q"])
            third = dock_part(d.build_plan(theme, cfg, Path("/x.png"), manifest))
            d.apply_settings(third, manifest, dry_run=False, log=log.append)
            own = user_value(d.DOCK_SCHEMA, "shortcut")
            out(skip=False, during=during, changed=changed, own=own)
        ''')
        if result.get("skip"):
            self.skipTest("the dock's schema is not installed here")
        self.assertEqual(result["during"], ["<Super>a"])
        self.assertEqual(result["changed"], ["<Super>q", "<Super>a"])
        self.assertEqual(result["own"], ["<Super>q"])


    @unittest.skipUnless(Path("/usr/share/glib-2.0/schemas").is_dir(), "no schemas")
    def test_an_interrupted_change_of_the_close_key_does_not_cost_the_dock_its_key_for_good(self):
        # The record already named the dock's new value when the run was killed; the key
        # still held the one written before. A later install must see that value as this
        # installer's, not as a choice of the user's to build on.
        result = scenario('''
            from privacyos import config
            dock = d._settings(d.DOCK_SCHEMA, None)
            if dock is None or not dock.props.settings_schema.has_key("shortcut"):
                out(skip=True)
                raise SystemExit(0)
            dock.set_strv("shortcut", ["<Super>q", "<Super>a"])
            theme, cfg = config.load_theme(), config.load_config()
            def dock_part(plan): return [s for s in plan if s.schema == d.DOCK_SCHEMA and s.key == "shortcut"]
            d.apply_settings(dock_part(d.build_plan(theme, cfg, Path("/x.png"), manifest)), manifest,
                             dry_run=False, log=log.append)
            cfg["desktop"]["shortcuts"]["close_window"] = "<Super>w"
            class Killed(Exception): pass
            def killed_here(current): raise Killed()
            try:
                d.apply_settings(dock_part(d.build_plan(theme, cfg, Path("/x.png"), manifest)), manifest,
                                 dry_run=False, log=log.append, save=killed_here)
            except Killed:
                pass
            interrupted = user_value(d.DOCK_SCHEMA, "shortcut")
            d.apply_settings(dock_part(d.build_plan(theme, cfg, Path("/x.png"), manifest)), manifest,
                             dry_run=False, log=log.append)          # the install is run again
            out(skip=False, interrupted=interrupted, again=user_value(d.DOCK_SCHEMA, "shortcut"))
        ''')
        if result.get("skip"):
            self.skipTest("the dock's schema is not installed here")
        self.assertEqual(result["interrupted"], ["<Super>a"])
        self.assertEqual(result["again"], ["<Super>q", "<Super>a"])


class TheStylesheetImport(unittest.TestCase):
    def roundtrip(self, original: bytes | None, link: bool = False) -> dict:
        return scenario(f'''
            directory = Path(os.environ["XDG_CONFIG_HOME"]) / "gtk-4.0"
            directory.mkdir(parents=True)
            original, link = {original!r}, {link!r}
            target = directory / "gtk.css"
            elsewhere = Path(os.environ["HOME"]) / "dotfiles" / "gtk.css"
            if link:
                elsewhere.parent.mkdir()
                elsewhere.write_bytes(original)
                target.symlink_to(elsewhere)
            elif original is not None:
                target.write_bytes(original)
            d.add_import(directory, manifest, dry_run=False, log=log.append)
            during = target.read_bytes() if target.exists() else None
            d.restore_files(manifest, dry_run=False, log=log.append)
            out(during=None if during is None else during.decode("latin-1"),
                after=target.read_bytes().decode("latin-1") if target.exists() else None,
                elsewhere=elsewhere.read_bytes().decode("latin-1") if link else None,
                still_link=target.is_symlink(), log=log)
        ''')

    def test_the_users_stylesheet_comes_back_byte_for_byte(self):
        for original in (b"window { color: red; }\n", b"a {\r\n  b: c;\r\n}\r\n", b"no newline at the end",
                         b"", b"\n\n/* blank lines first */\n"):
            result = self.roundtrip(original)
            self.assertIn("privacy-os.css", result["during"])
            self.assertEqual(result["after"], original.decode("latin-1"), repr(original))

    def test_a_stylesheet_that_did_not_exist_is_gone_again(self):
        result = self.roundtrip(None)
        self.assertIn("privacy-os.css", result["during"])
        self.assertIsNone(result["after"])

    def test_a_stylesheet_that_is_a_link_is_not_written_through(self):
        result = self.roundtrip(b"window { color: red; }\n", link=True)
        self.assertEqual(result["elsewhere"], "window { color: red; }\n")       # e.g. a dotfiles checkout
        self.assertTrue(result["still_link"])
        self.assertTrue(any("link" in line for line in result["log"]), result["log"])

    def test_a_stylesheet_that_is_not_text_is_left_alone_not_a_crash(self):
        result = self.roundtrip(b"\xff\xfe\x00binary")
        self.assertEqual(result["after"], "\xff\xfe\x00binary")
        self.assertEqual(result["during"], "\xff\xfe\x00binary")


# Reads a stylesheet the way an application does and prints what GTK has against it.
GTK_READS = """
import sys, gi
gi.require_version("Gtk", sys.argv[1])
from gi.repository import Gtk
found = []
provider = Gtk.CssProvider()
provider.connect("parsing-error", lambda _provider, _section, error: found.append(error.message))
try:
    provider.load_from_path(sys.argv[2])
except Exception as error:                      # GTK 3 raises as well
    found.append(str(error))
print("READ")
print("\\n".join(found))
"""
OLD_LINE = b'@import url("privacy-os.css");'          # what versions before 0.4.0-alpha.2 wrote


class TheImportReadThroughALink(unittest.TestCase):
    """An application packaged as a snap reads gtk.css through a link in a directory of its
    own. Found on the first real installation: "Failed to import: Error opening file
    ~/snap/…/.config/gtk-4.0/privacy-os.css: No such file or directory" — the stylesheet was
    named without its directory, and a name alone is looked for next to the link."""

    def through_a_link(self, version: str, original: bytes | None = None, home_name: str = "home",
                       recorded: bool = False) -> dict:
        with tempfile.TemporaryDirectory() as scratch:
            home = Path(scratch) / home_name
            ours = home / ".config" / f"gtk-{version}"
            ours.mkdir(parents=True)
            (ours / "privacy-os.css").write_text("window { color: red; }\n")
            if original is not None:
                (ours / "gtk.css").write_bytes(original)
            result = scenario(f"""
                directory = Path(os.environ["XDG_CONFIG_HOME"]) / "gtk-{version}"
                target = directory / "gtk.css"
                if {recorded!r}:                      # an earlier version of ours put the line there
                    manifest["files"].append({{"path": str(target), "op": "import-line", "created": False}})
                d.add_import(directory, manifest, dry_run=False, log=log.append)
                first = target.read_bytes()
                d.add_import(directory, manifest, dry_run=False, log=log.append)
                second = target.read_bytes()
                Path(os.environ["HOME"], "during.css").write_bytes(second)
                d.restore_files(manifest, dry_run=False, log=log.append)
                out(first=first.decode("latin-1"), same_again=first == second,
                    after=target.read_bytes().decode("latin-1") if target.exists() else None)
            """, home=str(home))
            theirs = home / "snap" / "some-app" / "42" / ".config" / f"gtk-{version}"
            theirs.mkdir(parents=True)
            (ours / "gtk.css").write_bytes((home / "during.css").read_bytes())    # as it was while installed
            (theirs / "gtk.css").symlink_to(ours / "gtk.css")
            done = subprocess.run([sys.executable, "-c", GTK_READS, version, str(theirs / "gtk.css")],
                                  capture_output=True, text=True, timeout=60)
            if "READ" not in done.stdout:
                self.skipTest(f"GTK {version} cannot be loaded here: {done.stderr[-300:]}")
            result["gtk"] = [line for line in done.stdout.split("READ", 1)[1].splitlines() if line.strip()]
            return result

    def test_gtk4_finds_the_stylesheet_through_a_link(self):
        self.assertEqual(self.through_a_link("4.0")["gtk"], [])

    def test_gtk3_finds_it_too(self):
        self.assertEqual(self.through_a_link("3.0")["gtk"], [])

    def test_also_below_a_home_directory_with_a_space_a_quote_and_a_bracket_in_its_name(self):
        result = self.through_a_link("4.0", b"label { color: blue; }\n", home_name='a "home" (1) 100%')
        self.assertEqual(result["gtk"], [])
        self.assertEqual(result["after"], "label { color: blue; }\n")

    def test_the_line_an_earlier_version_wrote_is_replaced_where_it_stood(self):
        original = OLD_LINE + b"\r\nlabel {\r\n  color: blue;\r\n}\r\n"
        result = self.through_a_link("4.0", original, recorded=True)
        self.assertEqual(result["gtk"], [])
        first = result["first"].encode("latin-1")
        self.assertNotIn(OLD_LINE, first)
        self.assertEqual(first.split(b"\r\n", 1)[1], original.split(b"\r\n", 1)[1])     # the rest, byte for byte
        self.assertTrue(result["same_again"])
        # It was ours — on record from the earlier installation — so rolling back takes it out.
        self.assertEqual(result["after"], "label {\r\n  color: blue;\r\n}\r\n")

    def test_such_a_line_that_is_not_on_record_comes_back_as_it_was(self):
        """The skeleton for new accounts has it: not put there by this user's installation."""
        original = OLD_LINE + b"\nlabel { color: blue; }\n"
        result = self.through_a_link("4.0", original)
        self.assertEqual(result["gtk"], [])
        self.assertEqual(result["after"], original.decode("latin-1"))

    def test_applying_again_changes_nothing(self):
        self.assertTrue(self.through_a_link("4.0", b"label { color: blue; }\n")["same_again"])

    def test_rolling_back_an_earlier_versions_installation_still_takes_its_line_out(self):
        result = scenario(f"""
            directory = Path(os.environ["XDG_CONFIG_HOME"]) / "gtk-4.0"
            directory.mkdir(parents=True)
            target = directory / "gtk.css"
            target.write_bytes({OLD_LINE!r} + b"\\nlabel {{ color: blue; }}\\n")
            manifest["files"].append({{"path": str(target), "op": "import-line", "created": False}})
            d.restore_files(manifest, dry_run=False, log=log.append)
            out(after=target.read_bytes().decode("latin-1"))
        """)
        self.assertEqual(result["after"], "label { color: blue; }\n")


if __name__ == "__main__":
    unittest.main()
