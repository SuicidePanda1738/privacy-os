"""Properties of the shell installers that only show when they run as root, checked without root."""

import os
import re
import subprocess
import tempfile
import unittest
import unittest.mock
from pathlib import Path

from tests import ROOT

SHELL = sorted([ROOT / "install.sh", ROOT / "uninstall.sh", ROOT / "update.sh", *(ROOT / "modules").glob("*.sh")])


def bash(script: str, cwd: str | None = None, **env) -> subprocess.CompletedProcess:
    return subprocess.run(["bash", "-c", script], cwd=cwd, capture_output=True, text=True,
                          env={**os.environ, "POS_ROOT": str(ROOT), **env})


class NothingFromTheCurrentDirectory(unittest.TestCase):
    """`sudo /path/install.sh` may be typed anywhere — also in a directory others can write to."""

    def planted(self, tmp: str) -> None:
        (Path(tmp) / "yaml.py").write_text("raise SystemExit('a planted module was imported')\n")
        (Path(tmp) / "privacyos").mkdir()
        (Path(tmp) / "privacyos" / "__init__.py").write_text("raise SystemExit('a planted package was imported')\n")

    def test_python_started_by_the_installers_imports_nothing_from_it(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.planted(tmp)
            for how in ('-c "import yaml, privacyos.config; print(yaml.__name__)"',
                        '-m privacyos.harden --help',
                        '- <<< "import yaml, privacyos.config"'):
                done = bash(f'. "$POS_ROOT/modules/lib.sh"; pos_python {how}', cwd=tmp)
                self.assertNotIn("planted", done.stdout + done.stderr, how)
                self.assertEqual(done.returncode, 0, f"{how}: {done.stderr}")

    def test_as_root_a_python_path_from_the_environment_is_not_used(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.planted(tmp)
            script = ('. "$POS_ROOT/modules/lib.sh"; id() { echo 0; }; '          # as the wrapper sees root
                      'pos_python -c "import yaml; print(yaml.__name__)"')
            done = bash(script, PYTHONPATH=tmp)
            self.assertNotIn("planted", done.stdout + done.stderr)
            self.assertEqual(done.returncode, 0, done.stderr)


class EveryScriptCallsOnlyWhatExists(unittest.TestCase):
    def test_no_script_calls_a_helper_that_was_removed(self):
        for path in SHELL:
            self.assertNotIn("not_implemented", path.read_text(), path.name)

    def test_updating_can_be_told_yes_like_the_installer(self):
        with tempfile.TemporaryDirectory() as home:
            done = subprocess.run([str(ROOT / "update.sh"), "--yes", "--dry-run"], env=scratch_home(home),
                                  capture_output=True, text=True, timeout=120)
            self.assertNotIn("unknown option", done.stdout + done.stderr)
        text = (ROOT / "update.sh").read_text()
        self.assertIn("--yes", text[:text.index("pos_user_paths")])

    def test_updating_a_system_installation_runs_the_installer_for_its_profile(self):
        choose = '. "$POS_ROOT/modules/lib.sh"; update_system_mode "$1"'
        for profile, mode in (("development", "--network"), ("production", "--production")):
            done = subprocess.run(["bash", "-c", choose, "-", profile], capture_output=True, text=True,
                                  env={**os.environ, "POS_ROOT": str(ROOT)})
            self.assertEqual((done.returncode, done.stdout.strip()), (0, mode), done.stderr)
        done = subprocess.run(["bash", "-c", choose, "-", "something-else"], capture_output=True, text=True,
                              env={**os.environ, "POS_ROOT": str(ROOT)})
        self.assertNotEqual(done.returncode, 0)
        text = (ROOT / "update.sh").read_text()
        self.assertIn("update_system_mode", text)


class ExitStatus(unittest.TestCase):
    """`[ test ] && command` as the last thing a branch does makes a false test the exit status."""

    def test_no_branch_or_function_ends_with_a_bare_test_and_command(self):
        bare = re.compile(r"^\s*\[\[? .* \]\]? && (?!.*\|\|).*$")
        offenders = []
        for path in SHELL:
            lines = path.read_text().splitlines()
            for number, line in enumerate(lines):
                if not bare.match(line) or line.rstrip().endswith("\\"):
                    continue
                following = next((text.strip() for text in lines[number + 1:]
                                  if text.strip() and not text.strip().startswith("#")), "")
                if following in (";;", "}", "") or following.startswith("exit"):
                    offenders.append(f"{path.name}:{number + 1}: {line.strip()}")
        self.assertEqual(offenders, [])


class SystemRollback(unittest.TestCase):
    """`sudo ./install.sh --rollback` is the way back: the network first, and all of it."""

    PRELUDE = (
        'set -o errexit -o nounset -o pipefail; POS_DRY_RUN=0; POS_ASSUME_YES=1; '
        '. "$POS_ROOT/modules/lib.sh"; for m in network privacy desktop rollback; do . "$POS_ROOT/modules/$m.sh"; done; '
        'privacy_applied() { return 0; }; desktop_system_installed() { return 0; }; network_installed() { return 0; }; '
        'network_remove() { echo "DID network"; }; run() { echo "RUN $*"; }; '
        # Never this machine's own: whether a MAC policy is set here must not decide a test.
        'POS_MAC_POLICY=/nonexistent/privacy-os-test/99-privacy-os-mac.conf; ')

    def rollback(self, python: str) -> subprocess.CompletedProcess:
        return bash(self.PRELUDE + f'pos_python() {{ {python} }}; rollback_system; echo "REACHED THE END"')

    def test_the_firewall_goes_first(self):
        done = self.rollback('echo "PY $2 $3"; return 0;')
        order = [line.strip() for line in done.stdout.splitlines() if line.strip().startswith(("DID", "PY"))]
        self.assertEqual(order[0], "DID network", done.stdout + done.stderr)
        self.assertEqual(len(order), 3, done.stdout)
        self.assertEqual(done.returncode, 0, done.stderr)

    def test_a_step_that_fails_does_not_stop_the_others_and_is_reported(self):
        # the hardening tool fails; the firewall and the desktop defaults must still be dealt with
        done = self.rollback('case "$2" in privacyos.harden) echo "harden broke"; return 3 ;; '
                             '*) echo "PY $2 $3"; return 0 ;; esac;')
        self.assertIn("DID network", done.stdout)
        self.assertIn("PY privacyos.system_desktop remove", done.stdout)
        self.assertNotEqual(done.returncode, 0)                     # and the run does not claim success
        self.assertNotIn("REACHED THE END", done.stdout)
        self.assertIn("privacy hardening", done.stdout + done.stderr)

    def test_a_failing_desktop_removal_is_reported_too(self):
        done = self.rollback('case "$2" in privacyos.system_desktop) echo "disk full"; return 1 ;; '
                             '*) echo "PY $2 $3"; return 0 ;; esac;')
        self.assertIn("DID network", done.stdout)
        self.assertIn("PY privacyos.harden revert", done.stdout)
        self.assertNotEqual(done.returncode, 0)
        self.assertIn("desktop", done.stdout + done.stderr)


def scratch_home(home: str) -> dict:
    env = {key: value for key, value in os.environ.items() if not key.startswith("XDG_")}
    env.update(HOME=home)
    return env


class OnlyWhatWasInstalledIsUpdated(unittest.TestCase):
    """A system profile on the machine says nothing about one user's desktop."""

    def test_a_user_without_a_desktop_installation_is_told_so(self):
        from privacyos import paths
        with tempfile.TemporaryDirectory() as home:
            with unittest.mock.patch.dict(os.environ, scratch_home(home), clear=True):
                self.assertFalse(paths.user_desktop_installed())
                marker = paths.user_state_dir() / "desktop" / "manifest.json"
                marker.parent.mkdir(parents=True)
                marker.write_text("{}")
                self.assertTrue(paths.user_desktop_installed())

    def test_updating_does_not_install_the_desktop_for_someone_who_never_had_it(self):
        # On a machine with a system profile (the backend), ./update.sh for a user with
        # no desktop installation must not go on to apply the desktop to their session.
        with tempfile.TemporaryDirectory() as home:
            done = subprocess.run([str(ROOT / "update.sh"), "--dry-run"], env=scratch_home(home),
                                  capture_output=True, text=True, timeout=120)
            text = done.stdout + done.stderr
            self.assertIn("not installed for this user", text)
            self.assertNotEqual(done.returncode, 0)
            for sign in ("gsettings", "Desktop settings", "extension", "wallpaper"):
                self.assertNotIn(sign, text)
            self.assertEqual([p for p in Path(home).rglob("*") if p.is_file()], [])


    def test_after_a_rollback_the_files_are_not_called_not_installed(self):
        # ./install.sh --rollback puts the settings back and leaves the application and the
        # extension installed. "Not installed" was the answer to ./update.sh then.
        with tempfile.TemporaryDirectory() as home:
            state = Path(home) / ".local/state/privacy-os"
            state.mkdir(parents=True)
            (state / "installed-files.list").write_text(f"{home}/.local/share/privacy-os\n")
            done = subprocess.run([str(ROOT / "update.sh"), "--dry-run"], env=scratch_home(home),
                                  capture_output=True, text=True, timeout=120)
            text = done.stdout + done.stderr
            self.assertNotIn("not installed for this user", text)
            self.assertIn("rolled back", text)
            self.assertIn("./install.sh --desktop", text)
            self.assertIn("./uninstall.sh", text)
            self.assertNotEqual(done.returncode, 0)            # and it does not apply the desktop again unasked
            for sign in ("Desktop settings", "wallpaper"):
                self.assertNotIn(sign, text)


class ScriptsAreStartedAsWhatTheyAre(unittest.TestCase):
    def test_no_shell_launcher_is_handed_to_python(self):
        # `python3 tools/privacy-os-control` fails on its first line — silently, if the
        # output is thrown away and the job is put in the background.
        found = []
        for path in SHELL:
            for number, line in enumerate(path.read_text().splitlines(), 1):
                for tool in re.findall(r'python3 (?:-\S+ )*"\$POS_ROOT/(tools/[\w.-]+)"', line):
                    first = (ROOT / tool).read_text().splitlines()[0]
                    if "python" not in first:
                        found.append(f"{path.name}:{number}: {tool} starts with {first!r}")
        self.assertEqual(found, [])

    def test_the_application_launcher_imports_nothing_from_the_current_directory(self):
        # It is started with the home directory as its working directory.
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "yaml.py").write_text("raise SystemExit('a planted module was imported')\n")
            env = {k: v for k, v in os.environ.items()
                   if k not in ("WAYLAND_DISPLAY", "DISPLAY", "DBUS_SESSION_BUS_ADDRESS")}
            env["DBUS_SESSION_BUS_ADDRESS"] = "unix:path=/nonexistent/privacy-os-test"
            done = subprocess.run([str(ROOT / "tools/privacy-os-control"), "--help"], cwd=tmp, env=env,
                                  capture_output=True, text=True, timeout=60)
            self.assertNotIn("planted", done.stdout + done.stderr)

    def test_started_through_a_link_the_scripts_still_find_themselves(self):
        with tempfile.TemporaryDirectory() as tmp:
            for script in ("install.sh", "uninstall.sh", "update.sh"):
                link = Path(tmp) / script
                link.symlink_to(ROOT / script)
                done = subprocess.run([str(link), "--help"], capture_output=True, text=True, cwd=tmp,
                                      env=scratch_home(tmp), timeout=60)
                self.assertEqual(done.returncode, 0, f"{script}: {done.stderr}")
                self.assertNotIn("No such file", done.stdout + done.stderr, script)
                self.assertNotIn("command not found", done.stdout + done.stderr, script)

    def test_a_script_that_cannot_find_its_library_stops_at_once(self):
        with tempfile.TemporaryDirectory() as tmp:
            lonely = Path(tmp) / "install.sh"
            lonely.write_text((ROOT / "install.sh").read_text())
            lonely.chmod(0o755)
            done = subprocess.run([str(lonely), "--inspect"], capture_output=True, text=True,
                                  env=scratch_home(tmp), timeout=60)
            self.assertNotEqual(done.returncode, 0)
            self.assertNotIn("command not found", done.stderr)


class RemovingAsksFirst(unittest.TestCase):
    """`sudo ./install.sh --rollback` takes the firewall away. It has to say so and ask."""

    PRELUDE = ('set -o errexit -o nounset -o pipefail; POS_DRY_RUN=0; POS_ASSUME_YES=0; '
               '. "$POS_ROOT/modules/lib.sh"; for m in network privacy desktop rollback; do . "$POS_ROOT/modules/$m.sh"; done; ')

    def ask(self, installed: str, answer: str) -> subprocess.CompletedProcess:
        script = (self.PRELUDE + f'network_installed() {{ {installed}; }}; privacy_applied() {{ return 1; }}; '
                  'desktop_system_installed() { return 1; }; '
                  'confirm() { echo "ASKED: $1"; ' + answer + '; }; '
                  'confirm_system_removal && echo GO || echo STOP')
        return bash(script)

    def test_with_a_backend_installed_it_names_the_firewall_and_waits_for_an_answer(self):
        done = self.ask("return 0", "return 1")
        self.assertIn("ASKED:", done.stdout)
        self.assertIn("firewall", done.stdout)
        self.assertIn("STOP", done.stdout)
        self.assertIn("GO", self.ask("return 0", "return 0").stdout)

    def test_with_nothing_of_the_system_installed_there_is_nothing_to_ask(self):
        done = self.ask("return 1", "return 1")
        self.assertNotIn("ASKED:", done.stdout)
        self.assertIn("GO", done.stdout)

    def test_both_ways_in_go_through_it(self):
        for script in ("install.sh", "uninstall.sh"):
            self.assertIn("confirm_system_removal", (ROOT / script).read_text(), script)
        self.assertIn("pos_lock", (ROOT / "uninstall.sh").read_text().split('if [ "$(id -u)" -eq 0 ]; then', 1)[1]
                      .split("exit 0", 1)[0])

    def test_the_help_says_which_form_touches_what(self):
        text = subprocess.run([str(ROOT / "install.sh"), "--help"], capture_output=True, text=True).stdout
        flat = " ".join(text.split())
        self.assertIn("./install.sh --rollback put your own desktop settings back, and your own privacy settings if --privacy changed any; nothing of the system", flat)
        self.assertIn("sudo ./install.sh --rollback also remove the network backend with its firewall rules", flat)
        self.assertIn("asks first", flat)


class TheUsersOwnHardeningOnRollbackAndUninstall(unittest.TestCase):
    """What `./install.sh --rollback` and `./uninstall.sh` (no sudo) do about per-user privacy settings."""

    APPLIED = {"version": 1, "components": {"ubuntu-insights": {"actions": [
        {"kind": "consent", "path": "ubuntu-insights/desktop-consent.toml", "existed": False}]}}}
    EMPTY = {"version": 1, "components": {}}

    def home(self, tmp: str, record: dict | None) -> dict:
        import json
        env = scratch_home(tmp)
        env.update(XDG_STATE_HOME=f"{tmp}/state", XDG_CONFIG_HOME=f"{tmp}/config", XDG_DATA_HOME=f"{tmp}/data",
                   GSETTINGS_BACKEND="memory", POS_ROOT=str(ROOT))
        if record is not None:
            state = Path(tmp) / "state/privacy-os/privacy"
            state.mkdir(parents=True)
            (state / "manifest.json").write_text(json.dumps(record))
        return env

    def failing_revert(self, tmp: str, env: dict) -> dict:
        """A python3 that fails exactly when asked to revert the user's hardening."""
        import shutil
        bin_dir = Path(tmp) / "bin"
        bin_dir.mkdir()
        (bin_dir / "python3").write_text(
            '#!/bin/sh\ncase "$*" in *privacyos.harden*revert*) echo "revert: cannot" >&2; exit 1 ;; esac\n'
            f'exec {shutil.which("python3")} "$@"\n')
        (bin_dir / "python3").chmod(0o755)
        return {**env, "PATH": f"{bin_dir}:{env['PATH']}"}

    def test_a_record_with_nothing_in_it_is_not_announced_as_something_to_revert(self):
        # After everything was reverted the record file stays, empty of components.
        with tempfile.TemporaryDirectory() as tmp:
            done = subprocess.run([str(ROOT / "install.sh"), "--rollback", "--dry-run"], capture_output=True,
                                  text=True, env=self.home(tmp, self.EMPTY))
            self.assertEqual(done.returncode, 0, done.stderr)
            self.assertNotIn("privacy settings", done.stdout)

    def test_with_something_applied_the_rollback_says_that_it_takes_it_back(self):
        with tempfile.TemporaryDirectory() as tmp:
            done = subprocess.run([str(ROOT / "install.sh"), "--rollback", "--dry-run"], capture_output=True,
                                  text=True, env=self.home(tmp, self.APPLIED))
            self.assertEqual(done.returncode, 0, done.stderr)
            self.assertIn("per-user privacy settings", done.stdout)

    def test_the_help_does_not_call_that_nothing_else(self):
        done = subprocess.run([str(ROOT / "install.sh"), "--help"], capture_output=True, text=True)
        line = next(l for l in done.stdout.splitlines() if l.strip().startswith("./install.sh --rollback"))
        self.assertNotIn("nothing else", line)
        user_form = " ".join(done.stdout.split("./install.sh --rollback", 1)[1].split("sudo", 1)[0].split())
        self.assertIn("privacy settings", user_form)

    def test_uninstalling_covers_a_user_who_has_only_the_hardening(self):
        # No desktop installed, but per-user settings applied by a sudo run of --privacy.
        with tempfile.TemporaryDirectory() as tmp:
            done = subprocess.run([str(ROOT / "uninstall.sh"), "--yes", "--dry-run"], capture_output=True,
                                  text=True, env=self.home(tmp, self.APPLIED))
            self.assertNotIn("nothing to do", done.stdout)
            self.assertIn("per-user privacy settings", done.stdout)

    def test_with_nothing_at_all_there_is_nothing_to_do(self):
        for record in (None, self.EMPTY):
            with tempfile.TemporaryDirectory() as tmp:
                done = subprocess.run([str(ROOT / "uninstall.sh"), "--yes", "--dry-run"], capture_output=True,
                                      text=True, env=self.home(tmp, record))
                self.assertIn("nothing to do", done.stdout)

    def test_a_revert_that_fails_does_not_stop_the_rest_keeps_its_record_and_is_a_failure(self):
        with tempfile.TemporaryDirectory() as tmp:
            env = self.failing_revert(tmp, self.home(tmp, self.APPLIED))
            done = subprocess.run([str(ROOT / "uninstall.sh"), "--yes", "--purge"], capture_output=True,
                                  text=True, env=env)
            out = done.stdout + done.stderr
            self.assertIn("Removing installed files", out)                    # it went on
            self.assertNotIn("failed during: start-up", out)
            self.assertNotEqual(done.returncode, 0)                           # and still says it failed
            self.assertTrue((Path(tmp) / "state/privacy-os/privacy/manifest.json").exists(),
                            "the record of what was applied was purged although it could not be reverted")
            self.assertIn("not purged", out)


    def test_a_record_that_cannot_be_read_is_never_purged(self):
        # An unreadable record counts as "something applied"; the tool then finds nothing in
        # it, reverts nothing and reports success. With --purge the record and the backups of
        # the user's files went, and whatever had been changed stayed changed for good.
        with tempfile.TemporaryDirectory() as tmp:
            env = self.home(tmp, None)
            state = Path(tmp) / "state/privacy-os/privacy"
            (state / "backups/ubuntu-insights").mkdir(parents=True)
            (state / "manifest.json").write_text('{"version": 1, "compon')            # cut off
            (state / "backups/ubuntu-insights/consent").write_text("consent_state = true\n")
            done = subprocess.run([str(ROOT / "uninstall.sh"), "--yes", "--purge"], capture_output=True,
                                  text=True, env=env)
            out = done.stdout + done.stderr
            self.assertTrue((state / "manifest.json").exists(), out)
            self.assertTrue((state / "backups/ubuntu-insights/consent").exists(), "the backups were purged")
            self.assertNotEqual(done.returncode, 0)
            self.assertIn("cannot be read", out)
            self.assertIn("not purged", out)
            # … and it is not a dead end: the advice must be one that can work. Running the
            # revert again finds nothing in an unreadable record, every time.
            self.assertNotIn("--user-part --revert", out)
            self.assertIn("by hand", out)
            self.assertIn(str(state), out)
            self.assertNotIn("Done:", out)

    def test_after_a_revert_that_failed_the_advice_is_to_try_again(self):
        with tempfile.TemporaryDirectory() as tmp:
            env = self.failing_revert(tmp, self.home(tmp, self.APPLIED))
            done = subprocess.run([str(ROOT / "uninstall.sh"), "--yes"], capture_output=True, text=True, env=env)
            out = done.stdout + done.stderr
            self.assertIn("--user-part --revert", out)
            self.assertNotIn("Done:", out)

    def test_a_user_with_only_the_hardening_is_not_told_about_a_desktop(self):
        with tempfile.TemporaryDirectory() as tmp:
            done = subprocess.run([str(ROOT / "uninstall.sh"), "--yes"], capture_output=True, text=True,
                                  env=self.home(tmp, self.APPLIED))
            out = done.stdout + done.stderr
            self.assertEqual(done.returncode, 0, out)
            self.assertNotIn("desktop components removed", out)
            self.assertNotIn("panel extension", out)
            self.assertIn("privacy settings", out)


class RemovingTheBackendForReal(unittest.TestCase):
    """The real network_remove, with the system's commands replaced on a private PATH."""

    def run_removal(self, nft_status: int) -> tuple[subprocess.CompletedProcess, Path]:
        tmp = Path(tempfile.mkdtemp(prefix="pos-remove-"))
        self.addCleanup(__import__("shutil").rmtree, tmp, True)
        fake = tmp / "bin"
        fake.mkdir()
        for name, body in (("nft", f"cat >/dev/null; exit {nft_status}"), ("systemctl", "exit 0"), ("apparmor_parser", "exit 0")):
            (fake / name).write_text(f"#!/bin/sh\n{body}\n")
            (fake / name).chmod(0o755)
        listed = tmp / "files.list"
        kept = tmp / "usr/lib/privacy-os/privacy-os-rollback"
        kept.parent.mkdir(parents=True)
        kept.write_text("tool")
        listed.write_text("/usr/lib/privacy-os/privacy-os-rollback\n")
        script = ('set -o errexit -o nounset -o pipefail; POS_DRY_RUN=0; POS_ASSUME_YES=1; '
                  '. "$POS_ROOT/modules/lib.sh"; for m in network privacy desktop rollback; do . "$POS_ROOT/modules/$m.sh"; done; '
                  f'POS_SYSTEM_LIST="{listed}"; rm() {{ echo "RM $*"; }}; rmdir() {{ :; }}; find() {{ :; }}; '
                  f'POS_MAC_POLICY="{tmp}/etc/NetworkManager/conf.d/99-privacy-os-mac.conf"; '   # not this machine's
                  # IPv6 transactions have their own temporary-root tests. Never inspect
                  # or restore the real host boot restriction from this shell-only test.
                  'network_remove_ipv6_policy() { return 0; }; '
                  'privacy_applied() { return 1; }; desktop_system_installed() { return 1; }; '
                  'rollback_system; echo "REACHED THE END"')
        done = bash(script, PATH=f"{fake}:{os.environ['PATH']}")
        return done, tmp

    def test_a_firewall_that_cannot_be_removed_is_a_failure_and_the_tools_stay(self):
        done, _tmp = self.run_removal(nft_status=1)
        text = done.stdout + done.stderr
        self.assertNotEqual(done.returncode, 0, text)
        self.assertNotIn("REACHED THE END", text)
        self.assertNotIn("RM ", text)                          # nothing was deleted: the recovery tool is still there
        self.assertIn("could not be removed", text)
        # What it says must match what it did: the service was stopped and disabled by then.
        self.assertNotIn("nothing else was removed", text)
        self.assertIn("stopped", text)
        self.assertIn("no file was removed", text)

    def test_when_it_can_be_removed_the_files_go(self):
        done, _tmp = self.run_removal(nft_status=0)
        text = done.stdout + done.stderr
        self.assertEqual(done.returncode, 0, text)
        self.assertIn("RM ", text)
        self.assertIn("REACHED THE END", text)

    def test_the_users_own_desktop_is_still_rolled_back_when_a_system_part_failed(self):
        text = (ROOT / "install.sh").read_text()
        branch = text[text.index("    rollback)"):]
        branch = branch[:branch.index("\n        else\n            pos_lock")]
        self.assertLess(branch.index("rollback_system"), branch.index("as_invoking_user"))
        self.assertIn("system_failed", branch)                 # remembered, not fatal before the user's part


class NothingFromTheCurrentDirectoryAnywhere(unittest.TestCase):
    def test_python_that_python_starts_does_not_import_from_it_either(self):
        # Root's Python starts another for the invoking user; -P is not inherited.
        offenders = []
        for path in sorted((ROOT / "lib/privacyos").rglob("*.py")) + sorted((ROOT / "backend").rglob("*.py")):
            for number, line in enumerate(path.read_text().splitlines(), 1):
                if re.search(r'"-m",\s*"privacyos', line) and '"-P"' not in line:
                    offenders.append(f"{path.relative_to(ROOT)}:{number}: {line.strip()}")
        self.assertEqual(offenders, [])


class TheUsersFilesAndBackups(unittest.TestCase):
    PRELUDE = ('set -o errexit -o nounset -o pipefail; POS_DRY_RUN=0; POS_ASSUME_YES=1; '
               '. "$POS_ROOT/modules/lib.sh"; for m in backup rollback desktop; do . "$POS_ROOT/modules/$m.sh"; done; '
               'pos_user_paths; ')

    def test_the_pointer_to_the_original_backup_stays_on_the_first_one(self):
        # Every install takes a snapshot. Only the first is of the state before Privacy OS.
        with tempfile.TemporaryDirectory() as home:
            script = (self.PRELUDE + 'dconf() { :; }; gnome-extensions() { :; }; '
                      'backup_desktop >/dev/null; first=$(readlink "$POS_USER_STATE/backups/original"); sleep 1.1; '
                      'backup_desktop >/dev/null; echo "FIRST $first"; '
                      'echo "ORIGINAL $(readlink "$POS_USER_STATE/backups/original")"; '
                      'echo "LATEST $(readlink "$POS_USER_STATE/backups/latest")"')
            done = subprocess.run(["bash", "-c", script], capture_output=True, text=True,
                                  env={**scratch_home(home), "POS_ROOT": str(ROOT)})
            lines = dict(line.split(" ", 1) for line in done.stdout.splitlines() if " " in line)
            self.assertEqual(lines["ORIGINAL"], lines["FIRST"], done.stderr)
            self.assertNotEqual(lines["LATEST"], lines["FIRST"])
        text = (ROOT / "modules/rollback.sh").read_text()
        self.assertIn("backups/original", text)                    # that is the one a failed rollback points to
        self.assertNotIn("backups/latest (see", text)

    def test_a_snapshot_taken_over_an_installed_desktop_is_not_called_the_original(self):
        # An installation by older code left no pointer. The next snapshot is of the desktop
        # WITH Privacy OS: pointing "original" at it would send a failed rollback to the wrong one.
        with tempfile.TemporaryDirectory() as home:
            script = (self.PRELUDE + 'dconf() { :; }; gnome-extensions() { :; }; '
                      'mkdir -p "$POS_USER_STATE/desktop"; echo "{}" > "$POS_USER_STATE/desktop/manifest.json"; '
                      'backup_desktop >/dev/null; '
                      'if [ -e "$POS_USER_STATE/backups/original" ]; then echo "ORIGINAL set"; else echo "ORIGINAL none"; fi; '
                      'echo "LATEST $(readlink "$POS_USER_STATE/backups/latest")"')
            done = subprocess.run(["bash", "-c", script], capture_output=True, text=True,
                                  env={**scratch_home(home), "POS_ROOT": str(ROOT)})
            self.assertIn("ORIGINAL none", done.stdout, done.stderr)
            self.assertIn("LATEST /", done.stdout)

    def failed_rollback(self, with_pointer: bool) -> str:
        with tempfile.TemporaryDirectory() as home:
            fake = Path(home) / "bin"
            fake.mkdir()
            (fake / "python3").write_text("#!/bin/sh\nexit 1\n")
            (fake / "python3").chmod(0o755)
            script = (self.PRELUDE + '. "$POS_ROOT/modules/rollback.sh"; '
                      'mkdir -p "$POS_USER_STATE/desktop" "$POS_USER_STATE/backups/20260101-000000"; '
                      'echo "{}" > "$POS_USER_STATE/desktop/manifest.json"; '
                      + ('ln -s "$POS_USER_STATE/backups/20260101-000000" "$POS_USER_STATE/backups/original"; '
                         if with_pointer else '') +
                      f'PATH="{fake}:$PATH"; rollback_desktop')
            done = subprocess.run(["bash", "-c", script], capture_output=True, text=True,
                                  env={**scratch_home(home), "POS_ROOT": str(ROOT)})
            self.assertNotEqual(done.returncode, 0)
            return done.stdout + done.stderr

    def test_a_failed_rollback_points_to_the_original_backup_where_there_is_one(self):
        text = self.failed_rollback(with_pointer=True)
        self.assertIn("backups/original", text)
        self.assertIn("before Privacy OS", text)

    def test_and_does_not_promise_one_where_there_is_none(self):
        text = self.failed_rollback(with_pointer=False)
        self.assertNotIn("backups/original", text)
        self.assertIn("backups", text)
        self.assertIn("oldest", text)

    def test_a_checkout_inside_the_installation_directory_is_refused(self):
        # The installer deletes the old copy before copying the new one from the checkout.
        with tempfile.TemporaryDirectory() as home:
            script = (self.PRELUDE + 'POS_ROOT="$POS_USER_DATA/src"; _branding() { echo x; }; '
                      'rm() { echo "RM $*"; }; cp() { echo "CP $*"; }; desktop_install_files; echo REACHED')
            done = subprocess.run(["bash", "-c", script], capture_output=True, text=True,
                                  env={**scratch_home(home), "POS_ROOT": str(ROOT)})
            self.assertNotIn("REACHED", done.stdout)
            self.assertNotIn("RM ", done.stdout)
            self.assertNotEqual(done.returncode, 0)

    def test_a_path_the_menu_cannot_name_is_said_instead_of_installed_silently(self):
        # GNOME looks for the program named in Exec before it expands "%%": with a percent sign
        # in the path it finds none and shows no entry. That cannot be fixed from here; it is said.
        script = ('set -o errexit -o nounset -o pipefail; POS_DRY_RUN=0; . "$POS_ROOT/modules/lib.sh"; '
                  '. "$POS_ROOT/modules/desktop.sh"; desktop_entry_warning "$1"')
        odd = subprocess.run(["bash", "-c", script, "x", "/home/50%/.local/share/privacy-os/tools/privacy-os-control"],
                             capture_output=True, text=True, env={**os.environ, "POS_ROOT": str(ROOT)})
        self.assertIn("%", odd.stdout + odd.stderr)
        self.assertIn("menu", (odd.stdout + odd.stderr).lower())
        plain = subprocess.run(["bash", "-c", script, "x", "/home/a b/.local/share/privacy-os/tools/privacy-os-control"],
                               capture_output=True, text=True, env={**os.environ, "POS_ROOT": str(ROOT)})
        self.assertEqual(plain.stdout + plain.stderr, "")

    def test_a_home_directory_with_a_space_or_an_ampersand_still_gives_a_valid_menu_entry(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "entry.desktop"
            path = "/home/R&D team/.local/share/privacy-os/tools/privacy-os-control"
            script = (self.PRELUDE + f'desktop_entry "{path}" org.privacyos.Control > "{target}"')
            done = subprocess.run(["bash", "-c", script], capture_output=True, text=True,
                                  env={**scratch_home(tmp), "POS_ROOT": str(ROOT)})
            self.assertEqual(done.returncode, 0, done.stderr)
            exec_line = next(line for line in target.read_text().splitlines() if line.startswith("Exec="))
            self.assertEqual(exec_line, f'Exec="{path}"')
            if __import__("shutil").which("desktop-file-validate"):
                check = subprocess.run(["desktop-file-validate", str(target)], capture_output=True, text=True)
                self.assertEqual(check.stdout + check.stderr, "")

    def built_into(self, dry_run: int) -> tuple[str, str, bool]:
        script = ('set -o errexit -o nounset -o pipefail; POS_ASSUME_YES=1; '
                  '. "$POS_ROOT/modules/lib.sh"; . "$POS_ROOT/modules/desktop.sh"; '
                  'pos_python() { echo "ARGS $*"; }; desktop_build; echo "BUILD $POS_BUILD"')
        done = bash(script, POS_DRY_RUN=str(dry_run))
        self.assertEqual(done.returncode, 0, done.stderr)
        lines = dict(line.strip().split(" ", 1) for line in done.stdout.splitlines() if line.strip()[:5] in ("ARGS ", "BUILD"))
        return lines["BUILD"], lines["ARGS"], Path(lines["BUILD"]).exists()

    def test_a_dry_run_builds_nothing_into_the_source_tree(self):
        directory, arguments, left_behind = self.built_into(dry_run=1)
        self.assertFalse(Path(directory).resolve().is_relative_to(ROOT), directory)
        self.assertIn(f"--out {directory}", arguments)                 # the builder is sent there, not to build/
        self.assertFalse(left_behind, "the scratch build of a dry run was left behind")

    def test_a_real_run_builds_into_the_tree(self):
        directory, arguments, _exists = self.built_into(dry_run=0)
        self.assertEqual(directory, str(ROOT / "build"))
        self.assertIn(f"--out {ROOT / 'build'}", arguments)


class ExtensionsThatWereSwitchedOff(unittest.TestCase):
    """The panel is an extension. If the session has extensions switched off as a whole,
    installing switches all of them back on — that is said, and asked, first."""

    def ask(self, current: str, answer: str) -> subprocess.CompletedProcess:
        script = ('set -o errexit -o nounset -o pipefail; POS_DRY_RUN=0; POS_ASSUME_YES=0; '
                  '. "$POS_ROOT/modules/lib.sh"; . "$POS_ROOT/modules/desktop.sh"; '
                  f'gsettings() {{ echo "{current}"; }}; confirm() {{ echo "ASKED: $1"; {answer}; }}; '
                  'desktop_check_extensions_switch && echo GO || echo STOP')
        return bash(script)

    def test_with_extensions_switched_off_it_says_what_will_happen_and_asks(self):
        done = self.ask("true", "return 1")
        self.assertIn("ASKED:", done.stdout)
        self.assertIn("switched off", (done.stdout + done.stderr).lower())
        self.assertIn("STOP", done.stdout)
        self.assertIn("GO", self.ask("true", "return 0").stdout)

    def test_otherwise_there_is_nothing_to_ask(self):
        done = self.ask("false", "return 1")
        self.assertNotIn("ASKED:", done.stdout)
        self.assertIn("GO", done.stdout)

    def test_the_installer_asks_before_it_has_changed_anything(self):
        # The whole installer, in a scratch home, in a session that says extensions are off,
        # with nobody to answer: it must stop — with no backup taken, nothing built into the
        # home, nothing installed.
        with tempfile.TemporaryDirectory() as tmp:
            fake = Path(tmp) / "bin"
            fake.mkdir()
            (fake / "gsettings").write_text('#!/bin/sh\ncase "$*" in *disable-user-extensions*) echo true ;; esac\n')
            (fake / "gsettings").chmod(0o755)
            home = Path(tmp) / "home"
            home.mkdir()
            env = scratch_home(str(home))
            env.update(PATH=f"{fake}:{env['PATH']}", GSETTINGS_BACKEND="memory")
            done = subprocess.run([str(ROOT / "install.sh"), "--desktop"], capture_output=True, text=True,
                                  env=env, stdin=subprocess.DEVNULL, timeout=120)
            text = done.stdout + done.stderr
            if "GNOME Shell" in text and "not found" in text:
                self.skipTest("no GNOME Shell here: the installer stops before the question")
            self.assertIn("Extensions are switched off", text)
            self.assertNotEqual(done.returncode, 0)
            self.assertNotIn("Backup written", text)
            left = sorted(str(path.relative_to(home)) for path in home.rglob("*")
                          if path.is_file() and "/logs/" not in str(path) and not path.name.endswith(".lock"))
            self.assertEqual(left, [], "something was written before the question was answered")


class WhatEachModeNeeds(unittest.TestCase):
    """GNOME Shell is needed by the desktop. The network backend and the hardening are not it."""

    def preflight(self, mode: str) -> subprocess.CompletedProcess:
        script = ('set -o errexit -o nounset -o pipefail; POS_DRY_RUN=1; POS_ASSUME_YES=1; '
                  '. "$POS_ROOT/modules/lib.sh"; . "$POS_ROOT/modules/preflight.sh"; '
                  'gnome-shell() { return 127; }; '          # as on a machine without it
                  f'preflight {mode}; echo "PASSED skip_desktop=${{POS_SKIP_DESKTOP:-0}}"')
        return bash(script)

    def test_the_backend_and_the_hardening_install_without_a_desktop(self):
        for mode in ("network", "privacy"):
            done = self.preflight(mode)
            self.assertIn("PASSED", done.stdout, f"{mode}: {done.stdout}{done.stderr}")
            self.assertNotIn("supports GNOME Shell 50 only", done.stdout + done.stderr, mode)

    def test_the_desktop_still_needs_its_shell(self):
        for mode in ("desktop", "preview"):
            done = self.preflight(mode)
            self.assertNotIn("PASSED", done.stdout, mode)
            self.assertIn("GNOME Shell", done.stdout + done.stderr)

    def test_production_without_a_desktop_installs_the_rest_and_says_what_it_leaves_out(self):
        done = self.preflight("production")
        self.assertIn("PASSED skip_desktop=1", done.stdout, done.stdout + done.stderr)
        self.assertIn("desktop part is left out", done.stdout + done.stderr)
        text = (ROOT / "modules/production.sh").read_text()
        self.assertIn("POS_SKIP_DESKTOP", text)


class WithoutTheUsualEnvironment(unittest.TestCase):
    """Started by a service manager, from cron or with `env -i`, there is no HOME."""

    def test_the_scripts_do_not_stop_on_a_missing_home_variable(self):
        for arguments in (["install.sh", "--network", "--dry-run"], ["install.sh", "--privacy"],
                          ["uninstall.sh", "--dry-run"], ["update.sh", "--help"]):
            done = subprocess.run([str(ROOT / arguments[0]), *arguments[1:]], capture_output=True, text=True,
                                  env={"PATH": os.environ["PATH"]}, timeout=120)
            self.assertNotIn("unbound variable", done.stdout + done.stderr, " ".join(arguments))


    def test_nor_when_the_account_has_no_entry_to_take_it_from(self):
        # The fallback to "/" was unreachable: with pipefail a failing getent ended the script,
        # silently, with status 2.
        with tempfile.TemporaryDirectory() as tmp:
            stub = Path(tmp) / "getent"
            stub.write_text("#!/bin/sh\nexit 2\n")
            stub.chmod(0o755)
            script = ('set -o errexit -o nounset -o pipefail; . "$POS_ROOT/modules/lib.sh"; pos_user_paths; '
                      'echo "HOME=$HOME DATA=$POS_USER_DATA"')
            done = subprocess.run(["bash", "-c", script], capture_output=True, text=True,
                                  env={"PATH": f"{tmp}:{os.environ['PATH']}", "POS_ROOT": str(ROOT)})
            self.assertEqual(done.returncode, 0, done.stderr)
            self.assertIn("HOME=/ ", done.stdout)


class AnInstallationThatStopsHalfway(unittest.TestCase):
    """Whatever the desktop installer has created must be in the list the uninstaller works
    from — also when the installer stopped right after creating it."""

    def stopped_at(self, failing: str) -> tuple[list[str], Path]:
        tmp = Path(tempfile.mkdtemp(prefix="pos-halfway-"))
        self.addCleanup(__import__("shutil").rmtree, tmp, True)
        build = tmp / "build"
        (build / "icons").mkdir(parents=True)
        (build / "extension" / "privacy-os-panel@privacyos.local").mkdir(parents=True)
        (build / "extension" / "privacy-os-panel@privacyos.local" / "extension.js").write_text("// built\n")
        for icon in (ROOT / "icons").glob("*.svg"):
            (build / "icons" / icon.name).write_bytes(icon.read_bytes())
        (build / "icons" / "org.privacyos.Control.svg").write_text("<svg/>")
        script = '''
            set -o errexit -o nounset -o pipefail; POS_DRY_RUN=0; POS_ASSUME_YES=1
            . "$POS_ROOT/modules/lib.sh"; . "$POS_ROOT/modules/desktop.sh"; pos_user_paths
            POS_BUILD="$BUILD"
            cp() { case "$*" in *"$FAIL_ON"*) echo "cp: stopped here" >&2; return 1 ;; esac; command cp "$@"; }
            desktop-file-validate() { :; }
            gtk4-update-icon-cache() { :; }
            desktop_install_files
            echo COMPLETE
        '''
        home = tmp / "home"
        home.mkdir()
        env = scratch_home(str(home))
        env.update(POS_ROOT=str(ROOT), BUILD=str(build), FAIL_ON=failing)
        done = subprocess.run(["bash", "-c", script], capture_output=True, text=True, env=env, timeout=120)
        self.assertNotIn("COMPLETE", done.stdout, "the stand-in did not stop the installation")
        listed = (home / ".local/state/privacy-os/installed-files.list").read_text().splitlines()
        return listed, home

    def created(self, home: Path) -> list[str]:
        """What exists of the things the installer creates outside its own data directory."""
        candidates = [home / ".local/bin/privacy-os-control", home / ".local/bin/privacy-os-check",
                      home / ".local/share/applications/org.privacyos.Control.desktop",
                      home / ".local/share/icons/hicolor/scalable/apps/org.privacyos.Control.svg",
                      home / ".local/share/gnome-shell/extensions/privacy-os-panel@privacyos.local"]
        return [str(path) for path in candidates if path.exists() or path.is_symlink()]

    def test_stopped_while_copying_the_application_its_directory_is_listed(self):
        listed, home = self.stopped_at(".local/share/privacy-os/frontend")
        self.assertIn(str(home / ".local/share/privacy-os"), listed)
        self.assertTrue((home / ".local/share/privacy-os").is_dir())      # something was left: it can be removed

    def test_stopped_while_copying_the_icon_the_menu_entry_and_links_are_listed(self):
        listed, home = self.stopped_at("hicolor/scalable")
        existing = self.created(home)
        self.assertTrue(any(path.endswith(".desktop") for path in existing), existing)
        self.assertEqual([path for path in existing if path not in listed], [])

    def test_stopped_while_copying_the_extension_it_is_listed(self):
        listed, home = self.stopped_at("gnome-shell/extensions")
        self.assertIn(str(home / ".local/share/gnome-shell/extensions/privacy-os-panel@privacyos.local"), listed)
        self.assertEqual([path for path in self.created(home) if path not in listed], [])


class DryRunWritesNothing(unittest.TestCase):
    def test_the_audits_dry_run_leaves_no_report(self):
        with tempfile.TemporaryDirectory() as home:
            env = {key: value for key, value in os.environ.items() if not key.startswith("XDG_")}
            env.update(HOME=home)
            done = subprocess.run([str(ROOT / "install.sh"), "--audit", "--dry-run"], env=env,
                                  capture_output=True, text=True, timeout=120)
            self.assertEqual(done.returncode, 0, done.stderr)
            self.assertIn("[dry-run]", done.stdout)
            written = [str(path.relative_to(home)) for path in Path(home).rglob("*") if path.is_file()]
            self.assertEqual(written, [])


class StrictNames(unittest.TestCase):
    """A name with a newline after it is not that name."""

    def test_no_validator_accepts_a_trailing_newline(self):
        from privacyos import harden, macpolicy, vpn
        from privacyos.policy import engine, model
        for pattern, good in ((vpn._NAME, "wg0"), (model._INTERFACE, "enp3s0"), (model._COMPONENT, "app.slice"),
                              (engine._APP_ID, "firefox"), (harden._UNIT_NAME, "snapd.service"),
                              (harden._UUID, "01234567-89ab-cdef-0123-456789abcdef"),
                              (macpolicy._MATCH, "type:wifi")):
            self.assertTrue(pattern.match(good), good)
            self.assertIsNone(pattern.match(good + "\n"), f"{pattern.pattern} accepts a trailing newline")

    def test_the_stand_alone_recovery_tool_is_as_strict(self):
        source = (ROOT / "backend/privacy-os-rollback").read_text()
        self.assertIn(r"{1,15}\Z", source)

    def test_names_that_reach_a_file_name_or_a_rule(self):
        from privacyos import vpn
        from privacyos.policy import model
        with self.assertRaises(vpn.VpnError):
            vpn.check_name("wg0\n")
        with self.assertRaises(model.PolicyError):
            model.check_interface("eth0\n")

    def test_only_ascii_digits_are_numbers(self):
        from privacyos import vpn
        for value in ("²", "٣", "１２"):                       # digits to str.isdigit(), not to int() or to wg
            with self.assertRaises(vpn.VpnError):
                vpn._number(value, "ListenPort", 1, 65535)
        self.assertEqual(vpn._number("51820", "ListenPort", 1, 65535), 51820)


if __name__ == "__main__":
    unittest.main()


class TheDependencyListThatCannotBeRead(unittest.TestCase):
    """Found by an independent read: the list was read through a process substitution, whose
    failure the shell does not see — no interpreter, or no YAML module, and the installer
    said "All required packages are installed"."""

    def check(self, list_function: str) -> subprocess.CompletedProcess:
        script = ('POS_ROOT="$1"; POS_DRY_RUN=0; POS_ASSUME_YES=1; . "$POS_ROOT/modules/lib.sh"; '
                  '. "$POS_ROOT/modules/dependencies.sh"; pos_trap; _installed() { :; }; '
                  + list_function + ' check_dependencies network')
        return subprocess.run(["bash", "-c", script, "deps", str(ROOT)], capture_output=True, text=True)

    def test_a_list_that_can_be_read_is_checked_as_before(self):
        done = self.check("")
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertIn("All required packages are installed", done.stdout)

    def test_a_reader_that_fails_is_a_failure_not_an_empty_list(self):
        done = self.check("_dependency_list() { return 1; };")
        self.assertNotEqual(done.returncode, 0)
        self.assertNotIn("All required packages are installed", done.stdout + done.stderr)
        self.assertIn("could not be read", done.stdout + done.stderr)

    def test_nor_is_a_reader_that_prints_nothing(self):
        done = self.check("_dependency_list() { :; };")
        self.assertNotEqual(done.returncode, 0)
        self.assertNotIn("All required packages are installed", done.stdout + done.stderr)

    def test_the_optional_list_failing_does_not_stop_an_installation(self):
        done = self.check('_dependency_list() { [ "$1" != optional ] || return 1; printf "nftables\\tFirewall\\n"; };')
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
