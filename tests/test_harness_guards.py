"""The test harnesses themselves must not be able to reach the real session or the real system.

Some of them change desktop settings, install things or load firewall rules. They are safe
because of where they run — a throw-away home with a private session bus, a throw-away
namespace — and each has to check that for itself: a variable being set proves nothing.
"""

import os
import subprocess
import tempfile
import unittest
from pathlib import Path

from tests import ROOT

HEADLESS = ROOT / "tests" / "headless"


class Scratch:
    """A scratch directory with stand-ins for every command that would change something."""

    def __init__(self, tmp: str, commands: tuple[str, ...]):
        self.tmp = Path(tmp)
        self.log = self.tmp / "calls.log"
        self.bin = self.tmp / "bin"
        self.bin.mkdir()
        for name in commands:
            stub = self.bin / name
            stub.write_text(f'#!/bin/sh\necho "{name} $*" >> "{self.log}"\nexit 0\n')
            stub.chmod(0o755)
        # What the scripts call through $POS_ROOT: stand-ins as well.
        self.root = self.tmp / "root"
        (self.root / "tools").mkdir(parents=True)
        (self.root / "tests" / "headless").mkdir(parents=True)
        for name in ("install.sh", "uninstall.sh", "update.sh", "tools/desktop-apply.py", "tests/headless/run.sh"):
            stub = self.root / name
            stub.write_text(f'#!/bin/sh\necho "{name} $*" >> "{self.log}"\nexit 0\n')
            stub.chmod(0o755)

    def calls(self) -> str:
        return self.log.read_text() if self.log.exists() else ""

    def env(self, **more) -> dict:
        env = {key: value for key, value in os.environ.items()
               if not key.startswith(("XDG_", "POS_", "DBUS_")) and key != "HOME"}
        env["PATH"] = f"{self.bin}:{env['PATH']}"
        env.update({key: str(value) for key, value in more.items()})
        return env


class TheDesktopCyclesOnlyRunInThePrivateSession(unittest.TestCase):
    """install-cycle.sh and seeded-cycle.sh write settings and run the installer."""

    COMMANDS = ("gsettings", "dconf", "gdbus", "python3", "sleep")

    def run_script(self, name: str, scratch: Scratch, **env) -> subprocess.CompletedProcess:
        return subprocess.run(["bash", str(HEADLESS / name)], capture_output=True, text=True, timeout=30,
                              env=scratch.env(POS_ROOT=scratch.root, **env))

    def real_looking_session(self, scratch: Scratch) -> dict:
        home = scratch.tmp / "someones-home"
        (home / ".config").mkdir(parents=True)
        return dict(HOME=home, XDG_CONFIG_HOME=home / ".config", XDG_DATA_HOME=home / ".local/share",
                    XDG_STATE_HOME=home / ".local/state", XDG_RUNTIME_DIR="/run/user/1000",
                    DBUS_SESSION_BUS_ADDRESS="unix:path=/run/user/1000/bus")

    def test_with_only_the_variable_set_nothing_is_written(self):
        for script in ("seeded-cycle.sh", "install-cycle.sh"):
            with self.subTest(script=script), tempfile.TemporaryDirectory() as tmp:
                scratch = Scratch(tmp, self.COMMANDS)
                work = scratch.tmp / "work"
                work.mkdir()
                done = self.run_script(script, scratch, POS_TEST_DIR=work, **self.real_looking_session(scratch))
                self.assertEqual(scratch.calls(), "", f"{script} ran commands against what looks like a real session")
                self.assertNotEqual(done.returncode, 0)
                self.assertIn("private session", done.stdout + done.stderr)
                self.assertEqual(sorted(p.name for p in (scratch.tmp / "someones-home" / ".config").iterdir()), [])

    def test_a_home_inside_the_test_directory_is_not_enough_without_a_private_bus(self):
        for bus in ("unix:path=/run/user/1000/bus", ""):
            with self.subTest(bus=bus), tempfile.TemporaryDirectory() as tmp:
                scratch = Scratch(tmp, self.COMMANDS)
                work = scratch.tmp / "work"
                (work / "home").mkdir(parents=True)
                done = self.run_script(
                    "seeded-cycle.sh", scratch, POS_TEST_DIR=work, HOME=work / "home",
                    XDG_CONFIG_HOME=work / "config", XDG_DATA_HOME=work / "data", XDG_STATE_HOME=work / "state",
                    XDG_RUNTIME_DIR=work / "run", DBUS_SESSION_BUS_ADDRESS=bus)
                self.assertEqual(scratch.calls(), "")
                self.assertNotEqual(done.returncode, 0)

    def private(self, scratch: Scratch, work: Path, marker: bool = True, **more) -> dict:
        (work / "home").mkdir(parents=True, exist_ok=True)
        if marker:
            (work / ".privacy-os-headless-session").write_text("made by tests/headless/run.sh\n")
        env = dict(POS_TEST_DIR=work, HOME=work / "home", XDG_CONFIG_HOME=work / "config",
                   XDG_DATA_HOME=work / "data", XDG_STATE_HOME=work / "state", XDG_RUNTIME_DIR=work / "run",
                   DBUS_SESSION_BUS_ADDRESS="unix:path=/tmp/dbus-private,guid=0")
        env.update(more)
        return env

    def test_as_root_they_refuse_even_in_a_private_session(self):
        # For root, home and the session are private as well — and the installer the cycle
        # runs would then act on the SYSTEM: with --yes it removes the network backend.
        for script in ("seeded-cycle.sh", "install-cycle.sh"):
            with self.subTest(script=script), tempfile.TemporaryDirectory() as tmp:
                scratch = Scratch(tmp, self.COMMANDS)
                (scratch.bin / "id").write_text("#!/bin/sh\necho 0\n")
                (scratch.bin / "id").chmod(0o755)
                work = scratch.tmp / "work"
                done = self.run_script(script, scratch, **self.private(scratch, work))
                self.assertEqual(scratch.calls(), "", f"{script} went on as root")
                self.assertNotEqual(done.returncode, 0)

    def test_a_directory_the_wrapper_did_not_make_is_not_its_session(self):
        # Everything "inside the test directory" proves little if that directory is /home.
        with tempfile.TemporaryDirectory() as tmp:
            scratch = Scratch(tmp, self.COMMANDS)
            done = self.run_script("seeded-cycle.sh", scratch,
                                   **self.private(scratch, scratch.tmp / "work", marker=False))
            self.assertEqual(scratch.calls(), "")
            self.assertNotEqual(done.returncode, 0)

    def test_a_path_that_climbs_out_again_is_not_inside(self):
        with tempfile.TemporaryDirectory() as tmp:
            scratch = Scratch(tmp, self.COMMANDS)
            work = scratch.tmp / "work"
            (scratch.tmp / "elsewhere").mkdir()
            done = self.run_script("seeded-cycle.sh", scratch,
                                   **self.private(scratch, work, HOME=f"{work}/../elsewhere"))
            self.assertEqual(scratch.calls(), "")
            self.assertNotEqual(done.returncode, 0)

    def test_inside_the_private_session_they_do_run(self):
        # The same stand-ins, with everything where the wrapper puts it: the guard lets it through.
        with tempfile.TemporaryDirectory() as tmp:
            scratch = Scratch(tmp, self.COMMANDS)
            self.run_script("seeded-cycle.sh", scratch, **self.private(scratch, scratch.tmp / "work"))
            self.assertIn("gsettings set", scratch.calls())

    def test_the_cycle_started_from_outside_goes_through_the_wrapper(self):
        with tempfile.TemporaryDirectory() as tmp:
            scratch = Scratch(tmp, self.COMMANDS)
            # install-cycle.sh finds the wrapper next to itself, not through POS_ROOT: look at the text.
            text = (HEADLESS / "install-cycle.sh").read_text()
            self.assertIn('exec "$ROOT/tests/headless/run.sh"', text)
            self.assertEqual(scratch.calls(), "")


class NotThisMachinesOwnConfiguration(unittest.TestCase):
    """The unit tests are about what is shipped. The owner's own configuration files must
    not decide them — they would pass on one machine and fail on the next."""

    def test_the_systems_own_file_is_not_read(self):
        from privacyos import paths
        self.assertFalse(str(paths.SYSTEM_LOCAL_CONFIG).startswith("/etc/"), paths.SYSTEM_LOCAL_CONFIG)
        self.assertFalse(paths.SYSTEM_LOCAL_CONFIG.exists())

    def test_the_users_own_files_are_not_read(self):
        from privacyos import paths
        real = Path(os.path.expanduser("~")) / ".config"
        self.assertNotEqual(paths.user_config_dir().parent, real)
        self.assertFalse((paths.user_config_dir() / "local.yaml").exists())
        self.assertFalse((paths.user_config_dir() / "theme.yaml").exists())

    def test_so_a_setting_switched_on_here_changes_no_result(self):
        """As its owner does on this machine when following the documentation."""
        from privacyos import config, paths
        from privacyos_netpolicyd import settings as settingslib
        override = paths.user_config_dir() / "local.yaml"
        self.assertFalse(settingslib.from_config(config.load_config("development"), dns_source=list)["keep_permissions"])
        override.parent.mkdir(parents=True, exist_ok=True)
        override.write_text("network:\n  permissions_persist_across_reboot: true\n")
        try:        # the scratch file is read (so the redirection works), the real ones are not
            self.assertTrue(settingslib.from_config(config.load_config("development"), dns_source=list)["keep_permissions"])
        finally:
            override.unlink()


class NorWhatItsOwnerSetOnThisMachine(unittest.TestCase):
    """Found when three tests began to fail the day a MAC address policy was set on the
    machine they run on: the installer's functions look at files below /etc, and a test
    that calls them without pointing them elsewhere tests the machine, not the code."""

    def test_no_test_takes_the_system_rollback_to_this_machines_mac_policy(self):
        import re
        offenders = []
        for path in sorted((ROOT / "tests").glob("test_*.py")):
            if path.name == Path(__file__).name:
                continue
            text = path.read_text(encoding="utf-8")
            runs = len(re.findall(r"rollback_system; echo", text))
            if runs > text.count("POS_MAC_POLICY="):
                offenders.append(path.name)
        self.assertEqual(offenders, [])

    def test_the_restrict_switch_never_runs_this_machines_helper_in_a_test(self):
        # tests/test_restrict.py and the headless check hand the switch a stand-in; a test
        # that built it with its defaults would ask pkexec for a password on this machine.
        # Every one of them, not one spelling of it: each call that builds the switch names
        # what runs in place of pkexec, in the call itself or in the settings it spreads.
        import re
        for name in ("tests/test_restrict.py", "tests/headless/check-privacy.py"):
            text = (ROOT / name).read_text(encoding="utf-8")
            calls = [match.start() for match in re.finditer(r"restrict\.Restrictor\(", text)]
            self.assertTrue(calls, name)
            for start in calls:
                depth, end = 0, start
                for end in range(start, len(text)):          # to the bracket that closes the call
                    depth += {"(": 1, ")": -1}.get(text[end], 0)
                    if depth == 0 and text[end] == ")":
                        break
                call = text[start:end + 1]
                self.assertTrue("run=" in call or "**settings" in call, f"{name}: {call[:80]}")
            if "**settings" in text:
                spread = re.search(r"settings = dict\(.{0,400}?\brun=", text, re.S)
                self.assertTrue(spread, f"{name}: the settings it spreads name no stand-in")
        # ... and no variable of the environment can put another program in its place.
        for name in ("lib/privacyos/restrict.py", "frontend/privacyos_control/pages/privacy.py"):
            self.assertNotIn("environ", (ROOT / name).read_text(encoding="utf-8"), name)


class NorDoTheProgramsTheTestsStart(unittest.TestCase):
    """Many tests start the installer's shell functions or a launcher as a separate program.
    Those read the system's configuration as well — and its owner is about to write
    `boot_mode` into /etc/privacy-os/local.yaml on the machine these tests run on."""

    ENV = {"PATH": os.environ["PATH"], "PYTHONPATH": f"{ROOT / 'lib'}:{ROOT / 'backend'}",
           "PYTHONDONTWRITEBYTECODE": "1"}

    def where(self, prelude: str = "", **env) -> str:
        done = subprocess.run(["python3", "-c", prelude + "from privacyos import paths; print(paths.SYSTEM_ETC)"],
                              env=dict(self.ENV, **env), capture_output=True, text=True)
        self.assertEqual(done.returncode, 0, done.stderr)
        return done.stdout.strip()

    def test_they_inherit_a_place_that_is_not_the_machines(self):
        inherited = os.environ.get("PRIVACY_OS_TEST_ETC", "")
        self.assertTrue(inherited and not inherited.startswith("/etc"), inherited)
        self.assertEqual(self.where(PRIVACY_OS_TEST_ETC=inherited), inherited)

    def test_without_being_told_a_program_reads_the_real_place(self):
        self.assertEqual(self.where(), "/etc/privacy-os")

    def test_root_reads_the_real_place_whatever_it_is_told(self):
        """The service and the installers run as root: no variable moves their configuration."""
        self.assertEqual(self.where("import os; os.geteuid = lambda: 0\n", PRIVACY_OS_TEST_ETC="/tmp/elsewhere"),
                         "/etc/privacy-os")


class TheBootModeOfAProfileCanBeSetByItsAdministrator(unittest.TestCase):
    """The development profile starts with nothing enforced. Its owner wants this machine to
    come up with everything blocked: one line in /etc/privacy-os/local.yaml."""

    def boot_mode(self, local: str | None) -> str:
        with tempfile.TemporaryDirectory() as etc:
            if local is not None:
                (Path(etc) / "local.yaml").write_text(local)
            script = '. "$1/modules/lib.sh"; . "$1/modules/network.sh"; network_boot_mode development'
            done = subprocess.run(["bash", "-c", script, "boot", str(ROOT)], capture_output=True, text=True,
                                  env=dict(os.environ, PRIVACY_OS_TEST_ETC=etc, POS_DRY_RUN="0", POS_ASSUME_YES="1"))
            return done.stdout.strip()

    def test_as_shipped_it_enforces_nothing_at_start(self):
        self.assertEqual(self.boot_mode(None), "none")

    def test_with_the_line_it_enforces_that_mode_at_start(self):
        self.assertEqual(self.boot_mode("network:\n  boot_mode: controlled\n"), "controlled")
        self.assertEqual(self.boot_mode("network:\n  boot_mode: local\n"), "local")

    def test_a_mode_that_does_not_exist_is_no_answer_at_all(self):
        """The installer then says that it could not be determined — and the service does not start
        with such a configuration, rather than guess."""
        self.assertEqual(self.boot_mode("network:\n  boot_mode: everything\n"), "")


class NotAsRoot(unittest.TestCase):
    """As real root the namespace's walls are thinner (systemd's private socket is root's), and the
    unit tests would leave root-owned files in the checkout."""

    def as_root(self, tmp: str, script: Path, *args: str, **env) -> tuple[subprocess.CompletedProcess, Scratch]:
        scratch = Scratch(tmp, ("systemd-run", "systemctl", "unshare", "podman", "python3", "shellcheck"))
        fake_id = scratch.bin / "id"
        fake_id.write_text('#!/bin/sh\necho 0\n')
        fake_id.chmod(0o755)
        done = subprocess.run(["bash", str(script), *args], capture_output=True, text=True, timeout=60,
                              env=scratch.env(HOME=scratch.tmp, **env))
        return done, scratch

    def test_the_namespace_suite_refuses_real_root_unless_told(self):
        with tempfile.TemporaryDirectory() as tmp:
            done, scratch = self.as_root(tmp, ROOT / "tests/netns/enter.sh", "true")
            self.assertEqual(scratch.calls(), "")
            self.assertEqual(done.returncode, 77, done.stderr)
            self.assertIn("POS_NETNS_AS_ROOT=1", done.stderr)

    def test_told_so_it_still_runs_as_root(self):
        with tempfile.TemporaryDirectory() as tmp:
            _, scratch = self.as_root(tmp, ROOT / "tests/netns/enter.sh", "true", POS_NETNS_AS_ROOT="1")
            self.assertIn("systemd-run --scope", scratch.calls())

    def test_the_headless_wrapper_refuses_root(self):
        with tempfile.TemporaryDirectory() as tmp:
            scratch = Scratch(tmp, ("dbus-run-session", "gnome-shell", "python3", "mktemp", "cp"))
            (scratch.bin / "id").write_text("#!/bin/sh\necho 0\n")
            (scratch.bin / "id").chmod(0o755)
            done = subprocess.run(["bash", str(ROOT / "tests/headless/run.sh"), "--", "true"], capture_output=True,
                                  text=True, timeout=60, env=scratch.env(HOME=scratch.tmp))
            self.assertEqual(scratch.calls(), "")
            self.assertEqual(done.returncode, 2, done.stdout + done.stderr)
            self.assertIn("not as root", done.stdout + done.stderr)

    def test_the_hint_no_longer_recommends_sudo(self):
        done = subprocess.run(["grep", "-n", "sudo is needed", str(ROOT / "tests/run.sh")], capture_output=True, text=True)
        self.assertEqual(done.stdout, "")

    def test_the_test_runner_refuses_root(self):
        with tempfile.TemporaryDirectory() as tmp:
            done, scratch = self.as_root(tmp, ROOT / "tests/run.sh")
            self.assertEqual(scratch.calls(), "")
            self.assertEqual(done.returncode, 2, done.stdout + done.stderr)
            self.assertIn("not as root", done.stdout + done.stderr)


if __name__ == "__main__":
    unittest.main()
