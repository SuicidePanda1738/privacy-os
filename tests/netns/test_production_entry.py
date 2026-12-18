"""The service as systemd starts it — without systemd.

The staged installation's own launcher runs inside the namespace as uid 0
with the unit's capability set and an unreadable home directory, on a private
"system" bus that loads the D-Bus policy file we install. polkit is a test
double. Only calls that never touch radios or the rollback timer are made:
those two would reach outside the namespace.
"""

import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

import gi
gi.require_version("Gio", "2.0")
from gi.repository import Gio, GLib  # noqa: E402

from tests import ROOT  # noqa: E402
from tests.netns import lab as L  # noqa: E402

NAME, PATH = "org.privacyos.NetPolicy1", "/org/privacyos/NetPolicy1"
BUS_CONFIG = """<!DOCTYPE busconfig PUBLIC "-//freedesktop//DTD D-BUS Bus Configuration 1.0//EN"
 "http://www.freedesktop.org/standards/dbus/1.0/busconfig.dtd">
<busconfig>
  <type>system</type>
  <listen>unix:abstract={socket}</listen>
  <auth>EXTERNAL</auth>
  <!-- the defaults of a real system bus: nobody owns or calls anything unless allowed -->
  <policy context="default">
    <allow user="*"/>
    <deny own="*"/>
    <deny send_type="method_call"/>
    <allow send_type="signal"/>
    <allow send_requested_reply="true" send_type="method_return"/>
    <allow send_requested_reply="true" send_type="error"/>
    <allow receive_type="method_call"/>
    <allow receive_type="method_return"/>
    <allow receive_type="error"/>
    <allow receive_type="signal"/>
    <allow send_destination="org.freedesktop.DBus"/>
    <allow send_destination="org.freedesktop.PolicyKit1"/>
  </policy>
  <policy user="root">
    <allow own="org.freedesktop.PolicyKit1"/>
  </policy>
  <include>{policy}</include>
</busconfig>
"""
# What a non-root local user would run. Prints OWNED/DENIED, then the mode from GetStatus.
OTHER_USER = """
import gi
gi.require_version("Gio", "2.0")
from gi.repository import Gio, GLib
bus = Gio.bus_get_sync(Gio.BusType.SYSTEM, None)
reply = bus.call_sync("org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus",
                      "RequestName", GLib.Variant("(su)", ("org.privacyos.NetPolicy1", 3)), None, 0, 5000, None) \\
    if False else None
try:
    reply = bus.call_sync("org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus",
                          "RequestName", GLib.Variant("(su)", ("org.privacyos.NetPolicy1", 3)), None, 0, 5000, None)
    print("OWNED" if reply.unpack()[0] == 1 else "NOT-PRIMARY")
except GLib.Error as error:
    print("DENIED")
status = bus.call_sync("org.privacyos.NetPolicy1", "/org/privacyos/NetPolicy1", "org.privacyos.NetPolicy1",
                       "GetStatus", None, None, 0, 5000, None).unpack()[0]
print(status["mode"])
"""


def wait(condition, seconds=8.0) -> bool:
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if condition():
            return True
        time.sleep(0.1)
    return False


@unittest.skipUnless(L.inside() and os.geteuid() == 0, "runs as uid 0 inside the namespace: tests/netns/run.sh")
class ProductionEntry(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = Path(tempfile.mkdtemp(prefix="pos-prod-"))
        cls.procs = []
        stage = cls.tmp / "root"
        script = ('set -euo pipefail; POS_ROOT="$1"; POS_DRY_RUN=0; POS_ASSUME_YES=1; '
                  '. "$POS_ROOT/modules/lib.sh"; . "$POS_ROOT/modules/network.sh"; '
                  'network_stage_files "$2" development')
        subprocess.run(["bash", "-c", script, "stage", str(ROOT), str(stage)], check=True,
                       capture_output=True)
        cls.launcher = stage / "usr/lib/privacy-os/privacy-os-netpolicyd"
        socket_name = f"pos-test-system-bus-{os.getpid()}"
        config = cls.tmp / "bus.conf"
        config.write_text(BUS_CONFIG.format(
            socket=socket_name,
            policy=stage / "usr/share/dbus-1/system.d/org.privacyos.NetPolicy1.conf"))
        cls.address = f"unix:abstract={socket_name}"
        cls.env = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "DBUS_SYSTEM_BUS_ADDRESS": cls.address}
        cls.start(["dbus-daemon", f"--config-file={config}", "--nofork"])
        cls.connection = None
        assert wait(cls.connect), "the private bus did not come up"
        cls.polkit_log = cls.tmp / "polkit.log"
        cls.polkit = cls.start([sys.executable, str(L.HERE / "fake_polkit.py"), str(cls.polkit_log)],
                               stdout=subprocess.PIPE, text=True)
        assert cls.polkit.stdout.readline().strip() == "ready"
        # As in the unit: only these capabilities, and a home directory that cannot be read.
        home = cls.tmp / "home"
        home.mkdir()
        os.chmod(home, 0)
        cls.runtime = cls.tmp / "run"            # what systemd passes as RUNTIME_DIRECTORY
        cls.runtime.mkdir()
        cls.service_log = open(cls.tmp / "service.log", "w+")
        cls.start_service()

    @classmethod
    def start_service(cls):
        cls.service = cls.start(
            ["setpriv", "--bounding-set=-all,+net_admin,+net_raw", "--",
             sys.executable, "-I", str(cls.launcher)],
            # Both directories systemd would hand it, in scratch: never the machine's own.
            env=dict(cls.env, HOME=str(cls.tmp / "home"), RUNTIME_DIRECTORY=str(cls.runtime),
                     STATE_DIRECTORY=str(cls.tmp / "state")),
            stderr=cls.service_log, cwd="/")

    @classmethod
    def start(cls, argv, **options):
        options.setdefault("env", cls.env)
        proc = subprocess.Popen(argv, **options)
        cls.procs.append(proc)
        return proc

    @classmethod
    def connect(cls) -> bool:
        try:
            cls.connection = Gio.DBusConnection.new_for_address_sync(
                cls.address, Gio.DBusConnectionFlags.AUTHENTICATION_CLIENT
                | Gio.DBusConnectionFlags.MESSAGE_BUS_CONNECTION, None, None)
            return True
        except GLib.Error:
            return False

    @classmethod
    def tearDownClass(cls):
        for proc in reversed(cls.procs):
            proc.terminate()
            proc.wait(timeout=10)
            if proc.stdout is not None:
                proc.stdout.close()
        cls.service_log.close()
        os.chmod(cls.tmp / "home", 0o700)
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def owned(self) -> bool:
        return self.connection.call_sync(
            "org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus", "NameHasOwner",
            GLib.Variant("(s)", (NAME,)), None, Gio.DBusCallFlags.NONE, 5000, None).unpack()[0]

    def log(self) -> str:
        self.service_log.flush()
        return (self.tmp / "service.log").read_text()

    def status(self) -> dict:
        return self.connection.call_sync(NAME, PATH, NAME, "GetStatus", None, None,
                                         Gio.DBusCallFlags.NONE, 5000, None).unpack()[0]

    def test_1_it_starts_and_takes_its_bus_name(self):
        self.assertTrue(wait(self.owned), "the service did not come up:\n" + self.log())
        self.assertIsNone(self.service.poll(), self.log())
        self.assertNotIn("Traceback", self.log())

    def test_2_it_serves_status_and_enforces_nothing_by_itself(self):
        self.assertTrue(wait(self.owned), self.log())
        status = self.status()
        self.assertEqual((status["mode"], status["enforced"], status["profile"]),
                         ("none", False, "development"))
        self.assertNotIn("privacyos", L.sh("nft", "list", "tables").stdout)
        self.assertIn("org.privacyos.netpolicy.read", self.polkit_log.read_text())

    def test_3_another_user_can_ask_but_cannot_impersonate_the_service(self):
        self.assertTrue(wait(self.owned), self.log())
        done = subprocess.run(["setpriv", "--reuid=1", "--regid=1", "--clear-groups", "--",
                               sys.executable, "-I", "-c", OTHER_USER],
                              env=self.env, capture_output=True, text=True, cwd="/")
        self.assertEqual(done.stdout.split(), ["DENIED", "none"], done.stderr)

    def test_3a_a_saved_mode_is_enforced_again_when_the_service_starts(self):
        import json
        self.assertTrue(wait(self.owned), self.log())
        self.service.terminate()
        self.service.wait(timeout=10)
        (self.runtime / "state.json").write_text(json.dumps({
            "version": 1, "mode": "local", "permissions": {}, "local_subnets": ["10.77.0.0/24"],
            "maintenance_until": 0, "trial": None}))
        self.addCleanup(L.sh, "nft", "-f", "-", check=False, input=(
            "table inet privacyos\ndelete table inet privacyos\n"))
        self.start_service()
        self.assertTrue(wait(self.owned), self.log())
        status = self.status()
        self.assertEqual((status["mode"], status["enforced"], status["local_subnets"]),
                         ("local", True, ["10.77.0.0/24"]))
        self.assertIn("table inet privacyos", L.sh("nft", "list", "tables").stdout)
        self.assertIn("resumed saved state: mode local", self.log())

    def test_3b_word_from_the_recovery_tool_keeps_the_start_mode_from_being_enforced(self):
        """The launcher as installed, with a start mode configured (the installer's own
        setting) and the word privacy-os-rollback leaves: nothing is enforced. Without the
        word the same start enforces. /etc/privacy-os is this namespace's private copy."""
        setting = Path("/etc/privacy-os/installer.yaml")
        try:
            # No trial: the timer for one is systemd's, which this namespace does not have.
            setting.write_text("network:\n  boot_mode: controlled\n  rollback:\n    confirm_timeout_seconds: 0\n")
        except OSError:
            self.skipTest("/etc/privacy-os cannot be written in this namespace")
        self.addCleanup(setting.unlink, missing_ok=True)
        self.addCleanup(L.sh, "nft", "-f", "-", check=False, input=(
            "table inet privacyos\ndelete table inet privacyos\n"))
        word = self.runtime / "recovered"

        def restart(with_word: bool) -> dict:
            self.service.terminate()
            self.service.wait(timeout=10)
            (self.runtime / "state.json").unlink(missing_ok=True)
            L.sh("nft", "-f", "-", check=False, input="table inet privacyos\ndelete table inet privacyos\n")
            if with_word:
                word.write_text("left by privacy-os-rollback\n")
            else:
                word.unlink(missing_ok=True)
            self.start_service()
            self.assertTrue(wait(self.owned), self.log())
            return self.status()

        status = restart(with_word=True)
        self.assertEqual((status["mode"], status["enforced"]), ("none", False), self.log())
        self.assertNotIn("privacyos", L.sh("nft", "list", "tables").stdout)
        self.assertIn("recovery tool", status["notice"])
        self.assertIn("the recovery tool left word", self.log())
        status = restart(with_word=False)
        self.assertEqual((status["mode"], status["enforced"]), ("controlled", True), self.log())
        self.assertIn("table inet privacyos", L.sh("nft", "list", "tables").stdout)

    def test_4_without_polkit_every_call_is_refused(self):
        self.assertTrue(wait(self.owned), self.log())
        self.polkit.terminate()
        self.polkit.wait(timeout=10)
        with self.assertRaises(GLib.Error) as caught:
            self.status()
        self.assertIn("AccessDenied", caught.exception.message)


if __name__ == "__main__":
    unittest.main()
