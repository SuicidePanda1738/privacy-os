"""The policy service end to end: a D-Bus call in, packets (not) out.

A private message bus and the service run inside the namespace. The service
is assembled by labd.py from the production classes; only the two things that
would reach outside the namespace are replaced by recorders: radio switches
(rfkill is global to the machine) and the systemd rollback timer.
"""

import json
import os
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

import gi
gi.require_version("Gio", "2.0")
from gi.repository import Gio, GLib  # noqa: E402

from tests import ROOT  # noqa: F401,E402
from tests.netns import lab as L  # noqa: E402
from privacyos import status as statuslib  # noqa: E402

NAME, PATH = "org.privacyos.NetPolicy1", "/org/privacyos/NetPolicy1"
BROWSER, FILES, TAB = "app-gnome-labbrowser-1.scope", "app-gnome-labfiles-2.scope", "ptyxis-spawn-0a0b.scope"
# GNOME Terminal keeps its server and every tab in a slice of its own.
TERMINAL_SLICE = "app-org.gnome.Terminal.slice"
TERMINAL_SERVER, TERMINAL_TAB = f"{TERMINAL_SLICE}/gnome-terminal-server.service", f"{TERMINAL_SLICE}/vte-spawn-0c0d.scope"


class Harness:
    """A private bus plus one service instance."""

    def __init__(self, lab: L.Lab, rollback: int = 0, keep: bool = False) -> None:
        self.lab, self.tmp = lab, tempfile.TemporaryDirectory()
        self.keep = keep                  # lasting permissions are kept for after a restart of the computer
        self.dir = Path(self.tmp.name)
        self.bus = subprocess.Popen(
            ["dbus-daemon", "--session", "--nofork", "--print-address=1",
             f"--address=unix:path={self.dir}/bus"], stdout=subprocess.PIPE, text=True)
        self.address = self.bus.stdout.readline().strip()
        self.env = dict(os.environ, DBUS_SESSION_BUS_ADDRESS=self.address)
        self.radio_log, self.watchdog_log = self.dir / "radios.log", self.dir / "watchdog.log"
        self.state_file = self.dir / "state.json"
        self.kept_file = self.dir / "permissions.json"
        # What stands in for / where the MAC policy is written: NetworkManager's directories
        # as Ubuntu ships them, and nothing of this machine's.
        self.mac_root = self.dir / "root"
        (self.mac_root / "etc/NetworkManager/conf.d").mkdir(parents=True)
        (self.mac_root / "etc/NetworkManager/NetworkManager.conf").write_text(
            "[main]\nplugins=ifupdown,keyfile\n\n[device]\nwifi.scan-rand-mac-address=no\n")
        self.mac_file = self.mac_root / "etc/NetworkManager/conf.d/99-privacy-os-mac.conf"
        self.rollback = rollback
        self.daemon = None
        self.start_daemon()
        self.connection = Gio.DBusConnection.new_for_address_sync(
            self.address, Gio.DBusConnectionFlags.AUTHENTICATION_CLIENT
            | Gio.DBusConnectionFlags.MESSAGE_BUS_CONNECTION, None, None)

    def start_daemon(self) -> None:
        self.daemon = subprocess.Popen(
            [sys.executable, str(L.HERE / "labd.py"), "--apps-root", str(self.lab.base),
             "--radio-log", str(self.radio_log), "--watchdog-log", str(self.watchdog_log),
             "--state-file", str(self.state_file), "--rollback", str(self.rollback),
             "--log-group", "29", "--activity-db", str(self.dir / "activity.db"),
             "--vpn-dir", str(self.dir / "vpn"), "--dns-log", str(self.dir / "dns.log"),
             "--local-subnet", "10.77.0.0/24", "--local-subnet", "fd77::/64"]
            + ["--kept-file", str(self.kept_file)] + (["--keep-permissions"] if self.keep else [])
            + ["--mac-root", str(self.mac_root)],
            env=self.env, stdout=subprocess.PIPE, text=True)
        assert self.daemon.stdout.readline().strip() == "ready", "service did not start"

    def restart_daemon(self) -> None:
        """Stop the service and start a fresh process, as an upgrade or a crash would."""
        self.daemon.terminate()
        self.daemon.wait(timeout=10)
        self.daemon.stdout.close()
        self.start_daemon()

    def restart_computer(self) -> None:
        """What a restart of the computer leaves: nothing under /run, no rule in the kernel —
        and whatever the service wrote to its state directory."""
        self.daemon.terminate()
        self.daemon.wait(timeout=10)
        self.daemon.stdout.close()
        self.state_file.unlink(missing_ok=True)
        L.sh("nft", "-f", "-", input="table inet privacyos\ndelete table inet privacyos\n"
             "table arp privacyos\ndelete table arp privacyos\n"
             "table netdev privacyos\ndelete table netdev privacyos\n", check=False)
        self.start_daemon()

    def call(self, method: str, signature: str | None = None, *args):
        parameters = GLib.Variant(signature, args) if signature else None
        reply = self.connection.call_sync(NAME, PATH, NAME, method, parameters, None,
                                          Gio.DBusCallFlags.NONE, 10000, None)
        return reply.unpack() if reply is not None else ()

    def status(self) -> dict:
        return self.call("GetStatus")[0]

    def wait(self, condition, seconds: float = 5.0) -> bool:
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline:
            if condition():
                return True
            time.sleep(0.1)
        return False

    def close(self) -> None:
        self.connection.close_sync(None)
        for proc in (self.daemon, self.bus):
            proc.terminate()
            proc.wait(timeout=10)
            proc.stdout.close()
        L.sh("nft", "-f", "-", input="table inet privacyos\ndelete table inet privacyos\n"
             "table arp privacyos\ndelete table arp privacyos\n"
             "table netdev privacyos\ndelete table netdev privacyos\n", check=False)
        for link in ("lan0", L.TUNNEL):
            L.sh("ip", "link", "set", link, "up", check=False)
        self.lab.routes()
        self.tmp.cleanup()


@unittest.skipUnless(L.inside(), "runs inside the namespace: tests/netns/run.sh")
class ServiceCase(unittest.TestCase):
    rollback = 0
    keep = False

    @classmethod
    def setUpClass(cls):
        cls.lab = L.shared()
        cls.browser, cls.files, cls.tab = (cls.lab.cgroup(n) for n in (BROWSER, FILES, TAB))
        cls.h = Harness(cls.lab, cls.rollback, cls.keep)

    @classmethod
    def tearDownClass(cls):
        cls.h.close()

    def links_up(self):
        for link in ("lan0", L.TUNNEL):
            self.h.call("SetInterfaceEnabled", "(sb)", link, True)
        self.lab.routes()
        for address in (L.LAN4, L.LAN6):                  # let the link settle
            self.h.wait(lambda: L.sh("ip", "-br", "link", "show", "lan0").stdout.split()[1] == "UP", 3)


class Service(ServiceCase):
    def setUp(self):
        if self.h.status()["mode"] in ("none", "silent"):
            self.h.call("SetMode", "(s)", "controlled")
            self.links_up()
        for app in ("labbrowser", "labfiles", f"unit:{TAB}"):
            self.h.call("SetAppPermission", "(ssa{sv})", app, "blocked", {})

    def test_a_restrictive_mode_is_reported_only_because_the_kernel_enforces_it(self):
        self.h.call("SetMode", "(s)", "controlled")
        status = self.h.status()
        self.assertEqual((status["mode"], status["firewall"], status["enforced"]),
                         ("controlled", "active", True))
        shown = statuslib.display_state(status, "development")
        self.assertTrue(shown.enforced)
        self.assertEqual(shown.key, "controlled")
        self.assertFalse(self.lab.reaches(self.browser, "tcp", L.NET4, timeout=0.4))

    def test_granting_an_application_opens_exactly_that_application(self):
        self.h.call("SetAppPermission", "(ssa{sv})", "labbrowser", "internet", {})
        self.assertTrue(self.lab.reaches(self.browser, "tcp", L.NET4))
        self.assertFalse(self.lab.reaches(self.files, "tcp", L.NET4, timeout=0.4))
        listed = {p["app_id"]: p for p in self.h.call("ListAppPermissions")[0]}
        self.assertEqual(listed["labbrowser"]["level"], "internet")
        self.assertEqual(listed["labfiles"]["level"], "blocked")
        self.assertEqual(self.h.status()["authorized_apps"], 1)

    def test_blocking_again_closes_it(self):
        self.h.call("SetAppPermission", "(ssa{sv})", "labbrowser", "internet", {})
        self.h.call("SetAppPermission", "(ssa{sv})", "labbrowser", "blocked", {})
        self.assertFalse(self.lab.reaches(self.browser, "tcp", L.NET4, timeout=0.4))

    def test_a_local_permission_stays_on_the_approved_network(self):
        self.h.call("SetAppPermission", "(ssa{sv})", "labfiles", "local", {})
        self.assertTrue(self.lab.reaches(self.files, "tcp", L.LAN4))
        self.assertFalse(self.lab.reaches(self.files, "tcp", L.NET4, timeout=0.4))

    def test_a_temporary_permission_reaches_the_kernel_as_a_timeout(self):
        self.h.call("SetAppPermission", "(ssa{sv})", "labbrowser", "internet",
                    {"duration_minutes": GLib.Variant("u", 1)})
        listing = L.sh("nft", "list", "table", "inet", "privacyos").stdout
        self.assertRegex(listing, r"labbrowser-1\.scope\" timeout 1m")
        self.assertTrue(self.lab.reaches(self.browser, "tcp", L.NET4))

    def test_a_restarted_application_is_authorised_again_without_any_request(self):
        self.h.call("SetAppPermission", "(ssa{sv})", "labbrowser", "internet", {})
        again = self.lab.cgroup("app-gnome-labbrowser-77.scope")
        self.assertTrue(self.h.wait(lambda: self.lab.reaches(again, "tcp", L.NET4, timeout=0.3), 4))

    def test_a_permitted_application_that_has_just_started_gets_its_names_looked_up(self):
        """Found by an independent read: with lookups refused to whatever holds no permission,
        an application that does hold one failed its first lookup for good — its new scope
        was not in the rules until the next tick, a second later. New scopes are now looked
        for four times a second. Half a second after it started, six times out of six:"""
        self.h.call("SetMode", "(s)", "controlled")
        self.h.call("SetAppPermission", "(ssa{sv})", "labbrowser", "internet", {})
        resolver = subprocess.Popen([sys.executable, str(L.HERE / "echo_server.py"), "53", "127.0.0.53"],
                                    stdout=subprocess.PIPE, text=True)
        try:
            resolver.stdout.readline()
            for number in range(6):
                fresh = self.lab.cgroup(f"app-gnome-labbrowser-{500 + number}.scope")
                time.sleep(0.5)
                self.assertTrue(self.lab.reaches(fresh, "udp", "127.0.0.53", port=53, timeout=1.0), number)
                self.assertTrue(self.lab.reaches(fresh, "tcp", L.NET4, timeout=1.0), number)
            self.assertTrue(self.h.status()["enforced"])
        finally:
            resolver.kill()
            resolver.wait()
            resolver.stdout.close()
            self.h.call("SetAppPermission", "(ssa{sv})", "labbrowser", "blocked", {})

    def test_a_terminal_tab_is_authorised_on_its_own(self):
        self.assertFalse(self.lab.reaches(self.tab, "tcp", L.NET4, timeout=0.4))
        self.h.call("SetAppPermission", "(ssa{sv})", f"unit:{TAB}", "internet", {})
        self.assertTrue(self.lab.reaches(self.tab, "tcp", L.NET4))

    def test_a_tab_inside_the_terminals_own_slice_is_authorised_on_its_own_too(self):
        """GNOME Terminal: found on the first real installation, where such a tab stayed blocked."""
        server, tab = self.lab.cgroup(TERMINAL_SERVER), self.lab.cgroup(TERMINAL_TAB)
        other = self.lab.cgroup(f"{TERMINAL_SLICE}/vte-spawn-0e0f.scope")
        try:
            self.assertFalse(self.lab.reaches(tab, "tcp", L.NET4, timeout=0.4))
            self.h.call("SetAppPermission", "(ssa{sv})", "unit:vte-spawn-0c0d.scope", "internet", {})
            self.assertTrue(self.h.wait(lambda: self.lab.reaches(tab, "tcp", L.NET4, timeout=0.3), 4))
            self.assertFalse(self.lab.reaches(other, "tcp", L.NET4, timeout=0.4))     # not the tab next to it
            self.assertFalse(self.lab.reaches(server, "tcp", L.NET4, timeout=0.4))    # nor the terminal itself
        finally:
            self.h.call("SetAppPermission", "(ssa{sv})", "unit:vte-spawn-0c0d.scope", "blocked", {})

    def test_a_permission_for_the_terminal_does_not_open_its_tabs(self):
        server, tab = self.lab.cgroup(TERMINAL_SERVER), self.lab.cgroup(TERMINAL_TAB)
        try:
            self.h.call("SetAppPermission", "(ssa{sv})", "org.gnome.Terminal", "internet", {})
            self.assertTrue(self.h.wait(lambda: self.lab.reaches(server, "tcp", L.NET4, timeout=0.3), 4))
            self.assertFalse(self.lab.reaches(tab, "tcp", L.NET4, timeout=0.4))
        finally:
            self.h.call("SetAppPermission", "(ssa{sv})", "org.gnome.Terminal", "blocked", {})
        other_tab = self.lab.cgroup("ptyxis-spawn-ffff.scope")
        self.assertFalse(self.lab.reaches(other_tab, "tcp", L.NET4, timeout=0.4))

    def test_what_the_rules_give_a_cgroup_can_be_asked_and_is_true(self):
        self.h.call("SetMode", "(s)", "controlled")
        self.h.call("SetAppPermission", "(ssa{sv})", "labbrowser", "internet", {})
        browser, files = L.nft_path(self.browser), L.nft_path(self.files)
        (answers,) = self.h.call("Reach", "(as)", [browser, "/" + files, browser + "/renderer.scope",
                                                   "app:labbrowser", "app:labfiles"])
        self.assertEqual(answers, ["internet", "blocked", "internet", "internet", "blocked"])
        self.assertIs(self.h.status()["lookups_guarded"], True)
        self.assertTrue(self.lab.reaches(self.browser, "tcp", L.NET4))
        self.assertFalse(self.lab.reaches(self.files, "tcp", L.NET4, timeout=0.4))
        self.h.call("SetAppPermission", "(ssa{sv})", "labbrowser", "blocked", {})
        self.assertEqual(self.h.call("Reach", "(as)", [browser, "app:labbrowser"])[0], ["blocked", "blocked"])
        # A permission for one scope of an application, given by the unit's name: the
        # application is not blocked then, whatever the list of applications says.
        self.h.call("SetAppPermission", "(ssa{sv})", f"unit:{BROWSER}", "internet", {})
        try:
            self.assertEqual(self.h.call("Reach", "(as)", ["app:labbrowser"])[0], ["internet"])
            self.assertTrue(self.lab.reaches(self.browser, "tcp", L.NET4))
        finally:
            self.h.call("SetAppPermission", "(ssa{sv})", f"unit:{BROWSER}", "blocked", {})
        with self.assertRaises(GLib.Error) as caught:
            self.h.call("Reach", "(as)", ["../../etc"])
        self.assertIn("org.privacyos.NetPolicy1.Error.Refused", caught.exception.message)

    def test_with_no_mode_in_force_nothing_is_called_blocked(self):
        self.h.call("Deactivate")
        try:
            self.assertEqual(self.h.call("Reach", "(as)", [L.nft_path(self.files)])[0], ["unenforced"])
        finally:
            self.h.call("SetMode", "(s)", "controlled")
            self.links_up()

    def test_only_what_holds_a_permission_gets_a_name_looked_up(self):
        """The resolver is on this computer: without this, a blocked program's lookups would
        leave it all the same, through the resolver."""
        resolver = subprocess.Popen([sys.executable, str(L.HERE / "echo_server.py"), "53", "127.0.0.53"],
                                    stdout=subprocess.PIPE, text=True)
        try:
            resolver.stdout.readline()
            self.h.call("SetMode", "(s)", "controlled")
            asks = lambda timeout: self.lab.reaches(self.browser, "udp", "127.0.0.53", port=53, timeout=timeout)
            self.assertFalse(asks(3.0))
            self.h.call("SetAppPermission", "(ssa{sv})", "labbrowser", "internet", {})
            self.assertTrue(asks(1.0))
            self.assertFalse(self.lab.reaches(self.files, "udp", "127.0.0.53", port=53, timeout=3.0))
            self.h.call("SetAppPermission", "(ssa{sv})", "labbrowser", "blocked", {})
            self.assertFalse(asks(3.0))
            self.assertTrue(self.h.status()["enforced"])
        finally:
            resolver.kill()
            resolver.wait()
            resolver.stdout.close()

    def test_requests_that_make_no_sense_are_refused_with_a_reason(self):
        for method, signature, args in (("SetMode", "(s)", ("open",)),
                                        ("SetInterfaceEnabled", "(sb)", ("nope0", True)),
                                        ("StartMaintenance", "(u)", (0,)),
                                        ("SetAppPermission", "(ssa{sv})", ("a b", "internet", {}))):
            with self.assertRaises(GLib.Error) as caught:
                self.h.call(method, signature, *args)
            self.assertIn("org.privacyos.NetPolicy1.Error.Refused", caught.exception.message, method)

    def test_a_flushed_ruleset_is_restored_by_the_service(self):
        self.h.call("SetMode", "(s)", "controlled")
        L.sh("nft", "flush", "ruleset")
        self.assertTrue(self.h.wait(lambda: self.h.status()["enforced"], 5))
        self.assertFalse(self.lab.reaches(self.browser, "tcp", L.NET4, timeout=0.4))

    def test_a_flushed_ruleset_is_never_reported_as_enforced(self):
        self.h.call("SetMode", "(s)", "controlled")
        L.sh("nft", "flush", "ruleset")
        status = self.h.status()
        if not L.sh("nft", "list", "tables").stdout.strip():     # not yet repaired
            self.assertFalse(status["enforced"])
            self.assertEqual(statuslib.display_state(status, "development").key, "error")
        self.h.wait(lambda: self.h.status()["enforced"], 5)

    def test_maintenance_is_a_mode_of_its_own_with_a_countdown(self):
        self.h.call("SetMode", "(s)", "local")
        self.h.call("StartMaintenance", "(u)", 5)
        status = self.h.status()
        self.assertEqual((status["mode"], status["previous_mode"]), ("maintenance", "local"))
        self.assertTrue(295 <= status["maintenance_remaining"] <= 300)
        self.h.call("StopMaintenance")
        self.assertEqual(self.h.status()["mode"], "local")

    def test_radio_silence_takes_links_down_and_radios_off(self):
        self.h.call("SetAppPermission", "(ssa{sv})", "labbrowser", "internet", {})
        self.h.call("SetMode", "(s)", "silent")
        try:
            status = self.h.status()
            self.assertEqual((status["mode"], status["enforced"]), ("silent", True))
            self.assertIn("state DOWN", L.sh("ip", "link", "show", "lan0").stdout)
            self.assertIn("wifi off", self.h.radio_log.read_text())
            with self.assertRaises(GLib.Error):
                self.h.call("SetInterfaceEnabled", "(sb)", "lan0", True)
        finally:
            self.h.call("SetMode", "(s)", "controlled")
            self.links_up()
        self.assertTrue(self.h.wait(lambda: self.lab.reaches(self.browser, "tcp", L.NET4, timeout=0.5), 6))

    def test_radio_silence_is_held_against_what_comes_up_later(self):
        def is_up(name: str) -> bool:
            return "UP" in json.loads(L.sh("ip", "-j", "link", "show", "dev", name).stdout)[0]["flags"]

        self.h.call("SetMode", "(s)", "silent")
        try:
            L.sh("ip", "link", "set", "lan0", "up")                       # brought up behind the service
            L.sh("ip", "link", "add", "late0", "type", "veth", "peer", "name", "late1")
            L.sh("ip", "link", "set", "late0", "up")                      # an adapter that appears later
            self.assertTrue(self.h.wait(lambda: not is_up("lan0") and not is_up("late0"), 4),
                            "a link that came up during Radio Silence stayed up")
            self.assertTrue(self.h.wait(
                lambda: "late0" in L.sh("nft", "list", "table", "netdev", "privacyos").stdout, 4),
                "the adapter that appeared is not in the link-layer rules")
            status = self.h.status()
            self.assertEqual((status["mode"], status["enforced"], status["error"]), ("silent", True, ""))
        finally:
            L.sh("ip", "link", "del", "late0", check=False)
            self.h.call("SetMode", "(s)", "controlled")
            self.links_up()

    def test_emergency_disconnect_ends_in_radio_silence(self):
        self.h.call("EmergencyDisconnect")
        try:
            status = self.h.status()
            self.assertEqual((status["mode"], status["enforced"]), ("silent", True))
            self.assertIn("state DOWN", L.sh("ip", "link", "show", "lan0").stdout)
            self.assertIn("table netdev privacyos", L.sh("nft", "list", "tables").stdout)
        finally:
            self.h.call("SetMode", "(s)", "controlled")
            self.links_up()

    def test_the_desktop_client_sees_changes_without_asking(self):
        from privacyos.backend_client import BackendClient
        os.environ.update(PRIVACY_OS_TEST_BUS="session", DBUS_SESSION_BUS_ADDRESS=self.h.address)
        seen = []
        client = BackendClient(NAME, PATH, lambda status: seen.append(status))
        client.start()
        context = GLib.MainContext.default()
        try:
            self.h.wait(lambda: context.iteration(False) or bool(seen), 5)
            self.h.call("SetMode", "(s)", "local")
            self.assertTrue(self.h.wait(
                lambda: context.iteration(False) or (seen and seen[-1] and seen[-1].get("mode") == "local"), 5))
        finally:
            client.stop()
            os.environ.pop("PRIVACY_OS_TEST_BUS", None)
            os.environ.pop("DBUS_SESSION_BUS_ADDRESS", None)


class TimedRollback(ServiceCase):
    rollback = 2

    def setUp(self):
        self.h.call("Deactivate")                 # every test starts with nothing enforced
        self.links_up()

    def test_an_unconfirmed_change_undoes_itself(self):
        self.h.call("SetMode", "(s)", "controlled")
        status = self.h.status()
        self.assertEqual(status["mode"], "controlled")
        self.assertGreater(status["rollback_remaining"], 0)
        self.assertFalse(self.lab.reaches(self.browser, "tcp", L.NET4, timeout=0.4))
        self.assertIn("arm", self.h.watchdog_log.read_text())
        self.assertTrue(self.h.wait(lambda: self.h.status()["mode"] == "none", 6))
        self.assertNotIn("privacyos", L.sh("nft", "list", "tables").stdout)
        self.assertTrue(self.lab.reaches(self.browser, "tcp", L.NET4))
        self.assertIn("disarm", self.h.watchdog_log.read_text().splitlines()[-1])

    def test_a_confirmed_change_stays(self):
        self.h.call("SetMode", "(s)", "controlled")
        self.h.call("ConfirmChange")
        time.sleep(3)
        status = self.h.status()
        self.assertEqual((status["mode"], status["rollback_remaining"], status["enforced"]),
                         ("controlled", 0, True))
        self.h.call("SetMode", "(s)", "local")           # on trial again, from "controlled"
        self.assertTrue(self.h.wait(lambda: self.h.status()["mode"] == "controlled", 6))

    def test_enforcement_can_be_switched_off_explicitly(self):
        self.h.call("SetMode", "(s)", "controlled")
        self.h.call("Deactivate")
        status = self.h.status()
        self.assertEqual((status["mode"], status["enforced"], status["rollback_remaining"]),
                         ("none", False, 0))
        self.assertNotIn("privacyos", L.sh("nft", "list", "tables").stdout)
        self.assertEqual(statuslib.display_state(status, "development").key, "unenforced")

    def test_an_unconfirmed_emergency_disconnect_gives_the_links_back(self):
        self.h.call("EmergencyDisconnect")
        self.assertIn("state DOWN", L.sh("ip", "link", "show", "lan0").stdout)
        self.assertTrue(self.h.wait(lambda: self.h.status()["rollback_remaining"] == 0, 6))
        self.assertNotIn("state DOWN", L.sh("ip", "link", "show", "lan0").stdout)
        self.assertIn("wifi on", self.h.radio_log.read_text())
        self.lab.routes()


class CommandLine(ServiceCase):
    """privacy-os-netctl against the running service (what a user types in a TTY)."""

    def netctl(self, *arguments: str) -> subprocess.CompletedProcess:
        env = dict(self.h.env, PRIVACY_OS_TEST_BUS="session")
        return subprocess.run([sys.executable, str(L.HERE.parents[1] / "tools/privacy-os-netctl"),
                               *arguments], env=env, capture_output=True, text=True)

    def setUp(self):
        self.h.call("Deactivate")
        self.links_up()

    def test_status_says_plainly_that_nothing_is_enforced(self):
        done = self.netctl("status")
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn("UNENFORCED", done.stdout)

    def test_a_mode_can_be_chosen_and_is_shown_as_enforced(self):
        done = self.netctl("mode", "controlled")
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertRegex(done.stdout, r"enforced\s+yes")
        self.assertFalse(self.lab.reaches(self.browser, "tcp", L.NET4, timeout=0.4))

    def test_granting_and_blocking_an_application(self):
        self.netctl("mode", "controlled")
        self.assertEqual(self.netctl("grant", "labbrowser", "internet", "--minutes", "5").returncode, 0)
        self.assertTrue(self.lab.reaches(self.browser, "tcp", L.NET4))
        self.assertIn("labbrowser", self.netctl("apps").stdout)
        self.assertEqual(self.netctl("block", "labbrowser").returncode, 0)
        self.assertFalse(self.lab.reaches(self.browser, "tcp", L.NET4, timeout=0.4))

    def test_a_refusal_is_printed_as_a_sentence_and_fails(self):
        done = self.netctl("interface", "nope0", "on")
        self.assertEqual(done.returncode, 1)
        self.assertIn("No such network interface", done.stderr)
        self.assertNotIn("GDBus.Error", done.stderr)

    def test_approving_a_subnet_opens_it_for_local_permissions(self):
        self.netctl("mode", "local")
        self.netctl("approve-subnets")                     # clear
        self.netctl("grant", "labfiles", "local")
        self.assertFalse(self.lab.reaches(self.files, "tcp", L.LAN4, timeout=0.4))
        self.assertEqual(self.netctl("approve-subnets", "10.77.0.0/24").returncode, 0)
        self.assertTrue(self.lab.reaches(self.files, "tcp", L.LAN4))

    def test_off_removes_the_rules(self):
        self.netctl("mode", "silent")
        self.assertEqual(self.netctl("off").returncode, 0)
        self.assertNotIn("privacyos", L.sh("nft", "list", "tables").stdout)


class MacPolicy(ServiceCase):
    """MAC randomisation through the service as it runs: the bus, the production part that
    writes the file, the command line. NetworkManager itself is in the rehearsal container."""

    def netctl(self, *arguments: str) -> subprocess.CompletedProcess:
        env = dict(self.h.env, PRIVACY_OS_TEST_BUS="session")
        return subprocess.run([sys.executable, str(L.HERE.parents[1] / "tools/privacy-os-netctl"),
                               *arguments], env=env, capture_output=True, text=True)

    def setUp(self):
        from privacyos import macpolicy
        self.macpolicy = macpolicy
        self.h.mac_file.unlink(missing_ok=True)

    def written(self) -> dict:
        return self.macpolicy.parse(self.h.mac_file.read_text())

    def test_the_service_offers_it_and_starts_without_a_policy(self):
        status = self.h.status()
        self.assertIn("mac", status["capabilities"])
        self.assertEqual((status["mac_randomization"], status["mac_wifi"], status["mac_ethernet"],
                          status["mac_scan"]), ("off", "off", "off", False))

    def test_a_policy_asked_for_over_the_bus_is_the_file_networkmanager_would_read(self):
        (notes,) = self.h.call("SetMacPolicy", "(ssb)", "random", "per-boot", True)
        self.assertEqual(self.written(), {"wifi": "random", "ethernet": "per-boot", "scan": True,
                                          "generations": {}})
        self.assertEqual(self.h.mac_file.stat().st_mode & 0o777, 0o644)
        self.assertRegex(" ".join(notes), "NetworkManager is not running")
        status = self.h.status()
        self.assertEqual((status["mac_randomization"], status["mac_wifi"], status["mac_ethernet"],
                          status["mac_scan"]), ("on", "random", "per-boot", True))
        self.assertEqual(sorted(os.listdir(self.h.mac_file.parent)), ["99-privacy-os-mac.conf"])

    def test_what_is_not_a_policy_is_refused_and_nothing_is_written(self):
        for wifi in ("permanent", "", "random\n[main]"):
            with self.assertRaises(GLib.Error) as caught:
                self.h.call("SetMacPolicy", "(ssb)", wifi, "off", True)
            self.assertIn("Error.Refused", caught.exception.message)
        self.assertFalse(self.h.mac_file.exists())

    def test_it_outlasts_the_service_and_the_computer(self):
        self.h.call("SetMacPolicy", "(ssb)", "per-connection", "random", False)
        self.h.restart_daemon()
        self.assertEqual(self.h.status()["mac_wifi"], "per-connection")
        self.h.restart_computer()
        status = self.h.status()
        self.assertEqual((status["mac_wifi"], status["mac_ethernet"], status["mac_scan"]),
                         ("per-connection", "random", False))

    def test_a_file_changed_by_hand_is_reported_as_unknown_and_not_replaced(self):
        self.h.call("SetMacPolicy", "(ssb)", "random", "random", True)
        edited = self.h.mac_file.read_text() + "\n[connection-mine]\nipv6.ip6-privacy=2\n"
        self.h.mac_file.write_text(edited)
        self.assertEqual(self.h.status()["mac_randomization"], "unknown")
        with self.assertRaises(GLib.Error) as caught:
            self.h.call("SetMacPolicy", "(ssb)", "off", "off", False)
        self.assertIn("by hand", caught.exception.message)
        self.assertEqual(self.h.mac_file.read_text(), edited)

    def test_an_interface_nobody_manages_here_is_left_alone(self):
        self.h.call("SetMacPolicy", "(ssb)", "per-connection", "per-connection", True)
        before = self.h.mac_file.read_text()
        with self.assertRaises(GLib.Error) as caught:
            self.h.call("RegenerateMac", "(s)", "lan0")
        self.assertIn("not managed by NetworkManager", caught.exception.message)
        self.assertEqual(self.h.mac_file.read_text(), before)
        self.assertTrue(json.loads(L.sh("ip", "-j", "link", "show", "lan0").stdout)[0]["operstate"] != "DOWN")

    def test_the_command_line_sets_and_shows_it(self):
        done = self.netctl("mac", "set", "--wifi", "random", "--scan", "on")
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(self.written()["wifi"], "random")
        self.assertRegex(done.stdout, r"Wi-Fi +a new address every time it connects +\(random\)")
        self.assertRegex(done.stdout, r"Ethernet +off, the adapter's own address +\(off\)")
        shown = self.netctl("mac")
        self.assertEqual((shown.returncode, shown.stdout.count("(random)")), (0, 1))
        self.assertRegex(self.netctl("status").stdout,
                         r"MAC address policy +Wi-Fi random, Ethernet off, scanning randomised")

    def test_the_command_line_prints_a_refusal_as_a_sentence(self):
        done = self.netctl("mac", "new", "lan0")
        self.assertEqual(done.returncode, 1)
        self.assertIn("not managed by NetworkManager", done.stderr)
        self.assertNotIn("GDBus.Error", done.stderr)


class RollbackTool(ServiceCase):
    """The stand-alone recovery tool, without its systemctl calls (those would reach the host)."""

    def test_it_removes_the_rules_and_brings_links_back_without_the_service(self):
        import importlib.machinery
        import importlib.util
        path = L.HERE.parents[1] / "backend/privacy-os-rollback"
        loader = importlib.machinery.SourceFileLoader("pos_rollback", str(path))
        tool = importlib.util.module_from_spec(importlib.util.spec_from_loader("pos_rollback", loader))
        previous, sys.dont_write_bytecode = sys.dont_write_bytecode, True     # no cache file next to the tool
        try:
            loader.exec_module(tool)
        finally:
            sys.dont_write_bytecode = previous

        tool.HOLD_FILE = str(self.h.dir / "recovered")     # its word for the service: in scratch
        self.h.call("EmergencyDisconnect")
        self.h.daemon.send_signal(signal.SIGSTOP)          # the service hangs
        try:
            self.assertIn("state DOWN", L.sh("ip", "link", "show", "lan0").stdout)
            self.assertTrue(self.h.state_file.exists())
            self.assertTrue(tool.restore({"links": ["lan0", L.TUNNEL], "radios": []}, manage_service=False,
                                         state_file=str(self.h.state_file)))
            self.assertFalse(self.h.state_file.exists())
            self.assertTrue((self.h.dir / "recovered").is_file())
            self.assertNotIn("privacyos", L.sh("nft", "list", "tables").stdout)
            self.assertNotIn("state DOWN", L.sh("ip", "link", "show", "lan0").stdout)
            self.lab.routes()
            self.assertTrue(self.h.wait(lambda: self.lab.reaches(self.browser, "tcp", L.NET4, timeout=0.5), 6))
        finally:
            self.h.daemon.send_signal(signal.SIGCONT)


class ActivityLog(ServiceCase):
    """Blocked attempts through the service: logged, attributed, listed, cleared."""

    def setUp(self):
        self.h.call("Deactivate")
        self.links_up()
        self.h.call("ClearActivity")
        self.h.call("SetMode", "(s)", "controlled")

    def attempt(self, cgroup) -> None:
        proc = subprocess.Popen([sys.executable, str(L.HERE / "probe.py"), str(cgroup), "tcp", L.NET4,
                                 str(L.PORT), "2.0"], stdout=subprocess.DEVNULL)
        self.addCleanup(proc.wait)

    # ── the validator's enforcement probe, against the real kernel and service ──
    def probe(self, cgroup, kind="tcp", address=None, **options):
        from privacyos.probe import enforcement

        def runner(argv):
            done = self.lab.run_in(cgroup, *argv)
            return enforcement.Run(done.returncode, done.stdout, cgroup.name)
        return enforcement.attempt(
            kind, address or enforcement.TARGET4, runner=runner,
            activity=lambda: self.h.call("GetActivity", "(u)", 200)[0],
            dropped=lambda: int(self.h.status().get("dropped_out", 0)), **options)

    def test_the_probe_passes_when_an_unauthorised_process_is_blocked_and_says_who_it_was(self):
        outcome = self.probe(self.lab.cgroup("privacy-os-probe-1.scope"))
        self.assertEqual(outcome.verdict, "pass", outcome.detail)
        self.assertTrue(outcome.attributed)

    def test_the_probe_fails_when_the_packet_is_let_out(self):
        allowed = self.lab.cgroup("app-gnome-labprobe-9.scope")
        self.h.call("SetAppPermission", "(ssa{sv})", "labprobe", "internet", {})
        try:
            self.assertTrue(self.h.wait(lambda: "labprobe" in str(L.sh("nft", "list", "table", "inet", "privacyos").stdout), 4))
            outcome = self.probe(allowed, patience=1.5)
            self.assertEqual(outcome.verdict, "fail", outcome.detail)
        finally:
            self.h.call("SetAppPermission", "(ssa{sv})", "labprobe", "blocked", {})

    def test_the_probe_covers_dns_and_ipv6(self):
        from privacyos.probe import enforcement
        scope = self.lab.cgroup("privacy-os-probe-2.scope")
        self.assertEqual(self.probe(scope, "udp", enforcement.RESOLVER4, port=53).verdict, "pass")
        self.assertIn(self.probe(scope, "tcp", enforcement.TARGET6).verdict, ("pass", "no-route"))

    def test_with_every_link_down_the_probe_says_nothing_was_tested(self):
        self.h.call("SetMode", "(s)", "silent")
        try:
            outcome = self.probe(self.lab.cgroup("privacy-os-probe-3.scope"))
            self.assertEqual(outcome.verdict, "no-route", outcome.detail)
        finally:
            self.h.call("SetMode", "(s)", "controlled")
            self.links_up()

    def test_the_service_says_that_it_keeps_a_log(self):
        self.assertIn("activity-log", self.h.status()["capabilities"])

    def test_a_blocked_attempt_is_listed_with_the_application(self):
        self.attempt(self.browser)
        self.assertTrue(self.h.wait(lambda: self.h.call("GetActivity", "(u)", 50)[0], 5))
        [entry] = self.h.call("GetActivity", "(u)", 50)[0]
        self.assertEqual((entry["app_id"], entry["dst"], entry["dport"], entry["proto"], entry["direction"]),
                         ("labbrowser", L.NET4, L.PORT, "tcp", "out"))
        self.assertGreaterEqual(entry["count"], 1)

    def test_an_authorised_application_leaves_no_entry(self):
        self.h.call("SetAppPermission", "(ssa{sv})", "labbrowser", "internet", {})
        try:
            self.assertTrue(self.lab.reaches(self.browser, "tcp", L.NET4))
            time.sleep(0.5)
            self.assertEqual(self.h.call("GetActivity", "(u)", 50)[0], [])
        finally:
            self.h.call("SetAppPermission", "(ssa{sv})", "labbrowser", "blocked", {})

    def test_the_log_can_be_cleared(self):
        self.attempt(self.files)
        self.assertTrue(self.h.wait(lambda: self.h.call("GetActivity", "(u)", 50)[0], 5))
        self.h.call("ClearActivity")
        self.assertEqual(self.h.call("GetActivity", "(u)", 50)[0], [])

    def test_the_log_survives_a_restart_of_the_service(self):
        self.attempt(self.browser)
        self.assertTrue(self.h.wait(lambda: self.h.call("GetActivity", "(u)", 50)[0], 5))
        self.h.restart_daemon()
        self.assertEqual(len(self.h.call("GetActivity", "(u)", 50)[0]), 1)


class VpnThroughTheService(ServiceCase):
    """Import, connect and VPN Only through D-Bus, with a real WireGuard tunnel to the far side."""

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        from tests.netns import test_vpn
        cls.far = test_vpn.RealTunnel
        cls.far.setUpClass()
        cls.inside, cls.name = test_vpn.INSIDE, "svcvpn"
        cls.config = (f"[Interface]\nPrivateKey = {cls.far.client_key}\nAddress = 10.200.0.2/24\n"
                      f"DNS = {test_vpn.INSIDE}\nPostUp = touch /nonexistent/never\n"
                      f"[Peer]\nPublicKey = {cls.far.server_public}\n"
                      f"Endpoint = {L.LAN4}:{test_vpn.PORT}\nAllowedIPs = 10.200.0.0/24\n"
                      "PersistentKeepalive = 1\n")

    @classmethod
    def tearDownClass(cls):
        cls.far.tearDownClass()
        super().tearDownClass()

    def setUp(self):
        self.h.call("Deactivate")
        self.links_up()
        try:
            self.h.call("DisconnectTunnel")
        except GLib.Error:
            pass
        for entry in self.h.call("ListTunnels")[0]:
            self.h.call("RemoveTunnel", "(s)", entry["name"])

    def import_config(self, name: str, text: str):
        path = self.h.dir / f"{name}.import"
        path.write_text(text)
        descriptor = os.open(path, os.O_RDONLY)
        try:
            fds = Gio.UnixFDList.new()
            index = fds.append(descriptor)
            reply, _ = self.h.connection.call_with_unix_fd_list_sync(
                NAME, PATH, NAME, "ImportTunnel", GLib.Variant("(sh)", (name, index)), None,
                Gio.DBusCallFlags.NONE, 10000, fds, None)
            return reply.unpack()[0]
        finally:
            os.close(descriptor)

    def test_a_configuration_is_imported_from_a_file_handle_and_listed_without_keys(self):
        ignored = self.import_config(self.name, self.config)
        self.assertEqual(ignored, ["PostUp"])
        [entry] = self.h.call("ListTunnels")[0]
        self.assertEqual((entry["name"], entry["active"]), (self.name, False))
        self.assertNotIn(self.far.client_key, repr(entry))
        stored = self.h.dir / "vpn" / f"{self.name}.conf"
        self.assertEqual(stored.stat().st_mode & 0o777, 0o600)
        self.assertIn("vpn", self.h.status()["capabilities"])

    def test_a_refused_configuration_says_why_without_quoting_it(self):
        with self.assertRaises(GLib.Error) as caught:
            self.import_config("bad", self.config.replace(f"{L.LAN4}:", "vpn.example.net:"))
        self.assertIn("Refused", caught.exception.message)
        self.assertIn("address", caught.exception.message)
        self.assertNotIn(self.far.client_key, caught.exception.message)
        self.assertEqual(self.h.call("ListTunnels")[0], [])

    def test_only_a_regular_file_is_read(self):
        read_end, write_end = os.pipe()
        try:
            fds = Gio.UnixFDList.new()
            index = fds.append(read_end)
            with self.assertRaises(GLib.Error):
                self.h.connection.call_with_unix_fd_list_sync(
                    NAME, PATH, NAME, "ImportTunnel", GLib.Variant("(sh)", ("pipe", index)), None,
                    Gio.DBusCallFlags.NONE, 5000, fds, None)
        finally:
            os.close(read_end)
            os.close(write_end)

    def test_vpn_only_through_the_service_with_a_real_tunnel(self):
        self.import_config(self.name, self.config)
        with self.assertRaises(GLib.Error):
            self.h.call("SetMode", "(s)", "vpn")                      # no tunnel connected yet
        self.h.call("ConnectTunnel", "(s)", self.name)
        self.h.call("SetMode", "(s)", "vpn")
        self.h.call("SetAppPermission", "(ssa{sv})", "labbrowser", "internet", {})
        try:
            status = self.h.status()
            self.assertEqual((status["mode"], status["vpn"], status["kill_switch"], status["enforced"]),
                             ("vpn", self.name, True, True))
            self.assertTrue(self.h.wait(lambda: self.lab.reaches(self.browser, "tcp", self.inside, timeout=1), 5))
            self.assertFalse(self.lab.reaches(self.browser, "tcp", L.NET4, timeout=0.4))
            self.assertFalse(self.lab.reaches(self.files, "tcp", self.inside, timeout=0.4))
            with self.assertRaises(GLib.Error):
                self.h.call("DisconnectTunnel")
            self.assertIn(self.inside, (self.h.dir / "dns.log").read_text())
        finally:
            self.h.call("SetAppPermission", "(ssa{sv})", "labbrowser", "blocked", {})
            self.h.call("SetMode", "(s)", "controlled")
            self.h.call("DisconnectTunnel")
        self.assertNotIn(self.name, L.sh("ip", "-br", "link").stdout)
        self.assertEqual(self.h.status()["vpn"], "")

    def test_radio_silence_and_back_leaves_a_connected_tunnel_as_it_was(self):
        # Taking the tunnel's own link down would drop its routes for good: afterwards an
        # authorised application would reach the tunnelled network some other way, or not at all.
        self.import_config(self.name, self.config)
        self.h.call("ConnectTunnel", "(s)", self.name)
        self.h.call("SetMode", "(s)", "controlled")
        self.h.call("SetAppPermission", "(ssa{sv})", "labbrowser", "internet", {})
        try:
            self.assertTrue(self.h.wait(lambda: self.lab.reaches(self.browser, "tcp", self.inside, timeout=1), 5))
            routes = L.sh("ip", "route", "show", "dev", self.name).stdout
            self.assertIn("10.200.0.0/24", routes)
            self.h.call("EmergencyDisconnect")
            self.assertIn("state DOWN", L.sh("ip", "link", "show", "lan0").stdout)          # the adapter went off
            self.assertIn("UP", json.loads(L.sh("ip", "-j", "link", "show", "dev", self.name).stdout)[0]["flags"])
            self.assertEqual(L.sh("ip", "route", "show", "dev", self.name).stdout, routes)  # the tunnel was left alone
            self.h.call("SetMode", "(s)", "controlled")
            self.links_up()
            self.assertEqual(L.sh("ip", "route", "show", "dev", self.name).stdout, routes)
            self.assertEqual(self.h.status()["vpn"], self.name)
            self.assertTrue(self.h.wait(lambda: self.lab.reaches(self.browser, "tcp", self.inside, timeout=1), 8),
                            "after Radio Silence and back the tunnel no longer carries traffic")
        finally:
            self.h.call("SetAppPermission", "(ssa{sv})", "labbrowser", "blocked", {})
            self.h.call("SetMode", "(s)", "controlled")
            self.links_up()
            self.h.call("DisconnectTunnel")

    def test_the_command_line_imports_lists_and_connects(self):
        env = dict(self.h.env, PRIVACY_OS_TEST_BUS="session")
        tool = [sys.executable, str(L.HERE.parents[1] / "tools/privacy-os-netctl")]
        path = self.h.dir / "cli.conf"
        path.write_text(self.config)
        done = subprocess.run(tool + ["vpn", "import", "clivpn", str(path)], env=env, capture_output=True, text=True)
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn("PostUp", done.stdout)                           # told that the hook was dropped
        listing = subprocess.run(tool + ["vpn", "list"], env=env, capture_output=True, text=True).stdout
        self.assertIn("clivpn", listing)
        self.assertNotIn(self.far.client_key, listing + done.stdout)
        self.assertEqual(subprocess.run(tool + ["vpn", "connect", "clivpn"], env=env).returncode, 0)
        self.assertIn("clivpn", L.sh("ip", "-br", "link").stdout)
        self.assertEqual(subprocess.run(tool + ["vpn", "disconnect"], env=env).returncode, 0)
        self.assertEqual(subprocess.run(tool + ["vpn", "remove", "clivpn"], env=env).returncode, 0)


class Restart(ServiceCase):
    """What an upgrade or a crash of the service must not change."""

    def setUp(self):
        self.h.call("Deactivate")
        self.links_up()

    def test_mode_and_permissions_survive_a_restart_of_the_service(self):
        self.h.call("SetMode", "(s)", "controlled")
        self.h.call("SetAppPermission", "(ssa{sv})", "labbrowser", "internet", {})
        self.assertTrue(self.lab.reaches(self.browser, "tcp", L.NET4))
        self.h.restart_daemon()
        status = self.h.status()
        self.assertEqual((status["mode"], status["enforced"], status["authorized_apps"]),
                         ("controlled", True, 1))
        self.assertTrue(self.lab.reaches(self.browser, "tcp", L.NET4))
        self.assertFalse(self.lab.reaches(self.files, "tcp", L.NET4, timeout=0.4))

    def test_a_connection_stays_up_across_the_restart(self):
        self.h.call("SetMode", "(s)", "controlled")
        self.h.call("SetAppPermission", "(ssa{sv})", "labbrowser", "internet", {})
        held = self.lab.hold(self.browser, "tcp", L.NET4)
        try:
            self.assertTrue(held.connected)
            self.h.restart_daemon()
            self.assertTrue(held.send())
        finally:
            held.close()

    def test_switching_enforcement_off_survives_too(self):
        self.h.call("SetMode", "(s)", "controlled")
        self.h.call("Deactivate")
        self.h.restart_daemon()
        self.assertEqual(self.h.status()["mode"], "none")
        self.assertNotIn("privacyos", L.sh("nft", "list", "tables").stdout)


class RestartOfTheComputer(ServiceCase):
    """By default every permission ends with it. Nothing is written that could bring one back."""

    def setUp(self):
        self.h.call("Deactivate")
        self.links_up()
        for app in ("labbrowser", "labfiles", f"unit:{TAB}"):
            self.h.call("SetAppPermission", "(ssa{sv})", app, "blocked", {})

    def test_no_permission_returns(self):
        self.h.call("SetMode", "(s)", "controlled")
        self.h.call("SetAppPermission", "(ssa{sv})", "labbrowser", "internet", {})
        self.assertTrue(self.lab.reaches(self.browser, "tcp", L.NET4))
        self.assertFalse(self.h.status()["keeps_permissions"])
        self.assertFalse(self.h.kept_file.exists())
        self.h.restart_computer()
        status = self.h.status()
        self.assertEqual((status["mode"], status["authorized_apps"]), ("none", 0))
        self.h.call("SetMode", "(s)", "controlled")
        self.assertFalse(self.lab.reaches(self.browser, "tcp", L.NET4, timeout=0.4))

    def test_a_file_left_from_a_time_when_keeping_was_on_is_removed_not_used(self):
        import json
        self.h.kept_file.write_text(json.dumps({"version": 1, "profile": "development",
                                                "permissions": {"labbrowser": "internet"}}))
        self.h.kept_file.chmod(0o600)
        self.h.restart_computer()
        self.assertEqual(self.h.status()["authorized_apps"], 0)
        self.assertFalse(self.h.kept_file.exists())
        self.h.call("SetMode", "(s)", "controlled")
        self.assertFalse(self.lab.reaches(self.browser, "tcp", L.NET4, timeout=0.4))


class RestartOfTheComputerWithKeepingOn(RestartOfTheComputer):
    """network.permissions_persist_across_reboot: the lasting ones are in force again."""
    keep = True

    def test_no_permission_returns(self):
        self.skipTest("that is the default; here keeping is on")

    def test_a_file_left_from_a_time_when_keeping_was_on_is_removed_not_used(self):
        self.skipTest("that is the default; here keeping is on")

    def test_after_a_restart_of_the_service_its_own_state_wins_over_the_file(self):
        """The file may hold what was taken back since (a save can fail). After a restart of
        the service, not of the computer, what the service resumed is what counts."""
        import json
        self.h.call("SetMode", "(s)", "controlled")
        self.h.call("SetAppPermission", "(ssa{sv})", "labbrowser", "internet", {})
        saved = json.loads(self.h.kept_file.read_text())
        saved["permissions"]["labfiles"] = "internet"            # as if taken back without the file hearing of it
        self.h.kept_file.write_text(json.dumps(saved))
        self.h.restart_daemon()
        status = self.h.status()
        self.assertEqual((status["mode"], status["authorized_apps"]), ("controlled", 1))
        self.assertTrue(self.lab.reaches(self.browser, "tcp", L.NET4))
        self.assertFalse(self.lab.reaches(self.files, "tcp", L.NET4, timeout=0.4))
        self.assertEqual(json.loads(self.h.kept_file.read_text())["permissions"], {"labbrowser": "internet"})

    def test_the_lasting_permission_returns_and_no_other(self):
        self.h.call("SetMode", "(s)", "controlled")
        self.h.call("SetAppPermission", "(ssa{sv})", "labbrowser", "internet", {})
        self.h.call("SetAppPermission", "(ssa{sv})", "labfiles", "internet",
                    {"until": GLib.Variant("s", "reboot")})
        self.h.call("SetAppPermission", "(ssa{sv})", f"unit:{TAB}", "internet", {})
        for cgroup in (self.browser, self.files, self.tab):
            self.assertTrue(self.lab.reaches(cgroup, "tcp", L.NET4))
        listed = {p["app_id"]: p for p in self.h.call("ListAppPermissions")[0]}
        self.assertTrue(listed["labbrowser"]["kept"])
        self.assertFalse(listed["labfiles"]["kept"])
        self.assertFalse(listed[f"unit:{TAB}"]["kept"])

        self.h.restart_computer()
        status = self.h.status()
        self.assertEqual((status["mode"], status["authorized_apps"]), ("none", 1))
        self.assertTrue(status["keeps_permissions"])
        self.h.call("SetMode", "(s)", "controlled")           # its first ruleset already holds it
        self.assertTrue(self.lab.reaches(self.browser, "tcp", L.NET4))
        self.assertFalse(self.lab.reaches(self.files, "tcp", L.NET4, timeout=0.4))
        self.assertFalse(self.lab.reaches(self.tab, "tcp", L.NET4, timeout=0.4))

    def test_a_permission_taken_back_does_not_return(self):
        self.h.call("SetMode", "(s)", "controlled")
        self.h.call("SetAppPermission", "(ssa{sv})", "labbrowser", "internet", {})
        self.h.call("SetAppPermission", "(ssa{sv})", "labbrowser", "blocked", {})
        self.h.restart_computer()
        self.assertEqual(self.h.status()["authorized_apps"], 0)
        self.h.call("SetMode", "(s)", "controlled")
        self.assertFalse(self.lab.reaches(self.browser, "tcp", L.NET4, timeout=0.4))

    def test_a_file_that_was_tampered_with_gives_no_permission(self):
        self.h.call("SetMode", "(s)", "controlled")
        self.h.call("SetAppPermission", "(ssa{sv})", "labbrowser", "internet", {})
        kept = self.h.kept_file
        kept.write_text(kept.read_text().replace("labbrowser", f"unit:{TAB}"))   # a name that is never kept
        self.h.restart_computer()
        status = self.h.status()
        self.assertEqual(status["authorized_apps"], 0)
        self.assertIn("could not be used", status["notice"])
        self.h.call("SetMode", "(s)", "controlled")
        self.assertFalse(self.lab.reaches(self.browser, "tcp", L.NET4, timeout=0.4))
        self.assertFalse(self.lab.reaches(self.tab, "tcp", L.NET4, timeout=0.4))


class ServiceGone(ServiceCase):
    def test_the_rules_outlive_the_service(self):
        self.h.call("SetMode", "(s)", "controlled")
        self.h.daemon.send_signal(signal.SIGTERM)
        self.h.daemon.wait(timeout=10)
        self.assertIn("privacyos", L.sh("nft", "list", "tables").stdout)
        self.assertFalse(self.lab.reaches(self.browser, "tcp", L.NET4, timeout=0.4))


if __name__ == "__main__":
    unittest.main()
