"""The desktop's client of the policy service: how long it waits for an answer.

A request may make the service ask polkit, and polkit may ask the user for a
password. The answer then takes as long as the user takes. Reading the status
never does.
"""

import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

from tests import ROOT
from privacyos import backend_client
from privacyos_netpolicyd import authz

NAME, PATH = "org.privacyos.NetPolicy1", "/org/privacyos/NetPolicy1"


class RecordingBus:
    def __init__(self):
        self.calls = {}

    def call(self, _name, _path, _interface, method, _parameters, _reply, _flags, timeout, _cancel, _done, *_user_data):
        self.calls[method] = timeout


class Patience(unittest.TestCase):
    def setUp(self):
        self.client = backend_client.BackendClient(NAME, PATH)
        self.client._bus, self.client.status = RecordingBus(), {}

    def test_a_request_is_given_longer_than_the_service_gives_the_password_prompt(self):
        self.client.call("SetMode", None, lambda ok, result: None)
        self.assertGreater(self.client._bus.calls["SetMode"], authz.PROMPT_TIMEOUT_MS)

    def test_reading_the_status_stays_quick(self):
        self.client.refresh()
        self.assertLessEqual(self.client._bus.calls["GetStatus"], 5000)

    def test_the_command_line_is_as_patient_too(self):
        from privacyos import netctl
        self.assertGreater(netctl.ACTION_TIMEOUT_MS, authz.PROMPT_TIMEOUT_MS)
        source = (ROOT / "lib/privacyos/netctl.py").read_text(encoding="utf-8")
        self.assertEqual(source.count("AUTHORIZATION, ACTION_TIMEOUT_MS"), 2)     # both of its requests
        self.assertNotIn("5 * 60 * 1000, ", source)

    def test_the_panel_is_as_patient_as_the_application(self):
        source = (ROOT / "gnome-extension/lib/policy.js").read_text(encoding="utf-8")
        found = re.search(r"const ACTION_TIMEOUT_MS = ([0-9 *+]+);", source)
        self.assertIsNotNone(found, "the panel has no separate time limit for requests")
        self.assertGreater(eval(found.group(1), {"__builtins__": {}}), authz.PROMPT_TIMEOUT_MS)  # digits and * + only
        request = source[source.index("    call(method"):source.index("    can(capability)")]
        self.assertIn("ACTION_TIMEOUT_MS", request)
        self.assertNotIn("CALL_TIMEOUT_MS", request)
        status = source[source.index("    refresh()"):source.index("    call(method")]
        self.assertIn("CALL_TIMEOUT_MS", status)


@unittest.skipUnless(shutil.which("dbus-daemon"), "dbus-daemon is not installed")
class ASlowAnswer(unittest.TestCase):
    """A private bus and the test double of the service, which answers one method late."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.bus = subprocess.Popen(["dbus-daemon", "--session", "--nofork", "--print-address"],
                                    stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
        self.addCleanup(self._stop, self.bus)
        address = self.bus.stdout.readline().strip()
        self.assertTrue(address)
        env = dict(os.environ, DBUS_SESSION_BUS_ADDRESS=address, POS_STUB_DELAY="SetAppPermission=7",
                   **getattr(self, "extra_env", {}))
        self.stub = subprocess.Popen(
            [sys.executable, str(ROOT / "tests/headless/stub-backend.py"), str(Path(self.tmp.name) / "calls"), "0"],
            env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.addCleanup(self._stop, self.stub)
        self.address = address

    @staticmethod
    def _stop(process):
        process.terminate()
        try:
            process.wait(5)
        except subprocess.TimeoutExpired:
            process.kill()
        if process.stdout:
            process.stdout.close()

    def test_an_answer_that_takes_as_long_as_typing_a_password_is_still_an_answer(self):
        from gi.repository import Gio, GLib
        connection = Gio.DBusConnection.new_for_address_sync(
            self.address, Gio.DBusConnectionFlags.AUTHENTICATION_CLIENT
            | Gio.DBusConnectionFlags.MESSAGE_BUS_CONNECTION, None, None)
        self.addCleanup(connection.close_sync, None)
        context = GLib.MainContext.default()

        def spin(condition, seconds):
            deadline = time.monotonic() + seconds
            while time.monotonic() < deadline and not condition():
                context.iteration(False)
                time.sleep(0.02)
            return condition()

        self.assertTrue(spin(lambda: connection.call_sync(
            "org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus", "NameHasOwner",
            GLib.Variant("(s)", (NAME,)), None, Gio.DBusCallFlags.NONE, 1000, None).unpack()[0], 8))
        client = backend_client.BackendClient(NAME, PATH)
        client._bus, client.status = connection, {}
        answers = []
        client.call("SetAppPermission", GLib.Variant("(ssa{sv})", ("firefox", "internet", {})),
                    lambda ok, result: answers.append((ok, result)))
        self.assertTrue(spin(lambda: bool(answers), 12), "no answer at all")
        self.assertEqual(answers[0][0], True, answers[0][1])



class AskingAgainAndAgain(unittest.TestCase):
    """Pages ask for lists at intervals. That must never queue up requests — each of which
    can mean a password prompt — and must stop once the service has said no."""

    class Backend:
        def __init__(self):
            self.calls, self.pending = 0, []

        def call(self, method, parameters, callback, reply_type=None, fds=None):
            self.calls += 1
            self.pending.append(callback)

        def answer(self, ok, result):
            self.pending.pop(0)(ok, result)

    def setUp(self):
        self.backend = self.Backend()
        self.now = [100.0]
        self.got = []
        self.poll = backend_client.Poll(self.backend, "ListAppPermissions", None, "(aa{sv})",
                                        every=2.0, clock=lambda: self.now[0])

    def ask(self):
        self.poll.request(lambda ok, result: self.got.append((ok, result)))

    def test_no_second_request_while_one_is_unanswered(self):
        for _ in range(5):
            self.ask()
            self.now[0] += 2.5
        self.assertEqual(self.backend.calls, 1)

    def test_not_more_often_than_its_interval(self):
        self.ask()
        self.backend.answer(True, ([],))
        self.ask()                                   # at once: too soon
        self.assertEqual(self.backend.calls, 1)
        self.now[0] += 2.5
        self.ask()
        self.assertEqual(self.backend.calls, 2)

    def test_after_a_refusal_it_does_not_ask_again_by_itself(self):
        self.ask()
        self.backend.answer(False, backend_client.CallError("Not authorised.", denied=True))
        for _ in range(5):
            self.now[0] += 10
            self.ask()
        self.assertEqual(self.backend.calls, 1)
        self.assertTrue(self.poll.refused)
        self.assertEqual(self.got[-1][0], False)

    def test_the_user_can_ask_again(self):
        self.ask()
        self.backend.answer(False, backend_client.CallError("Not authorised.", denied=True))
        self.poll.reset()                            # a press on Refresh, or the page opened again
        self.ask()
        self.assertEqual(self.backend.calls, 2)

    def test_a_forced_request_is_the_user_asking_and_is_sent_after_a_refusal(self):
        # The Refresh button and opening a page force the request. Before, only reset() lifted
        # a refusal and neither called it: one refusal lasted until the application was closed.
        self.ask()
        self.backend.answer(False, backend_client.CallError("Not authorised.", denied=True))
        self.poll.request(lambda ok, result: self.got.append((ok, result)), force=True)
        self.assertEqual(self.backend.calls, 2)
        self.assertFalse(self.poll.refused)

    def test_a_service_that_was_started_again_is_asked_again(self):
        self.backend.generation = 1
        self.ask()
        self.backend.answer(False, backend_client.CallError("Not authorised.", denied=True))
        self.now[0] += 10
        self.ask()
        self.assertEqual(self.backend.calls, 1)      # the same service: not asked again
        self.backend.generation = 2                  # another process owns the name now
        self.now[0] += 10
        self.ask()
        self.assertEqual(self.backend.calls, 2)

    def test_another_kind_of_failure_is_retried(self):
        self.ask()
        self.backend.answer(False, backend_client.CallError("Timeout was reached"))
        self.now[0] += 2.5
        self.ask()
        self.assertEqual(self.backend.calls, 2)

    def test_forcing_skips_the_interval_but_not_an_unanswered_request(self):
        self.ask()
        self.poll.request(lambda ok, result: None, force=True)
        self.assertEqual(self.backend.calls, 1)
        self.backend.answer(True, ([],))
        self.poll.request(lambda ok, result: None, force=True)
        self.assertEqual(self.backend.calls, 2)


class AnErrorSaysWhatKindItIs(unittest.TestCase):
    def test_it_reads_as_its_message_and_knows_whether_it_was_a_refusal(self):
        error = backend_client.CallError("Not authorised.", denied=True)
        self.assertEqual(f"Not changed: {error}", "Not changed: Not authorised.")
        self.assertTrue(error.denied)
        self.assertFalse(backend_client.CallError("Timeout was reached").denied)


# A made-up configuration: both keys are 32 zero bytes with different last characters.
CONFIGURATION = """[Interface]
PrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
Address = 10.8.0.2/32
PostUp = touch /tmp/never-run

[Peer]
PublicKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAE=
Endpoint = 203.0.113.7:51820
AllowedIPs = 0.0.0.0/0, ::/0
"""


@unittest.skipUnless(shutil.which("dbus-daemon"), "dbus-daemon is not installed")
class HandingOverAFile(ASlowAnswer):
    """A configuration reaches the service as an open handle, never as a path or as text."""

    def test_the_service_reads_the_handle_and_the_request_carries_no_content(self):
        from gi.repository import Gio, GLib
        connection = Gio.DBusConnection.new_for_address_sync(
            self.address, Gio.DBusConnectionFlags.AUTHENTICATION_CLIENT
            | Gio.DBusConnectionFlags.MESSAGE_BUS_CONNECTION, None, None)
        self.addCleanup(connection.close_sync, None)
        context = GLib.MainContext.default()

        def spin(condition, seconds=8):
            deadline = time.monotonic() + seconds
            while time.monotonic() < deadline and not condition():
                context.iteration(False)
                time.sleep(0.02)
            return condition()

        self.assertTrue(spin(lambda: connection.call_sync(
            "org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus", "NameHasOwner",
            GLib.Variant("(s)", (NAME,)), None, Gio.DBusCallFlags.NONE, 1000, None).unpack()[0]))
        client = backend_client.BackendClient(NAME, PATH)
        client._bus, client.status = connection, {}

        path = Path(self.tmp.name) / "home.conf"
        path.write_text(CONFIGURATION)
        answers = []
        descriptor = os.open(path, os.O_RDONLY)
        try:
            client.call("ImportTunnel", GLib.Variant("(sh)", ("home", 0)),
                        lambda ok, result: answers.append((ok, result)), "(as)", fds=[descriptor])
        finally:
            os.close(descriptor)                      # the request holds its own copy
        self.assertTrue(spin(lambda: bool(answers)), "no answer")
        self.assertEqual(answers[0], (True, (["PostUp"],)))

        listed = []
        client.call("ListTunnels", None, lambda ok, result: listed.append((ok, result)), "(aa{sv})")
        self.assertTrue(spin(lambda: bool(listed)))
        self.assertTrue(listed[0][0], listed[0][1])
        tunnel = listed[0][1][0][0]
        self.assertEqual((tunnel["name"], tunnel["endpoint"], tunnel["routes_everything"]),
                         ("home", "203.0.113.7:51820", True))
        self.assertNotIn("private_key", tunnel)
        calls = (Path(self.tmp.name) / "calls").read_text()
        self.assertIn("ImportTunnel", calls)
        self.assertNotIn("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", calls)   # the private key
        self.assertNotIn(str(path), calls)

    def test_an_answer_that_takes_as_long_as_typing_a_password_is_still_an_answer(self):
        self.skipTest("covered by ASlowAnswer")


@unittest.skipUnless(shutil.which("dbus-daemon"), "dbus-daemon is not installed")
class ARefusalAndASilentService(ASlowAnswer):
    """Against the test double on a private bus: a refused call, and a service that stops answering."""

    def setUp(self):
        self.extra_env = {"POS_STUB_DENY": "ListAppPermissions"}
        super().setUp()

    def connect(self):
        from gi.repository import Gio, GLib
        connection = Gio.DBusConnection.new_for_address_sync(
            self.address, Gio.DBusConnectionFlags.AUTHENTICATION_CLIENT
            | Gio.DBusConnectionFlags.MESSAGE_BUS_CONNECTION, None, None)
        self.addCleanup(connection.close_sync, None)
        context = GLib.MainContext.default()

        def spin(condition, seconds=8):
            deadline = time.monotonic() + seconds
            while time.monotonic() < deadline and not condition():
                context.iteration(False)
                time.sleep(0.02)
            return condition()
        self.assertTrue(spin(lambda: connection.call_sync(
            "org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus", "NameHasOwner",
            GLib.Variant("(s)", (NAME,)), None, Gio.DBusCallFlags.NONE, 1000, None).unpack()[0]))
        return connection, spin

    def test_a_refused_call_is_recognisable_as_a_refusal(self):
        connection, spin = self.connect()
        client = backend_client.BackendClient(NAME, PATH)
        client._bus, client.status = connection, {}
        answers = []
        client.call("ListAppPermissions", None, lambda ok, result: answers.append((ok, result)), "(aa{sv})")
        self.assertTrue(spin(lambda: bool(answers)))
        ok, error = answers[0]
        self.assertFalse(ok)
        self.assertTrue(getattr(error, "denied", False), repr(error))
        self.assertIn("Not authorised", str(error))

    def test_a_service_that_stops_answering_is_noticed_without_a_signal_and_found_again(self):
        import signal
        connection, spin = self.connect()
        seen = []
        client = backend_client.BackendClient(NAME, PATH, lambda status: seen.append(status))
        client._bus = connection
        client.refresh()
        self.assertTrue(spin(lambda: client.status is not None))
        client.start_heartbeat(seconds=1, timeout_ms=800)
        self.addCleanup(client.stop)
        self.stub.send_signal(signal.SIGSTOP)                  # it hangs; no signal says so
        try:
            self.assertTrue(spin(lambda: client.status is None, 6), "a hung service still looked alive")
        finally:
            self.stub.send_signal(signal.SIGCONT)
        self.assertTrue(spin(lambda: client.status is not None, 6), "it was not found again")

    def test_a_heartbeat_that_finds_nothing_new_tells_nobody(self):
        # Every listener rebuilt its page every ten seconds, and the first-run assistant lost
        # the message it was showing.
        connection, spin = self.connect()
        seen = []
        client = backend_client.BackendClient(NAME, PATH, lambda status: seen.append(status))
        client._bus = connection
        client.refresh()
        self.assertTrue(spin(lambda: client.status is not None))
        told = len(seen)
        client.start_heartbeat(seconds=1, timeout_ms=800)
        self.addCleanup(client.stop)
        spin(lambda: False, 3.5)                               # three beats, same status
        self.assertEqual(len(seen), told, "listeners were told about a status that had not changed")

    def test_asking_on_purpose_always_tells(self):
        connection, spin = self.connect()
        seen = []
        client = backend_client.BackendClient(NAME, PATH, lambda status: seen.append(status))
        client._bus = connection
        client.refresh()
        self.assertTrue(spin(lambda: len(seen) == 1))
        client.refresh()                                       # a page asked: it gets its answer
        self.assertTrue(spin(lambda: len(seen) == 2))

    def test_each_owner_of_the_name_is_a_new_generation(self):
        client = backend_client.BackendClient(NAME, PATH)
        first = client.generation
        connection, _spin = self.connect()
        client._appeared(connection, NAME, ":1.999")
        self.addCleanup(client.stop)
        self.assertEqual(client.generation, first + 1)

    def test_an_answer_that_takes_as_long_as_typing_a_password_is_still_an_answer(self):
        self.skipTest("covered by ASlowAnswer")


if __name__ == "__main__":
    unittest.main()
