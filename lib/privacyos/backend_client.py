"""Unprivileged client for the network policy service.

Tracks whether the service is on the bus, keeps the last status it reported
and forwards StatusChanged. When no process owns the bus name, ``status`` is
None and every front end shows PREVIEW or NO BACKEND — never a cached or
assumed state.

Must be used from a thread running a GLib main loop.
"""

from __future__ import annotations

import os
import re
from typing import Callable

import gi

gi.require_version("Gio", "2.0")
from gi.repository import Gio, GLib  # noqa: E402

CALL_TIMEOUT_MS = 5000                       # reading the status: answered at once or not at all
# A request may make the service ask polkit, and polkit ask the user for a password.
# The service gives that five minutes; the answer has to be waited for a little longer.
ACTION_TIMEOUT_MS = 5 * 60 * 1000 + 15 * 1000


HEARTBEAT_SECONDS = 10


_BUS_PREFIX = re.compile(r"^GDBus\.Error:[A-Za-z0-9_.]+: ")


def plain_message(message: str) -> str:
    """A service's error as the service worded it, without the prefix the bus library adds
    ("GDBus.Error:org.example.Error.Failed: ")."""
    return _BUS_PREFIX.sub("", message, count=1)


class CallError(str):
    """Why a request failed: reads as its message, and knows whether it was a refusal."""

    denied = False

    def __new__(cls, message: str, denied: bool = False):
        error = super().__new__(cls, message)
        error.denied = denied
        return error


class Poll:
    """A request a page repeats at intervals (a list it shows).

    Never a second one while the first is unanswered — an answer can wait for
    a password dialog, and every further request would queue another dialog.
    And once the service has refused, it is not asked again by the timer: a
    session that is not allowed to read a list would otherwise be asked for an
    administrator's password every few seconds. It is asked again when the user
    asks (reset(), or a forced request) and when another process has taken the
    service's name — what one service refused says nothing about the next.
    """

    def __init__(self, backend, method: str, parameters, reply_type: str, every: float = 2.0,
                 clock=None) -> None:
        import time
        self.backend, self.method, self.parameters, self.reply_type = backend, method, parameters, reply_type
        self.every = every
        self._clock = clock or time.monotonic
        self._in_flight = False
        self._asked_at = float("-inf")
        self.refused = False
        self._generation = getattr(backend, "generation", None)

    def reset(self) -> None:
        self.refused = False
        self._asked_at = float("-inf")

    def request(self, callback: Callable[[bool, object], None], force: bool = False) -> bool:
        """Ask if it is time to. Returns whether a request was sent."""
        now = self._clock()
        generation = getattr(self.backend, "generation", None)
        if force or generation != self._generation:
            self.refused = False
        self._generation = generation
        if self._in_flight or self.refused or (not force and now - self._asked_at < self.every):
            return False
        self._in_flight, self._asked_at = True, now

        def done(ok: bool, result: object) -> None:
            self._in_flight = False
            if not ok and getattr(result, "denied", False):
                self.refused = True
            callback(ok, result)
        self.backend.call(self.method, self.parameters, done, self.reply_type)
        return True


def bus_type() -> Gio.BusType:
    """System bus, except in the automated tests (PRIVACY_OS_TEST_BUS=session)."""
    if os.environ.get("PRIVACY_OS_TEST_BUS") == "session":
        return Gio.BusType.SESSION
    return Gio.BusType.SYSTEM


class BackendClient:
    def __init__(self, name: str, path: str,
                 on_change: Callable[[dict | None], None] | None = None) -> None:
        self.name = name
        self.path = path
        self.interface = name
        self.status: dict | None = None
        self.generation = 0            # counts the processes that have owned the service's name
        self._on_change = on_change
        self._bus: Gio.DBusConnection | None = None
        self._watch = 0
        self._signal = 0
        self._heartbeat = 0
        self._status_timeout_ms = CALL_TIMEOUT_MS

    @property
    def available(self) -> bool:
        return self.status is not None

    def start(self) -> None:
        self._watch = Gio.bus_watch_name(
            bus_type(), self.name, Gio.BusNameWatcherFlags.NONE,
            self._appeared, self._vanished)
        self.start_heartbeat()

    def stop(self) -> None:
        if self._heartbeat:
            GLib.source_remove(self._heartbeat)
            self._heartbeat = 0
        if self._watch:
            Gio.bus_unwatch_name(self._watch)
            self._watch = 0
        self._unsubscribe()

    def start_heartbeat(self, seconds: int = HEARTBEAT_SECONDS, timeout_ms: int | None = None) -> None:
        """Ask for the status at intervals as well as on signals.

        The service signals changes; it cannot signal that it hangs. Asking
        again turns a silent service into "no backend" instead of a stale
        label, and one lost answer into a short gap instead of a lasting one.
        """
        if timeout_ms is not None:
            self._status_timeout_ms = timeout_ms
        if self._heartbeat:
            GLib.source_remove(self._heartbeat)

        def beat() -> bool:
            # Quiet: a beat is there to notice a change nobody signalled. One that finds the
            # status as it was has nothing to tell, and must not make every page redraw.
            self.refresh(quiet=True)
            return True
        self._heartbeat = GLib.timeout_add_seconds(seconds, beat)

    def _unsubscribe(self) -> None:
        if self._bus is not None and self._signal:
            self._bus.signal_unsubscribe(self._signal)
        self._signal = 0

    def _appeared(self, connection: Gio.DBusConnection, _name: str, owner: str) -> None:
        self._bus = connection
        self.generation += 1
        self._unsubscribe()
        # Subscribing by unique owner means a different process cannot inject
        # StatusChanged for this name.
        self._signal = connection.signal_subscribe(
            owner, self.interface, "StatusChanged", self.path, None,
            Gio.DBusSignalFlags.NONE, self._on_signal)
        self.refresh()

    def _vanished(self, _connection, _name: str) -> None:
        self._unsubscribe()
        self._set(None)

    def _on_signal(self, _conn, _sender, _path, _iface, _signal, parameters: GLib.Variant) -> None:
        self._set(parameters.unpack()[0])

    def _set(self, status: dict | None) -> None:
        self.status = status
        if self._on_change:
            self._on_change(status)

    def refresh(self, quiet: bool = False) -> None:
        """Ask for the status. quiet: tell the listeners only if it is not what it was."""
        if self._bus is None:
            return
        self._bus.call(
            self.name, self.path, self.interface, "GetStatus", None,
            GLib.VariantType("(a{sv})"), Gio.DBusCallFlags.NO_AUTO_START,
            self._status_timeout_ms, None, self._on_status, quiet)

    def _on_status(self, bus: Gio.DBusConnection, result: Gio.AsyncResult, quiet: bool = False) -> None:
        try:
            status = bus.call_finish(result).unpack()[0]
        except GLib.Error:
            status = None
        if quiet and status == self.status:
            return
        self._set(status)

    def call(self, method: str, parameters: GLib.Variant | None,
             callback: Callable[[bool, object], None],
             reply_type: str | None = None, fds: list[int] | None = None) -> None:
        """Invoke a backend method; callback(ok, result or error message).

        fds: open file descriptors to hand over; a parameter of type "h" names
        one by its position in this list. The request takes its own copies, so
        the caller closes its descriptors as soon as this returns.
        """
        if self._bus is None or self.status is None:
            callback(False, CallError("The network policy service is not running."))
            return

        def done(bus: Gio.DBusConnection, result: Gio.AsyncResult) -> None:
            try:
                if fds:
                    reply, _returned = bus.call_with_unix_fd_list_finish(result)
                else:
                    reply = bus.call_finish(result)
            except GLib.Error as error:
                refused = Gio.DBusError.get_remote_error(error) == "org.freedesktop.DBus.Error.AccessDenied"
                # (Gio.DBusError.strip_remote_error changes a copy here: the message keeps its prefix.)
                callback(False, CallError(plain_message(error.message or ""), denied=refused))
                return
            callback(True, reply.unpack() if reply is not None else None)

        expected = GLib.VariantType(reply_type) if reply_type else None
        if fds:
            handles = Gio.UnixFDList.new()
            for descriptor in fds:
                handles.append(descriptor)
            self._bus.call_with_unix_fd_list(
                self.name, self.path, self.interface, method, parameters, expected,
                Gio.DBusCallFlags.NO_AUTO_START, ACTION_TIMEOUT_MS, handles, None, done)
            return
        self._bus.call(
            self.name, self.path, self.interface, method, parameters, expected,
            Gio.DBusCallFlags.NO_AUTO_START, ACTION_TIMEOUT_MS, None, done)
