"""Shared application state: configuration, backend connection, NetworkManager."""

from __future__ import annotations

import threading
import time
from typing import Callable

import gi

gi.require_version("Gtk", "4.0")
from gi.repository import GLib  # noqa: E402

from privacyos import config, paths, status as statuslib  # noqa: E402
from privacyos.backend_client import BackendClient  # noqa: E402
from privacyos.probe import interfaces as ifprobe  # noqa: E402
from privacyos.probe import services as svcprobe  # noqa: E402


class Context:
    def __init__(self) -> None:
        self.config = config.load_config()
        self.theme = config.load_theme()
        self.profile = paths.current_profile()
        self.nm = None                       # NM.Client once NetworkManager answered
        self.nm_error = ""
        self._listeners: list[Callable[[], None]] = []
        self._rates = ifprobe.RateMeter()
        self._iface_cache: tuple[float, list, dict] = (0.0, [], {})
        self._audit_cache: tuple[float, list | None] = (0.0, None)
        self._audit_waiters: list[Callable[[list], None]] = []
        branding = self.config["branding"]
        self.backend = BackendClient(branding["dbus_name"], branding["dbus_path"],
                                     lambda _status: self.notify())

    # ── lifecycle ────────────────────────────────────────────────────────
    def start(self) -> None:
        self.backend.start()
        try:
            gi.require_version("NM", "1.0")
            from gi.repository import NM
            NM.Client.new_async(None, self._nm_ready)
        except (ValueError, ImportError) as exc:
            self.nm_error = f"libnm is not available: {exc}"

    def _nm_ready(self, _source, result) -> None:
        from gi.repository import NM
        try:
            self.nm = NM.Client.new_finish(result)
        except GLib.Error as error:
            self.nm_error = error.message
            return
        for signal in ("device-added", "device-removed", "notify::wireless-enabled",
                       "notify::connectivity", "notify::primary-connection"):
            self.nm.connect(signal, lambda *_: self.notify())
        self.notify()

    def stop(self) -> None:
        self.backend.stop()

    # ── change notification ──────────────────────────────────────────────
    def subscribe(self, callback: Callable[[], None]) -> None:
        self._listeners.append(callback)

    def unsubscribe(self, callback: Callable[[], None]) -> None:
        if callback in self._listeners:
            self._listeners.remove(callback)

    def notify(self) -> None:
        self._iface_cache = (0.0, [], {})
        for callback in list(self._listeners):
            callback()

    # ── derived state ────────────────────────────────────────────────────
    @property
    def status(self) -> dict | None:
        return self.backend.status

    @property
    def state(self) -> statuslib.DisplayState:
        return statuslib.display_state(self.backend.status, self.profile)

    def can(self, capability: str) -> bool:
        return statuslib.has_capability(self.backend.status, capability)

    def why_not(self, capability: str) -> str:
        return statuslib.unavailable_reason(self.backend.status, self.profile, capability)

    def interfaces(self) -> tuple[list, dict]:
        """(interfaces, rates) — cached for one second so pages share one read."""
        now = time.monotonic()
        stamp, cached, rates = self._iface_cache
        if cached and now - stamp < 1.0:
            return cached, rates
        found = ifprobe.list_interfaces(self.nm)
        rates = self._rates.update(found, now)
        self._iface_cache = (now, found, rates)
        return found, rates

    def audit(self, done: Callable[[list], None], max_age: float = 30.0) -> None:
        """Privacy audit, run off the main loop and cached briefly."""
        stamp, cached = self._audit_cache
        if cached is not None and time.monotonic() - stamp < max_age:
            done(cached)
            return
        self._audit_waiters.append(done)
        if len(self._audit_waiters) > 1:
            return                           # a run is already in flight

        def finished(result: object) -> None:
            waiters, self._audit_waiters = self._audit_waiters, []
            if isinstance(result, Exception):
                result = []
            self._audit_cache = (time.monotonic(), result)
            for waiter in waiters:
                waiter(result)

        self.run_async(lambda: svcprobe.audit(config.load_services()), finished)

    def invalidate_audit(self) -> None:
        self._audit_cache = (0.0, None)

    # ── background work ──────────────────────────────────────────────────
    @staticmethod
    def run_async(work: Callable[[], object], done: Callable[[object], None]) -> None:
        """Run a blocking probe off the main loop; deliver the result on it."""
        def runner() -> None:
            try:
                result: object = work()
            except Exception as exc:          # reported to the page, never swallowed
                result = exc
            GLib.idle_add(lambda: (done(result), False)[1])
        threading.Thread(target=runner, daemon=True).start()
