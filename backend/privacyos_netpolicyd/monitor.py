"""The activity monitor: from the firewall's drop log to the local record.

For every dropped packet the kernel reports, the monitor asks which cgroup
holds the socket on that local port right now (the same identity the firewall
matched on), names the application if the cgroup says so, and stores the
attempt. If the socket is already gone, the entry carries the user id only;
nothing is guessed.
"""

from __future__ import annotations

import time

from privacyos import activity
from privacyos.policy.nflog import NflogReader

_CACHE_SECONDS = 10        # retransmissions of one attempt need no second lookup
_PRUNE_EVERY = 500         # recorded events between two clean-ups of the store


class ActivityMonitor:
    def __init__(self, group: int, store: activity.ActivityStore,
                 lookup=activity.lookup_cgroup, reader: NflogReader | None = None) -> None:
        self.store = store
        self.reader = reader if reader is not None else NflogReader(group)
        self._lookup = lookup
        self._cache: dict[tuple[str, int], tuple[float, str | None]] = {}
        self._recorded = 0

    def fileno(self) -> int:
        return self.reader.fileno()

    def _cgroup(self, proto: str, port: int) -> str | None:
        now = time.monotonic()
        cached = self._cache.get((proto, port))
        if cached and now - cached[0] < _CACHE_SECONDS:
            return cached[1]
        cgroup = self._lookup(proto, port)
        if len(self._cache) > 2000:
            self._cache.clear()
        self._cache[(proto, port)] = (now, cgroup)
        return cgroup

    def poll(self) -> int:
        """Record everything the kernel has reported since the last call. Never blocks."""
        events = self.reader.read()
        for event in events:
            cgroup = None
            if event["proto"] in ("tcp", "udp") and event["direction"] in ("out", "in"):
                # our side of the conversation: the source port going out, the destination coming in
                cgroup = self._cgroup(event["proto"],
                                      event["sport"] if event["direction"] == "out" else event["dport"])
            self.store.record({**event, **activity.identify(cgroup)})
        self._recorded += len(events)
        if self._recorded >= _PRUNE_EVERY:
            self._recorded = 0
            self.store.prune()
        return len(events)

    def attach(self) -> None:
        """Process events from the GLib main loop as they arrive."""
        from gi.repository import GLib

        def ready(*_args) -> bool:
            try:
                self.poll()
            except Exception as exc:           # the loop must survive a bad record
                print(f"activity log: {exc}", flush=True)
            return True
        GLib.io_add_watch(self.fileno(), GLib.PRIORITY_DEFAULT, GLib.IO_IN, ready)

    def close(self) -> None:
        self.reader.close()
        self.store.close()
