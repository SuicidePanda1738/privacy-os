"""Network Activity: observed sockets and the firewall's record of blocked attempts, with local export."""

from __future__ import annotations

import csv
import io
import json
import time

import gi

gi.require_version("Gtk", "4.0")
from gi.repository import Gio, GLib, Gtk  # noqa: E402

from privacyos.backend_client import Poll  # noqa: E402
from privacyos.probe import connections as connprobe  # noqa: E402

from .. import blocked, widgets  # noqa: E402
from ..permissions import Outcome  # noqa: E402
from ..widgets import Column, Page, Panel, Table  # noqa: E402

FIELDS = ["first_seen", "application", "process", "pid", "user", "protocol", "local_address",
          "local_port", "remote_address", "remote_port", "state", "interface", "action", "mode"]


def _application(connection) -> str:
    unit = connection.unit
    if unit is None:
        # Sockets of other users cannot be mapped to a process without privileges.
        return f"unknown ({connection.user})"
    if unit.app_id:
        return unit.app_id + (" (terminal tab)" if unit.kind == "terminal-tab" else "")
    return unit.unit or "unknown"


class ActivityPage(Page):
    NOTHING_BLOCKED = "Nothing has been blocked yet."

    key, title, icon, live = "activity", "Network Activity", "pos-activity-symbolic", True

    def __init__(self, ctx) -> None:
        super().__init__(ctx)
        self._poll = Poll(ctx.backend, "GetActivity", GLib.Variant("(u)", (300,)), "(aa{sv})", every=2.0)
        self._outcome = Outcome()              # what came of the user's last action
        self._first_seen: dict[tuple, float] = {}
        self._rows: list = []
        self._blocked_entries: list[dict] = []
        self._busy = False

        self._search = Gtk.SearchEntry(placeholder_text="Search", width_request=220)
        self._search.connect("search-changed", lambda *_: self._show())
        self._protocol = Gtk.DropDown.new_from_strings(["All protocols", "TCP", "UDP"])
        self._protocol.connect("notify::selected", lambda *_: self._show())
        self._loopback = Gtk.CheckButton(label="Loopback")
        self._listening = Gtk.CheckButton(label="Listening")
        for toggle in (self._loopback, self._listening):
            toggle.connect("toggled", lambda *_: self._show())
        self._pause = Gtk.ToggleButton(label="Pause")
        self._clear = widgets.button("Clear log")
        self._clear.connect("clicked", lambda *_: self._clear_log())
        export_csv = widgets.button("Export CSV")
        export_json = widgets.button("Export JSON")
        export_csv.connect("clicked", lambda *_: self._export("csv"))
        export_json.connect("clicked", lambda *_: self._export("json"))
        self._count = widgets.label("", "pos-muted", hexpand=True, xalign=1.0)
        self.append(self.toolbar(self._search, self._protocol, self._loopback, self._listening,
                                 self._pause, self._clear, export_csv, export_json, self._count))

        self._table = Table([
            Column("First seen", lambda c: time.strftime(
                "%H:%M:%S", time.localtime(self._first_seen.get(c.key, 0))), mono=True, width=84),
            Column("Application", _application, expand=True,
                   severity=lambda c: "neutral" if c.unit is None else None),
            Column("Process", lambda c: c.process or "—", mono=True, width=104),
            Column("PID", lambda c: str(c.pid) if c.pid else "—", mono=True, width=68, xalign=1.0),
            Column("Proto", lambda c: f"{c.protocol}{c.family}", mono=True, width=62),
            Column("Remote address", lambda c: c.remote_address or "*", mono=True, width=176),
            Column("Port", lambda c: str(c.remote_port or c.local_port), mono=True, width=60,
                   xalign=1.0),
            Column("State", lambda c: c.state.lower(), mono=True, width=98),
            Column("Interface", lambda c: c.interface or "—", mono=True, width=82),
            Column("Action", lambda c: "observed", width=80, severity=lambda c: "neutral"),
        ], key=lambda c: c.key, empty_text="No sockets match.")
        self.append(self._table)

        # What the firewall dropped, as recorded by the service. Only blocked
        # attempts are recorded; permitted traffic is visible as live sockets above.
        self._log_note = widgets.label("", "pos-muted", wrap=True)
        self._blocked = Table([
            Column("Last seen", lambda e: blocked.clock(e.get("last_seen", 0)), mono=True, width=84),
            Column("Application", blocked.who, expand=True,
                   severity=lambda e: None if e.get("app_id") or e.get("unit") else "warning"),
            Column("Dir.", lambda e: str(e.get("direction", "")), mono=True, width=64),
            Column("Proto", lambda e: str(e.get("proto", "")), mono=True, width=62),
            Column("Remote address", blocked.address_text, mono=True, width=176,
                   tooltip=lambda e: blocked.far_end(e)[0]),
            Column("Port", blocked.port_text, mono=True, width=60, xalign=1.0),
            Column("Tries", lambda e: str(e.get("count", 1)), mono=True, width=60, xalign=1.0),
            Column("Interface", lambda e: str(e.get("interface") or "—"), mono=True, width=82),
            Column("Action", lambda e: "blocked", width=80, severity=lambda e: "secure"),
        ], key=blocked.key, empty_text=self.NOTHING_BLOCKED, min_height=180)
        body = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6)
        body.append(self._log_note)
        body.append(self._blocked)
        self.append(Panel("Blocked by the firewall", body))
        self._hint = widgets.label(
            "Sockets are read from /proc. Applications are attributed by cgroup; sockets of "
            "other users show their owner only. No reverse DNS or external lookups are made, "
            "so hostnames are not shown.", "pos-small", wrap=True)
        self._hint.add_css_class("pos-faint")
        self.append(self._hint)

    def reload(self) -> None:
        self._poll.reset()               # asked for by the user: a refusal is not final
        self.refresh()

    def refresh(self) -> None:
        reason = self.ctx.why_not("activity-log")
        widgets.gate(self._clear, self.ctx.can("activity-log"), reason)
        self._sync_note()
        self._blocked.set_visible(not reason)
        if not reason:
            self._poll.request(self._blocked_ready)
        if self._pause.get_active() or self._busy:
            return
        self._busy = True
        found, _rates = self.ctx.interfaces()
        mapping = connprobe.interface_address_map(found)
        self.ctx.run_async(lambda: connprobe.list_connections(mapping), self._collected)

    def _blocked_ready(self, ok: bool, result) -> None:
        if ok:
            self._blocked_entries = list(result[0])
            # Also the text for "no entries": an earlier failure may have replaced it.
            self._blocked.set_empty_text(ActivityPage.NOTHING_BLOCKED)
            self._blocked.update(self._blocked_entries)
        else:
            # Not the old entries: what is on record is not known right now.
            self._blocked_entries = []
            self._blocked.update([])
            self._blocked.set_empty_text(f"The log could not be read: {result}")

    def _sync_note(self) -> None:
        """The line above the record: why there is none, or what came of the last action."""
        reason = self.ctx.why_not("activity-log")
        said = self._outcome.current()
        self._log_note.set_visible(bool(reason or said))
        self._log_note.set_text(
            reason + " Only live sockets can be shown; firewall decisions are not recorded."
            if reason else said)

    def _clear_log(self) -> None:
        def done(ok: bool, result) -> None:
            if ok:
                self._blocked_entries = []
                self._blocked.update([])
                self._outcome.say("")
            else:
                # Not into the text for "no entries": that is hidden while there are entries.
                self._outcome.say(f"The log was not cleared: {result}")
            self._sync_note()
        self.ctx.backend.call("ClearActivity", None, done)

    def _collected(self, result) -> None:
        self._busy = False
        if isinstance(result, Exception):
            self._table.set_empty_text(f"Could not read socket tables: {result}")
            return
        now = time.time()
        live = set()
        for connection in result:
            live.add(connection.key)
            self._first_seen.setdefault(connection.key, now)
        for key in [k for k in self._first_seen if k not in live]:
            del self._first_seen[key]
        self._rows = result
        self._show()

    def _visible(self) -> list:
        needle = self._search.get_text().strip().lower()
        protocol = ("", "TCP", "UDP")[self._protocol.get_selected()]
        rows = []
        for connection in self._rows:
            if connection.listening and not self._listening.get_active():
                continue
            if connection.loopback and not self._loopback.get_active():
                continue
            if protocol and connection.protocol != protocol:
                continue
            if needle:
                text = " ".join((_application(connection), connection.process,
                                 connection.remote_address, str(connection.remote_port),
                                 connection.interface, connection.user)).lower()
                if needle not in text:
                    continue
            rows.append(connection)
        rows.sort(key=lambda c: (self._first_seen.get(c.key, 0), c.key), reverse=True)
        return rows

    def _show(self) -> None:
        rows = self._visible()
        self._table.update(rows)
        attributed = sum(1 for c in rows if c.unit is not None)
        self._count.set_text(f"{len(rows)} sockets · {attributed} attributed")

    # ── export (local file only) ─────────────────────────────────────────
    def _records(self) -> list[dict]:
        label = self.ctx.state.label
        return [{
            "first_seen": time.strftime("%Y-%m-%dT%H:%M:%S%z",
                                        time.localtime(self._first_seen.get(c.key, 0))),
            "application": _application(c), "process": c.process, "pid": c.pid, "user": c.user,
            "protocol": f"{c.protocol}{c.family}", "local_address": c.local_address,
            "local_port": c.local_port, "remote_address": c.remote_address,
            "remote_port": c.remote_port, "state": c.state, "interface": c.interface,
            "action": "observed", "mode": label,
        } for c in self._visible()] + [self._blocked_record(entry, label)
                                       for entry in self._blocked_entries]

    @staticmethod
    def _blocked_record(entry: dict, label: str) -> dict:
        row = blocked.export_row(entry)
        return {
            "first_seen": row["first_seen"], "application": row["application"], "process": "",
            "pid": "", "user": row["user"], "protocol": row["protocol"], "local_address": "",
            "local_port": "", "remote_address": row["remote_address"],
            "remote_port": row["remote_port"], "state": f"{row['direction']}, {row['count']} tries",
            "interface": row["interface"], "action": "blocked", "mode": label,
        }

    def _export(self, kind: str) -> None:
        records = self._records()
        if kind == "csv":
            buffer = io.StringIO()
            writer = csv.DictWriter(buffer, fieldnames=FIELDS)
            writer.writeheader()
            writer.writerows(records)
            text = buffer.getvalue()
        else:
            text = json.dumps(records, indent=2) + "\n"
        dialog = Gtk.FileDialog(title=f"Export network activity ({kind.upper()})",
                                initial_name=time.strftime(f"network-activity-%Y%m%d-%H%M%S.{kind}"))

        def saved(source, result) -> None:
            try:
                target = source.save_finish(result)
            except GLib.Error:
                return                       # cancelled
            try:
                target.replace_contents(text.encode("utf-8"), None, False,
                                        Gio.FileCreateFlags.PRIVATE, None)
                self._count.set_text(f"Exported {len(records)} rows to {target.get_path()}")
            except GLib.Error as error:
                self._count.set_text(f"Export failed: {error.message}")

        dialog.save(self.get_root(), None, saved)
