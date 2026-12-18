"""Applications: installed and running applications and their network permission."""

from __future__ import annotations

import gi

gi.require_version("Gtk", "4.0")
from gi.repository import GLib, Gtk  # noqa: E402

from privacyos import config, status as statuslib  # noqa: E402
from privacyos.backend_client import Poll  # noqa: E402
from privacyos.probe import apps as appprobe, connections as connprobe  # noqa: E402

from .. import permissions as permlogic, widgets  # noqa: E402
from ..widgets import Column, Page, Table  # noqa: E402

FILTERS = ["All", "Running", "Installed", "Blocked", "Internet allowed", "Local network only",
           "VPN only", "Temporary permissions", "Unsupported enforcement"]
LEVEL_TEXT = {"blocked": "Blocked", "local": "Local only", "internet": "Internet",
              "vpn": "VPN only"}
# Kinds that cannot be attributed unless started through the controlled launcher.
LAUNCHER_ONLY = {"appimage", "user"}
LEVEL_BUTTONS = [("blocked", "Block"), ("local", "Local network"), ("internet", "Internet"),
                 ("vpn", "VPN only")]


class ListedUnit:
    """A row the service knows but no installed application stands for:
    a terminal tab, a system service, a session helper."""

    executable, desktop_file, icon, terminal = "", "", None, False

    def __init__(self, entry: dict) -> None:
        self.app_id = str(entry["app_id"])
        self.name = str(entry.get("name") or self.app_id)
        self.source = permlogic.kind_of(self.app_id)
        self.listed_running = bool(entry.get("running"))
        self.pids: list[int] = []

    @property
    def running(self) -> bool:
        return self.listed_running


class ApplicationsPage(Page):
    key, title, icon, live = "applications", "Applications", "pos-apps-symbolic", True

    def __init__(self, ctx) -> None:
        super().__init__(ctx)
        self._permissions_error = ""
        self._permissions_known = False        # True once the service has answered with a list
        self._outcome = permlogic.Outcome()    # what came of the user's last action
        self._poll = Poll(ctx.backend, "ListAppPermissions", None, "(aa{sv})", every=2.0)
        self._apps: list = []
        self._connections: dict[str, int] = {}
        self._permissions: dict[str, dict] = {}
        self._entries: list[dict] = []
        self._busy = False
        self._kinds = config.load_applications().get("kinds", {})
        self._presets = [int(m) for m in ctx.config.get("network", {}).get(
            "temporary_permission", {}).get("presets_minutes", [5, 15, 30, 60])]

        self._search = Gtk.SearchEntry(placeholder_text="Search applications", width_request=260)
        self._search.connect("search-changed", lambda *_: self._show())
        self._filter = Gtk.DropDown.new_from_strings(FILTERS)
        self._filter.connect("notify::selected", lambda *_: self._show())
        self._count = widgets.label("", "pos-muted", hexpand=True)
        self._reset = widgets.button("Reset permissions")
        self._note = widgets.unavailable("")
        self._reset.connect("clicked", lambda *_: self._block_all())
        self.append(self.toolbar(self._search, self._filter, self._count, self._reset))
        self.append(self._note)

        # Change the permission of the selected row. The service decides (and
        # polkit asks for a password where the change opens something).
        self._target = widgets.label("Select an application to change its permission.",
                                     "pos-muted", hexpand=True, ellipsize=True)
        self._duration = Gtk.DropDown.new_from_strings(permlogic.duration_labels(self._presets))
        self._duration.set_tooltip_text("How long a permission given now lasts")
        self._level_buttons = {}
        for level, text in LEVEL_BUTTONS:
            button = widgets.button(text)
            button.connect("clicked", lambda _b, chosen=level: self._set_level(chosen))
            self._level_buttons[level] = button
        self.append(self.toolbar(self._target, self._duration, *self._level_buttons.values()))
        # The result of the last action, on a line of its own: the line above says which
        # application the buttons act on and must keep saying it.
        self._result = widgets.label("", "pos-small", wrap=True)
        self._result.set_visible(False)
        self.append(self._result)

        self._table = Table([
            Column("Application", lambda a: a.name, icon=lambda a: a.icon, expand=True),
            Column("Source", lambda a: a.source, mono=True, width=112),
            Column("Executable", lambda a: a.executable, mono=True, expand=True),
            Column("Running", lambda a: (f"{len(a.pids)} proc" if a.pids else "yes") if a.running else "—",
                   mono=True, width=86, dot=lambda a: "on" if a.running else None),
            Column("Conn.", lambda a: str(self._connections.get(a.app_id.lower(), 0) or "—"),
                   mono=True, width=64, xalign=1.0),
            Column("Permission", self._permission_text, width=112,
                   severity=self._permission_severity),
            Column("Ends", self._expiry_text, mono=True, width=74,
                   tooltip=lambda _app: "When the permission ends: a countdown, when the application "
                                        "exits, when the computer restarts — or kept across restarts, "
                                        "where the service is set up to keep them."),
            Column("Enforcement", self._enforcement_text, width=128,
                   severity=lambda a: "warning", tooltip=self._enforcement_tooltip),
        ], key=lambda a: a.app_id, selectable=True, on_select=lambda _app: self._sync_controls(),
            empty_text="No applications match.")
        self.append(self._table)
        self._sync_controls()

    # ── changing a permission ────────────────────────────────────────────
    def _say(self, text: str) -> None:
        """Show what came of something the user did; it survives the page's own refreshes."""
        self._outcome.say(text)
        self._sync_controls()

    def _sync_controls(self, message: str = "") -> None:
        result = self._outcome.current()
        self._result.set_text(result)
        self._result.set_visible(bool(result))
        app = self._table.selected()
        reason = self.ctx.why_not("app-permissions")
        usable = app is not None and not reason
        for button in self._level_buttons.values():
            widgets.gate(button, usable, reason or "Select an application first.")
        widgets.gate(self._duration, usable, reason or "Select an application first.")
        if message:
            self._target.set_text(message)
        elif app is None:
            self._target.set_text("Select an application to change its permission.")
        elif app.terminal:
            # A permission for the emulator does not cover what runs inside it.
            self._target.set_text(f"{app.name} — {self._permission_text(app)} · commands in a tab "
                                  "are separate: authorise the row of that terminal tab")
        else:
            self._target.set_text(f"{app.name} — {self._permission_text(app)}")

    def _send(self, app_id: str, level: str, options: dict, done) -> None:
        variants = {key: GLib.Variant("u" if isinstance(value, int) else "s", value)
                    for key, value in options.items()}
        self.ctx.backend.call("SetAppPermission",
                              GLib.Variant("(ssa{sv})", (app_id, level, variants)), done)

    def _set_level(self, level: str) -> None:
        app = self._table.selected()
        if app is None:
            return
        app_id, level, options = permlogic.request(app.app_id, level, self._duration.get_selected(),
                                                   self._presets)

        def done(ok: bool, result: object) -> None:
            if ok:
                self._poll.reset()
                self.refresh()
                self._say("")
            else:
                self._say(f"{app.name}: not changed — {result}")
        self._send(app_id, level, options, done)

    def _block_all(self) -> None:
        """Take every permission back. Blocking never needs a password."""
        holders, nothing_to_do = permlogic.reset_request(self._entries, self._permissions_known,
                                                         self._permissions_error)
        if not holders:
            self._say(nothing_to_do)
            return
        answers: list[tuple[str, bool, object]] = []

        def answered(app_id: str, ok: bool, result: object) -> None:
            answers.append((app_id, ok, result))
            if len(answers) == len(holders):       # all in: say what happened, failures included
                problems = [f"{name}: {why}" for name, good, why in answers if not good]
                self._poll.reset()
                self.refresh()
                self._say(permlogic.reset_text(sum(1 for _, good, _ in answers if good), problems))
        for app_id in holders:
            self._send(app_id, "blocked", {}, lambda ok, result, app_id=app_id: answered(app_id, ok, result))

    # ── per-row text ─────────────────────────────────────────────────────
    def _entry(self, app) -> dict | None:
        return self._permissions.get(app.app_id.lower())

    def _view(self, app) -> tuple[str, str | None]:
        """Text and colour of one permission: "Blocked" in green only where the service confirmed
        the mode, and "Unknown" while the list could not be read (privacyos.status)."""
        entry = self._entry(app) or {}
        # Not in the list means blocked — once there is a list. Before the first answer, and
        # after a refusal, there is none.
        unknown = bool(self._permissions_error) or not self._permissions_known
        level = None if unknown else str(entry.get("level", "blocked"))
        return statuslib.permission_view(self.ctx.status, self.ctx.profile, level, bool(entry.get("temporary")))

    def _permission_text(self, app) -> str:
        return self._view(app)[0]

    def _permission_severity(self, app) -> str | None:
        return self._view(app)[1]

    def _expiry_text(self, app) -> str:
        return permlogic.ends_text(self._entry(app), int(GLib.get_real_time() / 1_000_000))

    def _enforcement_text(self, app) -> str:
        if self.ctx.status is None:
            return "Unavailable"
        entry = self._entry(app)
        if entry and entry.get("enforcement"):
            return str(entry["enforcement"]).replace("-", " ")
        return "launcher required" if app.source in LAUNCHER_ONLY else "pending"

    def _enforcement_tooltip(self, app) -> str:
        kind = "terminal" if app.terminal else app.source
        note = self._kinds.get(kind if kind in self._kinds else "deb", {}).get("note", "")
        reason = self.ctx.why_not("app-permissions")
        return f"{reason or self._enforcement_text(app)} {note}".strip()

    # ── data ─────────────────────────────────────────────────────────────
    def reload(self) -> None:
        self._poll.reset()               # asked for by the user: a refusal is not final
        self.refresh()

    def refresh(self) -> None:
        ctx = self.ctx
        reason = ctx.why_not("app-permissions")
        widgets.gate(self._reset, ctx.can("app-permissions"), reason)
        self._note.set_text(
            reason + " Running state and connection counts below are real."
            if reason else "")
        self._note.set_visible(bool(reason))
        if ctx.can("app-permissions"):
            self._poll.request(self._permissions_ready)
        if self._busy:
            return
        self._busy = True
        if not self._apps:
            self._apps = appprobe.installed_apps()     # GIO: main thread, once
        ctx.run_async(self._collect, self._collected)

    @staticmethod
    def _collect() -> tuple[dict, dict[str, int]]:
        units = appprobe.running_units()
        counts: dict[str, int] = {}
        for connection in connprobe.list_connections():
            if connection.listening or connection.unit is None or not connection.unit.app_id:
                continue
            app_id = connection.unit.app_id.lower()
            counts[app_id] = counts.get(app_id, 0) + 1
        return units, counts

    def _collected(self, result) -> None:
        self._busy = False
        if isinstance(result, Exception):
            self._table.set_empty_text(f"Could not read process information: {result}")
            return
        units, self._connections = result
        appprobe.attach_running(self._apps, units)
        self._show()

    def _permissions_ready(self, ok: bool, result) -> None:
        if ok:
            self._entries = list(result[0])
            self._permissions = permlogic.index(self._entries)
            self._permissions_error, self._permissions_known = "", True
        else:
            # Not the old list, and not "everything blocked": the state is unknown, and said so.
            self._entries, self._permissions = [], {}
            self._permissions_error, self._permissions_known = str(result) or "no answer", False
        self._show()
        self._sync_controls(f"The permissions could not be read: {self._permissions_error}"
                            if self._permissions_error else "")

    def _show(self) -> None:
        needle = self._search.get_text().strip().lower()
        choice = FILTERS[self._filter.get_selected()]
        enforced = self.ctx.status is not None

        def level(app) -> str:
            return str((self._entry(app) or {}).get("level", "blocked"))

        def keep(app) -> bool:
            if needle and needle not in f"{app.name} {app.app_id} {app.executable}".lower():
                return False
            if choice == "Running":
                return app.running
            if choice == "Unsupported enforcement":
                return app.source in LAUNCHER_ONLY
            if choice in ("All", "Installed"):
                return True
            if not enforced:
                return False          # no permission exists to filter on
            if choice == "Temporary permissions":
                return bool((self._entry(app) or {}).get("temporary"))
            return level(app) == {"Blocked": "blocked", "Internet allowed": "internet",
                                  "Local network only": "local", "VPN only": "vpn"}[choice]

        listed = [ListedUnit(entry) for entry in permlogic.extra_entries(
            self._entries, {a.app_id for a in self._apps})]
        shown = sorted((a for a in [*self._apps, *listed] if keep(a)),
                       key=lambda a: (not a.running, a.name.lower()))
        self._table.update(shown)
        running = sum(1 for a in self._apps if a.running)
        self._count.set_text(f"{len(shown)} shown · {len(self._apps)} installed · {running} running")
        if not shown and not enforced and choice not in ("All", "Installed", "Running",
                                                          "Unsupported enforcement"):
            self._table.set_empty_text("No permissions exist yet: enforcement is not active.")
        else:
            self._table.set_empty_text("No applications match.")
