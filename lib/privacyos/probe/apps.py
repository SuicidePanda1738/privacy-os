"""Installed and running applications, attributed by cgroup.

Running processes are matched to applications through the systemd unit their
cgroup belongs to (app-*.scope, snap.*.scope, …). This is the same attribution
the enforcement layer uses, so the interface and the firewall agree on what
"an application" is. Process names and executable paths are shown for
information only and are never used to decide which application a process
belongs to.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field

_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
_SNAP_SCOPE = re.compile(rf"^snap\.([^.]+)\.(.+?)[-.]{_UUID}\.scope$")
_SNAP_SERVICE = re.compile(r"^snap\.([^.]+)\.(.+?)\.service$")
_DBUS_SERVICE = re.compile(r"^dbus-:[\d.]+-(.+?)@\d+\.service$")
_ESCAPE = re.compile(r"\\x([0-9a-fA-F]{2})")
# Terminal emulators start every tab in its own scope; commands typed there are
# attributed to the tab, not to the terminal application's own processes.
_TERMINAL_SCOPES = {"ptyxis-spawn-": "org.gnome.Ptyxis", "vte-spawn-": "org.gnome.Terminal"}


def unescape_unit(text: str) -> str:
    """Undo systemd unit-name escaping (\\x2d → '-')."""
    return _ESCAPE.sub(lambda m: chr(int(m.group(1), 16)), text)


@dataclass(frozen=True)
class UnitRef:
    unit: str                  # innermost unit name, e.g. app-gnome-firefox-123.scope
    app_id: str | None         # desktop id without ".desktop", when derivable
    kind: str                  # app | snap | flatpak | terminal-tab | user-service | system-service | session | unknown
    slice: str                 # user | system | other


def parse_cgroup(path: str) -> UnitRef:
    """Derive the owning unit and application id from a cgroup v2 path."""
    parts = [p for p in path.split("/") if p]
    top = "user" if parts[:1] == ["user.slice"] else "system" if parts[:1] == ["system.slice"] else "other"
    unit = next((p for p in reversed(parts) if p.endswith((".scope", ".service"))), parts[-1] if parts else "")

    for index, part in enumerate(parts):
        for prefix, terminal in _TERMINAL_SCOPES.items():
            if part.startswith(prefix) and part.endswith(".scope"):
                return UnitRef(part, terminal, "terminal-tab", top)
        match = _SNAP_SCOPE.match(part) or _SNAP_SERVICE.match(part)
        if match and match.group(2).split(".")[0] != "hook":
            return UnitRef(part, f"{match.group(1)}_{match.group(2)}", "snap", top)
        match = _DBUS_SERVICE.match(part)
        if match:
            return UnitRef(part, match.group(1), "app", top)
        if not part.startswith("app-"):
            continue
        if part.endswith(".slice"):
            app_id = unescape_unit(part[4:-6])
            inner = parts[index + 1] if index + 1 < len(parts) else part
            if inner.startswith(tuple(_TERMINAL_SCOPES)):
                return UnitRef(inner, app_id, "terminal-tab", top)
            return UnitRef(inner, app_id, "app", top)
        body = part[4:]
        if body.endswith(".scope"):
            fields = body[:-6].split("-")
            if len(fields) < 2:
                continue
            fields = fields[:-1]                      # drop <RANDOM>/<pid>
        elif body.endswith(".service"):
            fields = body[:-8].split("@", 1)[0].split("-")
        else:
            continue
        launcher = fields[0] if len(fields) > 1 else ""
        app_id = unescape_unit(fields[-1])
        return UnitRef(part, app_id, "flatpak" if launcher == "flatpak" else "app", top)

    if top == "system":
        return UnitRef(unit, None, "system-service", top)
    if top == "user":
        kind = "user-service" if unit.endswith(".service") else "session"
        return UnitRef(unit, None, kind, top)
    return UnitRef(unit, None, "unknown", top)


def unit_for_pid(pid: int) -> UnitRef | None:
    try:
        with open(f"/proc/{pid}/cgroup", encoding="ascii", errors="replace") as handle:
            for line in handle:
                if line.startswith("0::"):
                    return parse_cgroup(line[3:].strip())
    except OSError:
        return None
    return None


def process_name(pid: int) -> str:
    try:
        with open(f"/proc/{pid}/comm", encoding="utf-8", errors="replace") as handle:
            return handle.read().strip()
    except OSError:
        return ""


@dataclass
class App:
    app_id: str                    # desktop id without ".desktop"
    name: str
    executable: str
    source: str                    # deb | snap | flatpak | appimage | user
    desktop_file: str
    icon: object = None            # Gio.Icon or None
    pids: list[int] = field(default_factory=list)
    terminal: bool = False

    @property
    def running(self) -> bool:
        return bool(self.pids)


def _source(info, path: str, executable: str) -> str:
    if "/snapd/desktop/" in path or info.get_string("X-SnapInstanceName"):
        return "snap"
    if "/flatpak/" in path or info.get_string("X-Flatpak"):
        return "flatpak"
    if executable.lower().endswith(".appimage") or info.get_string("X-AppImage-Version"):
        return "appimage"
    if path.startswith(os.path.expanduser("~")):
        return "user"
    return "deb"


def installed_apps() -> list[App]:
    """Applications with a visible launcher entry."""
    import gi
    gi.require_version("Gio", "2.0")
    try:
        gi.require_version("GioUnix", "2.0")
        from gi.repository import GioUnix
        desktop_info = GioUnix.DesktopAppInfo
    except (ValueError, ImportError):
        from gi.repository import Gio
        desktop_info = Gio.DesktopAppInfo
    from gi.repository import Gio

    apps = []
    for info in Gio.AppInfo.get_all():
        if not info.should_show() or not isinstance(info, desktop_info):
            continue
        desktop_id = info.get_id() or ""
        path = info.get_filename() or ""
        executable = info.get_executable() or ""
        categories = info.get_categories() or ""
        apps.append(App(
            app_id=desktop_id.removesuffix(".desktop"),
            name=info.get_display_name() or desktop_id,
            executable=executable,
            source=_source(info, path, executable),
            desktop_file=path,
            icon=info.get_icon(),
            terminal="TerminalEmulator" in categories,
        ))
    apps.sort(key=lambda a: a.name.lower())
    return apps


def running_units() -> dict[int, UnitRef]:
    """pid → owning unit for every process visible in /proc."""
    result = {}
    for entry in os.listdir("/proc"):
        if entry.isdigit():
            ref = unit_for_pid(int(entry))
            if ref is not None:
                result[int(entry)] = ref
    return result


def attach_running(apps: list[App], units: dict[int, UnitRef] | None = None) -> None:
    """Fill App.pids from cgroup attribution (case-insensitive desktop-id match)."""
    units = running_units() if units is None else units
    index = {a.app_id.lower(): a for a in apps}
    for app in apps:
        app.pids = []
    for pid, ref in units.items():
        if ref.app_id:
            app = index.get(ref.app_id.lower())
            if app is not None:
                app.pids.append(pid)
    for app in apps:
        app.pids.sort()
