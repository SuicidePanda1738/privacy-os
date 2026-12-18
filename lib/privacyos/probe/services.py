"""Read-only privacy audit of the components in config/services.yaml.

A component is reported as DISABLED only when *every* activation path that
exists on this system is closed — service, timer, socket, path unit, D-Bus
activation, desktop autostart and shell extension — and every configuration
check passes. A disabled main service with an armed timer or a D-Bus
activation file is reported as ENABLED, because it can still start.

What this audit cannot see is stated rather than assumed: units pulled in by
other units' dependencies, and anything that needs root to read, are reported
as unknown.

Two scopes are audited. System facts are read by this process. Session facts
(user units, session bus activation, per-user settings, files in the home
directory) always describe the *desktop user*: read in-process when that user
runs the audit, obtained from a helper running as the invoking user when the
audit runs under sudo, and reported as unknown when there is no such user.
Root's own empty session is never mistaken for the desktop user's.
"""

from __future__ import annotations

import configparser
import glob
import json
import os
import re
import subprocess
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path

from .. import paths
from ..util import invoking_user, read_text, run, session_argv
from . import mac as macprobe, rfkill
from .system import package_installed

NOT_INSTALLED, RUNNING, ENABLED, DISABLED, UNKNOWN = (
    "not-installed", "running", "enabled", "disabled", "unknown")
# Reported only by the backend once firewall attribution exists:
BLOCKED, NOT_SUPPORTED = "blocked-by-firewall", "not-supported"

STATE_TEXT = {
    NOT_INSTALLED: "Not installed",
    RUNNING: "Running",
    ENABLED: "Enabled",
    DISABLED: "Disabled",
    UNKNOWN: "Configuration unknown",
    BLOCKED: "Blocked by firewall",
    NOT_SUPPORTED: "Not supported",
}

_AUTO_STATES = {"enabled", "enabled-runtime", "linked", "linked-runtime",
                "alias", "indirect", "generated"}
_LIVE_STATES = {"active", "activating", "reloading"}
_DBUS_DIRS = {
    "system": ["/usr/share/dbus-1/system-services", "/usr/local/share/dbus-1/system-services"],
    "session": ["/usr/share/dbus-1/services", "/usr/local/share/dbus-1/services"],
}


@dataclass
class ActivationPath:
    kind: str            # service | timer | socket | path | dbus | autostart | extension
    name: str
    scope: str           # system | user
    state: str           # short human-readable state
    open: bool | None    # can start the component now; None = could not be determined
    live: bool = False   # currently active
    # Where its processes are, or would be once it runs: a path below the cgroup root. For a
    # timer, a socket or a path unit, that of the service it starts. "" where not known.
    cgroup: str = ""


@dataclass
class CheckResult:
    description: str
    ok: bool | None      # None = could not be determined
    found: str


@dataclass
class ComponentStatus:
    spec: dict
    installed: bool = True
    paths: list[ActivationPath] = field(default_factory=list)
    checks: list[CheckResult] = field(default_factory=list)
    state: str = UNKNOWN
    verified: bool = False
    # What its traffic would come from, for whoever asks the firewall about it: cgroups of
    # units it does not list itself ("through" in the catalogue, the shell for an
    # extension), application ids — and the open ways to start it that could be tied to
    # neither, by name.
    through: list[str] = field(default_factory=list)
    app_ids: list[str] = field(default_factory=list)
    unattributed: list[str] = field(default_factory=list)

    @property
    def cgroups(self) -> list[str]:
        return sorted({path.cgroup for path in self.paths if path.cgroup} | set(self.through))

    @property
    def id(self) -> str:
        return self.spec["id"]

    @property
    def name(self) -> str:
        return self.spec["name"]

    @property
    def running(self) -> bool:
        return any(p.live and p.kind == "service" for p in self.paths)

    @property
    def autostart(self) -> str:
        relevant = [p for p in self.paths if p.kind in ("service", "socket", "path",
                                                        "dbus", "autostart", "extension")]
        if not relevant:
            return "—"
        if any(p.open and p.kind in ("service", "autostart", "extension") for p in relevant):
            return "At start-up"
        if any(p.open for p in relevant):
            return "On demand"
        if any(p.open is None for p in relevant):
            return "Unknown"
        return "Off"

    @property
    def scheduled(self) -> str:
        timers = [p for p in self.paths if p.kind == "timer"]
        if not timers:
            return "—"
        if any(p.live for p in timers):
            return "Timer active"
        if any(p.open for p in timers):
            return "Timer enabled"
        return "Timer off"

    @property
    def state_text(self) -> str:
        return STATE_TEXT[self.state]

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "name": self.name,
            "category": self.spec.get("category"),
            "purpose": self.spec.get("purpose"),
            "network_activity": self.spec.get("network"),
            "functionality_affected": self.spec.get("affects"),
            "manual_activation": self.spec.get("manual"),
            "installed": self.installed,
            "state": self.state,
            "running": self.running,
            "autostart": self.autostart,
            "scheduled": self.scheduled,
            "verified": self.verified,
            "activation_paths": [
                {"kind": p.kind, "name": p.name, "scope": p.scope,
                 "state": p.state, "open": p.open} for p in self.paths],
            "checks": [{"description": c.description, "ok": c.ok, "found": c.found}
                       for c in self.checks],
        }


# ── systemd ───────────────────────────────────────────────────────────────

def _show_units(names: list[str], user: bool) -> dict[str, dict[str, str]]:
    """LoadState/ActiveState/UnitFileState/TriggeredBy for many units in one call."""
    names = sorted(set(names))
    if not names:
        return {}
    argv = ["systemctl"] + (["--user"] if user else []) + [
        "show", "--property=Id,LoadState,ActiveState,SubState,UnitFileState,TriggeredBy,Triggers,"
                "ControlGroup,Slice", "--"] + names
    status, out = run(argv, timeout=20)
    result: dict[str, dict[str, str]] = {}
    if status != 0 and not out.strip():
        return result
    blocks = [b for b in out.split("\n\n") if b.strip()]
    for requested, block in zip(names, blocks):
        props = dict(line.split("=", 1) for line in block.splitlines() if "=" in line)
        result[requested] = props
    return result


def _slice_path(name: str) -> str:
    """system-cups.slice -> system.slice/system-cups.slice; the root slice -> ""."""
    stem = name[:-len(".slice")]
    if stem == "-":
        return ""
    parts = stem.split("-")
    return "/".join("-".join(parts[:count]) + ".slice" for count in range(1, len(parts) + 1))


def unit_cgroup(name: str, props: dict[str, str], base: str | None = "") -> str:
    """The cgroup of a service's processes, as a path below the cgroup root — where they
    are, or where systemd will put them once it runs. base: the cgroup of the user manager,
    for a user's unit; None where that is not known, and then only a running unit has a
    place. "" for what has no processes of its own, and where systemd did not say:
    nothing is made up."""
    if not name.endswith(".service"):
        return ""
    running = _a_cgroup(props.get("ControlGroup"))
    if running:
        return running
    home = props.get("Slice") or ""
    if base is None or not isinstance(home, str) or not home.endswith(".slice"):
        return ""
    # Asked for under another name (an alias, as bus activation uses them): the cgroup is
    # that of the unit itself, which systemd names in "Id".
    own = props.get("Id")
    if isinstance(own, str) and own.endswith(".service"):
        name = own
    return _a_cgroup("/".join(part for part in (base.strip("/"), _slice_path(home), name) if part))


def _unit_path(name: str, scope: str, table: dict[str, dict[str, str]],
               base: str | None = "") -> ActivationPath | None:
    path = _unit_state(name, scope, table)
    if path is not None:
        props = table.get(name) or {}
        path.cgroup = unit_cgroup(name, props, base)
        if not path.cgroup and not name.endswith(".service"):
            # A timer, a socket, a path: what matters is the service it starts.
            started = next((unit for unit in str(props.get("Triggers", "")).split()
                            if unit.endswith(".service")), "")
            path.cgroup = unit_cgroup(started, table.get(started) or {}, base)
    return path


def _unit_state(name: str, scope: str, table: dict[str, dict[str, str]]) -> ActivationPath | None:
    props = table.get(name)
    kind = name.rsplit(".", 1)[-1]
    if props is None:
        return ActivationPath(kind, name, scope, "unknown", None)
    load, active = props.get("LoadState", ""), props.get("ActiveState", "")
    file_state = props.get("UnitFileState", "")
    if load == "not-found":
        return None
    if load == "masked":
        return ActivationPath(kind, name, scope, "masked", False)
    # A oneshot service that has finished is "active (exited)": not running.
    live = active in _LIVE_STATES and props.get("SubState") != "exited"
    if live:
        return ActivationPath(kind, name, scope, "active", True, True)
    if file_state in _AUTO_STATES:
        return ActivationPath(kind, name, scope, file_state, True)
    triggers = [t for t in props.get("TriggeredBy", "").split() if t]
    for trigger in triggers:
        tprops = table.get(trigger)
        if tprops is None:
            return ActivationPath(kind, name, scope, f"{file_state or 'inactive'}, trigger {trigger} unknown", None)
        if tprops.get("LoadState") == "masked":
            continue
        if tprops.get("ActiveState") in _LIVE_STATES or tprops.get("UnitFileState") in _AUTO_STATES:
            return ActivationPath(kind, name, scope, f"triggered by {trigger}", True)
    return ActivationPath(kind, name, scope, file_state or "inactive", False)


def _triggers(names: list[str], user: bool) -> list[str]:
    """Second pass: units that trigger the listed ones (so their state is known too), and
    the services the listed ones start (so it is known where those would run)."""
    table = _show_units(names, user)
    extra = set()
    for props in table.values():
        extra.update(t for t in props.get("TriggeredBy", "").split() if t)
        extra.update(t for t in props.get("Triggers", "").split() if t.endswith(".service"))
    return sorted(extra - set(names))


# ── D-Bus activation ──────────────────────────────────────────────────────

def _dbus_index(bus: str, home: bool = True) -> dict[str, dict[str, str]]:
    index: dict[str, dict[str, str]] = {}
    directories = list(_DBUS_DIRS[bus])
    if bus == "session" and home:
        directories.insert(0, os.path.expanduser("~/.local/share/dbus-1/services"))
    for directory in directories:
        for path in sorted(glob.glob(os.path.join(directory, "*.service"))):
            parser = configparser.ConfigParser(strict=False, interpolation=None)
            parser.optionxform = str
            try:
                parser.read(path, encoding="utf-8")
                section = parser["D-BUS Service"]
            except (configparser.Error, KeyError, OSError):
                continue
            name = section.get("Name")
            if name and name not in index:       # earlier directories take precedence
                index[name] = {"file": path, "systemd": section.get("SystemdService", ""),
                               "exec": section.get("Exec", "")}
    return index


def _dbus_path(name: str, bus: str, index: dict, units: dict,
               base: str | None = "") -> ActivationPath | None:
    entry = index.get(name)
    scope = "system" if bus == "system" else "user"
    if entry is None:
        return None
    if entry["exec"].strip() in ("/bin/false", "/usr/bin/false"):
        return ActivationPath("dbus", name, scope, "activation overridden", False)
    unit = entry["systemd"]
    if unit:
        props = units.get(unit)
        if props is None:
            return ActivationPath("dbus", name, scope, f"activates {unit} (state unknown)", None)
        if props.get("LoadState") == "masked":
            return ActivationPath("dbus", name, scope, f"{unit} masked", False)
        return ActivationPath("dbus", name, scope, f"activates {unit}", True,
                              cgroup=unit_cgroup(unit, props, base))
    return ActivationPath("dbus", name, scope, "activatable", True)


# ── autostart and extensions ──────────────────────────────────────────────

def _desktop_hidden(path: str) -> bool | None:
    text = read_text(path)
    if text is None:
        return None
    hidden = re.search(r"^Hidden\s*=\s*true\s*$", text, re.M | re.I)
    disabled = re.search(r"^X-GNOME-Autostart-enabled\s*=\s*false\s*$", text, re.M | re.I)
    return bool(hidden or disabled)


def _autostart_path(name: str, user_hidden: bool | None) -> ActivationPath | None:
    """user_hidden: the desktop user's own override (None = none, or not known)."""
    system = _desktop_hidden(f"/etc/xdg/autostart/{name}")
    if system is None:
        return None
    if system:
        return ActivationPath("autostart", name, "system", "hidden system-wide", False)
    if user_hidden:
        return ActivationPath("autostart", name, "user", "hidden for this user only", False)
    return ActivationPath("autostart", name, "system", "starts at login", True)


_EXTENSION_DIRS = ("/usr/share/gnome-shell/extensions", "~/.local/share/gnome-shell/extensions")


def _extension_fact(uuid: str) -> dict:
    """Presence and shell state of an extension, asked from inside the session."""
    present = any(os.path.isdir(os.path.join(os.path.expanduser(base), uuid))
                  for base in _EXTENSION_DIRS)
    state = None
    if present:
        try:
            import gi
            gi.require_version("Gio", "2.0")
            from gi.repository import Gio, GLib
            bus = Gio.bus_get_sync(Gio.BusType.SESSION, None)
            reply = bus.call_sync(
                "org.gnome.Shell.Extensions", "/org/gnome/Shell/Extensions",
                "org.gnome.Shell.Extensions", "GetExtensionInfo",
                GLib.Variant("(s)", (uuid,)), GLib.VariantType("(a{sv})"),
                # The Extensions name is a local, bus-activated helper of the shell.
                Gio.DBusCallFlags.NONE, 3000, None)
            state = int(reply.unpack()[0].get("state", 0))
        except Exception:
            state = None
    return {"present": present, "state": state}


def _extension_path(uuid: str, fact: dict | None) -> ActivationPath | None:
    if fact is None:                       # no session could be asked
        if not os.path.isdir(os.path.join(_EXTENSION_DIRS[0], uuid)):
            return None
        return ActivationPath("extension", uuid, "user", "no desktop session to ask", None)
    if not fact.get("present"):
        return None
    state = fact.get("state")
    if not isinstance(state, int):
        return ActivationPath("extension", uuid, "user", "shell not reachable", None)
    if state == 1:
        return ActivationPath("extension", uuid, "user", "active", True, True)
    return ActivationPath("extension", uuid, "user", "inactive", False)


# ── configuration checks ──────────────────────────────────────────────────

class _Context:
    """Caches query output shared by several checks."""

    def __init__(self) -> None:
        self._apt: dict[str, str] | None = None
        self._nm: configparser.ConfigParser | None | bool = False
        self._nmcli: list[tuple[str, str]] | None = None
        self._resolved: dict | None = None

    def apt(self) -> dict[str, str]:
        if self._apt is None:
            self._apt = {}
            status, out = run(["apt-config", "dump"], timeout=10)
            if status == 0:
                for line in out.splitlines():
                    match = re.match(r'^(\S+)\s+"(.*)";$', line)
                    if match:
                        self._apt[match.group(1)] = match.group(2)
        return self._apt

    def nm_config(self) -> configparser.ConfigParser | None:
        if self._nm is False:
            self._nm = None
            status, out = run(["NetworkManager", "--print-config"])
            if status == 0 and out.strip():
                parser = configparser.ConfigParser(strict=False, interpolation=None)
                try:
                    parser.read_string(out)
                    self._nm = parser
                except configparser.Error:
                    pass
        return self._nm          # type: ignore[return-value]

    def nm_connections(self) -> list[tuple[str, str]] | None:
        if self._nmcli is None:
            status, out = run(["nmcli", "-t", "-f", "TYPE,AUTOCONNECT", "connection", "show"])
            if status != 0:
                return None
            self._nmcli = [tuple(line.split(":", 1)) for line in out.splitlines() if ":" in line]
        return self._nmcli

    def resolved(self) -> dict:
        if self._resolved is None:
            self._resolved = {}
            try:
                import gi
                gi.require_version("Gio", "2.0")
                from gi.repository import Gio, GLib
                bus = Gio.bus_get_sync(Gio.BusType.SYSTEM, None)
                reply = bus.call_sync(
                    "org.freedesktop.resolve1", "/org/freedesktop/resolve1",
                    "org.freedesktop.DBus.Properties", "GetAll",
                    GLib.Variant("(s)", ("org.freedesktop.resolve1.Manager",)),
                    GLib.VariantType("(a{sv})"), Gio.DBusCallFlags.NO_AUTO_START, 2000, None)
                self._resolved = reply.unpack()[0]
            except Exception:
                self._resolved = {}
        return self._resolved


def _keyfile_value(path: str, key: str) -> tuple[bool, str | None]:
    text = read_text(path)
    if text is None:
        return False, None
    match = re.search(rf"^\s*{re.escape(key)}\s*[=:]\s*(.*?)\s*$", text, re.M)
    return True, match.group(1).strip("\"'") if match else None


def _run_check(check: dict, ctx: _Context) -> CheckResult:
    kind = check.get("type")
    if kind == "keyfile":
        exists, value = _keyfile_value(check["path"], check["key"])
        description = f"{check['path']}: {check['key']} = {check['want']}"
        if not exists:
            ok = True if check.get("missing_ok") else False
            return CheckResult(description, ok, "file absent")
        return CheckResult(description, value == str(check["want"]),
                           f"{check['key']}={value}" if value is not None else "key not set")
    if kind == "file_exists":
        present = os.path.exists(check["path"])
        return CheckResult(f"{check['path']} exists", present, "present" if present else "absent")
    if kind == "file_absent_or_empty":
        path = os.path.expanduser(check["path"])
        try:
            empty = os.path.getsize(path) == 0
        except OSError:
            return CheckResult(f"{check['path']} has no entries", True, "absent")
        return CheckResult(f"{check['path']} has no entries", empty, "empty" if empty else "has entries")
    if kind == "apt_config":
        values = ctx.apt()
        description = f"{check['key']} = {check['want']}"
        if not values:
            return CheckResult(description, None, "apt-config not readable")
        found = values.get(check["key"], "")
        return CheckResult(description, found in (str(check["want"]), ""), f'"{found}"')
    if kind == "snap_refresh_held":
        status, out = run(["snap", "refresh", "--time"], timeout=10)
        if status != 0:
            return CheckResult("Snap refresh held", None, "snapd not reachable")
        hold = next((l.split(":", 1)[1].strip() for l in out.splitlines() if l.startswith("hold:")), "")
        nxt = next((l.split(":", 1)[1].strip() for l in out.splitlines() if l.startswith("next:")), "")
        return CheckResult("Snap refresh held", bool(hold),
                           f"held until {hold}" if hold else f"next refresh {nxt or 'scheduled'}")
    if kind == "nm_connectivity_disabled":
        parser = ctx.nm_config()
        if parser is None:
            return CheckResult("Connectivity check disabled", None, "NetworkManager config not readable")
        section = parser["connectivity"] if parser.has_section("connectivity") else {}
        uri = section.get("uri", "").strip()
        enabled = section.get("enabled", "true").strip().lower() not in ("false", "no", "0")
        active = bool(uri) and enabled
        return CheckResult("Connectivity check disabled", not active,
                           f"checks {uri}" if active else "no check URI")
    if kind == "nm_mac_randomized":
        from .. import config as configlib, macpolicy
        effective = macprobe.effective_config()
        if effective is None:
            return CheckResult("MAC randomisation configured", None, "NetworkManager config not readable")
        wanted = configlib.load_config().get("mac_randomization", {})
        found = f"scan {effective['scan']}, wifi {effective['wifi']}, ethernet {effective['ethernet']}"
        return CheckResult("MAC randomisation configured", macpolicy.satisfied(effective, wanted), found)
    if kind == "nm_no_autoconnect":
        rows = ctx.nm_connections()
        ctype = check["connection_type"]
        description = f"No auto-connecting {ctype} connections"
        if rows is None:
            return CheckResult(description, None, "NetworkManager not reachable")
        count = sum(1 for t, auto in rows if t == ctype and auto == "yes")
        return CheckResult(description, count == 0, f"{count} auto-connecting")
    if kind == "no_enabled_instances":
        pattern = check["template"] + "*"
        status, out = run(["systemctl", "list-unit-files", pattern,
                           "--state=enabled,enabled-runtime", "--no-legend", "--no-pager"])
        files = [l for l in out.splitlines() if l.strip()] if status == 0 else []
        status, out = run(["systemctl", "list-units", pattern, "--state=active",
                           "--no-legend", "--no-pager"])
        live = [l for l in out.splitlines() if l.strip()] if status == 0 else []
        count = len(files) + len(live)
        return CheckResult(f"No enabled {check['template']} instances", count == 0, f"{count} found")
    if kind == "resolved_property":
        value = ctx.resolved().get(check["property"])
        description = f"systemd-resolved {check['property']} = {check['want']}"
        if value is None:
            return CheckResult(description, None, "systemd-resolved not reachable")
        return CheckResult(description, str(value) == str(check["want"]), str(value))
    if kind == "resolved_no_fallback":
        props = ctx.resolved()
        if "FallbackDNS" not in props:
            return CheckResult("No fallback DNS servers", None, "systemd-resolved not reachable")
        count = len(props["FallbackDNS"])
        return CheckResult("No fallback DNS servers", count == 0, f"{count} fallback servers")
    if kind in ("gsettings", "gsettings_not"):
        try:
            import gi
            gi.require_version("Gio", "2.0")
            from gi.repository import Gio
            source = Gio.SettingsSchemaSource.get_default()
            schema = source.lookup(check["schema"], True) if source else None
            if schema is None or not schema.has_key(check["key"]):
                return CheckResult(f"{check['schema']} {check['key']}", None, "schema not installed")
            value = Gio.Settings.new(check["schema"]).get_value(check["key"]).unpack()
        except Exception:
            return CheckResult(f"{check['schema']} {check['key']}", None, "not readable")
        if kind == "gsettings":
            return CheckResult(f"{check['schema']} {check['key']} = {check['want']}",
                               value == check["want"], str(value))
        return CheckResult(f"{check['schema']} {check['key']} is not {check['value']}",
                           value != check["value"], str(value))
    if kind == "rfkill_blocked":
        state = rfkill.radio_state(check["radio"])
        return CheckResult(f"{check['radio']} radio blocked", state != rfkill.ON, rfkill.STATE_TEXT[state])
    if kind == "insights_consent":
        files = glob.glob(os.path.expanduser("~/.config/ubuntu-insights/*consent.toml"))
        if not files:
            return CheckResult("Ubuntu Insights consent withheld", None, "no consent recorded for this user")
        granted = [os.path.basename(f) for f in files
                   if re.search(r"^consent_state\s*=\s*true", read_text(f, "") or "", re.M)]
        return CheckResult("Ubuntu Insights consent withheld", not granted,
                           f"consent given: {', '.join(granted)}" if granted else "consent withheld")
    if kind == "firefox_policies":
        from .. import harden
        description = "Firefox policy set"
        text = read_text(harden.FIREFOX_POLICIES)
        if text is None:
            return CheckResult(description, False, "no policy file")
        try:
            policies = json.loads(text)["policies"]
            if not isinstance(policies, dict):
                raise ValueError
        except (ValueError, KeyError, TypeError):
            return CheckResult(description, None, "policy file not parseable")
        different = harden.policy_differences(harden.firefox_policies(), policies)
        return CheckResult(description, not different,
                           "all set" if not different else "not as configured: " + ", ".join(different[:6]))
    return CheckResult(f"unsupported check '{kind}'", None, "not evaluated")


# ── installed software ────────────────────────────────────────────────────

def _installed(spec: dict, snaps: set[str] | None) -> bool:
    packages, wanted_snaps = spec.get("packages") or [], spec.get("snaps") or []
    if not packages and not wanted_snaps:
        return True
    if any(package_installed(p) for p in packages):
        return True
    return bool(snaps) and any(s in snaps for s in wanted_snaps)


def installed_snaps() -> set[str] | None:
    """Snap names from /snap (no snapd query needed); None if snaps are absent."""
    base = Path("/snap")
    try:
        return {p.name for p in base.iterdir() if p.is_dir() and p.name not in ("bin", "README")}
    except OSError:
        return None


# ── session facts ─────────────────────────────────────────────────────────

# Checks that describe one user's session rather than the system.
USER_CHECKS = {"gsettings", "gsettings_not", "insights_consent"}
NO_USER: dict = {"available": False, "reason": "no desktop user session to inspect"}


def _user_check(check: dict) -> bool:
    return check.get("type") in USER_CHECKS or str(check.get("path", "")).startswith("~")


def _check_subject(check: dict) -> str:
    if "schema" in check:
        return f"{check['schema']} {check.get('key', '')}".strip()
    return str(check.get("path") or check.get("type"))


def _enabled_timers(user: bool) -> list[str] | None:
    status, out = run(["systemctl", *(["--user"] if user else []), "list-unit-files",
                       "--type=timer", "--state=enabled,enabled-runtime",
                       "--no-legend", "--no-pager"])
    if status != 0:
        return None
    return [line.split()[0] for line in out.splitlines() if line.split()]


def user_facts(catalog: dict) -> dict:
    """Everything the audit needs from the current user's session, as plain JSON data.

    Must run as the desktop user, inside (or attached to) that user's session.
    """
    components = catalog.get("components", [])
    session = _dbus_index("session")
    units = [u for c in components for u in c.get("user_units", [])]
    for component in components:
        for name in component.get("dbus_session", []):
            unit = session.get(name, {}).get("systemd")
            if unit:
                units.append(unit)
    units += _triggers(units, user=True)
    ctx = _Context()
    checks = {}
    for component in components:
        for index, check in enumerate(component.get("checks", [])):
            if _user_check(check):
                checks[f"{component['id']}/{index}"] = asdict(_run_check(check, ctx))
    return {
        "available": True,
        "user": os.environ.get("USER") or str(os.getuid()),
        # Where this user's units run, and where the shell (and so every extension) does.
        "manager_cgroup": _manager_cgroup(),
        "shell_cgroup": _shell_cgroup(),
        # Where the session bus runs: the classic daemon starts a program asked for by bus
        # name as its own child, in its own cgroup.
        "bus_cgroups": sorted({props.get("ControlGroup", "") for props in _show_units(
            ["dbus.service", "dbus-broker.service"], user=True).values() if props.get("ControlGroup")}),
        "units": _show_units(units, user=True),
        "dbus": session,
        "autostart_hidden": {name: _desktop_hidden(os.path.expanduser(f"~/.config/autostart/{name}"))
                             for c in components for name in c.get("autostart", [])},
        "extensions": {uuid: _extension_fact(uuid)
                       for c in components for uuid in c.get("extensions", [])},
        "checks": checks,
        "timers": _enabled_timers(user=True),
    }


def _manager_cgroup() -> str:
    """The cgroup of this user's service manager; "" if it did not say."""
    status, out = run(["systemctl", "--user", "show", "--property=ControlGroup", "--value"], timeout=10)
    return out.strip() if status == 0 else ""


def _shell_cgroup() -> str:
    """The cgroup the desktop shell runs in, asked of the session bus; "" if not known."""
    try:
        import gi
        gi.require_version("Gio", "2.0")
        from gi.repository import Gio, GLib
        bus = Gio.bus_get_sync(Gio.BusType.SESSION, None)
        reply = bus.call_sync(
            "org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus",
            "GetConnectionUnixProcessID", GLib.Variant("(s)", ("org.gnome.Shell",)),
            GLib.VariantType("(u)"), Gio.DBusCallFlags.NONE, 2000, None)
        for line in (read_text(f"/proc/{reply.unpack()[0]}/cgroup") or "").splitlines():
            if line.startswith("0::"):
                return line[3:].strip()
    except Exception:
        pass
    return ""


def _a_cgroup(value) -> str:
    """A cgroup path out of the session facts — data from a less privileged process — or ""."""
    if not isinstance(value, str):
        return ""
    path = value.strip("/")
    parts = path.split("/")
    if not path or len(parts) > 16 or any(
            part in (".", "..") or not re.match(r"^[A-Za-z0-9:_.@\\-]{1,255}\Z", part) for part in parts):
        return ""
    return path


def gather_user_facts(catalog: dict) -> dict:
    """Session facts of the desktop user, whoever is running the audit."""
    if os.geteuid() != 0:
        return user_facts(catalog)
    target = invoking_user()
    if target is None:
        return NO_USER
    user, uid = target
    argv = session_argv(user, uid, [sys.executable, "-P", "-m", "privacyos.probe.services", "--user-facts"],
                        extra_env={"PYTHONPATH": str(paths.ROOT / "lib")})
    try:
        done = subprocess.run(argv, input=json.dumps(catalog), capture_output=True, text=True,
                              timeout=90, check=False)
        data = json.loads(done.stdout)
        if not isinstance(data, dict) or data.get("available") is not True:
            raise ValueError("unexpected reply")
    except Exception as exc:               # session gone, runuser missing, bad reply
        return {"available": False, "reason": f"could not query the session of {user}: {exc}"}
    data["user"] = user
    return data


def _dict(value) -> dict:
    return value if isinstance(value, dict) else {}


# ── evaluation ────────────────────────────────────────────────────────────

def audit(catalog: dict, facts: dict | None = None) -> list[ComponentStatus]:
    """Evaluate every component of the catalogue. Read-only.

    facts: session facts from gather_user_facts(); gathered here when omitted.
    They may come from a less privileged process and are treated as data.
    """
    if facts is None:
        facts = gather_user_facts(catalog)
    session_known = facts.get("available") is True
    reason = str(facts.get("reason") or NO_USER["reason"])
    components = catalog.get("components", [])
    session_index = _dict(facts.get("dbus")) if session_known else _dbus_index("session", home=False)
    dbus = {"system": _dbus_index("system"), "session": session_index}

    system_units = [u for c in components for u in (*c.get("units", []), *c.get("through", []))]
    for component in components:
        for name in component.get("dbus_system", []):
            unit = dbus["system"].get(name, {}).get("systemd")
            if unit:
                system_units.append(unit)
    system_units += _triggers(system_units, user=False)
    tables = {"system": _show_units(system_units, user=False),
              "user": _dict(facts.get("units")) if session_known else {}}
    user_hidden = _dict(facts.get("autostart_hidden")) if session_known else {}
    extension_facts = _dict(facts.get("extensions")) if session_known else {}
    user_checks = _dict(facts.get("checks")) if session_known else {}

    snaps = installed_snaps()
    ctx = _Context()
    # Where a user's units run: below that user's manager. Not known: None, not the top.
    bases = {"system": "", "user": (_a_cgroup(facts.get("manager_cgroup")) or None) if session_known else None}
    shell = _a_cgroup(facts.get("shell_cgroup")) if session_known else ""
    told = facts.get("bus_cgroups") if session_known else None
    session_bus = sorted({_a_cgroup(place) for place in told if _a_cgroup(place)}) if isinstance(told, list) else []
    results = []
    for spec in components:
        status = ComponentStatus(spec=spec, installed=_installed(spec, snaps))
        status.app_ids = [str(app) for app in spec.get("apps", [])]
        for scope, key in (("system", "units"), ("user", "user_units")):
            for name in spec.get(key, []):
                path = _unit_path(name, scope, tables[scope], bases[scope])
                if path is not None:
                    status.paths.append(path)
                    if path.open is not False and not path.cgroup:
                        status.unattributed.append(name)
        for bus, key in (("system", "dbus_system"), ("session", "dbus_session")):
            scope = "system" if bus == "system" else "user"
            for name in spec.get(key, []):
                path = _dbus_path(name, bus, dbus[bus], tables[scope], bases[scope])
                if path is None:
                    continue
                status.paths.append(path)
                if path.open is False or path.cgroup:
                    continue
                if bus == "session" and not dbus[bus].get(name, {}).get("systemd") and session_bus:
                    # Started by the session bus itself. The broker starts a unit named
                    # after the bus name — an application of that name to the policy
                    # service; the classic daemon starts its own child, in its own cgroup.
                    # Which of the two runs is not assumed: both places are asked about.
                    status.app_ids.append(name)
                    status.through.extend(session_bus)
                else:
                    status.unattributed.append(name)
        for name in spec.get("autostart", []):
            path = _autostart_path(name, user_hidden.get(name) is True)
            if path is not None:
                status.paths.append(path)
                if path.open is not False:
                    status.app_ids.append(name.removesuffix(".desktop"))
        for uuid in spec.get("extensions", []):
            fact = extension_facts.get(uuid) if session_known else None
            path = _extension_path(uuid, fact if isinstance(fact, dict) else None)
            if path is not None:
                status.paths.append(path)
                if path.open is not False:
                    if shell:                  # an extension is code inside the shell
                        status.through.append(shell)
                    else:
                        status.unattributed.append(uuid)
        for name in spec.get("through", []):
            place = unit_cgroup(name, tables["system"].get(name) or {})
            if place:
                status.through.append(place)
        status.app_ids = sorted(set(status.app_ids))

        if not status.installed and not status.paths:
            status.state = NOT_INSTALLED
            status.verified = True
            results.append(status)
            continue
        status.installed = True
        for index, check in enumerate(spec.get("checks", [])):
            if not _user_check(check):
                status.checks.append(_run_check(check, ctx))
                continue
            entry = user_checks.get(f"{spec['id']}/{index}")
            if not isinstance(entry, dict):
                status.checks.append(CheckResult(
                    _check_subject(check), None,
                    "not reported by the session" if session_known else reason))
                continue
            ok = entry.get("ok")
            status.checks.append(CheckResult(
                str(entry.get("description") or _check_subject(check)),
                ok if isinstance(ok, bool) else None, str(entry.get("found", ""))))

        if status.running:
            status.state = RUNNING
        elif any(p.open for p in status.paths) or any(c.ok is False for c in status.checks):
            status.state = ENABLED
        elif any(p.open is None for p in status.paths) or any(c.ok is None for c in status.checks):
            status.state = UNKNOWN
        else:
            status.state = DISABLED
            status.verified = True
        results.append(status)
    return results


def unclassified_units(catalog: dict, facts: dict | None = None) -> list[tuple[str, str]]:
    """Enabled timers that are neither in the catalogue nor known to be local.

    Returns (scope, unit). These need a human decision before the system can
    be called quiet. User timers are those of the desktop user (see audit()).
    """
    if facts is None:
        facts = gather_user_facts(catalog)
    known = set(catalog.get("known_local_units", []))
    for component in catalog.get("components", []):
        known.update(component.get("units", []))
        known.update(component.get("user_units", []))
    user_timers = facts.get("timers") if facts.get("available") is True else None
    found = []
    for scope, timers in (("system", _enabled_timers(user=False)), ("user", user_timers)):
        for unit in timers if isinstance(timers, list) else []:
            if isinstance(unit, str) and unit not in known and not unit.startswith("systemd-"):
                found.append((scope, unit))
    return found


def _main(argv: list[str]) -> int:
    """`python3 -m privacyos.probe.services --user-facts` (catalogue on stdin)."""
    if argv != ["--user-facts"]:
        print("usage: python3 -m privacyos.probe.services --user-facts < catalogue.json",
              file=sys.stderr)
        return 2
    if os.geteuid() == 0:
        print("session facts describe a desktop user; refusing to collect them as root",
              file=sys.stderr)
        return 2
    json.dump(user_facts(json.load(sys.stdin)), sys.stdout)
    return 0


if __name__ == "__main__":
    sys.exit(_main(sys.argv[1:]))
