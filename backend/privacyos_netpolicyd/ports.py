"""The engine's hands on the real system.

Each class is one port of privacyos.policy.engine.Engine. They run fixed
programs with fixed argument shapes; every variable part (an interface name, a
radio kind) has been checked by the engine against the live system first.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path

from privacyos.probe import apps as appprobe

CGROUP_ROOT = Path("/sys/fs/cgroup")
PROC_ROOT = Path("/proc")
# Where the system's own units are defined (systemd.unit(5), "System Unit Search Path"):
# also those written by generators or set up at run time. A service name found here is
# the system's, whether the service is running or not.
SYSTEM_UNIT_DIRS = tuple(Path(directory) for directory in (
    "/etc/systemd/system.control", "/run/systemd/system.control", "/run/systemd/transient",
    "/run/systemd/generator.early", "/etc/systemd/system", "/etc/systemd/system.attached",
    "/run/systemd/system", "/run/systemd/system.attached", "/run/systemd/generator",
    "/usr/local/lib/systemd/system", "/usr/lib/systemd/system", "/run/systemd/generator.late"))
SLICE_DEPTH = 4            # how far slices inside app.slice are followed


def _scope_pids(path: Path) -> set[int]:
    try:
        return {int(value) for value in (path / "cgroup.procs").read_text().split()
                if value.isdecimal()}
    except OSError:
        return set()


def _descends_from(pid: int, leader: int) -> bool:
    """Live ancestry, without trusting an executable name or a shared Chromium app id."""
    seen = set()
    for _ in range(32):
        if pid == leader:
            return True
        if pid <= 1 or pid in seen:
            return False
        seen.add(pid)
        try:
            # comm is parenthesised and can itself contain spaces and parentheses.
            fields = (PROC_ROOT / str(pid) / "stat").read_text().rpartition(")")[2].split()
            pid = int(fields[1])
        except (OSError, ValueError, IndexError):
            return False
    return False


def _chromium_origins(units: list[tuple[str, Path]]) -> dict[str, str]:
    """Electron can move its leader into app-org.chromium.Chromium-PID.scope,
    leaving other children in the desktop launch scope. Associate only that launch's
    companion: same user subtree, same live leader, and a child still in the original
    GNOME scope. A Chromium-wide alias would grant unrelated browsers and apps access.
    """
    origins: dict[int, list[tuple[str, Path]]] = {}
    for name, path in units:
        match = re.fullmatch(r"app-gnome-.+-([1-9][0-9]*)\.scope", name)
        if match:
            origins.setdefault(int(match[1]), []).append((name, path))
    result = {}
    for name, path in units:
        match = re.fullmatch(r"app-org\.chromium\.Chromium-([1-9][0-9]*)\.scope", name)
        if not match:
            continue
        leader = int(match[1])
        candidates = origins.get(leader, [])
        if len(candidates) != 1 or leader not in _scope_pids(path):
            continue
        original, origin_path = candidates[0]
        ref = appprobe.parse_cgroup(str(origin_path))
        if ref.kind == "app" and ref.app_id and any(
                _descends_from(pid, leader) for pid in _scope_pids(origin_path)):
            result[name] = ref.app_id
    return result


def _run(argv: list[str], timeout: float = 15) -> subprocess.CompletedProcess:
    return subprocess.run(argv, capture_output=True, text=True, timeout=timeout, check=False)


class IpLinks:
    """Network interfaces through iproute2.

    Interfaces in monitor mode are left out on purpose: their operation is not
    interfered with (their radio is still subject to the radio switches).

    One look at the system serves the questions of one pass (which exist,
    which are up); it is not kept longer than a moment and never across a
    change made here.
    """

    def __init__(self, cache_seconds: float = 0.3, hardware=None) -> None:
        self._cache_seconds = cache_seconds
        self._seen: tuple[float, list[dict]] | None = None
        self._hardware = hardware          # for the test namespace, which has no hardware at all

    def _links(self) -> list[dict]:
        now = time.monotonic()
        if self._seen is not None and now - self._seen[0] < self._cache_seconds:
            return self._seen[1]
        done = _run(["ip", "-j", "-d", "link", "show"])
        try:
            links = json.loads(done.stdout)
        except ValueError:
            links = []
        self._seen = (now, links)
        return links

    def names(self) -> list[str]:
        return sorted(link["ifname"] for link in self._links()
                      if link.get("link_type") not in ("loopback", "ieee802.11/radiotap")
                      and link.get("ifname") != "lo")

    def bridges(self) -> list[str]:
        return sorted(link["ifname"] for link in self._links()
                      if link.get("linkinfo", {}).get("info_kind") == "bridge")

    def physical(self, name) -> bool:
        """Whether there is hardware behind this interface (not a tunnel, bridge or other virtual one)."""
        if not isinstance(name, str) or not name or "/" in name or name in (".", ".."):
            return False
        if self._hardware is not None:
            return bool(self._hardware(name))
        return os.path.exists(f"/sys/class/net/{name}/device")

    def enabled(self, name: str) -> bool:
        return any(link.get("ifname") == name and "UP" in link.get("flags", [])
                   for link in self._links())

    def set_enabled(self, name: str, enabled: bool) -> None:
        done = _run(["ip", "link", "set", "dev", name, "up" if enabled else "down"])
        self._seen = None
        if done.returncode != 0:
            raise RuntimeError(done.stderr.strip() or f"ip link set {name} failed")


class NmSwitches:
    """NetworkManager's own switches for Wi-Fi and mobile broadband.

    They have to move with the kernel's. NetworkManager saves what it is told and sets the
    kernel's switch to that when it starts (nm-manager.c, 1.54: "Force kernel Wi-Fi/WWAN
    rfkill state to follow NM saved Wi-Fi/WWAN state"): a radio switched off in the kernel
    alone is on again when NetworkManager next starts. And with its own switch off it does
    not use a radio the kernel allows.

    One property each on its manager object. It is never started for this, and a call that
    is not answered is given up after a bounded time.
    """

    NAME = "org.freedesktop.NetworkManager"
    PATH = "/org/freedesktop/NetworkManager"
    PROPERTIES = {"wifi": "WirelessEnabled", "cellular": "WwanEnabled"}
    TIMEOUT_MS = 1500

    def __init__(self, connection) -> None:
        self._connection = connection

    def present(self) -> bool:
        """Does it have its name on the bus? Asked of the bus itself, which answers at once."""
        from gi.repository import Gio, GLib
        try:
            reply = self._connection.call_sync(
                "org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus", "NameHasOwner",
                GLib.Variant("(s)", (self.NAME,)), GLib.VariantType.new("(b)"),
                Gio.DBusCallFlags.NONE, self.TIMEOUT_MS, None)
        except GLib.Error:
            return False
        return bool(reply.unpack()[0])

    def on_appearing(self, handler) -> None:
        """Call handler() whenever it gets its name on the bus."""
        from gi.repository import Gio

        def heard(_connection, _sender, _path, _interface, _signal, parameters) -> None:
            if parameters.unpack()[2]:
                handler()
        self._watch = self._connection.signal_subscribe(
            "org.freedesktop.DBus", "org.freedesktop.DBus", "NameOwnerChanged", "/org/freedesktop/DBus",
            self.NAME, Gio.DBusSignalFlags.NONE, heard)

    def set(self, kind: str, enabled: bool) -> None:
        name = self.PROPERTIES.get(kind)
        if name is None:
            return
        from gi.repository import Gio, GLib
        try:
            self._connection.call_sync(
                self.NAME, self.PATH, "org.freedesktop.DBus.Properties", "Set",
                GLib.Variant("(ssv)", (self.NAME, name, GLib.Variant("b", bool(enabled)))),
                None, Gio.DBusCallFlags.NO_AUTO_START, self.TIMEOUT_MS, None)
        except GLib.Error as exc:
            raise RuntimeError(exc.message) from None


class RfkillRadios:
    """Radio kill switches. rfkill is global to the machine: never used in the test namespace.

    kinds() are the three with a control in the window and the panel; all_kinds() adds every
    other radio the kernel has a switch for (NFC, UWB, GPS, FM, WiMAX), under the kernel's
    name for it — for switching everything off when the computer starts.
    """

    _TYPES = {"wifi": "wlan", "bluetooth": "bluetooth", "cellular": "wwan"}
    _OTHER = ("uwb", "wimax", "gps", "fm", "nfc")       # the kernel's remaining types (linux/rfkill.h)

    def __init__(self, network=None, sysfs: str | Path = "/sys/class/rfkill") -> None:
        self._network = network            # NmSwitches, or None: the kernel's switches alone
        self._sysfs = Path(sysfs)

    def _type(self, kind: str) -> str:
        if kind in self._TYPES:
            return self._TYPES[kind]
        if kind in self._OTHER:
            return kind
        raise ValueError(f"not a kind of radio: {kind!r}")

    def _devices(self, kind: str) -> list[Path]:
        wanted = self._type(kind)
        found = []
        for device in sorted(self._sysfs.glob("rfkill*")):
            try:
                if (device / "type").read_text().strip() == wanted:
                    found.append(device)
            except OSError:
                continue
        return found

    def kinds(self) -> list[str]:
        return [kind for kind in self._TYPES if self._devices(kind)]

    def all_kinds(self) -> list[str]:
        return sorted(self.kinds() + [kind for kind in self._OTHER if self._devices(kind)])

    def enabled(self, kind: str) -> bool:
        devices = self._devices(kind)
        try:
            return bool(devices) and all((d / "soft").read_text().strip() == "0" for d in devices)
        except OSError:
            return False

    def any_on(self, kind: str) -> bool:
        """At least one adapter of this kind is not switched off. (enabled() asks whether
        the kind can be used: every switch of it open. A laptop has two for Wi-Fi.)"""
        on = False
        for device in self._devices(kind):
            try:
                on = on or (device / "soft").read_text().strip() == "0"
            except OSError:
                continue
        return on

    def network_present(self) -> bool:
        """Is NetworkManager there to be told? True also where it is not part of this at all."""
        return self._network is None or self._network.present()

    def _tell_network(self, kind: str, enabled: bool) -> None:
        if self._network is None or kind not in NmSwitches.PROPERTIES:
            return
        try:
            self._network.set(kind, enabled)
        except Exception as exc:           # the kernel's switch is moved all the same
            print(f"NetworkManager's own switch for {kind} was not moved: {exc}", file=sys.stderr)

    def set_enabled(self, kind: str, enabled: bool) -> None:
        kernel = self._type(kind)
        if not enabled:
            self._tell_network(kind, False)       # first: it then keeps it off itself
        done = _run(["rfkill", "unblock" if enabled else "block", kernel])
        if done.returncode != 0:
            raise RuntimeError(done.stderr.strip() or f"rfkill failed for {kind}")
        if enabled:
            self._tell_network(kind, True)        # or it leaves the radio unused


class ScopeApps:
    """Applications as the cgroups the desktop created for them (session-scope attribution).

    The desktop, snapd and Flatpak start every application in its own systemd
    scope below the user's app.slice. The scope's *name* tells which
    application it is. That name is chosen by whoever asked systemd for the
    scope, so this attribution holds against software that does not actively
    try to impersonate another application — a limit stated in
    SECURITY_MODEL.md and shown in the interface.

    A terminal tab is its own scope and is never covered by the terminal
    emulator's id; it can be authorised on its own as "unit:<scope name>".
    The same form names a running system service ("unit:tailscaled.service").

    Some applications get a slice of their own below app.slice, and their
    units are inside it: GNOME Terminal's server and every one of its tabs
    (app-org.gnome.Terminal.slice/vte-spawn-….scope). So it is the units that
    are looked up, through such slices, never a slice as a whole — a
    permission for the slice would cover each tab and every command in it.
    """

    def __init__(self, roots: list[str] | None = None, names: dict[str, str] | None = None,
                 cache_seconds: float = 0.1) -> None:
        self._roots = roots
        self._names = names
        self._cache_seconds = cache_seconds
        self._scanned_at = 0.0
        self._by_app: dict[str, list[str]] = {}
        self._by_unit: dict[str, str] = {}
        self._system_units: dict[str, str] = {}

    def roots(self) -> list[Path]:
        if self._roots is not None:
            return [Path(root) for root in self._roots]
        return sorted(CGROUP_ROOT.glob("user.slice/user-*.slice/user@*.service/app.slice"))

    def _scan(self) -> None:
        if time.monotonic() - self._scanned_at < self._cache_seconds:
            return
        by_app: dict[str, list[str]] = {}
        by_unit: dict[str, str] = {}
        for root in self.roots():
            units = list(self._units(root))
            origins = _chromium_origins(units)
            for name, path in units:
                relative = str(path.relative_to(CGROUP_ROOT))
                by_unit[name] = relative
                ref = appprobe.parse_cgroup(relative)
                if ref.app_id and ref.kind in ("app", "snap", "flatpak"):
                    app_id = origins.get(name, ref.app_id)
                    by_app.setdefault(app_id.lower(), []).append(relative)
        # The system's running units, through its slices too (cups.service runs in
        # system.slice/system-cups.slice).
        system = {name: str(path.relative_to(CGROUP_ROOT))
                  for name, path in self._units(CGROUP_ROOT / "system.slice")}
        self._by_app, self._by_unit, self._system_units = by_app, by_unit, system
        self._scanned_at = time.monotonic()

    @classmethod
    def _units(cls, directory: Path, depth: int = 0):
        """The scopes and services below `directory`, through the slices inside it."""
        try:
            names = sorted(entry.name for entry in os.scandir(directory)
                           if entry.is_dir(follow_symlinks=False))
        except OSError:
            return
        for name in names:
            if name.endswith(".slice"):
                if depth < SLICE_DEPTH:
                    yield from cls._units(directory / name, depth + 1)
            else:
                yield name, directory / name

    def _system_service(self, name: str) -> bool:
        """Is this the name of a service of the system's — running, or merely defined,
        by itself or as an instance of a template (postgresql@18-main.service)?"""
        if name in self._system_units:
            return True
        names = [name]
        if "@" in name:
            names.append(name.split("@", 1)[0] + "@.service")
        return any((directory / candidate).exists() or (directory / candidate).is_symlink()
                   for directory in SYSTEM_UNIT_DIRS for candidate in names)

    def cgroups(self, app_id: str) -> list[str]:
        self._scan()
        if app_id.startswith("unit:"):
            name = app_id[5:]
            if name.endswith(".service") and self._system_service(name):
                # The system's service, and only that: its unit name is root's to give. A
                # unit of the same name in somebody's session does not get what was meant
                # for it — nor while the real one is not running.
                path = self._system_units.get(name)
                return [path] if path else []
            path = self._by_unit.get(name)
            return [path] if path else []
        return list(self._by_app.get(app_id.lower(), []))

    def known(self) -> dict[str, str]:
        self._scan()
        if self._names is not None:
            names = dict(self._names)
        else:
            names = {app.app_id: app.name for app in appprobe.installed_apps()}
        lowered = {key.lower() for key in names}
        for app_id in self._by_app:
            if app_id not in lowered:
                names[app_id] = app_id
        for unit, relative in self._by_unit.items():
            if appprobe.parse_cgroup(relative).kind == "terminal-tab":
                names[f"unit:{unit}"] = f"Terminal tab {unit.rsplit('-', 1)[-1][:8].removesuffix('.scope')}"
        return names

    def terminal_tabs(self, uid: int | None = None) -> list[str]:
        """The unit names of the terminal tabs open now — of one user, where one is named."""
        self._scan()
        owner = f"user.slice/user-{uid}.slice/" if uid is not None else ""
        return sorted(unit for unit, relative in self._by_unit.items()
                      if relative.startswith(owner)
                      and appprobe.parse_cgroup(relative).kind == "terminal-tab")

    def exists(self, cgroup: str) -> bool:
        return (CGROUP_ROOT / cgroup).is_dir()


def resolver_upstreams(path: str = "/run/systemd/resolve/resolv.conf") -> list[str]:
    """The upstream DNS servers systemd-resolved currently uses (no query is made)."""
    servers = []
    try:
        lines = Path(path).read_text(encoding="utf-8").splitlines()
    except OSError:
        return servers
    for line in lines:
        fields = line.split()
        if len(fields) >= 2 and fields[0] == "nameserver":
            servers.append(fields[1].split("%", 1)[0])
    return servers


class SystemdWatchdog:
    """The independent rollback timer: a transient systemd timer outside the service.

    arm() is called *before* a change on trial is made. If the service is
    later unable to act, the timer still fires and privacy-os-rollback restores
    connectivity from the restore file. Works without the desktop.
    """

    def __init__(self, executor: str = "/usr/lib/privacy-os/privacy-os-rollback",
                 restore_file: str = "/run/privacy-os/restore.json",
                 unit: str = "privacy-os-rollback") -> None:
        self.executor, self.restore_file, self.unit = executor, Path(restore_file), unit

    def _write(self, restore: dict) -> None:
        """Atomically, and private from the first byte: the record holds who may reach what."""
        self.restore_file.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
        temporary = self.restore_file.with_suffix(".tmp")
        descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            os.fchmod(handle.fileno(), 0o600)          # also if a file of that name was left behind
            handle.write(json.dumps(restore) + "\n")
        os.replace(temporary, self.restore_file)

    def update(self, restore: dict) -> None:
        """Replace the record of a trial that is running. The timer itself is not touched."""
        if self.restore_file.exists():
            self._write(restore)

    def arm(self, seconds: int, restore: dict) -> None:
        self._write(restore)
        _run(["systemctl", "stop", f"{self.unit}.timer"])
        done = _run(["systemd-run", "--quiet", "--collect", f"--unit={self.unit}",
                     f"--on-active={int(seconds)}", "--timer-property=AccuracySec=1s",
                     self.executor, str(self.restore_file)])
        if done.returncode != 0:
            # Without the backstop the change must not go ahead.
            raise RuntimeError(f"the rollback timer could not be armed: {done.stderr.strip()}")

    def disarm(self) -> None:
        _run(["systemctl", "stop", f"{self.unit}.timer"])
        try:
            self.restore_file.unlink()
        except OSError:
            pass
