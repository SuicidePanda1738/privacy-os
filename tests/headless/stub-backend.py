#!/usr/bin/env python3
"""TEST DOUBLE of the network policy service. For interface tests only.

It answers on the private session bus of the headless test shell with a
scripted status and records the calls it receives. It enforces NOTHING and
must never be installed: a status of "enforced" from this program is a prop
for checking what the panel and the application draw.

    stub-backend.py CALL_LOG [rollback_seconds]
"""

import os
import sys
from pathlib import Path

import gi
gi.require_version("Gio", "2.0")
from gi.repository import Gio, GLib  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "lib"))
from privacyos import macpolicy, vpn  # noqa: E402  (the real parser: the double keeps summaries, never keys)

NAME, PATH = "org.privacyos.NetPolicy1", "/org/privacyos/NetPolicy1"
ERROR = "org.privacyos.NetPolicy1.Error.Failed"
log = Path(sys.argv[1])
state = {
    "version": "test-double", "profile": "development", "mode": "controlled",
    "resume_mode": "controlled", "previous_mode": "", "firewall": "active", "enforced": True, "error": "",
    "internet": "controlled", "authorized_apps": 1, "maintenance_remaining": 0, "vpn": "",
    "kill_switch": False, "mac_randomization": "partial",
    "mac_wifi": "per-connection", "mac_ethernet": "off", "mac_scan": True,
    "mac_strict": True, "mac_guard": [], "lookups_guarded": True,
    "rollback_remaining": int(sys.argv[2]) if len(sys.argv) > 2 else 45,
    "local_subnets": [],
    "capabilities": ["set-mode", "maintenance", "emergency", "interfaces", "radios",
                     "app-permissions", "confirm", "deactivate", "activity-log", "vpn", "mac", "reach",
                     "vpn-system-import"],
}
tunnels: dict[str, dict] = {}
# POS_STUB_MODE=none: start the way a fresh development installation does — nothing enforced.
if os.environ.get("POS_STUB_MODE") == "none":
    state.update(mode="none", firewall="inactive", enforced=False, internet="open", authorized_apps=0,
                 rollback_remaining=0, lookups_guarded=False)
# POS_STUB_PERMITTED="cgroup,…": the cgroups this double says hold an internet permission.
PERMITTED = {name for name in os.environ.get("POS_STUB_PERMITTED", "").split(",") if name}
# POS_STUB_OLD=1: answer as a service from before Reach existed.
if os.environ.get("POS_STUB_OLD"):
    state["capabilities"].remove("reach")
    del state["lookups_guarded"]
# POS_STUB_DENY="Method,…": refuse these the way the real service does when polkit says no.
DENIED = {name for name in os.environ.get("POS_STUB_DENY", "").split(",") if name}


def variant(value):
    if isinstance(value, bool):
        return GLib.Variant("b", value)
    if isinstance(value, int):
        return GLib.Variant("u", value)
    if isinstance(value, list):
        return GLib.Variant("as", value)
    return GLib.Variant("s", value)


def status():
    return GLib.Variant("(a{sv})", ({k: variant(v) for k, v in state.items()},))


permissions = {"unit:ptyxis-spawn-0a0b0c0d-test.scope": "blocked"}
# Made-up entries (documentation addresses) for drawing the blocked-attempts table.
activity = [
    {"first_seen": 1797000000, "last_seen": 1797000090, "count": 7, "direction": "out", "proto": "tcp",
     "src": "192.0.2.20", "sport": 50000, "dst": "203.0.113.10", "dport": 443, "interface": "wlp2s0",
     "uid": 1000, "app_id": "example-browser", "unit": "app-gnome-example-1.scope", "cgroup": "x"},
    {"first_seen": 1797000050, "last_seen": 1797000050, "count": 1, "direction": "out", "proto": "udp",
     "src": "192.0.2.20", "sport": 40000, "dst": "198.51.100.53", "dport": 53, "interface": "wlp2s0",
     "uid": 1000, "app_id": "", "unit": "", "cgroup": ""},
]


def listing():
    entries = [{"app_id": variant(app), "name": variant(app), "level": variant(level),
                "temporary": variant(False), "expires": variant(0), "running": variant(True),
                "enforcement": variant("enforced")} for app, level in sorted(permissions.items())]
    return GLib.Variant("(aa{sv})", (entries,))


# POS_STUB_DELAY="Method=seconds,…": answer these methods late, the way the real service does
# while polkit is waiting for the user to type a password.
DELAYS = {name: int(seconds) for name, _, seconds in
          (item.partition("=") for item in os.environ.get("POS_STUB_DELAY", "").split(",") if item)}


def on_call(connection, sender, path, iface, method, parameters, invocation):
    with log.open("a") as handle:
        handle.write(f"{method} {parameters.unpack() if parameters else ()}\n")
    delay = DELAYS.get(method, 0)
    if delay:
        GLib.timeout_add_seconds(delay, lambda: answer(connection, method, parameters, invocation) or False)
        return
    answer(connection, method, parameters, invocation)


def answer(connection, method, parameters, invocation):
    if method in DENIED:
        invocation.return_dbus_error("org.freedesktop.DBus.Error.AccessDenied", "Not authorised.")
        return
    if method == "GetStatus":
        invocation.return_value(status())
        return
    if method == "ListAppPermissions":
        invocation.return_value(listing())
        return
    if method == "Reach":
        if "reach" not in state["capabilities"]:
            invocation.return_dbus_error("org.freedesktop.DBus.Error.UnknownMethod", method)
            return
        # A cgroup or "app:<id>": permitted where the test says so, or — for an application —
        # where a permission was given to it through this double (SetAppPermission).
        def given(subject: str) -> str:
            if state["mode"] == "none":
                return "unenforced"
            if subject in PERMITTED:
                return "internet"
            level = permissions.get(subject[4:], "blocked") if subject.startswith("app:") else "blocked"
            return level
        answers = [given(subject) for subject in parameters.unpack()[0]]
        invocation.return_value(GLib.Variant("(as)", (answers,)))
        return
    if method == "GetActivity":
        entries = [{k: variant(v) for k, v in entry.items()} for entry in activity]
        invocation.return_value(GLib.Variant("(aa{sv})", (entries,)))
        return
    if method == "ListTunnels":
        import time
        entries = [{k: variant(v) for k, v in dict(
            entry, active=name == state["vpn"],
            handshake=int(time.time()) - 12 if name == state["vpn"] else 0).items()}
            for name, entry in sorted(tunnels.items())]
        invocation.return_value(GLib.Variant("(aa{sv})", (entries,)))
        return
    if method == "ListSystemTunnels":
        invocation.return_value(GLib.Variant("(as)", (["office", "travel"],)))
        return
    if method == "ImportSystemTunnel":
        name = parameters.unpack()[0]
        if name not in ("office", "travel") or name in tunnels:
            invocation.return_dbus_error(ERROR, "Configuration unavailable or already imported.")
            return
        # A made-up configuration: this double must never open the host's /etc/wireguard.
        config = vpn.parse("[Interface]\nPrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n"
                           "Address = 10.8.0.2/32\n[Peer]\n"
                           "PublicKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAE=\n"
                           "Endpoint = 203.0.113.7:51820\nAllowedIPs = 0.0.0.0/0\n")
        tunnels[name] = config.summary(name)
        invocation.return_value(GLib.Variant("(as)", ([],)))
        connection.emit_signal(None, PATH, NAME, "StatusChanged", status())
        return
    if method == "ImportTunnel":
        name, index = parameters.unpack()
        try:
            handles = invocation.get_message().get_unix_fd_list()
            with os.fdopen(handles.get(index), "r", encoding="utf-8") as handle:
                config = vpn.parse(handle.read())
            vpn.check_name(name)
            if name in tunnels:
                raise vpn.VpnError(f"a tunnel named {name} already exists; remove it first")
        except (vpn.VpnError, AttributeError, GLib.Error) as exc:
            invocation.return_dbus_error(ERROR, str(exc))
            return
        tunnels[name] = config.summary(name)
        invocation.return_value(GLib.Variant("(as)", (list(config.ignored),)))
        connection.emit_signal(None, PATH, NAME, "StatusChanged", status())
        return
    if method in ("ConnectTunnel", "RemoveTunnel"):
        name = parameters.unpack()[0]
        problem = ("" if name in tunnels else f"there is no tunnel named {name}")
        if not problem and method == "ConnectTunnel" and state["vpn"]:
            problem = f"The tunnel {state['vpn']} is connected; disconnect it first."
        if not problem and method == "RemoveTunnel" and state["vpn"] == name:
            problem = "Disconnect the tunnel before removing it."
        if problem:
            invocation.return_dbus_error(ERROR, problem)
            return
        if method == "ConnectTunnel":
            state["vpn"] = name
        else:
            del tunnels[name]
    if method == "SetMacPolicy":
        wifi, ethernet, scan = parameters.unpack()
        if wifi not in macpolicy.MODES or ethernet not in macpolicy.MODES:
            invocation.return_dbus_error(ERROR, f"Not a MAC randomisation policy: {wifi!r}, {ethernet!r}")
            return
        randomised = [mode != "off" for mode in (wifi, ethernet)]
        state.update(mac_wifi=wifi, mac_ethernet=ethernet, mac_scan=scan,
                     mac_randomization="on" if all(randomised) else "partial" if any(randomised) else "off")
        invocation.return_value(GLib.Variant("(as)", ([
            "An interface uses the policy the next time it connects; nothing was reconnected."],)))
        connection.emit_signal(None, PATH, NAME, "StatusChanged", status())
        return
    if method == "RegenerateMac":
        name = parameters.unpack()[0]
        if name == "wlp7s0":            # the case a page cannot see for itself; the service looks
            invocation.return_dbus_error(
                ERROR, "The saved connection home on wlp7s0 sets its own address (permanent); "
                       "the policy does not decide it.")
            return
        invocation.return_value(GLib.Variant("(as)", ([
            f"{name} is being reconnected to take a new address; connections open over it are "
            f"interrupted. The address in use is shown on the MAC Randomization page (and by: "
            f"ip link show {name})."],)))
        return
    if method == "DisconnectTunnel":
        if state["mode"] == "vpn":
            invocation.return_dbus_error(
                ERROR, "Leave VPN Only first: in that mode nothing may leave outside the tunnel.")
            return
        state["vpn"] = ""
    if method == "ClearActivity":
        del activity[:]
    if method == "SetApprovedSubnets":
        state["local_subnets"] = list(parameters.unpack()[0])
    if method == "SetAppPermission":
        app, level, _options = parameters.unpack()
        permissions[app] = level
        state["authorized_apps"] = sum(1 for value in permissions.values() if value != "blocked")
    if os.environ.get("POS_STUB_POWER"):
        if method == "SetMode":
            mode = parameters.unpack()[0]
            if mode == "vpn" and not state["vpn"]:
                invocation.return_dbus_error(ERROR, "VPN Only needs a configured tunnel.")
                return
            state.update(mode=mode, previous_mode="", firewall="active", enforced=True,
                         internet=mode, maintenance_remaining=0, rollback_remaining=45)
        elif method == "StartMaintenance":
            state.update(previous_mode=state["mode"], mode="maintenance", maintenance_remaining=600)
        elif method == "Deactivate":
            if state["mode"] != "none":
                state["resume_mode"] = state["previous_mode"] if state["mode"] == "maintenance" else state["mode"]
            state.update(mode="none", previous_mode="", firewall="inactive", enforced=False,
                         internet="open", maintenance_remaining=0, rollback_remaining=0)
    if method == "ConfirmChange":
        state["rollback_remaining"] = 0
    elif method == "RevertChange":
        state.update(rollback_remaining=0, mode="none", firewall="inactive", enforced=False,
                     internet="open", authorized_apps=0)
    invocation.return_value(None)
    connection.emit_signal(None, PATH, NAME, "StatusChanged", status())


connection = Gio.bus_get_sync(Gio.BusType.SESSION, None)
xml = (ROOT / "backend/dbus/org.privacyos.NetPolicy1.xml").read_text()
connection.register_object(PATH, Gio.DBusNodeInfo.new_for_xml(xml).interfaces[0], on_call, None, None)
Gio.bus_own_name_on_connection(connection, NAME, Gio.BusNameOwnerFlags.NONE, None, None)
GLib.MainLoop().run()
