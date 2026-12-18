"""The D-Bus object of the network policy service.

Each call is (1) matched to a polkit action, (2) authorised for the calling
process, (3) handed to the engine, which validates its arguments against the
live system. Nothing here builds a command line or a firewall rule; refusals
come back as org.privacyos.NetPolicy1.Error.Refused with a reason for the user.
"""

from __future__ import annotations

import os
import stat
import sys
import traceback

import gi
gi.require_version("Gio", "2.0")
from gi.repository import Gio, GLib  # noqa: E402

from privacyos.policy.engine import Engine, EngineError  # noqa: E402

from .authz import action_for  # noqa: E402

NAME = "org.privacyos.NetPolicy1"
PATH = "/org/privacyos/NetPolicy1"
ERROR_REFUSED = NAME + ".Error.Refused"
ERROR_FAILED = NAME + ".Error.Failed"
VERIFY_EVERY = 3           # ticks between two read-backs of the kernel tables
FOLLOW_MS = 250            # between ticks: how often new scopes of permitted applications are looked for


def _variant(value) -> GLib.Variant:
    if isinstance(value, bool):
        return GLib.Variant("b", value)
    if isinstance(value, int):
        return GLib.Variant("u", max(0, value))
    if isinstance(value, (list, tuple)):
        return GLib.Variant("as", [str(item) for item in value])
    return GLib.Variant("s", str(value))


def _vardict(data: dict) -> dict:
    return {key: _variant(value) for key, value in data.items()}


class Service:
    def __init__(self, connection: Gio.DBusConnection, engine: Engine, authorizer,
                 introspection_xml: str, tick_seconds: int = 1, monitor=None) -> None:
        self.connection, self.engine, self.authorizer = connection, engine, authorizer
        self.monitor = monitor                 # ActivityMonitor, or None when nothing is logged
        if monitor is not None and "activity-log" not in engine.capabilities:
            engine.capabilities.append("activity-log")
        self.interface = Gio.DBusNodeInfo.new_for_xml(introspection_xml).interfaces[0]
        self.tick_seconds = tick_seconds
        self._ticks = 0
        self._registration = 0
        self._handlers = {
            "GetStatus": lambda: GLib.Variant("(a{sv})", (_vardict(engine.status()),)),
            "ListAppPermissions": lambda: GLib.Variant(
                "(aa{sv})", ([_vardict(entry) for entry in engine.list_app_permissions()],)),
            "SetMode": engine.set_mode,
            "ConfirmChange": engine.confirm_change,
            "RevertChange": engine.revert_change,
            "Deactivate": engine.deactivate,
            "SetApprovedSubnets": engine.set_local_subnets,
            "StartMaintenance": engine.start_maintenance,
            "StopMaintenance": engine.stop_maintenance,
            "EmergencyDisconnect": engine.emergency_disconnect,
            "SetRadioEnabled": engine.set_radio_enabled,
            "SetInterfaceEnabled": engine.set_interface_enabled,
            "SetAppPermission": engine.set_app_permission,
            "Reach": lambda cgroups: GLib.Variant("(as)", (engine.reach(cgroups),)),
            "GetActivity": self._activity,
            "ClearActivity": self._clear_activity,
            "ListTunnels": lambda: GLib.Variant(
                "(aa{sv})", ([_vardict(entry) for entry in engine.list_tunnels()],)),
            "ListSystemTunnels": lambda: GLib.Variant("(as)", (engine.list_system_tunnels(),)),
            "ImportSystemTunnel": lambda name: GLib.Variant("(as)", (engine.import_system_tunnel(name),)),
            "RemoveTunnel": engine.remove_tunnel,
            "ConnectTunnel": engine.connect_tunnel,
            "DisconnectTunnel": engine.disconnect_tunnel,
            "SetMacPolicy": lambda *policy: GLib.Variant("(as)", (engine.set_mac_policy(*policy),)),
            "RegenerateMac": lambda name: GLib.Variant("(as)", (engine.regenerate_mac(name),)),
        }

    def _import_tunnel(self, invocation, name: str, index: int) -> GLib.Variant:
        """Read a configuration from the file handle the caller opened, and store it.

        The caller passes an open file, not a path: this service never opens a
        file on a caller's say-so. Only a regular file of sane size is read.
        """
        from privacyos.vpn import MAX_SIZE
        fds = invocation.get_message().get_unix_fd_list()
        if fds is None or not 0 <= index < fds.get_length():
            raise EngineError("No configuration file was handed over.")
        descriptor = fds.get(index)
        try:
            info = os.fstat(descriptor)
            if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_SIZE:
                raise EngineError("The configuration must be an ordinary file of at most 64 KiB.")
            data = os.pread(descriptor, MAX_SIZE + 1, 0)
        finally:
            os.close(descriptor)
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError:
            raise EngineError("The file is not a text file.") from None
        return GLib.Variant("(as)", (self.engine.import_tunnel(name, text),))

    def _activity(self, limit: int) -> GLib.Variant:
        if self.monitor is None:
            raise EngineError("No activity log is kept on this system.")
        self.monitor.poll()
        rows = [{key: value for key, value in row.items() if value is not None}
                for row in self.monitor.store.recent(limit)]
        return GLib.Variant("(aa{sv})", ([_vardict(row) for row in rows],))

    def _clear_activity(self) -> None:
        if self.monitor is None:
            raise EngineError("No activity log is kept on this system.")
        self.monitor.store.clear()

    def export(self) -> None:
        self._registration = self.connection.register_object(
            PATH, self.interface, self._on_call, None, None)
        self.engine.on_change(self.emit_status)
        GLib.timeout_add_seconds(self.tick_seconds, self._on_tick)
        GLib.timeout_add(FOLLOW_MS, self._on_follow)

    def _on_follow(self) -> bool:
        try:
            self.engine.follow()
        except Exception:                       # as for a tick: the loop survives it
            traceback.print_exc()
        return True

    def emit_status(self) -> None:
        try:
            self.connection.emit_signal(
                None, PATH, NAME, "StatusChanged",
                GLib.Variant("(a{sv})", (_vardict(self.engine.status()),)))
        except GLib.Error as exc:
            print(f"could not emit StatusChanged: {exc.message}", file=sys.stderr)

    def _on_tick(self) -> bool:
        self._ticks += 1
        try:
            # Applications are followed every tick; the kernel tables are read back every third.
            self.engine.tick(verify=self._ticks % VERIFY_EVERY == 0)
        except Exception:                       # the loop must survive anything a tick throws
            traceback.print_exc()
        return True

    def _on_call(self, _connection, sender, _path, _interface, method, parameters, invocation) -> None:
        arguments = parameters.unpack() if parameters is not None else ()
        action = action_for(method, arguments, self.engine.mode,
                            physical=getattr(self.engine.links, "physical", None))
        handler = self._handlers.get(method) or (self._import_tunnel if method == "ImportTunnel" else None)
        if action is None or handler is None:
            invocation.return_dbus_error("org.freedesktop.DBus.Error.UnknownMethod", method)
            return

        def decided(authorised: bool) -> None:
            if not authorised:
                invocation.return_dbus_error("org.freedesktop.DBus.Error.AccessDenied",
                                             f"Not authorised: {method}")
                return
            # The polkit answer is asynchronous. A restriction approved before another
            # request entered Radio Silence must not relax that newer mode afterwards.
            current_action = action_for(method, arguments, self.engine.mode,
                                        physical=getattr(self.engine.links, "physical", None))
            if current_action != action:
                invocation.return_dbus_error(ERROR_REFUSED,
                                             "The network state changed while this request was being "
                                             "authorised. Check the current state and try again.")
                return
            try:
                result = self._import_tunnel(invocation, *arguments) if method == "ImportTunnel" \
                    else handler(*arguments)
            except EngineError as exc:
                invocation.return_dbus_error(ERROR_REFUSED, str(exc))
                return
            except Exception:
                traceback.print_exc()
                invocation.return_dbus_error(ERROR_FAILED, "Internal error; see the service log.")
                return
            invocation.return_value(result if isinstance(result, GLib.Variant) else None)

        self.authorizer.check(sender, action, decided)
