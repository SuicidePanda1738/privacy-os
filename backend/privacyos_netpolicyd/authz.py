"""Authorisation of D-Bus callers.

Every call maps to one polkit action, chosen by what the call would change:
tightening needs no authentication, loosening does. The service asks polkit
about the *caller's bus name*, so the decision is tied to the calling process
and its session, not to anything the caller says about itself.
"""

from __future__ import annotations

import os

import gi
gi.require_version("Gio", "2.0")
from gi.repository import Gio, GLib  # noqa: E402

PREFIX = "org.privacyos.netpolicy."

# polkit actions (defaults are in polkit/org.privacyos.netpolicy.policy):
#   read                    status and permission list
#   restrict                anything that can only reduce what may leave the computer
#   emergency-disconnect    block everything and switch everything off
#   manage-interfaces       switch an interface or radio on
#   manage-app-permissions  give an application a permission
#   set-mode                move to a less restrictive mode, undo a change, approve subnets
#   maintenance             open the maintenance window
#   deactivate              stop enforcing altogether
#   clear-activity          erase the local record of blocked attempts
#   manage-vpn              import, remove, connect or disconnect a tunnel
#   manage-mac              change how hardware addresses are randomised
ALL_ACTIONS = ("read", "read-details", "restrict", "emergency-disconnect", "manage-interfaces",
               "manage-app-permissions", "set-mode", "maintenance", "deactivate", "clear-activity",
               "manage-vpn", "manage-mac")

# From each mode, the modes in which nothing can reach more than before. Changing to one
# of them needs no authentication; anything else (more reach in any respect, sideways,
# or something unknown) is treated as loosening.
#   VPN Only -> Local Network Only is not here: it takes the internet away but gives
#   applications the local network directly, outside the tunnel.
#   Controlled Internet -> VPN Only is not here either: it changes where traffic goes.
_TIGHTER = {
    "none": ("silent", "local", "controlled", "vpn"),
    "controlled": ("silent", "local"),
    "vpn": ("silent",),
    "local": ("silent",),
    "silent": (),
}

_FIXED = {
    "GetStatus": "read",
    # What applications were blocked from, which hold permissions, which tunnels exist:
    # for the person at the keyboard, not for every account on the machine.
    "ListAppPermissions": "read-details",
    "GetActivity": "read-details",
    "ListTunnels": "read-details",
    "ListSystemTunnels": "read-details",
    # Which cgroups hold a permission in the rules in force: no more than the list above says.
    "Reach": "read-details",
    "ClearActivity": "clear-activity",
    "ImportTunnel": "manage-vpn",
    "ImportSystemTunnel": "manage-vpn",
    "RemoveTunnel": "manage-vpn",
    "ConnectTunnel": "manage-vpn",
    "DisconnectTunnel": "manage-vpn",
    # In either direction: more randomisation makes this computer a stranger to networks
    # that know it by its address, less shows them the adapter's own.
    "SetMacPolicy": "manage-mac",
    # It reconnects one interface — but it also rewrites NetworkManager's configuration,
    # has it read again, and changes what the network takes this computer for: each of
    # those NetworkManager itself asks an administrator for. Not for any program in the
    # session to do over and over.
    "RegenerateMac": "manage-mac",
    "ConfirmChange": "restrict",
    "StopMaintenance": "restrict",
    "RevertChange": "set-mode",
    "SetApprovedSubnets": "set-mode",
    "StartMaintenance": "maintenance",
    "EmergencyDisconnect": "emergency-disconnect",
    "Deactivate": "deactivate",
}


def action_for(method: str, arguments: tuple, current_mode: str, physical=None) -> str | None:
    """The polkit action a call needs, given what it would change. None = no such method.

    physical(name) tells whether an interface is a hardware device. Switching
    one of those off only restricts. Switching off a tunnel or another virtual
    interface can send traffic back to the physical link, so it does not count
    as a restriction — and neither does anything about which nothing is known.
    """
    if method in _FIXED:
        return _FIXED[method]
    if method == "SetMode":
        wanted = arguments[0] if arguments else None
        tighter = isinstance(wanted, str) and wanted in _TIGHTER.get(current_mode, ())
        return "restrict" if tighter else "set-mode"
    if method == "SetAppPermission":
        blocking = len(arguments) >= 2 and arguments[1] == "blocked"
        return "restrict" if blocking else "manage-app-permissions"
    if method in ("SetRadioEnabled", "SetInterfaceEnabled"):
        switching_off = len(arguments) >= 2 and arguments[1] is False
        if switching_off and method == "SetInterfaceEnabled":
            switching_off = bool(physical is not None and physical(arguments[0]))
        return "restrict" if switching_off else "manage-interfaces"
    return None


# How long polkit gets to answer: the user may be typing a password. Whoever calls
# the service has to wait longer than this, or it gives up while the dialog is open.
PROMPT_TIMEOUT_MS = 5 * 60 * 1000


class PolkitAuthorizer:
    """Asks polkit, letting it prompt the user where the policy says so."""

    def __init__(self, connection: Gio.DBusConnection) -> None:
        self.connection = connection

    def check(self, sender: str, action: str, done) -> None:
        subject = ("system-bus-name", {"name": GLib.Variant("s", sender)})
        self.connection.call(
            "org.freedesktop.PolicyKit1", "/org/freedesktop/PolicyKit1/Authority",
            "org.freedesktop.PolicyKit1.Authority", "CheckAuthorization",
            GLib.Variant("((sa{sv})sa{ss}us)", (subject, PREFIX + action, {}, 1, "")),
            GLib.VariantType("((bba{ss}))"), Gio.DBusCallFlags.NONE,
            PROMPT_TIMEOUT_MS, None, self._answered, done)

    @staticmethod
    def _answered(connection, result, done) -> None:
        try:
            authorised = bool(connection.call_finish(result).unpack()[0][0])
        except GLib.Error:
            authorised = False                 # no answer from polkit is a refusal
        done(authorised)


class SameUserAuthorizer:
    """For a service on a *session* bus, where it holds no more privilege than its callers.

    Used when the service runs unprivileged inside the test namespace. There is
    no boundary to guard there, so the only rule is that the caller is the user
    the service itself runs as.
    """

    def __init__(self, connection: Gio.DBusConnection) -> None:
        self.connection = connection

    def check(self, sender: str, action: str, done) -> None:
        self.connection.call(
            "org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus",
            "GetConnectionUnixUser", GLib.Variant("(s)", (sender,)), GLib.VariantType("(u)"),
            Gio.DBusCallFlags.NONE, 5000, None, self._answered, done)

    @staticmethod
    def _answered(connection, result, done) -> None:
        try:
            same = connection.call_finish(result).unpack()[0] == os.getuid()
        except GLib.Error:
            same = False
        done(same)
