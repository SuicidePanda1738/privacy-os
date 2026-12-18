"""VPN inventory. Names and states only — key material is never read."""

from __future__ import annotations

import os
from dataclasses import dataclass

from .interfaces import Interface


@dataclass(frozen=True)
class VpnProfile:
    name: str
    kind: str            # wireguard | openvpn | other
    source: str          # networkmanager | wg-quick
    autoconnect: bool | None
    active: bool


@dataclass(frozen=True)
class TunnelInterface:
    name: str
    kind: str            # wireguard | tunnel
    managed: bool        # False = brought up by another program (e.g. Tailscale)
    note: str


def nm_vpn_profiles(client) -> list[VpnProfile]:
    profiles = []
    active_ids = {a.get_id() for a in client.get_active_connections()}
    for connection in client.get_connections():
        ctype = connection.get_connection_type()
        if ctype not in ("wireguard", "vpn"):
            continue
        settings = connection.get_setting_connection()
        kind = "wireguard"
        if ctype == "vpn":
            vpn = connection.get_setting_vpn()
            service = (vpn.get_service_type() if vpn else "") or ""
            kind = "openvpn" if service.endswith("openvpn") else "other"
        profiles.append(VpnProfile(
            name=connection.get_id(), kind=kind, source="networkmanager",
            autoconnect=bool(settings.get_autoconnect()) if settings else None,
            active=connection.get_id() in active_ids,
        ))
    return profiles


def wg_quick_profiles(active_interfaces: set[str]) -> tuple[list[VpnProfile], str]:
    """Configuration names in /etc/wireguard. Returns (profiles, note).

    Only file names are listed; the files hold private keys and are not opened.
    """
    directory = "/etc/wireguard"
    try:
        names = sorted(n[:-5] for n in os.listdir(directory) if n.endswith(".conf"))
    except FileNotFoundError:
        return [], ""
    except PermissionError:
        return [], "/etc/wireguard is readable by root only; the backend lists these."
    profiles = [VpnProfile(name=n, kind="wireguard", source="wg-quick",
                           autoconnect=None, active=n in active_interfaces) for n in names]
    note = ""
    try:
        mode = os.stat(directory).st_mode & 0o777
        owner = os.stat(directory).st_uid
        if owner != 0 or mode & 0o077:
            note = ("/etc/wireguard is not owned by root with mode 0700; "
                    "private keys may be readable by unprivileged processes.")
    except OSError:
        pass
    return profiles, note


def tunnel_interfaces(interfaces: list[Interface]) -> list[TunnelInterface]:
    tunnels = []
    for iface in interfaces:
        if iface.kind not in ("wireguard", "tunnel"):
            continue
        managed = not iface.external
        tunnels.append(TunnelInterface(
            name=iface.name, kind=iface.kind, managed=managed,
            note="" if managed else (iface.external_reason or "Managed by another program"),
        ))
    return tunnels
