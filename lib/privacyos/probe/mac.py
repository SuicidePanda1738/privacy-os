"""MAC address randomisation: what is configured and what is actually in use.

"Randomised" is reported from the kernel's point of view — the active address
differs from the permanent one — never from configuration alone.
"""

from __future__ import annotations

import configparser
from dataclasses import dataclass

from .. import macpolicy
from ..util import run
from .interfaces import Interface, locally_administered

# NetworkManager's built-in defaults when nothing is configured.
NM_DEFAULTS = {
    "wifi.scan-rand-mac-address": "yes",
    "wifi.cloned-mac-address": "preserve",
    "ethernet.cloned-mac-address": "preserve",
}

MODE_TEXT = {
    "random": "Random per connection",
    "stable": "Stable per network",
    "stable-ssid": "Stable per SSID",
    "preserve": "Not randomised (keeps current address)",
    "permanent": "Not randomised (hardware address)",
}


@dataclass
class NmMacConfig:
    scan_randomization: str = NM_DEFAULTS["wifi.scan-rand-mac-address"]
    wifi_cloned: str = NM_DEFAULTS["wifi.cloned-mac-address"]
    ethernet_cloned: str = NM_DEFAULTS["ethernet.cloned-mac-address"]
    readable: bool = False       # False = NetworkManager config could not be read


def effective_config() -> dict | None:
    """{"scan", "wifi", "ethernet"} as NetworkManager's merged configuration sets
    them for devices in general; None if that configuration cannot be read."""
    status, out = run(["NetworkManager", "--print-config"])
    if status != 0 or not out.strip():
        return None
    try:
        return macpolicy.evaluate(out)
    except configparser.Error:
        return None


def nm_mac_config() -> NmMacConfig:
    """Effective global MAC settings from ``NetworkManager --print-config``."""
    config = NmMacConfig()
    effective = effective_config()
    if effective is None:
        return config
    config.readable = True
    config.scan_randomization = effective["scan"]
    config.wifi_cloned = effective["wifi"]
    config.ethernet_cloned = effective["ethernet"]
    return config


@dataclass
class MacStatus:
    interface: str
    kind: str
    active: str | None
    permanent: str | None
    randomized: bool | None          # kernel truth; None = cannot be determined
    locally_administered: bool | None
    configured_mode: str             # effective NM setting for the active connection
    mode_source: str                 # "connection" | "global default" | "not managed"
    scan_randomization: bool | None  # Wi-Fi only: configured
    scan_supported: bool | None      # Wi-Fi only: driver capability, None = unknown
    note: str = ""


def _scan_capability(interface: str) -> bool | None:
    """Whether the driver advertises scan MAC randomisation (``iw phy`` feature)."""
    status, out = run(["iw", "dev", interface, "info"])
    phy = None
    if status == 0:
        for line in out.splitlines():
            if line.strip().startswith("wiphy "):
                phy = "phy" + line.split()[1]
    if phy is None:
        return None
    status, out = run(["iw", "phy", phy, "info"])
    if status != 0:
        return None
    return "randomizing MAC-addr in scans" in out


def mac_status(interfaces: list[Interface], client=None) -> list[MacStatus]:
    config = nm_mac_config()
    per_connection: dict[str, str | None] = {}
    if client is not None:
        try:
            for device in client.get_devices():
                active = device.get_active_connection()
                connection = active.get_connection() if active else None
                if connection is None:
                    continue
                setting = connection.get_setting_wireless() or connection.get_setting_wired()
                if setting is not None:
                    per_connection[device.get_iface()] = setting.get_cloned_mac_address()
        except Exception:
            pass

    result = []
    for iface in interfaces:
        if not iface.physical:
            continue
        default = config.wifi_cloned if iface.kind == "wifi" else config.ethernet_cloned
        if iface.external or iface.managed is False:
            mode, source = "preserve", "not managed"
        elif per_connection.get(iface.name):
            mode, source = per_connection[iface.name], "connection"
        else:
            mode, source = default, "global default"
        status = MacStatus(
            interface=iface.name,
            kind=iface.kind,
            active=iface.mac,
            permanent=iface.perm_mac,
            randomized=iface.mac_randomized,
            locally_administered=locally_administered(iface.mac),
            configured_mode=mode,
            mode_source=source,
            scan_randomization=None,
            scan_supported=None,
        )
        if iface.kind == "wifi":
            status.scan_randomization = config.scan_randomization.lower() in ("yes", "true", "1")
            status.scan_supported = _scan_capability(iface.name)
        if iface.monitor_mode:
            status.note = "Monitor mode: address is controlled by the capture application."
        elif status.randomized is None:
            status.note = "Permanent address not readable; randomisation cannot be confirmed."
        elif not config.readable:
            status.note = "NetworkManager configuration not readable; showing built-in defaults."
        result.append(status)
    return result
