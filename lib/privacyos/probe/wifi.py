"""Wi-Fi state from NetworkManager's cache.

Reading the access-point list returns what NetworkManager already knows from
its last scan; it does not start a new scan. Saved networks are listed by name
only — no secrets are requested.
"""

from __future__ import annotations

import time
from dataclasses import dataclass


@dataclass(frozen=True)
class AccessPoint:
    ssid: str
    bssid: str
    strength: int            # 0–100
    frequency: int           # MHz
    security: str
    active: bool
    saved: bool

    @property
    def band(self) -> str:
        if self.frequency >= 5925:
            return "6 GHz"
        if self.frequency >= 4900:
            return "5 GHz"
        return "2.4 GHz"


@dataclass(frozen=True)
class SavedNetwork:
    name: str
    ssid: str
    autoconnect: bool
    cloned_mac: str | None   # per-connection MAC setting, None = global default
    last_used: int           # unix time, 0 = never


@dataclass
class WifiState:
    device: str
    access_points: list[AccessPoint]
    last_scan_age_s: float | None    # None = never scanned / unknown


def _security(nm, ap) -> str:
    flags, wpa, rsn = ap.get_flags(), ap.get_wpa_flags(), ap.get_rsn_flags()
    # These GIR names start with a digit, so they are not valid attributes.
    sec = getattr(nm, "80211ApSecurityFlags")
    ap_flags = getattr(nm, "80211ApFlags")
    if rsn & sec.KEY_MGMT_SAE:
        return "WPA3" if not rsn & sec.KEY_MGMT_PSK else "WPA2/WPA3"
    if (rsn | wpa) & sec.KEY_MGMT_802_1X:
        return "Enterprise"
    if rsn & sec.KEY_MGMT_OWE:
        return "OWE"
    if rsn & sec.KEY_MGMT_PSK:
        return "WPA2"
    if wpa & sec.KEY_MGMT_PSK:
        return "WPA"
    if flags & ap_flags.PRIVACY:
        return "WEP"
    return "Open"


def _ssid_text(nm, raw) -> str:
    if raw is None:
        return ""
    data = raw.get_data()
    return nm.utils_ssid_to_utf8(data) if data else ""


def saved_networks(client) -> list[SavedNetwork]:
    import gi
    gi.require_version("NM", "1.0")
    from gi.repository import NM

    result = []
    for connection in client.get_connections():
        wireless = connection.get_setting_wireless()
        settings = connection.get_setting_connection()
        if wireless is None or settings is None:
            continue
        result.append(SavedNetwork(
            name=connection.get_id(),
            ssid=_ssid_text(NM, wireless.get_ssid()),
            autoconnect=bool(settings.get_autoconnect()),
            cloned_mac=wireless.get_cloned_mac_address(),
            last_used=int(settings.get_timestamp()),
        ))
    result.sort(key=lambda n: n.name.lower())
    return result


def wifi_states(client) -> list[WifiState]:
    """Cached scan results for every Wi-Fi device NetworkManager manages."""
    import gi
    gi.require_version("NM", "1.0")
    from gi.repository import NM

    saved = {n.ssid for n in saved_networks(client)}
    states = []
    for device in client.get_devices():
        if not isinstance(device, NM.DeviceWifi):
            continue
        active = device.get_active_access_point()
        strongest: dict[str, AccessPoint] = {}
        for ap in device.get_access_points():
            ssid = _ssid_text(NM, ap.get_ssid())
            if not ssid:
                continue        # hidden networks have nothing to show
            entry = AccessPoint(
                ssid=ssid,
                bssid=ap.get_bssid() or "",
                strength=int(ap.get_strength()),
                frequency=int(ap.get_frequency()),
                security=_security(NM, ap),
                active=active is not None and ap.get_path() == active.get_path(),
                saved=ssid in saved,
            )
            best = strongest.get(ssid)
            if best is None or entry.active or (not best.active and entry.strength > best.strength):
                strongest[ssid] = entry
        last_scan = device.get_last_scan()          # ms on CLOCK_BOOTTIME, -1 = never
        age = None
        if last_scan and last_scan > 0:
            age = max(0.0, time.clock_gettime(time.CLOCK_BOOTTIME) - last_scan / 1000.0)
        points = sorted(strongest.values(), key=lambda a: (not a.active, -a.strength, a.ssid))
        states.append(WifiState(device=device.get_iface(), access_points=points,
                                last_scan_age_s=age))
    return states
