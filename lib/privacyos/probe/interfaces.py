"""Network interface inventory.

Kernel state comes from ``ip -json`` and sysfs, so every interface is listed
even when NetworkManager does not manage it. NetworkManager (libnm), when
available, adds connection names, permanent MAC addresses and device details.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from pathlib import Path

from ..util import read_int, read_text, run
from . import rfkill

NET = Path("/sys/class/net")

# ARPHRD_* values that mean the adapter is capturing raw 802.11 frames.
_MONITOR_ARPHRD = {801, 802, 803}

KIND_NAMES = {
    "wifi": "Wi-Fi",
    "ethernet": "Ethernet",
    "cellular": "Cellular",
    "wireguard": "WireGuard",
    "tunnel": "VPN tunnel",
    "bridge": "Bridge",
    "loopback": "Loopback",
    "bluetooth": "Bluetooth",
    "virtual": "Virtual",
    "other": "Other",
}


@dataclass
class Interface:
    name: str
    kind: str = "other"
    friendly: str = ""
    vendor: str | None = None
    model: str | None = None
    driver: str | None = None
    admin_up: bool = False
    link: str = "unknown"            # up | down | dormant | unknown | no-carrier
    nm_state: str | None = None      # NetworkManager device state, None if NM absent
    managed: bool | None = None
    external: bool = False           # not under our/NetworkManager's control
    external_reason: str = ""
    monitor_mode: bool = False
    connection: str | None = None
    ip4: list[str] = field(default_factory=list)
    ip6: list[str] = field(default_factory=list)
    mac: str | None = None
    perm_mac: str | None = None
    speed_mbps: int | None = None
    rx_bytes: int = 0
    tx_bytes: int = 0
    usb: bool = False
    virtual: bool = False
    radio: str | None = None         # rfkill state for wifi/cellular
    mtu: int | None = None

    @property
    def kind_name(self) -> str:
        return KIND_NAMES.get(self.kind, self.kind)

    @property
    def mac_randomized(self) -> bool | None:
        """True/False when both addresses are known, None when it cannot be told."""
        if not self.mac or not self.perm_mac:
            return None
        return self.mac.lower() != self.perm_mac.lower()

    @property
    def physical(self) -> bool:
        return not self.virtual and self.kind in ("wifi", "ethernet", "cellular")


def locally_administered(mac: str | None) -> bool | None:
    """Whether a MAC has the locally-administered bit set (randomised addresses do)."""
    if not mac:
        return None
    try:
        return bool(int(mac.split(":")[0], 16) & 0x02)
    except (ValueError, IndexError):
        return None


def _sysfs_kind(name: str, link_type: str, info_kind: str | None) -> str:
    base = NET / name
    if link_type == "loopback":
        return "loopback"
    if info_kind == "wireguard":
        return "wireguard"
    if info_kind in ("bridge",):
        return "bridge"
    if info_kind in ("tun", "tap", "ipip", "gre", "sit", "vti", "ovpn", "xfrm"):
        return "tunnel"
    if (base / "wireless").exists() or (base / "phy80211").exists():
        return "wifi"
    devtype = ""
    for line in (read_text(base / "uevent", "") or "").splitlines():
        if line.startswith("DEVTYPE="):
            devtype = line.split("=", 1)[1]
    if devtype == "wwan":
        return "cellular"
    if devtype == "bridge":
        return "bridge"
    if devtype == "wireguard":
        return "wireguard"
    if (base / "tun_flags").exists() or link_type == "none":
        return "tunnel"
    if info_kind:
        return "virtual"
    if link_type == "ether":
        target = os.path.realpath(base)
        return "virtual" if "/virtual/" in target else "ethernet"
    return "other"


def _link_state(entry: dict) -> str:
    flags = entry.get("flags", [])
    operstate = str(entry.get("operstate", "UNKNOWN")).lower()
    if "NO-CARRIER" in flags:
        return "no-carrier"
    if operstate in ("up", "down", "dormant"):
        return operstate
    if "LOWER_UP" in flags:
        return "up"
    return "unknown"


def _kernel_interfaces() -> list[Interface]:
    status, out = run(["ip", "-json", "-details", "address", "show"])
    try:
        entries = json.loads(out) if status == 0 and out.strip() else []
    except json.JSONDecodeError:
        entries = []
    radios = rfkill.switches()
    result = []
    for entry in entries:
        name = entry.get("ifname")
        if not name:
            continue
        base = NET / name
        link_type = str(entry.get("link_type", ""))
        info_kind = (entry.get("linkinfo") or {}).get("info_kind")
        target = os.path.realpath(base)
        iface = Interface(name=name)
        iface.kind = _sysfs_kind(name, link_type, info_kind)
        iface.friendly = iface.kind_name
        iface.admin_up = "UP" in entry.get("flags", [])
        iface.link = _link_state(entry)
        iface.mac = entry.get("address") if link_type == "ether" else None
        iface.perm_mac = entry.get("permaddr") if link_type == "ether" else None
        iface.mtu = entry.get("mtu")
        iface.virtual = "/virtual/" in target
        iface.usb = "/usb" in target
        arphrd = read_int(base / "type", 0) or 0
        iface.monitor_mode = arphrd in _MONITOR_ARPHRD or "radiotap" in link_type
        if iface.monitor_mode:
            iface.kind = "wifi"
            iface.external = True
            iface.external_reason = "Monitor mode: managed by a capture application"
        driver_link = base / "device" / "driver"
        if driver_link.exists():
            iface.driver = os.path.basename(os.path.realpath(driver_link))
        for addr in entry.get("addr_info", []):
            text = f"{addr.get('local')}/{addr.get('prefixlen')}"
            (iface.ip4 if addr.get("family") == "inet" else iface.ip6).append(text)
        iface.rx_bytes = read_int(base / "statistics" / "rx_bytes", 0) or 0
        iface.tx_bytes = read_int(base / "statistics" / "tx_bytes", 0) or 0
        speed = read_int(base / "speed")
        if speed and speed > 0 and iface.kind == "ethernet" and iface.link == "up":
            iface.speed_mbps = speed
        if iface.kind in ("wifi", "cellular"):
            iface.radio = rfkill.radio_state(iface.kind, radios)
        result.append(iface)
    return result


_NM_STATES = {
    0: "unknown", 10: "unmanaged", 20: "unavailable", 30: "disconnected",
    40: "connecting", 50: "connecting", 60: "authenticating",
    70: "connecting", 80: "connecting", 90: "connecting",
    100: "connected", 110: "disconnecting", 120: "failed",
}


def _apply_networkmanager(interfaces: list[Interface], client) -> None:
    import gi
    gi.require_version("NM", "1.0")
    from gi.repository import NM

    by_name = {i.name: i for i in interfaces}
    for device in client.get_all_devices():
        iface = by_name.get(device.get_iface())
        if iface is None:
            continue
        state = int(device.get_state())
        iface.nm_state = _NM_STATES.get(state, "unknown")
        iface.managed = bool(device.get_managed())
        iface.vendor = device.get_vendor() or None
        iface.model = device.get_product() or None
        driver = device.get_driver()
        if driver and driver != "unknown":
            iface.driver = driver
        active = device.get_active_connection()
        if active is not None:
            iface.connection = active.get_id()
        external = (device.get_state_reason() == NM.DeviceStateReason.CONNECTION_ASSUMED
                    or (active is not None and bool(
                        active.get_state_flags() & NM.ActivationStateFlags.EXTERNAL)))
        if state == 10 and not iface.external and iface.kind != "loopback":
            iface.external = True
            iface.external_reason = "Not managed by NetworkManager"
        elif external and iface.kind not in ("loopback",) and not iface.external:
            iface.external = True
            iface.external_reason = "Configured outside NetworkManager"
        if isinstance(device, NM.DeviceWifi):
            iface.kind = "wifi"
            iface.perm_mac = device.get_permanent_hw_address() or iface.perm_mac
            if iface.link == "up" and state == 100:
                bitrate = device.get_bitrate()      # kbit/s
                iface.speed_mbps = round(bitrate / 1000) if bitrate else None
        elif isinstance(device, NM.DeviceEthernet):
            iface.perm_mac = device.get_permanent_hw_address() or iface.perm_mac
        elif isinstance(device, NM.DeviceModem):
            iface.kind = "cellular"
        elif isinstance(device, NM.DeviceWireGuard):
            iface.kind = "wireguard"
        if iface.vendor or iface.model:
            iface.friendly = " ".join(p for p in (iface.vendor, iface.model) if p)


def list_interfaces(client=None) -> list[Interface]:
    """All kernel network interfaces; pass an NM.Client for NetworkManager detail."""
    interfaces = _kernel_interfaces()
    if client is not None:
        try:
            _apply_networkmanager(interfaces, client)
        except Exception:      # libnm missing or NM restarted mid-read: kernel data stands
            pass
    order = {"wifi": 0, "ethernet": 1, "cellular": 2, "wireguard": 3, "tunnel": 4,
             "bridge": 6, "virtual": 7, "other": 8, "loopback": 9}
    interfaces.sort(key=lambda i: (order.get(i.kind, 5), i.name))
    return interfaces


@dataclass
class BluetoothAdapter:
    name: str                    # hci0
    address: str | None
    powered: bool | None         # None = BlueZ not reachable
    discovering: bool | None
    discoverable: bool | None
    radio: str                   # rfkill state


def bluetooth_adapters() -> list[BluetoothAdapter]:
    """Bluetooth controllers from sysfs, with BlueZ power state when readable."""
    base = Path("/sys/class/bluetooth")
    try:
        names = sorted(p.name for p in base.iterdir() if p.name.startswith("hci") and ":" not in p.name)
    except OSError:
        names = []
    radio = rfkill.radio_state("bluetooth")
    adapters = []
    for name in names:
        props = _bluez_properties(name)
        adapters.append(BluetoothAdapter(
            name=name,
            address=props.get("Address") or read_text(base / name / "address"),
            powered=props.get("Powered"),
            discovering=props.get("Discovering"),
            discoverable=props.get("Discoverable"),
            radio=radio,
        ))
    return adapters


def _bluez_properties(adapter: str) -> dict:
    try:
        import gi
        gi.require_version("Gio", "2.0")
        from gi.repository import Gio, GLib
        bus = Gio.bus_get_sync(Gio.BusType.SYSTEM, None)
        reply = bus.call_sync(
            "org.bluez", f"/org/bluez/{adapter}", "org.freedesktop.DBus.Properties",
            "GetAll", GLib.Variant("(s)", ("org.bluez.Adapter1",)),
            GLib.VariantType("(a{sv})"),
            Gio.DBusCallFlags.NO_AUTO_START, 1500, None)
        return reply.unpack()[0]
    except Exception:
        return {}


class RateMeter:
    """Turns successive byte counters into per-interface transfer rates."""

    def __init__(self) -> None:
        self._last: dict[str, tuple[float, int, int]] = {}

    def update(self, interfaces: list[Interface], now: float) -> dict[str, tuple[float, float]]:
        rates: dict[str, tuple[float, float]] = {}
        for iface in interfaces:
            previous = self._last.get(iface.name)
            if previous and now > previous[0]:
                elapsed = now - previous[0]
                rx = max(0, iface.rx_bytes - previous[1]) / elapsed
                tx = max(0, iface.tx_bytes - previous[2]) / elapsed
                rates[iface.name] = (rx, tx)
            self._last[iface.name] = (now, iface.rx_bytes, iface.tx_bytes)
        return rates
