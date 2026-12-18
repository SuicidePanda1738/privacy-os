"""Network Interfaces: every detected interface, radios and Wi-Fi networks."""

from __future__ import annotations

import time

import gi

gi.require_version("Gtk", "4.0")
from gi.repository import Gtk  # noqa: E402

from privacyos.probe import interfaces as ifprobe, rfkill, wifi  # noqa: E402
from privacyos.util import human_bytes, human_rate  # noqa: E402

from types import SimpleNamespace  # noqa: E402

from .. import addresses, widgets  # noqa: E402
from ..newaddress import NewAddress  # noqa: E402
from ..ipv6control import IPv6Control  # noqa: E402
from ..widgets import Column, KeyValues, Page, Panel, Table  # noqa: E402


def _state(iface) -> str:
    if iface.monitor_mode:
        return "monitor mode"
    if iface.radio in (rfkill.SOFT, rfkill.HARD):
        return rfkill.STATE_TEXT[iface.radio].lower()
    if not iface.admin_up:
        return "down"
    return iface.nm_state or "up"


def _age(seconds: float | None) -> str:
    if seconds is None:
        return "never"
    if seconds < 90:
        return f"{int(seconds)} s ago"
    if seconds < 5400:
        return f"{int(seconds // 60)} min ago"
    return f"{seconds / 3600:.1f} h ago"


class InterfacesPage(Page):
    key, title, icon, live = "interfaces", "Network Interfaces", "pos-ethernet-symbolic", True

    def __init__(self, ctx) -> None:
        super().__init__(ctx)
        self._rates: dict = {}
        self._radios = KeyValues(columns=3)
        self.append(Panel("Radios", self._radios))
        self._ipv6 = IPv6Control(ctx)
        self.append(Panel("IPv6", self._ipv6))

        self._table = Table([
            Column("Interface", lambda i: i.name, mono=True, width=132,
                   dot=lambda i: "on" if i.link == "up" else None),
            Column("Type", lambda i: i.kind_name, width=90),
            Column("State", _state, width=128,
                   severity=lambda i: "warning" if i.external else None),
            Column("Link", lambda i: i.link, width=86),
            Column("Connection", lambda i: i.connection or "—", width=130),
            Column("IPv4", lambda i: ", ".join(i.ip4) or "—", mono=True, expand=True),
            Column("Speed", lambda i: f"{i.speed_mbps} Mb/s" if i.speed_mbps else "—",
                   mono=True, width=84, xalign=1.0),
            Column("Received", lambda i: human_bytes(i.rx_bytes), mono=True, width=92, xalign=1.0),
            Column("Sent", lambda i: human_bytes(i.tx_bytes), mono=True, width=92, xalign=1.0),
            Column("Permission", lambda i: self._permission(i), width=110,
                   severity=lambda i: "warning"),
        ], key=lambda i: i.name, selectable=True, on_select=self._selected, min_height=150)
        self.append(self._table)

        # Detail of the selected interface, with its controls.
        self._detail = KeyValues(columns=2)
        self._enable = Gtk.Switch(valign=Gtk.Align.CENTER)
        self._enable_label = widgets.label("Enabled", "pos-key")
        self._regen = widgets.button("Regenerate MAC")
        self._new_address = NewAddress(self, self._address_answered)
        self._regen.connect("clicked", lambda *_: self._new_address.ask(self._address_row(self._table.selected())))
        self._control_note = widgets.unavailable("")
        self._updating = False
        self._enable.connect("state-set", self._toggle_interface)
        controls = Gtk.Box(spacing=8)
        for child in (self._enable_label, self._enable, self._regen, self._control_note):
            controls.append(child)
        body = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        body.append(self._detail)
        body.append(controls)
        self._detail_panel = Panel("Interface detail", body)
        self.append(self._detail_panel)

        # Wi-Fi
        self._wifi_note = widgets.label("", "pos-muted pos-small".split()[0], wrap=True)
        self._wifi_note.add_css_class("pos-small")
        self._scan = widgets.button("Scan")
        self._disconnect = widgets.button("Disconnect")
        self._forget = widgets.button("Forget network")
        wifi_bar = self.toolbar(self._scan, self._disconnect, self._forget, self._wifi_note)
        self._aps = Table([
            Column("Network", lambda a: a.ssid, expand=True,
                   dot=lambda a: "secure" if a.active else None),
            Column("Signal", lambda a: f"{a.strength}%", mono=True, width=76, xalign=1.0),
            Column("Band", lambda a: a.band, mono=True, width=76),
            Column("Security", lambda a: a.security, width=104,
                   severity=lambda a: "warning" if a.security in ("Open", "WEP") else None),
            Column("Saved", lambda a: "yes" if a.saved else "—", width=64),
        ], key=lambda a: a.ssid, empty_text="No networks in NetworkManager's cache.", min_height=110)
        self._saved = Table([
            Column("Saved network", lambda n: n.name, expand=True),
            Column("Auto-connect", lambda n: "yes" if n.autoconnect else "no", width=104,
                   severity=lambda n: "warning" if n.autoconnect else "secure"),
            Column("MAC setting", lambda n: n.cloned_mac or "default", mono=True, width=110),
            Column("Last used", lambda n: time.strftime("%Y-%m-%d", time.localtime(n.last_used))
                   if n.last_used else "never", mono=True, width=100),
        ], key=lambda n: n.name, empty_text="No saved wireless networks.", min_height=110)
        tables = Gtk.Box(spacing=10, homogeneous=True)
        tables.append(self._aps)
        tables.append(self._saved)
        wifi_body = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        wifi_body.append(wifi_bar)
        wifi_body.append(tables)
        self.append(Panel("Wi-Fi", wifi_body))

    def _permission(self, iface) -> str:
        if self.ctx.status is None:
            return "not enforced"
        return "per policy"

    def refresh(self) -> None:
        self._ipv6.refresh()
        ctx = self.ctx
        found, self._rates = ctx.interfaces()
        self._table.update(found)

        switches = rfkill.switches()
        for radio, name in (("wifi", "Wi-Fi radio"), ("bluetooth", "Bluetooth radio"),
                            ("cellular", "Cellular radio")):
            state = rfkill.radio_state(radio, switches)
            severity = {rfkill.ON: None, rfkill.SOFT: "neutral", rfkill.HARD: "warning",
                        rfkill.ABSENT: "neutral"}[state]
            self._radios.set(name, rfkill.STATE_TEXT[state], severity)
        adapters = ifprobe.bluetooth_adapters()
        if adapters:
            text = ", ".join(
                f"{a.name}: " + ("powered" if a.powered else "off" if a.powered is False
                                 else "state unknown") for a in adapters)
        else:
            text = "No controller visible (powered down or absent)"
        self._radios.set("Bluetooth controller", text)

        reason = ctx.why_not("interfaces")
        widgets.gate(self._enable, ctx.can("interfaces"), reason)
        wifi_reason = ctx.why_not("wifi")
        for control in (self._scan, self._disconnect, self._forget):
            widgets.gate(control, ctx.can("wifi"), wifi_reason)
        self._control_note.set_text(getattr(self, "_control_error", "") or reason)
        self._selected(self._table.selected())

        if ctx.nm is None:
            self._wifi_note.set_text(ctx.nm_error or "Waiting for NetworkManager…")
            self._aps.update([])
            self._saved.update([])
            return
        states = wifi.wifi_states(ctx.nm)
        points = [ap for state in states for ap in state.access_points]
        self._aps.update(points)
        self._saved.update(wifi.saved_networks(ctx.nm))
        if states:
            age = min((s.last_scan_age_s for s in states if s.last_scan_age_s is not None),
                      default=None)
            note = f"Cached by NetworkManager, last scan {_age(age)}. "
            note += wifi_reason or "Scanning starts only when you press Scan."
            self._wifi_note.set_text(note)
        else:
            self._wifi_note.set_text("No Wi-Fi interface is managed by NetworkManager.")

    def _selected(self, iface) -> None:
        self._detail_panel.set_visible(iface is not None)
        if iface is None:
            return
        rate = self._rates.get(iface.name)
        randomized = iface.mac_randomized
        facts = [
            ("Interface", iface.name, None),
            ("Friendly name", iface.friendly or "—", None),
            ("Manufacturer", iface.vendor or "—", None),
            ("Driver", iface.driver or "—", None),
            ("Type", iface.kind_name + (" (USB)" if iface.usb else ""), None),
            ("Administrative state", "up" if iface.admin_up else "down", None),
            ("Link state", iface.link, None),
            ("Connection", iface.connection or "—", None),
            ("IPv4", ", ".join(iface.ip4) or "—", None),
            ("IPv6", ", ".join(iface.ip6) or "—", None),
            ("Active MAC", iface.mac or "—", None),
            ("Permanent MAC", iface.perm_mac or "—", None),
            ("MAC randomised", "yes" if randomized else "no — hardware address in use"
             if randomized is False else "not applicable",
             "secure" if randomized else "warning" if randomized is False else None),
            ("Speed", f"{iface.speed_mbps} Mb/s" if iface.speed_mbps else "—", None),
            ("Traffic", f"↓ {human_bytes(iface.rx_bytes)}  ↑ {human_bytes(iface.tx_bytes)}", None),
            ("Rate", f"↓ {human_rate(rate[0])}  ↑ {human_rate(rate[1])}" if rate else "—", None),
            ("Managed by", (iface.external_reason or "external") if iface.external
             else "NetworkManager" if iface.managed else "kernel only",
             "warning" if iface.external else None),
            ("Network permission", self._permission(iface), "warning"),
        ]
        for key, value, severity in facts:
            self._detail.set(key, value, severity)
        self._updating = True
        self._enable.set_active(iface.admin_up)
        self._updating = False
        if iface.external and self.ctx.can("interfaces"):
            # Adapters in monitor mode or owned by another program are never touched.
            widgets.gate(self._enable, False, iface.external_reason)
        widgets.gate(self._regen, *addresses.available(
            self.ctx.status, self.ctx.profile, self._address_row(iface), None)["regenerate"])

    @staticmethod
    def _address_row(iface):
        """The selected interface as the address controls look at one (privacyos_control.addresses).
        Whether its saved connection sets an address of its own is not known here; the service
        looks, and says so instead of reconnecting it for nothing."""
        if iface is None:
            return None
        unmanaged = iface.external or iface.managed is False
        return SimpleNamespace(interface=iface.name, kind=iface.kind,
                               mode_source="not managed" if unmanaged else "global default")

    @property
    def pending_regeneration(self) -> str:
        return self._new_address.pending

    def confirm_regeneration(self) -> None:
        self._new_address.confirm()

    def _address_answered(self, text: str, _severity: str | None) -> None:
        # Kept on screen until the next thing the user does here, as for the switch.
        self._control_error = text
        self._control_note.set_text(text)

    def _toggle_interface(self, _switch, wanted: bool) -> bool:
        """Ask the backend to change the interface; the switch follows real state."""
        iface = self._table.selected()
        if self._updating or iface is None or not self.ctx.can("interfaces"):
            return True                       # never flip optimistically
        from gi.repository import GLib
        def done(ok: bool, result: object) -> None:
            # Kept on screen until the next thing the user does here, not until the next tick.
            self._control_error = "" if ok else f"{iface.name}: not changed — {result}"
            self._control_note.set_text(self._control_error)
        self.ctx.backend.call("SetInterfaceEnabled", GLib.Variant("(sb)", (iface.name, wanted)), done)
        return True
