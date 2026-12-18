"""Overview: the current policy at a glance."""

from __future__ import annotations

import gi

gi.require_version("Gtk", "4.0")
from gi.repository import GLib, Gtk  # noqa: E402

from privacyos import status as statuslib  # noqa: E402
from privacyos.backend_client import Poll  # noqa: E402
from privacyos.probe import services  # noqa: E402
from privacyos.util import human_rate  # noqa: E402

from .. import blocked, widgets  # noqa: E402
from ..widgets import Column, Page, Panel, Table, Tile  # noqa: E402

_CONNECTIVITY = {0: "unknown", 1: "none", 2: "captive portal", 3: "limited", 4: "full"}


class OverviewPage(Page):
    key, title, icon, live = "overview", "Overview", "pos-overview-symbolic", True

    def __init__(self, ctx) -> None:
        super().__init__(ctx)
        self._tiles = {name: Tile(caption) for name, caption in (
            ("mode", "Network mode"), ("firewall", "Firewall"),
            ("internet", "Internet access"), ("apps", "Application permissions"),
            ("privacy", "Privacy configuration"), ("vpn", "Active VPN"),
            ("maintenance", "Maintenance mode"), ("rate", "Throughput"))}
        grid = Gtk.Grid(column_spacing=10, row_spacing=10, column_homogeneous=True)
        for index, tile in enumerate(self._tiles.values()):
            grid.attach(tile, index % 4, index // 4, 1, 1)
        self.append(grid)

        self._interfaces = Table([
            Column("Interface", lambda i: i.name, mono=True, width=140,
                   dot=lambda i: "on" if i.link == "up" else None),
            Column("Type", lambda i: i.kind_name, width=96),
            Column("State", lambda i: i.nm_state or i.link, width=110),
            Column("Connection", lambda i: i.connection or "—", width=150),
            Column("Address", lambda i: ", ".join(i.ip4) or "—", mono=True, expand=True),
            Column("Down", lambda i: self._rate(i, 0), mono=True, width=96, xalign=1.0),
            Column("Up", lambda i: self._rate(i, 1), mono=True, width=96, xalign=1.0),
        ], key=lambda i: i.name, empty_text="No active network interfaces.", min_height=120)
        self._rates: dict = {}

        self.append(Panel("Active network interfaces", self._interfaces, padded=False))

        self._blocked = widgets.label("", "pos-muted", wrap=True)
        self._events = widgets.label("", "pos-muted", wrap=True)
        logs = Gtk.Box(spacing=10, homogeneous=True)
        logs.append(Panel("Recently blocked communications", self._blocked))
        logs.append(Panel("From the policy service", self._events))
        self._record = Poll(ctx.backend, "GetActivity", GLib.Variant("(u)", (300,)), "(aa{sv})", every=5.0)
        self.append(logs)

    def _rate(self, iface, index: int) -> str:
        rate = self._rates.get(iface.name)
        return human_rate(rate[index]) if rate else "—"

    def reload(self) -> None:
        self._record.reset()               # asked for by the user: a refusal is not final
        self.refresh()

    def refresh(self) -> None:
        ctx, state, status = self.ctx, self.ctx.state, self.ctx.status
        tiles = self._tiles
        tiles["mode"].set(state.label, state.detail, state.severity)

        if status is None:
            preview = ctx.profile == "preview"
            tiles["firewall"].set(
                "NOT ENFORCED" if preview else "UNKNOWN",
                "The Privacy OS firewall is not installed in the preview profile."
                if preview else "The policy service is not reachable.",
                "warning" if preview else "error")
            connectivity = "unknown"
            if ctx.nm is not None:
                connectivity = _CONNECTIVITY.get(int(ctx.nm.get_connectivity()), "unknown")
            tiles["internet"].set(
                "UNRESTRICTED" if preview else "UNKNOWN",
                f"Not restricted by Privacy OS. NetworkManager connectivity: {connectivity}.",
                "warning" if preview else "error")
            tiles["apps"].set("NOT ENFORCED",
                              "Applications are not restricted until the backend is installed.",
                              "warning")
            tiles["maintenance"].set("UNAVAILABLE", ctx.why_not("maintenance"), "neutral")
        else:
            firewall = str(status.get("firewall", "unknown"))
            tiles["firewall"].set(firewall.upper(), "Ruleset verified." if state.enforced
                                  else "Enforcement not verified.",
                                  "secure" if firewall == "active" and state.enforced else "error")
            internet = str(status.get("internet", "unknown"))
            tiles["internet"].set(
                internet.upper(), state.detail,
                "secure" if internet in ("blocked", "controlled", "vpn") and state.enforced
                else "warning")
            tiles["apps"].set(*statuslib.authorised_view(status, ctx.profile))
            remaining = int(status.get("maintenance_remaining", 0))
            if remaining:
                tiles["maintenance"].set(f"{remaining // 60:02d}:{remaining % 60:02d} LEFT",
                                         "Temporary maintenance access is open.", "warning")
            else:
                tiles["maintenance"].set("INACTIVE", "No maintenance window is open.", "neutral")

        found, self._rates = ctx.interfaces()
        tunnels = [i for i in found if i.kind in ("wireguard", "tunnel") and i.admin_up]
        if status is not None and status.get("vpn"):
            kill, severity = statuslib.kill_switch_view(status, ctx.profile)
            tiles["vpn"].set(str(status["vpn"]), f"Kill switch {kill}.", severity)
        elif tunnels:
            names = ", ".join(i.name for i in tunnels)
            tiles["vpn"].set(names, "Tunnel interface present but not managed by Privacy OS; "
                                    "no kill switch applies.", "warning")
        else:
            tiles["vpn"].set("NONE", "No VPN tunnel is up.", "neutral")

        physical = [i for i in found if i.kind in ("wifi", "ethernet", "cellular")]
        down = sum(self._rates.get(i.name, (0, 0))[0] for i in physical)
        up = sum(self._rates.get(i.name, (0, 0))[1] for i in physical)
        tiles["rate"].set(f"↓ {human_rate(down)}", f"↑ {human_rate(up)} — physical interfaces",
                          None)

        active = [i for i in found if i.kind != "loopback" and i.admin_up and i.link == "up"]
        self._interfaces.update(active)

        reason = ctx.why_not("activity-log")
        if reason:
            self._blocked.set_text(reason)
        else:                                  # what the service has on record, not an assumption
            self._record.request(self._record_ready)
        notice = str((status or {}).get("notice") or "")
        self._events.set_text(notice or reason or "Nothing to report from the policy service.")
        widgets.set_severity(self._events, "warning" if notice else None)
        ctx.audit(self._audit_ready)

    def _record_ready(self, ok: bool, result) -> None:
        text, severity = blocked.overview_text(ok, result[0] if ok else result)
        self._blocked.set_text(text)
        widgets.set_severity(self._blocked, severity)

    def _audit_ready(self, audit: list) -> None:
        tile = self._tiles["privacy"]
        if not audit:
            tile.set("UNKNOWN", "The privacy audit could not be completed.", "warning")
            return
        installed = [c for c in audit if c.state != services.NOT_INSTALLED]
        off = sum(1 for c in installed if c.state == services.DISABLED)
        live = sum(1 for c in installed if c.state in (services.RUNNING, services.ENABLED))
        unknown = sum(1 for c in installed if c.state == services.UNKNOWN)
        tile.set(f"{off}/{len(installed)} RESTRICTED",
                 f"{live} components can start network activity, {unknown} unverified.",
                 "secure" if live == 0 and unknown == 0 else "warning")
