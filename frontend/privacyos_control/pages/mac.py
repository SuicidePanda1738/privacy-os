"""MAC Randomization: the policy, the addresses actually in use, and a new one on request."""

from __future__ import annotations

import socket

import gi

gi.require_version("Gtk", "4.0")
from gi.repository import GLib, Gtk  # noqa: E402

from privacyos import macpolicy  # noqa: E402
from privacyos.probe import mac  # noqa: E402
from privacyos.util import read_text  # noqa: E402

from .. import addresses, widgets  # noqa: E402
from ..newaddress import NewAddress  # noqa: E402
from ..widgets import Column, KeyValues, Page, Panel, Table  # noqa: E402

_STRICT_REASON = ("Enforced by the policy service, which reads it from the configuration when it "
                  "starts (mac_randomization.strict in /etc/privacy-os/local.yaml; on unless that says "
                  "no). Not switched from here.")


def _randomized(status) -> str:
    if status.randomized is None:
        return "unknown"
    return "yes" if status.randomized else "no"


class MacPage(Page):
    key, title, icon, live = "mac", "MAC Randomization", "pos-mac-symbolic", True

    def __init__(self, ctx) -> None:
        super().__init__(ctx)
        self._updating = False              # the selectors are being set from the service's answer
        self._edited = False                # the user moved a selector away from the policy
        self._new_address = NewAddress(self, self._answered)

        self._table = Table([
            Column("Interface", lambda s: s.interface, mono=True, width=120),
            Column("Type", lambda s: "Wi-Fi" if s.kind == "wifi" else s.kind.capitalize(), width=86),
            Column("Active MAC", lambda s: s.active or "—", mono=True, width=142),
            Column("Permanent MAC", lambda s: (s.permanent or "not readable").lower(),
                   mono=True, width=142),
            Column("Randomised", _randomized, width=100,
                   severity=lambda s: "secure" if s.randomized else "warning",
                   dot=lambda s: "secure" if s.randomized else "warning"),
            Column("Mode", lambda s: s.configured_mode, mono=True, width=92,
                   tooltip=lambda s: mac.MODE_TEXT.get(s.configured_mode, s.configured_mode)),
            Column("Source", lambda s: s.mode_source, expand=True),
            Column("Scan randomisation", self._scan_text, width=160,
                   severity=lambda s: "warning" if s.scan_randomization is False else None),
        ], key=lambda s: s.interface, selectable=True, on_select=lambda _row: self._sync_controls(),
            empty_text="No physical network interface detected.", min_height=120)
        self._regenerate = widgets.button("Regenerate address")
        self._regenerate.connect("clicked", lambda *_: self._new_address.ask(self._table.selected()))
        self.append(Panel("Interfaces", self._table, trailing=self._regenerate, padded=False))

        self._warnings = widgets.label("", "pos-warning", wrap=True)
        self._warnings.add_css_class("pos-small")
        self.append(self._warnings)

        # The policy: what NetworkManager is told, changed through the service.
        # Two lists for the selectors: the policies, and — while the policy is not known —
        # a single line saying so. A selector always shows an entry; with only the policies
        # in it, an unknown policy would read as the first of them.
        self._policies = Gtk.StringList.new([text for _mode, text in addresses.CHOICES])
        self._not_known = Gtk.StringList.new(["Not known"])
        self._wifi = Gtk.DropDown(model=self._not_known)
        self._ethernet = Gtk.DropDown(model=self._not_known)
        self._scan = Gtk.Switch(valign=Gtk.Align.CENTER, halign=Gtk.Align.START)
        self._strict = Gtk.Switch(valign=Gtk.Align.CENTER, halign=Gtk.Align.START)
        widgets.gate(self._strict, False, _STRICT_REASON)       # shows what the service says; not a control
        self._apply = widgets.button("Apply", "suggested-action")
        self._apply.connect("clicked", lambda *_: self._apply_policy())
        self._message = widgets.label("", "pos-small", wrap=True)
        for selector in (self._wifi, self._ethernet):
            selector.set_valign(Gtk.Align.CENTER)
            selector.set_halign(Gtk.Align.START)
            selector.connect("notify::selected", self._choice_changed)
        self._scan.connect("state-set", self._scan_set)
        grid = Gtk.Grid(column_spacing=12, row_spacing=8)
        rows = (("Wi-Fi", self._wifi, ""),
                ("Ethernet", self._ethernet, ""),
                ("Scanning", self._scan, "Use a random address while looking for Wi-Fi networks."),
                ("Strict mode", self._strict, _STRICT_REASON))
        for number, (caption, control, hint) in enumerate(rows):
            grid.attach(widgets.label(caption, "pos-key"), 0, number, 1, 1)
            grid.attach(control, 1, number, 1, 1)
            if hint:
                text = widgets.label(hint, "pos-small", wrap=True)
                text.add_css_class("pos-faint")
                text.set_hexpand(True)
                grid.attach(text, 2, number, 1, 1)
        footer = Gtk.Box(spacing=10)
        footer.append(self._apply)
        footer.append(self._message)
        body = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=10)
        body.append(grid)
        body.append(footer)
        effect = widgets.label(
            "An interface uses the policy the next time it connects; applying it reconnects "
            "nothing. \"Regenerate address\" asks for another address for the selected interface "
            "and, where NetworkManager can connect it by itself, reconnects it now; the table "
            "above shows the address it uses.",
            "pos-small", wrap=True)
        effect.add_css_class("pos-faint")
        body.append(effect)
        self.append(Panel("Policy", body))

        self._settings = KeyValues(columns=2)
        self.append(Panel("Configuration", self._settings))
        self._identifiers = KeyValues(columns=2)
        self.append(Panel("Other identifiers this machine can expose", self._identifiers))
        caveat = widgets.label(
            "MAC randomisation changes the address the operating system uses. It does not "
            "make the device anonymous: radio characteristics, probe behaviour, the DHCP "
            "client, hostnames and traffic patterns can still identify a device.",
            "pos-small", wrap=True)
        caveat.add_css_class("pos-faint")
        self.append(caveat)

    @staticmethod
    def _scan_text(status) -> str:
        if status.kind != "wifi":
            return "—"
        supported = {True: "supported", False: "not supported", None: "support unknown"}
        return ("on" if status.scan_randomization else "off") + f" ({supported[status.scan_supported]})"

    # ── the policy ────────────────────────────────────────────────────────
    def chosen(self) -> tuple[str, str, bool] | None:
        """(wifi, ethernet, scan) as the selectors stand; None while they show nothing."""
        modes = [mode for mode, _text in addresses.CHOICES]
        wifi, ethernet = self._wifi.get_selected(), self._ethernet.get_selected()
        if self._wifi.get_model() is not self._policies or wifi >= len(modes) or ethernet >= len(modes):
            return None
        return modes[wifi], modes[ethernet], self._scan.get_active()

    def choose(self, wifi: str, ethernet: str, scan: bool) -> None:
        """Set the selectors, as a person would."""
        modes = [mode for mode, _text in addresses.CHOICES]
        for selector, mode in ((self._wifi, wifi), (self._ethernet, ethernet)):
            if selector.get_model() is not self._policies:
                selector.set_model(self._policies)
            selector.set_selected(modes.index(mode))
        self._scan.set_active(scan)

    def _scan_set(self, _switch, _wanted: bool) -> bool:
        self._choice_changed()
        return False                        # the switch itself shows the choice; Apply sends it

    def _choice_changed(self, *_args) -> None:
        if self._updating:
            return
        self._edited = self.chosen() != addresses.policy(self.ctx.status)
        self._sync_controls()

    def _show_policy(self) -> None:
        """The selectors follow the service — unless the user is in the middle of choosing."""
        current = addresses.policy(self.ctx.status)
        if current is not None and self._edited and self.chosen() != current:
            return
        self._edited = False                # what was chosen is the policy now, or nothing was
        self._updating = True
        try:
            if current is None:
                # Not known — no service, one that does not do this, a file edited by hand.
                for selector in (self._wifi, self._ethernet):
                    if selector.get_model() is not self._not_known:
                        selector.set_model(self._not_known)
                self._scan.set_active(False)
            else:
                self.choose(*current)
        finally:
            self._updating = False

    def _sync_controls(self) -> None:
        ctx = self.ctx
        usable = addresses.available(ctx.status, ctx.profile, self._table.selected(), self.chosen())
        widgets.gate(self._apply, *usable["apply"])
        widgets.gate(self._regenerate, *usable["regenerate"])
        known = addresses.policy(ctx.status) is not None
        for selector in (self._wifi, self._ethernet, self._scan):
            widgets.gate(selector, known, "" if known else usable["apply"][1])
        if not known:                       # no service, an older one, or a file edited by hand
            self._say(usable["apply"][1], "neutral")
            self._reason_shown = True
        elif getattr(self, "_reason_shown", False):
            self._say("")
            self._reason_shown = False

    def _say(self, text: str, severity: str | None = None) -> None:
        self._message.set_text(text)
        widgets.set_severity(self._message, severity)

    def _apply_policy(self) -> None:
        wifi, ethernet, scan = self.chosen()

        def done(ok: bool, result: object) -> None:
            # The choice stays the user's until the service reports it as the policy: its
            # answer and its new status are two messages, in no promised order.
            self._answered(*addresses.said(ok, result))
        self.ctx.backend.call("SetMacPolicy", GLib.Variant("(ssb)", (wifi, ethernet, scan)), done, "(as)")

    # ── a new address: asked first (privacyos_control.newaddress) ─────────
    @property
    def pending_regeneration(self) -> str:
        return self._new_address.pending

    def confirm_regeneration(self) -> None:
        self._new_address.confirm()

    def _answered(self, text: str, severity: str | None) -> None:
        self._say(text, severity)
        self.refresh()

    # ── what is so ────────────────────────────────────────────────────────
    def refresh(self) -> None:
        ctx = self.ctx
        found, _rates = ctx.interfaces()
        statuses = mac.mac_status(found, ctx.nm)
        self._table.update(statuses)
        notes = [f"{s.interface}: {s.note}" for s in statuses if s.note]
        exposed = [s.interface for s in statuses if s.randomized is False]
        if exposed:
            notes.insert(0, "Hardware address currently in use on: " + ", ".join(exposed) + ".")
        self._warnings.set_text("\n".join(notes))
        self._warnings.set_visible(bool(notes))

        self._show_policy()
        self._sync_controls()

        nm = mac.nm_mac_config()
        # Whether NetworkManager's own merged configuration does what the policy says —
        # read from the system, never assumed from the service having answered.
        effective = mac.effective_config()
        current = addresses.policy(ctx.status)
        installer = ctx.config["mac_randomization"]
        if current is not None:
            wanted = {"wifi": current[0], "ethernet": current[1], "scan": current[2]}
            origin = ""
        else:
            # No service to say what the policy is: what the configuration files ask the
            # installer to write, against what NetworkManager has.
            wanted, origin = installer, "configured"
        # effective: what NetworkManager's configuration *files* come to, read afresh — not
        # what the running NetworkManager has loaded. Whether it has is the service's to say
        # (the note in its status: the Overview page, privacy-os-netctl status), not
        # something to claim here.
        if effective is None:
            applied = " (what NetworkManager's configuration files come to cannot be read)"
        elif macpolicy.satisfied(effective, wanted):
            applied = " (NetworkManager's configuration files come to the same)"
        elif current is not None:
            applied = " (NetworkManager's configuration files come to something else: another file is read after the policy's)"
        else:
            applied = " (NOT applied: sudo ./install.sh --privacy --only mac-randomization)"
        prefix = f"{origin}: " if origin else ""
        self._settings.set("Wi-Fi policy", prefix + macpolicy.POLICY_TEXT[wanted["wifi"]] + applied)
        self._settings.set("Ethernet policy", prefix + macpolicy.POLICY_TEXT[wanted["ethernet"]] + applied)
        self._settings.set("Scan randomisation policy", prefix + ("on" if wanted["scan"] else "off") + applied)
        # What the running service says, not what a file asks for: None without a service
        # (or with one from before it said anything about this).
        enforced = ctx.status.get("mac_strict") if ctx.status is not None else None
        self._strict.set_active(bool(enforced))
        self._settings.set("Strict mode", macpolicy.strict_text(bool(installer["strict"]), enforced))
        disconnected = list((ctx.status or {}).get("mac_guard") or [])
        self._settings.set("Disconnected by strict mode", "; ".join(disconnected) if disconnected else "nothing")
        self._settings.set("NetworkManager Wi-Fi default",
                           mac.MODE_TEXT.get(nm.wifi_cloned, nm.wifi_cloned))
        self._settings.set("NetworkManager Ethernet default",
                           mac.MODE_TEXT.get(nm.ethernet_cloned, nm.ethernet_cloned))
        self._settings.set("NetworkManager scan randomisation", nm.scan_randomization,
                           None if nm.scan_randomization.lower() in ("yes", "true") else "warning")

        ids = self._identifiers
        ids.set("Hostname", socket.gethostname())
        ids.set("Hostname sent in DHCP", "yes (NetworkManager default; no Privacy OS setting changes it)",
                "warning")
        for iface in found:
            if not iface.physical:
                continue
            temp = read_text(f"/proc/sys/net/ipv6/conf/{iface.name}/use_tempaddr")
            text = {"2": "temporary addresses preferred", "1": "temporary addresses enabled",
                    "0": "stable address only", "-1": "disabled"}.get(temp or "", "unknown")
            ids.set(f"IPv6 privacy ({iface.name})", text,
                    None if temp == "2" else "warning")
