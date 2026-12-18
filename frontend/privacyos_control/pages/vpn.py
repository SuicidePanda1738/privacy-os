"""VPN Management: the tunnels Privacy OS keeps, other profiles found, tunnel interfaces.

The page never reads a configuration file. A file the user picks is opened
and the open handle goes to the service; what comes back, and what is shown,
contains no private key.
"""

from __future__ import annotations

import json
import os
import time

import gi

gi.require_version("Gtk", "4.0")
gi.require_version("Adw", "1")
from gi.repository import Adw, Gio, GLib, Gtk  # noqa: E402

from privacyos import status as statuslib  # noqa: E402
from privacyos.backend_client import Poll  # noqa: E402
from privacyos.probe import vpn  # noqa: E402
from privacyos.vpn import SystemTunnelFiles, VpnError  # noqa: E402
from privacyos.util import human_bytes, run  # noqa: E402

from .. import tunnels, widgets  # noqa: E402
from ..widgets import Column, KeyValues, Page, Panel, Table  # noqa: E402


def _default_routes() -> str:
    routes = []
    for family in ("-4", "-6"):
        status, out = run(["ip", "-json", family, "route", "show", "default"])
        try:
            entries = json.loads(out) if status == 0 and out.strip() else []
        except json.JSONDecodeError:
            entries = []
        routes += [f"IPv{family[1]} via {e.get('gateway', 'link')} dev {e.get('dev')}"
                   for e in entries]
    return "; ".join(routes) or "no default route"


class VpnPage(Page):
    key, title, icon, live = "vpn", "VPN Management", "pos-vpn-symbolic", True
    RELOAD_SECONDS = 5.0            # the list is asked for again this often, and after every request

    def __init__(self, ctx) -> None:
        super().__init__(ctx)
        self._import = widgets.button("Import WireGuard configuration…")
        self._connect = widgets.button("Connect")
        self._disconnect = widgets.button("Disconnect")
        self._remove = widgets.button("Remove")
        self._note = widgets.unavailable("")
        self.append(self.toolbar(self._import, self._connect, self._disconnect, self._remove, self._note))
        self._message = widgets.label("", "pos-small", wrap=True)
        self._message.set_visible(False)
        self.append(self._message)
        self._import.connect("clicked", lambda *_: self._choose_file())
        self._connect.connect("clicked", lambda *_: self._connect_selected())
        self._disconnect.connect("clicked", lambda *_: self._request("DisconnectTunnel", None))
        self._remove.connect("clicked", lambda *_: self._ask_removal())
        self._loaded_at = 0.0
        self._poll = Poll(ctx.backend, "ListTunnels", None, "(aa{sv})", every=self.RELOAD_SECONDS)
        self._system_poll = Poll(ctx.backend, "ListSystemTunnels", None, "(as)", every=self.RELOAD_SECONDS)
        self._system_names: list[str] = []
        self._system_files = SystemTunnelFiles()
        self._local_system_names: list[str] = []
        self._importing_system = False
        self._entries: list[dict] = []
        self._select_after_import = ""
        self.pending_removal = ""
        self._removal_dialog = None

        self._kept = Table([
            Column("Tunnel", lambda e: e["name"], mono=True, width=150,
                   dot=lambda e: "secure" if e.get("active") else None),
            Column("Endpoint", tunnels.endpoint_text, mono=True, width=190),
            Column("Through it", tunnels.route_text, width=150),
            Column("Peer key", tunnels.key_text, mono=True, width=110,
                   tooltip=lambda e: "The other side's public key, shortened." if e.get("usable") else ""),
            Column("State", tunnels.state_text, width=120,
                   severity=lambda e: None if e.get("usable") else "warning"),
            Column("Note", tunnels.note_text, expand=True, tooltip=tunnels.note_text),
        ], key=lambda e: e["name"], selectable=True, on_select=lambda _entry: self._sync_controls(),
            empty_text="No tunnel has been imported.", min_height=110)
        self.append(Panel("Tunnels kept by Privacy OS", self._kept, padded=False))

        self._system_choice = Gtk.DropDown.new_from_strings([])
        self._system_choice.connect("notify::selected", lambda *_: self._sync_system_control())
        self._system_import = widgets.button("Import selected configuration")
        self._system_import.connect("clicked", lambda *_: self._import_system())
        self._system_note = widgets.label("", "pos-small", wrap=True)
        system_body = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        system_body.append(self.toolbar(self._system_choice, self._system_import))
        system_body.append(self._system_note)
        self.append(Panel("Configurations in /etc/wireguard", system_body))

        self._profiles = Table([
            Column("Profile", lambda p: p.name, expand=True,
                   dot=lambda p: "secure" if p.active else None),
            Column("Type", lambda p: p.kind, width=110),
            Column("Source", lambda p: p.source, mono=True, width=140),
            Column("Auto-connect", lambda p: "unknown" if p.autoconnect is None
                   else "yes" if p.autoconnect else "no", width=110,
                   severity=lambda p: "warning" if p.autoconnect else None),
            Column("State", lambda p: "active" if p.active else "inactive", width=90),
        ], key=lambda p: (p.source, p.name),
            empty_text="No other VPN profiles found.", min_height=90)
        self.append(Panel("Other VPN profiles on this system (not managed here)", self._profiles,
                          padded=False))
        hint = widgets.label(
            "Choose a configuration above to import a private copy, then select it under Tunnels "
            "kept by Privacy OS and press Connect. Importing leaves the original file unchanged "
            "and does not connect. Hook commands in a configuration are not run.", "pos-small", wrap=True)
        hint.add_css_class("pos-muted")
        self.append(hint)

        self._tunnels = Table([
            Column("Interface", lambda t: t.name, mono=True, width=150),
            Column("Type", lambda t: "WireGuard" if t.kind == "wireguard" else "Tunnel", width=110),
            Column("Managed", lambda t: "Privacy OS / NetworkManager" if t.managed else "external",
                   width=210, severity=lambda t: None if t.managed else "warning"),
            Column("Received", lambda t: human_bytes(self._bytes(t.name, "rx")), mono=True,
                   width=100, xalign=1.0),
            Column("Sent", lambda t: human_bytes(self._bytes(t.name, "tx")), mono=True,
                   width=100, xalign=1.0),
            Column("Note", lambda t: t.note, expand=True),
        ], key=lambda t: t.name, empty_text="No tunnel interface is up.", min_height=90)
        self.append(Panel("Tunnel interfaces", self._tunnels, padded=False))

        self._facts = KeyValues(columns=2)
        self.append(Panel("Tunnel status and leak protection", self._facts))
        self._warning = widgets.label("", "pos-warning", wrap=True)
        self._warning.add_css_class("pos-small")
        self.append(self._warning)
        self._by_name: dict = {}

    def _bytes(self, name: str, direction: str) -> int:
        iface = self._by_name.get(name)
        return getattr(iface, f"{direction}_bytes", 0) if iface else 0

    # ── tunnels kept by the service ───────────────────────────────────────
    def _say(self, text: str, severity: str | None = None) -> None:
        self._message.set_text(text)
        self._message.set_visible(bool(text))
        widgets.set_severity(self._message, severity)

    def _sync_controls(self) -> None:
        ctx = self.ctx
        self._sync_system_control()
        if not ctx.can("vpn"):
            reason = ctx.why_not("vpn")
            for control in (self._import, self._connect, self._disconnect, self._remove):
                widgets.gate(control, False, reason)
            return
        widgets.gate(self._import, True, "")
        possible = tunnels.available(self._kept.selected(), ctx.status)
        for name, control in (("connect", self._connect), ("disconnect", self._disconnect),
                              ("remove", self._remove)):
            widgets.gate(control, *possible[name])

    def _load(self) -> None:
        """After something the user did: ask now (never while a request is unanswered)."""
        self._poll.reset()
        self._poll.request(self._listed, force=True)

    def _listed(self, ok: bool, result: object) -> None:
        if ok:
            self._entries = list(result[0])
            self._kept.update(self._entries)
            selected = self._select_after_import
            if not selected and len(self._entries) == 1 and self._kept.selected() is None:
                selected = self._entries[0]["name"]
            for index in range(self._kept.store.get_n_items()):
                if self._kept.store.get_item(index).key == selected:
                    self._kept.selection.set_selected(index)
                    self._select_after_import = ""
                    break
        else:
            self._say(f"The list of tunnels could not be read: {result}", "warning")
        self._sync_controls()
        self._show_handshake()

    def _system_selected(self) -> str:
        index = self._system_choice.get_selected()
        return self._system_names[index] if index < len(self._system_names) else ""

    def _sync_system_control(self) -> None:
        capable = self.ctx.can("vpn") and (self.ctx.can("vpn-system-import")
                                          or bool(self._local_system_names))
        name = self._system_selected()
        imported = any(entry.get("name") == name for entry in self._entries)
        reason = self.ctx.why_not("vpn-system-import") if not capable else (
            "Importing…" if self._importing_system else
            "Already imported. Select this tunnel above to connect it." if imported else
            "No importable .conf files found in /etc/wireguard." if not name else
            "Import this configuration to enable Connect and Disconnect. Administrator approval is required.")
        self._system_note.set_text(reason)
        self._system_choice.set_sensitive(capable and not self._importing_system)
        widgets.gate(self._system_import, capable and bool(name) and not imported
                     and not self._importing_system, reason)

    def _system_listed(self, ok: bool, result: object) -> None:
        # The daemon deliberately has no DAC-override capability. A user-owned 0700
        # directory is readable here but not there; root-owned 0700 is the reverse.
        try:
            self._local_system_names = self._system_files.names()
        except VpnError:
            self._local_system_names = []
        if ok or self._local_system_names:
            names = sorted(set((list(result[0]) if ok else []) + self._local_system_names))
            if names != self._system_names:
                selected = self._system_selected()
                self._system_names = names
                self._system_choice.set_model(Gtk.StringList.new(names))
                if selected in names:
                    self._system_choice.set_selected(names.index(selected))
        else:
            self._system_names = []
            self._system_choice.set_model(Gtk.StringList.new([]))
            self._say(f"System VPN configurations could not be listed: {result}", "warning")
        self._sync_system_control()

    def _import_system(self) -> None:
        name = self._system_selected()
        if not name or self._importing_system or not self.ctx.can("vpn"):
            return
        self._importing_system = True
        self._sync_system_control()

        def done(ok: bool, result: object) -> None:
            self._importing_system = False
            if ok:
                self._select_after_import = name
            self._say(tunnels.imported_text(name, list(result[0])) if ok
                      else f"Not imported: {result}", None if ok else "warning")
            self._load()
            self._sync_system_control()
        # Where the user owns the directory, hand over an open descriptor instead of
        # granting the daemon broader filesystem access. Keys are never read here.
        try:
            descriptor = self._system_files.open(name)
        except VpnError:
            if self.ctx.can("vpn-system-import"):
                self.ctx.backend.call("ImportSystemTunnel", GLib.Variant("(s)", (name,)), done, "(as)")
            else:
                done(False, "The configuration cannot be opened. Update the backend for system imports.")
            return
        try:
            self.ctx.backend.call("ImportTunnel", GLib.Variant("(sh)", (name, 0)), done, "(as)",
                                  fds=[descriptor])
        finally:
            os.close(descriptor)

    def _show_handshake(self) -> None:
        """When the connected tunnel's other side last answered, as the service reports it."""
        if self.ctx.status is None:
            return                              # refresh() says why nothing is known
        connected = next((entry for entry in self._entries if entry.get("active")), None)
        if connected is None:
            self._facts.set("Handshake", "no tunnel is connected", "neutral")
            return
        now = time.time()
        self._facts.set("Handshake", tunnels.handshake_text(connected, now),
                        tunnels.handshake_severity(connected, now))

    def _request(self, method: str, parameters: GLib.Variant | None) -> None:
        def done(ok: bool, result: object) -> None:
            self._say("" if ok else str(result), None if ok else "warning")
            self._load()
            self.ctx.backend.refresh()
        self.ctx.backend.call(method, parameters, done)

    def _connect_selected(self) -> None:
        entry = self._kept.selected()
        if entry is not None:
            self._request("ConnectTunnel", GLib.Variant("(s)", (entry["name"],)))

    # ── import: file chooser → name → an open handle for the service ──────
    @staticmethod
    def suggested_name(path: str) -> str:
        return tunnels.suggest_name(path)

    def _choose_file(self) -> None:
        only = Gtk.FileFilter(name="WireGuard configuration (*.conf)")
        only.add_pattern("*.conf")
        filters = Gio.ListStore(item_type=Gtk.FileFilter)
        filters.append(only)
        dialog = Gtk.FileDialog(title="Import a WireGuard configuration", filters=filters, modal=True)
        dialog.open(self.get_root(), None, self._file_chosen)

    def _file_chosen(self, dialog: Gtk.FileDialog, result: Gio.AsyncResult) -> None:
        try:
            chosen = dialog.open_finish(result)
        except GLib.Error:
            return                              # dismissed
        path = chosen.get_path() if chosen is not None else None
        if not path:
            self._say("Only a file on this computer can be imported.", "warning")
            return
        self._ask_name(path)

    def _ask_name(self, path: str) -> None:
        entry = Gtk.Entry(text=self.suggested_name(path), max_length=15, activates_default=True)
        dialog = Adw.AlertDialog(
            heading="Name for this tunnel",
            body="1 to 15 lower-case letters, digits, '-' or '_'. It is also the name of the "
                 "network interface.")
        dialog.set_extra_child(entry)
        dialog.add_response("cancel", "Cancel")
        dialog.add_response("import", "Import")
        dialog.set_response_appearance("import", Adw.ResponseAppearance.SUGGESTED)
        dialog.set_default_response("import")
        dialog.set_close_response("cancel")
        dialog.connect("response", lambda _dialog, response:
                       self.import_file(path, entry.get_text().strip()) if response == "import" else None)
        dialog.present(self.get_root())

    def import_file(self, path: str, name: str) -> None:
        """Hand the file to the service as an open handle. Its content is never read here."""
        try:
            descriptor = os.open(path, os.O_RDONLY | os.O_CLOEXEC)
        except OSError as exc:
            self._say(f"The file cannot be opened: {exc.strerror}.", "warning")
            return

        def done(ok: bool, result: object) -> None:
            if ok:
                self._select_after_import = name
                self._say(tunnels.imported_text(name, list(result[0])))
            else:
                self._say(f"Not imported: {result}", "warning")
            self._load()
        try:
            self.ctx.backend.call("ImportTunnel", GLib.Variant("(sh)", (name, 0)), done, "(as)",
                                  fds=[descriptor])
        finally:
            os.close(descriptor)                # the request holds its own copy

    # ── removal: asked first ──────────────────────────────────────────────
    def _ask_removal(self) -> None:
        entry = self._kept.selected()
        if entry is None:
            return
        self.pending_removal = entry["name"]
        dialog = Adw.AlertDialog(
            heading=f"Remove the tunnel {entry['name']}?",
            body="Its keys are deleted from this computer. To use it again you need the original file.")
        dialog.add_response("cancel", "Cancel")
        dialog.add_response("remove", "Remove")
        dialog.set_response_appearance("remove", Adw.ResponseAppearance.DESTRUCTIVE)
        dialog.set_default_response("cancel")
        dialog.set_close_response("cancel")
        dialog.connect("response", lambda _dialog, response: self._removal_answered(response))
        self._removal_dialog = dialog
        dialog.present(self.get_root())

    def _removal_answered(self, response: str) -> None:
        self._removal_dialog = None
        if response == "remove":
            self.confirm_removal()
        else:
            self.pending_removal = ""

    def confirm_removal(self) -> None:
        name, self.pending_removal = self.pending_removal, ""
        if self._removal_dialog is not None:
            dialog, self._removal_dialog = self._removal_dialog, None
            dialog.force_close()
        if name:
            self._request("RemoveTunnel", GLib.Variant("(s)", (name,)))

    def reload(self) -> None:
        self._poll.reset()               # asked for by the user: a refusal is not final
        self._system_poll.reset()
        self.refresh()

    def refresh(self) -> None:
        ctx, status = self.ctx, self.ctx.status
        reason = ctx.why_not("vpn")
        self._note.set_text(reason)
        self._note.set_visible(bool(reason))
        if ctx.can("vpn"):
            self._poll.request(self._listed)       # at intervals; not again after a refusal
        else:
            self._entries = []
            self._kept.update([])
            self._loaded_at = 0.0
        if ctx.can("vpn-system-import"):
            self._system_poll.request(self._system_listed)
        else:
            self._system_listed(True, ([],))
        self._sync_controls()

        found, _rates = ctx.interfaces()
        self._by_name = {i.name: i for i in found}
        profiles = vpn.nm_vpn_profiles(ctx.nm) if ctx.nm is not None else []
        quick, note = vpn.wg_quick_profiles({i.name for i in found if i.admin_up})
        self._profiles.update(profiles + quick)
        self._tunnels.update(vpn.tunnel_interfaces(found))
        self._warning.set_text(note)
        self._warning.set_visible(bool(note))

        facts = self._facts
        if status is None:
            facts.set("Connected tunnel", "none — VPN Only mode is not available", "neutral")
            facts.set("Kill switch", "not enforced", "warning")
            facts.set("Leak protection", "not enforced (IPv4, IPv6 and DNS are unrestricted)",
                      "warning")
            facts.set("Handshake", "readable by the backend only (needs root)", "neutral")
        else:
            # "armed" only in VPN Only whose rules the service verified (privacyos.status).
            kill, severity = statuslib.kill_switch_view(status, ctx.profile)
            armed = severity == "secure"
            facts.set("Connected tunnel", str(status.get("vpn") or "none"))
            facts.set("Kill switch", kill, severity)
            facts.set("Leak protection", "enforced by firewall" if armed else "not enforced",
                      "secure" if armed else "warning")
            self._show_handshake()
        facts.set("Default route", _default_routes())
        dns = "unknown"
        if ctx.nm is not None:
            servers = []
            for active in ctx.nm.get_active_connections():
                for getter in (active.get_ip4_config, active.get_ip6_config):
                    ip_config = getter()
                    if ip_config is not None:
                        servers += [s for s in ip_config.get_nameservers() if s not in servers]
            dns = ", ".join(servers) or "none configured"
        facts.set("DNS servers", dns)
        facts.set("Private keys", "never displayed; stored root-only by the backend")
