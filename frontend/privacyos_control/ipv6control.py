"""The opt-in IPv6 startup control shared by the Network Interfaces page."""
from __future__ import annotations

import gi
gi.require_version('Gtk', '4.0')
from gi.repository import Gtk

from privacyos import ipv6
from . import widgets


class IPv6Control(Gtk.Box):
    def __init__(self, ctx, controller=None):
        super().__init__(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        self.ctx = ctx
        self.controller = controller or ipv6.Controller()
        self._busy = False
        self._updating = False
        row = Gtk.Box(spacing=10)
        row.append(widgets.label('Disable IPv6 entirely', 'pos-key', hexpand=True))
        self.switch = Gtk.Switch(valign=Gtk.Align.CENTER)
        self.switch.set_tooltip_text('Disable the IPv6 stack at startup. A full restart is required.')
        self.switch.connect('state-set', self._toggled)
        row.append(self.switch)
        self.append(row)
        self.append(widgets.label(
            'Takes effect after a full restart, including on VPN interfaces and loopback. '
            'IPv6-only networks and VPNs that need IPv6 will not work. '
            'Turn this off and restart to remove the Privacy OS restriction.',
            'pos-muted', wrap=True))
        self.status = widgets.label('', 'pos-note', wrap=True)
        self.message = widgets.label('', 'pos-muted', wrap=True)
        self.append(self.status)
        self.append(self.message)
        self.refresh()

    def refresh(self):
        state = self.controller.state()
        self._updating = True
        self.switch.set_active(state.requested is True)
        self.switch.set_state(state.requested is True)
        self._updating = False
        self.status.set_text(state.text)
        reason = self.controller.unavailable()
        widgets.gate(self.switch, not self._busy and not reason,
                     'Waiting for administrator authentication or the startup update.' if self._busy else reason)
        if reason and not self._busy:
            self.message.set_text(reason)

    def _toggled(self, _switch, disabled):
        if self._updating:
            return False
        if self._busy or self.controller.unavailable():
            return True
        self._busy = True
        self.message.set_text('Waiting for administrator authentication and updating startup settings…')
        self.refresh()

        def done(outcome):
            self._busy = False
            self.refresh()
            self.message.set_text(str(outcome) if isinstance(outcome, Exception) else outcome.message)
            widgets.set_severity(self.message,
                                 'error' if isinstance(outcome, Exception) or not outcome.ok else None)
        self.ctx.run_async(lambda: self.controller.change(disabled), done)
        return True
