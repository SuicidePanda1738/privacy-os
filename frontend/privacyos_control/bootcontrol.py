"""Startup preference UI: read real system configuration away from the GTK thread."""
from __future__ import annotations

import gi
gi.require_version('Gtk', '4.0')
from gi.repository import Gtk

from privacyos import boot
from . import widgets


class BootControl(Gtk.Box):
    def __init__(self, ctx, controller=None):
        super().__init__(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        self.ctx = ctx
        self.controller = controller or boot.Controller()
        self._busy = self._reading = self._updating = False
        row = Gtk.Box(spacing=10)
        row.append(widgets.label('Enable protection at startup', 'pos-key', hexpand=True))
        self.switch = Gtk.Switch(valign=Gtk.Align.CENTER, sensitive=False)
        self.switch.set_tooltip_text('Enable or disable automatic protection at the next boot.')
        self.switch.connect('state-set', self._toggled)
        row.append(self.switch)
        self.append(row)
        self.append(widgets.label(
            'Requires administrator authentication. Changes apply at the next boot; '
            'use the panel’s protection button to change protection now. '
            'New installations start in Controlled Internet and require application approval.',
            'pos-muted', wrap=True))
        self.status = widgets.label('Checking startup settings…', 'pos-note', wrap=True)
        self.message = widgets.label('', 'pos-muted', wrap=True)
        self.append(self.status)
        self.append(self.message)

    def refresh(self):
        if self._busy or self._reading:
            return
        self._reading = True

        def done(state):
            self._reading = False
            if isinstance(state, Exception):
                state = boot.State(None, problem=str(state))
            self._updating = True
            self.switch.set_active(state.enabled is True)
            self.switch.set_state(state.enabled is True)
            self._updating = False
            self.status.set_text(state.text)
            reason = self.controller.unavailable()
            widgets.gate(self.switch, not reason and not self._busy, reason)
            if reason:
                self.message.set_text(reason)
        self.ctx.run_async(self.controller.state, done)

    def _toggled(self, _switch, enabled):
        if self._updating:
            return False
        if self._busy or self._reading or self.controller.unavailable():
            return True
        self._busy = True
        self.switch.set_sensitive(False)
        self.message.set_text('Waiting for administrator authentication and updating startup settings…')

        def done(outcome):
            self._busy = False
            self.message.set_text(str(outcome) if isinstance(outcome, Exception) else outcome.message)
            widgets.set_severity(self.message,
                                 'error' if isinstance(outcome, Exception) or not outcome.ok else None)
            self.refresh()
        self.ctx.run_async(lambda: self.controller.change(enabled), done)
        return True
