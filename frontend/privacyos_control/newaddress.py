"""Asking, then having the service give one interface a new address.

Shared by the two pages that offer it (MAC Randomization, Network Interfaces):
one question, one request, one way of saying what came back.
"""

from __future__ import annotations

import gi

gi.require_version("Gtk", "4.0")
gi.require_version("Adw", "1")
from gi.repository import Adw, GLib  # noqa: E402

from . import addresses  # noqa: E402


class NewAddress:
    def __init__(self, page, report) -> None:
        """report(text, severity) is called with what the service answered."""
        self.page, self.report = page, report
        self.pending = ""                   # the interface asked about, until it is confirmed
        self._dialog = None

    def ask(self, selected) -> None:
        """selected: anything with .interface — a line of either page's table."""
        if selected is None:
            return
        self.pending = selected.interface
        heading, text = addresses.question(selected)
        dialog = Adw.AlertDialog(heading=heading, body=text)
        dialog.add_response("cancel", "Cancel")
        dialog.add_response("new", "New address")
        dialog.set_default_response("cancel")
        dialog.set_close_response("cancel")
        dialog.connect("response", lambda _dialog, response: self._answered(response))
        self._dialog = dialog
        dialog.present(self.page.get_root())

    def _answered(self, response: str) -> None:
        self._dialog = None
        if response == "new":
            self.confirm()
        else:
            self.pending = ""

    def confirm(self) -> None:
        name, self.pending = self.pending, ""
        if self._dialog is not None:
            dialog, self._dialog = self._dialog, None
            dialog.force_close()
        if not name:
            return
        self.page.ctx.backend.call(
            "RegenerateMac", GLib.Variant("(s)", (name,)),
            lambda ok, result: self.report(*addresses.said(ok, result)), "(as)")
