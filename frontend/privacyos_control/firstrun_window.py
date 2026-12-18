"""The first-run assistant's window. What it says is decided in privacyos.firstrun."""

from __future__ import annotations

import gi

gi.require_version("Gtk", "4.0")
gi.require_version("Adw", "1")
from gi.repository import Adw, GLib, Gtk  # noqa: E402

from privacyos import firstrun  # noqa: E402
from privacyos.probe import hardware  # noqa: E402

from . import widgets  # noqa: E402


class FirstRunWindow(Adw.ApplicationWindow):
    def __init__(self, app: Adw.Application, ctx) -> None:
        super().__init__(application=app, title="Privacy OS — first run",
                         default_width=780, default_height=580)
        self.ctx = ctx
        self._index = 0
        self._audit: list | None = None
        self._checks: dict[str, Gtk.CheckButton] = {}
        self._keys: list[str] = []

        self._stack = Gtk.Stack(transition_type=Gtk.StackTransitionType.SLIDE_LEFT_RIGHT,
                                vexpand=True, hexpand=True)
        self._step = widgets.label("", "pos-muted", hexpand=True)
        self._back = widgets.button("Back")
        self._next = widgets.button("Next", "suggested-action")
        self._back.connect("clicked", lambda *_: self.go(-1))
        self._next.connect("clicked", lambda *_: self.go(1))
        bar = Gtk.Box(spacing=8, margin_start=16, margin_end=16, margin_top=8, margin_bottom=12)
        for child in (self._step, self._back, self._next):
            bar.append(child)

        view = Adw.ToolbarView()
        view.add_top_bar(Adw.HeaderBar())
        view.set_content(Gtk.ScrolledWindow(child=self._stack, vexpand=True,
                                            hscrollbar_policy=Gtk.PolicyType.NEVER))
        view.add_bottom_bar(bar)
        self.set_content(view)

        self.rebuild()
        ctx.subscribe(self.rebuild)
        # A closed assistant must not go on rebuilding itself on every status change.
        self.connect("close-request", lambda *_: ctx.unsubscribe(self.rebuild))
        ctx.audit(self._audit_ready)

    # ── content ───────────────────────────────────────────────────────────
    def _facts(self) -> dict:
        interfaces, _rates = self.ctx.interfaces()
        gpus = hardware.gpus()
        return {
            "status": self.ctx.status, "profile": self.ctx.profile, "interfaces": interfaces,
            "gpus": gpus,
            "audit": self._audit, "subnets": firstrun.candidate_subnets(interfaces),
        }

    def _audit_ready(self, audit: list) -> None:
        self._audit = [component.to_dict() for component in audit]
        self.rebuild()

    def rebuild(self) -> None:
        facts = self._facts()
        chosen = {subnet for subnet, check in self._checks.items() if check.get_active()}
        while (child := self._stack.get_first_child()) is not None:
            self._stack.remove(child)
        self._checks = {}
        self._keys = []
        for page in firstrun.pages(facts):
            box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=10, margin_start=28,
                          margin_end=28, margin_top=20, margin_bottom=12)
            box.append(widgets.label(page["title"], "pos-page-title"))
            for line in page["lines"]:
                box.append(widgets.label(line, wrap=True))
            if page["key"] == "network" and facts["status"] is not None and facts["subnets"]:
                box.append(self._approval(facts["subnets"], chosen))
            self._stack.add_named(box, page["key"])
            self._keys.append(page["key"])
        self._show()

    def _approval(self, subnets: list[str], chosen: set[str]) -> Gtk.Widget:
        """Offer the connected networks. Approving is a request to the service, made only on a click."""
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=4, margin_top=6)
        approved = set((self.ctx.status or {}).get("local_subnets", []))
        for subnet in subnets:
            check = Gtk.CheckButton(label=subnet + ("  (already approved)" if subnet in approved else ""),
                                    active=subnet in chosen)
            check.set_sensitive(subnet not in approved)
            self._checks[subnet] = check
            box.append(check)
        self.approve = widgets.button("Approve the selected network")
        self.approve.set_halign(Gtk.Align.START)
        self.approve.connect("clicked", lambda *_: self._approve())
        self._approval_note = widgets.label("", "pos-muted", wrap=True)
        box.append(self.approve)
        box.append(self._approval_note)
        return box

    def _approve(self) -> None:
        selected = [subnet for subnet, check in self._checks.items() if check.get_active()]
        if not selected:
            self._approval_note.set_text("Nothing is selected.")
            return
        merged = sorted(set((self.ctx.status or {}).get("local_subnets", [])) | set(selected))

        def done(ok: bool, result: object) -> None:
            if ok:
                self.ctx.backend.refresh()
            else:
                self._approval_note.set_text(f"Not approved: {result}")
        self.ctx.backend.call("SetApprovedSubnets", GLib.Variant("(as)", (merged,)), done)

    # ── navigation ────────────────────────────────────────────────────────
    def _show(self) -> None:
        self._index = max(0, min(self._index, len(self._keys) - 1))
        self._stack.set_visible_child_name(self._keys[self._index])
        last = self._index == len(self._keys) - 1
        self._back.set_sensitive(self._index > 0)
        self._next.set_label("Finish" if last else "Next")
        self._step.set_text(f"{self._index + 1} of {len(self._keys)}")

    def go(self, delta: int) -> None:
        if delta > 0 and self._index == len(self._keys) - 1:
            firstrun.mark_done()
            self.close()
            return
        self._index += delta
        self._show()
