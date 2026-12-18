"""Privacy Services: every component that can start unsolicited network activity.

Three things are shown for each, and none is taken for another:

* what the audit found on this system (running, enabled, disabled) — privacyos.probe.services;
* what the firewall does to it right now — asked of the policy service, and "blocked" is
  said only on its word (privacyos.blocking);
* whether Privacy OS has restricted it at the source (units masked, settings changed) — the
  switch, which does that and takes it back (privacyos.restrict).
"""

from __future__ import annotations

import gi

gi.require_version("Gtk", "4.0")
gi.require_version("Adw", "1")
from gi.repository import Adw, GLib, Gtk  # noqa: E402

from privacyos import blocking, config, report, restrict  # noqa: E402
from privacyos.backend_client import Poll  # noqa: E402
from privacyos.probe import services  # noqa: E402

from .. import widgets  # noqa: E402
from ..widgets import Column, KeyValues, Page, Panel, Table  # noqa: E402

_SEVERITY = {
    services.DISABLED: "secure", services.BLOCKED: "secure",
    services.RUNNING: "warning", services.ENABLED: "warning",
    services.UNKNOWN: "neutral", services.NOT_INSTALLED: "neutral",
    services.NOT_SUPPORTED: "neutral",
}
_SETS = (
    ("standard", "Standard set", "telemetry and unsolicited call-outs; no security feature is lost"),
    ("strict", "Strict set", "the standard set, and what needs the network by itself: update "
                             "checks, discovery, time and account synchronisation"),
)


class PrivacyPage(Page):
    key, title, icon = "privacy", "Privacy Services", "pos-services-symbolic"

    def __init__(self, ctx) -> None:
        super().__init__(ctx)
        self._audit: list = []
        self._seen_audit: object = None      # the audit the answers below belong to
        self._reach: dict | None = None      # what was asked -> the service's answer; None: no answer
        self._changes = 0                    # counts refresh(): every change the service reported
        self._reach_at = -1                  # … and which of them the last question was put after
        self._states: dict = {}              # component id -> restrict.State
        self._busy = ""                      # what is being done right now, in words
        self._reading = False                # what is restricted is being read (again)
        self._record_problem = ""            # why what is restricted system-wide is not known, if so
        self._message = ""                   # how the last thing done here ended
        self._message_severity: str | None = None
        self._updating = False
        self.pending_set: tuple[str, list[str]] | None = None    # asked about, not yet answered
        self._set_dialog = None
        catalog = config.load_services()
        self._restrictor = restrict.Restrictor(catalog)
        self._reach_poll: Poll | None = None
        self._reach_asked: list[str] = []
        self._categories = catalog.get("categories", {})
        self._category = Gtk.DropDown.new_from_strings(
            ["All categories"] + list(self._categories.values()))
        self._category.connect("notify::selected", lambda *_: self._show())
        self._hide_absent = Gtk.CheckButton(label="Hide not installed", active=True)
        self._hide_absent.connect("toggled", lambda *_: self._show())
        self._summary = widgets.label("", "pos-muted", hexpand=True)
        rescan = widgets.button("Re-scan")
        rescan.connect("clicked", lambda *_: self._rescan())
        self._sets = Gtk.MenuButton(label="Restrict a set", valign=Gtk.Align.CENTER)
        self._sets.set_popover(self._sets_popover())
        export = widgets.button("Write audit report")
        export.connect("clicked", lambda *_: self._write_report())
        self.append(self.toolbar(self._category, self._hide_absent, self._summary, rescan,
                                 self._sets, export))

        # What the network mode means for everything below: the one line to read first.
        self._firewall = widgets.label("", "pos-notice", wrap=True)
        self.append(self._firewall)
        self._result = widgets.label("", "pos-note", wrap=True, selectable=True)
        self._result.set_visible(False)
        self.append(self._result)

        self._table = Table([
            Column("Component", lambda c: c.name, width=216,
                   dot=lambda c: self._dot(c)),
            Column("Restriction", lambda c: services.STATE_TEXT[self._shown(c)], width=150,
                   severity=lambda c: _SEVERITY[self._shown(c)]),
            Column("Firewall", lambda c: self._verdict(c).text, width=104,
                   severity=lambda c: self._verdict(c).severity,
                   tooltip=lambda c: self._verdict(c).detail),
            Column("Running", lambda c: "yes" if c.running else "no", width=70,
                   severity=lambda c: "warning" if c.running and self._shown(c) == services.RUNNING
                   else None),
            Column("Start-up", lambda c: c.autostart, width=96),
            Column("Scheduled", lambda c: c.scheduled, width=104),
            Column("Restricted", lambda c: self._restricted_text(c), width=88,
                   severity=lambda c: "secure" if self._restricted(c) else None),
            Column("Potential network activity", lambda c: c.spec.get("network", ""), expand=True),
        ], key=lambda c: c.id, selectable=True, on_select=self._selected,
            empty_text="Scanning services…", min_height=220)
        self.append(self._table)

        self._facts = KeyValues()
        self._paths = widgets.label("", "pos-mono", wrap=True, selectable=True)
        self._restrict = Gtk.Switch(valign=Gtk.Align.CENTER)
        self._restrict.connect("state-set", self._toggled)
        self._note = widgets.unavailable("")
        control = Gtk.Box(spacing=8)
        control.append(widgets.label("Restrict this component", "pos-key"))
        control.append(self._restrict)
        control.append(self._note)
        body = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        body.append(self._facts)
        body.append(self._paths)
        body.append(control)
        self._detail = Panel("Component detail", body)
        self._detail.set_visible(False)
        scroller = Gtk.ScrolledWindow(child=self._detail, propagate_natural_height=True,
                                      max_content_height=300,
                                      hscrollbar_policy=Gtk.PolicyType.NEVER)
        self.append(scroller)

    # ── what each row says ───────────────────────────────────────────────
    def _verdict(self, component) -> blocking.Verdict:
        if self.ctx.status is not None and not self.ctx.can("reach"):
            # An older service than this page: it enforces, but cannot be asked about one cgroup.
            return blocking.Verdict(blocking.UNKNOWN, "not reported",
                                    self.ctx.why_not("reach") + " Update it: sudo ./update.sh",
                                    "neutral")
        return blocking.judge(component, self.ctx.state, self._reach)

    def _shown(self, component) -> str:
        return blocking.shown_state(component, self._verdict(component))

    def _dot(self, component) -> str | None:
        state = self._shown(component)
        return _SEVERITY[state] if state != services.NOT_INSTALLED else None

    def _restricted(self, component) -> bool:
        state = self._states.get(component.id)
        return bool(state and state.restricted)

    def _restricted_text(self, component) -> str:
        state = self._states.get(component.id)
        if state is None:
            return "…"
        if self._record_problem and not state.restricted:
            return "?"                       # not "no": what is restricted system-wide is not known
        if not state.restricted:
            return "no"
        return "yes" if state.left == 0 else "in part"

    # ── reading ──────────────────────────────────────────────────────────
    def reload(self) -> None:
        if self._reach_poll is not None:
            self._reach_poll.reset()
        self.refresh()

    def refresh(self) -> None:
        self._changes += 1
        text, severity = blocking.summary(self.ctx.state, self.ctx.status)
        self._firewall.set_text(text)
        widgets.set_severity(self._firewall, severity)
        self.ctx.audit(self._ready)

    def _rescan(self) -> None:
        self.ctx.invalidate_audit()
        self._summary.set_text("Scanning…")
        self.reload()

    def _ready(self, audit: list) -> None:
        self._audit = audit
        if not audit:
            self._table.set_empty_text("The privacy audit could not be completed.")
        if audit is not self._seen_audit:           # a new scan: what was restricted may differ
            self._seen_audit = audit
            self._read_states()
        self._ask_service()
        self._show()

    def _read_states(self) -> None:
        self._reading = True

        def read() -> tuple[dict, str]:
            return self._restrictor.states(), self._restrictor.record_problem()

        def done(result) -> None:
            self._states, self._record_problem = result if isinstance(result, tuple) else ({}, "")
            self._reading = False
            self._show()
        self.ctx.run_async(read, done)

    def _ask_service(self) -> None:
        """What the rules in force give each component: asked of the service, for every
        cgroup and application the components run as.

        Asked again after every change the service reports (refresh() is called for each):
        an answer from before a change must not stand, least of all one that says
        "blocked". Which change matters cannot be told from the status — a permission
        that goes from "internet" to "local" changes no count in it.
        """
        if self.ctx.status is None or not self.ctx.can("reach"):
            self._reach = None
            return
        subjects = blocking.subjects_to_ask(self._audit)
        if subjects != self._reach_asked or self._reach_poll is None:
            self._reach_asked, self._reach, self._reach_at = subjects, None, -1
            self._reach_poll = Poll(self.ctx.backend, "Reach", GLib.Variant("(as)", (subjects,)),
                                    "(as)", every=2.0)
        if not subjects:
            self._reach = {}
            return
        asked_at = self._changes

        def reached(ok: bool, result: object) -> None:
            answers = list(result[0]) if ok else []
            if subjects == self._reach_asked:        # not an answer to an older question
                self._reach = dict(zip(subjects, answers)) if ok and len(answers) == len(subjects) else None
            self._show()
            if ok and self._changes != asked_at:
                self._ask_service()                  # something changed while this was on its way
        # (Not where the service refused this session: asking again at every change would
        # raise the password dialog again and again. Refresh asks again.)
        stale = self._reach_at != asked_at and not self._reach_poll.refused
        if self._reach_poll.request(reached, force=stale):
            self._reach_at = asked_at

    # ── showing ──────────────────────────────────────────────────────────
    def _show(self) -> None:
        selected = self._category.get_selected()
        category = None if selected == 0 else list(self._categories)[selected - 1]
        rows = [c for c in self._audit
                if (category is None or c.spec.get("category") == category)
                and not (self._hide_absent.get_active() and c.state == services.NOT_INSTALLED)]
        self._table.update(rows)
        counts: dict[str, int] = {}
        for component in self._audit:
            text = services.STATE_TEXT[self._shown(component)]
            counts[text] = counts.get(text, 0) + 1
        self._summary.set_text(" · ".join(f"{count} {state.lower()}"
                                          for state, count in sorted(counts.items())))
        self._result.set_visible(bool(self._busy or self._message))
        self._result.set_text(self._busy or self._message)
        widgets.set_severity(self._result, None if self._busy else self._message_severity)
        self._sets.set_sensitive(not self._busy and not self._reading)
        self._selected(self._table.selected())

    def _selected(self, component) -> None:
        self._detail.set_visible(component is not None)
        if component is None:
            return
        spec = component.spec
        verdict = self._verdict(component)
        shown = self._shown(component)
        self._facts.set("Purpose", spec.get("purpose", ""))
        self._facts.set("Potential network activity", spec.get("network", ""))
        self._facts.set("Functionality affected", spec.get("affects", ""))
        self._facts.set("Manual activation", spec.get("manual") or "not applicable")
        self._facts.set("Restriction status", services.STATE_TEXT[shown], _SEVERITY[shown])
        self._facts.set("Firewall", verdict.detail, verdict.severity)
        self._facts.set("Configuration verified",
                        "yes — every activation path is closed" if component.verified
                        else "no" if component.state != services.UNKNOWN
                        else "no — some settings could not be read")
        lines = []
        for path in component.paths:
            mark = "open  " if path.open else "closed" if path.open is False else "?     "
            lines.append(f"{mark}  {path.kind:<9} {path.scope:<6} {path.name}  [{path.state}]")
        for check in component.checks:
            mark = "ok    " if check.ok else "NOT OK" if check.ok is False else "?     "
            lines.append(f"{mark}  check     {check.description}  [{check.found}]")
        state = self._states.get(component.id)
        for note in state.notes if state else []:
            lines.append(f"note    {note}")
        self._paths.set_text("\n".join(lines) or "No activation paths on this system.")
        self._show_switch(component, state)

    def switch_view(self, component, state) -> tuple[bool, bool, str]:
        """(on, usable, the words next to it) for the switch of one component."""
        if state is None:
            return False, False, "Reading what is restricted…"
        if self._busy:
            return state.restricted, False, self._busy
        if self._reading:                    # what is known is from before the last change
            return state.restricted, False, "Reading what is restricted…"
        if self._record_problem:
            # Not known is not "no": no row says "already off", none offers to restrict
            # what may be restricted already, until the record can be read.
            return state.restricted, False, self._record_problem
        if state.restricted:
            # Taking it back needs the helper only where the system part is on record.
            reason = self._restrictor.unavailable() if state.system else ""
            more = (f" {state.left} further change{'s are' if state.left != 1 else ' is'} possible "
                    "now: switch it off and on again to make them." if state.left else "")
            return True, not reason, reason or ("Restricted by Privacy OS: switched off at the source, "
                                                "and put back exactly by this switch." + more)
        if state.left == 0:
            if component.state == services.DISABLED:
                return False, False, "Already off, and not by this switch: there is nothing to take back here."
            return False, False, ("Nothing of it can be switched off from here; what would have to be "
                                  "done by hand is listed above.")
        reason = self._restrictor.unavailable() if state.left_system else ""
        return False, not reason, reason or (
            "Switches it off at the source: its units are masked and stopped, its settings "
            "changed. Asks for an administrator's password; every change is recorded and "
            "taken back by this switch.")

    def _show_switch(self, component, state) -> None:
        on, usable, words = self.switch_view(component, state)
        self._updating = True
        self._restrict.set_active(on)
        self._restrict.set_state(on)
        self._updating = False
        widgets.gate(self._restrict, usable, words)
        self._note.set_text(words)

    # ── changing ─────────────────────────────────────────────────────────
    def _toggled(self, _switch, wanted: bool) -> bool:
        """The switch follows what is on record, never the click."""
        component = self._table.selected()
        if self._updating or component is None or self._busy or self._reading:
            return True
        state = self._states.get(component.id)
        if state is None or wanted == state.restricted:
            return True
        self.change([component.id], wanted, component.name)
        return True

    def change(self, components: list[str], restrict_them: bool, what: str) -> None:
        """Restrict or restore these, off the main loop; the page shows how it ended."""
        if self._busy or not components:
            return
        self._busy = (f"{'Restricting' if restrict_them else 'Restoring'} {what}… "
                      "(a password dialog may be waiting for you)")
        self._message = ""
        work = self._restrictor.restrict if restrict_them else self._restrictor.restore

        def done(outcome) -> None:
            self._busy = ""
            self._message, self._message_severity = restrict.message(what, restrict_them, components, outcome)
            # What the switches show is from before the change: they stay locked until it
            # has been read again.
            self._reading = True
            self._show()                            # how it ended, at once
            self._seen_audit = None                 # … and read again what is restricted
            self.ctx.invalidate_audit()
            self.refresh()
        self._show()
        self.ctx.run_async(lambda: work(components), done)

    def _sets_popover(self) -> Gtk.Popover:
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6)
        for level, title, meaning in _SETS:
            button = widgets.button(title, tooltip=meaning.capitalize() + ".")
            button.connect("clicked", lambda _b, level=level, title=title, meaning=meaning:
                           self.ask_set(level, title, meaning))
            box.append(button)
            box.append(widgets.label(meaning, "pos-small", wrap=True))
        back = widgets.button("Put everything back",
                              tooltip="Takes back every restriction made by Privacy OS.")
        back.connect("clicked", lambda *_: self.ask_restore_all())
        box.append(back)
        popover = Gtk.Popover(child=box)
        popover.add_css_class("pos-menu")
        return popover

    def _ask(self, heading: str, body: str, action: str, components: list[str],
             restrict_them: bool, what: str) -> None:
        self._sets.popdown()
        self.pending_set = (what, components)
        dialog = Adw.AlertDialog(heading=heading, body=body)
        dialog.add_response("cancel", "Cancel")
        dialog.add_response("go", action)
        dialog.set_default_response("cancel")
        dialog.set_close_response("cancel")
        dialog.connect("response", lambda _dialog, response:
                       self.answer_set(response == "go", restrict_them))
        self._set_dialog = dialog
        dialog.present(self.get_root())

    def answer_set(self, go: bool, restrict_them: bool) -> None:
        pending, self.pending_set, self._set_dialog = self.pending_set, None, None
        if go and pending:
            self.change(pending[1], restrict_them, pending[0])

    def _not_known(self) -> bool:
        """What is restricted system-wide cannot be read: say that, and ask nothing."""
        if not self._record_problem:
            return False
        self._sets.popdown()
        self._message, self._message_severity = self._record_problem, "warning"
        self._show()
        return True

    def ask_set(self, level: str, title: str, meaning: str) -> None:
        if self._not_known():
            return
        found = {c.id: c for c in self._audit}
        names = {key: c.name for key, c in found.items()}
        present = [c for c in self._restrictor.level(level)
                   if c in found and found[c].state != services.NOT_INSTALLED]
        if not present:
            self._sets.popdown()
            self._message, self._message_severity = "Nothing of that set is installed on this computer.", None
            self._show()
            return
        self._ask(f"Restrict the {title.lower()}?",
                  f"{meaning.capitalize()}.\n\n"
                  f"{len(present)} components on this computer: " + ", ".join(names[c] for c in present)
                  + ".\n\nEach is switched off at the source. What every one of them does, and what "
                    "is lost without it, is in its detail on this page. Every change is recorded "
                    "and can be taken back, one by one or all together.",
                  "Restrict", present, True, f"the {title.lower()}")

    def ask_restore_all(self) -> None:
        if self._not_known():
            return
        components = self._restrictor.restricted()
        if not components:
            self._sets.popdown()
            self._message, self._message_severity = "Nothing is restricted by Privacy OS: nothing to put back.", None
            self._show()
            return
        self._ask("Put everything back?",
                  f"{len(components)} component{'s are' if len(components) != 1 else ' is'} restricted by "
                  "Privacy OS. Each is put back exactly as it was: what ran before runs again.",
                  "Put back", components, False, "everything restricted")

    def _write_report(self) -> None:
        def done(result) -> None:
            if isinstance(result, Exception):
                self._summary.set_text(f"Report failed: {result}")
            else:
                self._summary.set_text(f"Report written to {result[0]}")
        self._summary.set_text("Writing report…")
        self.ctx.run_async(report.write_report, done)
