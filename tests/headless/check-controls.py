#!/usr/bin/env python3
"""No control may look usable and do nothing.

Builds every page of the application against the test double of the service
(which offers what the real service offers), selects each row of each table
in turn, and checks every button and switch that can be pressed: it must have
something connected to it. A control without a working backend has to be
disabled and say why — not sit there enabled.

    check-controls.py        (inside tests/headless/run.sh, with the test double running)
"""

import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
for entry in ("lib", "frontend"):
    sys.path.insert(0, str(ROOT / entry))

import gi  # noqa: E402
gi.require_version("Gtk", "4.0")
gi.require_version("Adw", "1")
from gi.repository import Adw, GLib, GObject, Gtk  # noqa: E402

from privacyos.policy import engine  # noqa: E402
from privacyos_control import widgets  # noqa: E402
from privacyos_control.context import Context  # noqa: E402
from privacyos_control.pages import PAGES  # noqa: E402

CLICKED = STATE_SET = 0          # looked up once the classes exist (see below)
failures = 0
seen = 0


def spin(seconds: float) -> None:
    context, deadline = GLib.MainContext.default(), time.monotonic() + seconds
    while time.monotonic() < deadline:
        while context.iteration(False):
            pass
        time.sleep(0.03)


def walk(widget):
    yield widget
    child = widget.get_first_child()
    while child is not None:
        yield from walk(child)
        child = child.get_next_sibling()


def dead_controls(page) -> set[str]:
    """Labels of the controls that can be pressed right now and have nothing connected."""
    global seen
    found = set()
    for widget in walk(page):
        if not (widget.is_sensitive() and widget.get_mapped()):
            continue
        if type(widget) is Gtk.Button and (widget.get_label() or ""):
            seen += 1
            if not (GObject.signal_has_handler_pending(widget, CLICKED, 0, True) or widget.get_action_name()):
                found.add(f"button '{widget.get_label()}'")
        elif isinstance(widget, Gtk.Switch):
            seen += 1
            if not GObject.signal_has_handler_pending(widget, STATE_SET, 0, True):
                found.add("a switch")
    return found


Adw.init()
# A signal can only be looked up once its class has been created.
_keep = (Gtk.Button(), Gtk.Switch())
CLICKED = GObject.signal_lookup("clicked", Gtk.Button)
STATE_SET = GObject.signal_lookup("state-set", Gtk.Switch)
probe = Gtk.Button(label="probe")
if not CLICKED or not STATE_SET or GObject.signal_has_handler_pending(probe, CLICKED, 0, True):
    print("FAIL  this check cannot tell a connected control from an unconnected one")
    sys.exit(1)
probe.connect("clicked", lambda *_: None)
if not GObject.signal_has_handler_pending(probe, CLICKED, 0, True):
    print("FAIL  this check cannot tell a connected control from an unconnected one")
    sys.exit(1)
print("PASS  the check tells a connected control from an unconnected one")
ctx = Context()
ctx.start()
deadline = time.monotonic() + 8
while ctx.status is None and time.monotonic() < deadline:
    spin(0.1)
if ctx.status is None:
    print("FAIL  the test double of the service is not reachable")
    sys.exit(1)
# What the engine offers by itself, and what the service attaches to it at start
# (privacyos_netpolicyd.__main__): tunnels, the record of blocked attempts, MAC randomisation.
OFFERED = set(engine.CAPABILITIES) | {"vpn", "activity-log", "mac"}
missing = sorted(OFFERED - set(ctx.status.get("capabilities", [])))
print(f"{'FAIL' if missing else 'PASS'}  the test double offers what the real service offers"
      + (f" (missing: {', '.join(missing)})" if missing else ""))
failures += bool(missing)

window = Gtk.Window(default_width=1280, default_height=860)
window.present()
for page_class in PAGES:
    page = page_class(ctx)
    window.set_child(page)
    page.refresh()
    spin(1.5)                                   # audits and lists arrive
    dead = dead_controls(page)
    for table in [w for w in walk(page) if isinstance(w, widgets.Table) and hasattr(w.selection, "set_selected")]:
        for position in range(min(table.store.get_n_items(), 12)):
            table.selection.set_selected(position)
            spin(0.15)
            dead |= dead_controls(page)
    if dead:
        failures += 1
        print(f"FAIL  {page.title}: can be pressed and does nothing: {', '.join(sorted(dead))}")
    else:
        print(f"PASS  {page.title}: every control that can be pressed is connected to something")

# ── the two actions of the Settings page that used to do nothing ─────────────
from privacyos_control.pages.settings import SettingsPage  # noqa: E402

LOG = Path(sys.argv[1]) if len(sys.argv) > 1 else None
TAB = "unit:ptyxis-spawn-0a0b0c0d-test.scope"


def until(condition, seconds=8.0) -> bool:
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        spin(0.05)
        if condition():
            return True
    return False


def check(name: str, ok: bool) -> None:
    global failures
    failures += 0 if ok else 1
    print(f"{'PASS' if ok else 'FAIL'}  {name}")


if LOG is not None:
    settings = SettingsPage(ctx)
    window.set_child(settings)
    settings.refresh()
    granted = []
    ctx.backend.call("SetAppPermission", GLib.Variant("(ssa{sv})", (TAB, "internet", {})),
                     lambda ok, result: granted.append(ok))
    until(lambda: bool(granted))
    before = LOG.read_text().count("'blocked'")
    settings._reset.emit("clicked")
    check("Settings: 'Reset application permissions' asks the service to block what held a permission",
          until(lambda: f"SetAppPermission ('{TAB}', 'blocked', {{}})" in LOG.read_text())
          and LOG.read_text().count("'blocked'") == before + 1)
    check("Settings: and says what it did", until(lambda: "1 permission taken back" in settings._config_note.get_text()))
    settings._reset.emit("clicked")
    check("Settings: with nothing left to take back it says so and asks for nothing",
          until(lambda: "No application holds a permission" in settings._config_note.get_text())
          and LOG.read_text().count("'blocked'") == before + 1)

    def assistants() -> list:
        return [w for w in Gtk.Window.list_toplevels() if "first run" in (w.get_title() or "")]
    said = settings._network._values["Permissions after a restart"].get_text()
    check("Settings: says that permissions end with a restart of the computer, and claims no memory of them",
          "all end" in said and "remembered" not in said and "kept" not in said)
    # The same page when the service says that it keeps them (no main-loop turn in between:
    # the status is the test double's again before anything else reads it).
    real = ctx.backend.status
    ctx.backend.status = dict(real, keeps_permissions=True)
    settings.refresh()
    said = settings._network._values["Permissions after a restart"].get_text()
    ctx.backend.status = real
    settings.refresh()
    check("Settings: and with a service that keeps them, says which are kept and which never",
          said.startswith("kept") and "terminal tabs never" in said
          and "all end" in settings._network._values["Permissions after a restart"].get_text())
    check("Settings: the first-run assistant can be opened (it exists now)", settings._wizard.get_sensitive())
    settings._wizard.emit("clicked")
    check("Settings: pressing it opens the assistant", until(lambda: len(assistants()) == 1))
    for assistant in assistants():
        assistant.close()

print(f"({seen} looks at enabled controls)")
print("all checks passed" if not failures else f"{failures} check(s) FAILED")
sys.exit(1 if failures else 0)
