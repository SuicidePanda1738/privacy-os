#!/usr/bin/env python3
"""Every drop-down of the real window, opened and chosen from as a click does it.

Its owner, after the first restart: "everytime i select an option in the drop down
it closes the window". The other page checks set a selection from the program,
which never opens the list — so none of them could have seen it.

Builds the application's real window against the test double of the service, and
for each drop-down that can be used: opens its list, lets the window's periodic
refresh run, chooses another entry through the list, and looks at what is left:
the list must have stayed open until the choice, the choice must stand, and the
window must still be there.

    check-dropdowns.py        (inside tests/headless/run.sh, with the test double running)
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
from gi.repository import Adw, Gio, GLib, Gtk  # noqa: E402

from privacyos_control.context import Context  # noqa: E402
from privacyos_control.window import TICK_SECONDS, Window  # noqa: E402

failures = 0
checked = 0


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


def check(name: str, ok: bool) -> None:
    global failures
    failures += 0 if ok else 1
    print(f"{'PASS' if ok else 'FAIL'}  {name}")


def popover_of(dropdown):
    return next((w for w in walk(dropdown) if isinstance(w, Gtk.Popover)), None)


def drive(window, title: str, number: int, dropdown) -> None:
    global checked
    entries = dropdown.get_model().get_n_items() if dropdown.get_model() else 0
    if entries < 2:
        return
    checked += 1
    name = f"{title}, drop-down {number}"
    before = dropdown.get_selected()
    target = (before + 1) % entries if before < entries else 0
    dropdown.emit("activate")                           # what a click on it does
    spin(0.6)
    popover = popover_of(dropdown)
    opened = popover is not None and popover.get_visible()
    check(f"{name}: its list opens", opened)
    if not opened:
        return
    spin(TICK_SECONDS * 2 + 1.5)                        # the window refreshes itself meanwhile
    check(f"{name}: the list is still open after the window has refreshed itself", popover.get_visible())
    if not popover.get_visible():
        dropdown.emit("activate")
        spin(0.6)
    listview = next((w for w in walk(popover) if isinstance(w, Gtk.ListView)), None)
    if listview is None:
        check(f"{name}: its list can be chosen from", False)
        return
    listview.get_model().set_selected(target)           # what a click on an entry does: it is
    listview.emit("activate", target)                   # selected in the list, and the list activated
    spin(0.6)
    check(f"{name}: the entry chosen is the one selected", dropdown.get_selected() == target)
    check(f"{name}: the list has closed after the choice", not popover.get_visible())
    check(f"{name}: the window is still there after the choice",
          window.get_visible() and window.get_mapped())
    spin(TICK_SECONDS * 2 + 1.5)
    check(f"{name}: the choice stands after the window has refreshed itself", dropdown.get_selected() == target)
    check(f"{name}: the window is still there after that", window.get_visible() and window.get_mapped())
    dropdown.set_selected(before)                       # as it was, for the next one
    spin(0.3)


def run(app) -> None:
    ctx = app.ctx
    deadline = time.monotonic() + 8
    while ctx.status is None and time.monotonic() < deadline:
        spin(0.1)
    if ctx.status is None:
        print("FAIL  the test double of the service is not reachable")
        sys.exit(1)
    window = Window(app, ctx)
    window.present()
    spin(1.5)
    for key, page in window._pages.items():
        window.show_page(key)
        spin(2.5)
        number = 0
        for widget in list(walk(page)):
            if isinstance(widget, Gtk.DropDown) and widget.get_mapped() and widget.is_sensitive():
                number += 1
                drive(window, page.title, number, widget)
    check("there were drop-downs to check", checked >= 4)
    print(f"{checked} drop-downs checked")
    print("all checks passed" if not failures else f"{failures} check(s) failed")
    window.destroy()


class App(Adw.Application):
    def __init__(self):
        super().__init__(application_id="org.privacyos.CheckDropdowns", flags=Gio.ApplicationFlags.NON_UNIQUE)
        self.ctx = Context()

    def do_activate(self):
        self.ctx.start()
        self.hold()
        try:
            run(self)
        finally:
            self.release()
            self.quit()


App().run([])
sys.exit(1 if failures else 0)
