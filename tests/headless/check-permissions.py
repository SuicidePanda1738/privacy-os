#!/usr/bin/env python3
"""Drive the Applications page against the test double of the service.

Runs inside the headless test shell (tests/headless/run.sh). Builds the real
page with the real context, selects rows, presses the real buttons, and checks
what arrived at the service.

    check-permissions.py CALL_LOG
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
from gi.repository import Adw, GLib, Gtk  # noqa: E402

from privacyos_control.context import Context  # noqa: E402
from privacyos_control.pages.applications import ApplicationsPage  # noqa: E402

LOG = Path(sys.argv[1])
TAB = "unit:ptyxis-spawn-0a0b0c0d-test.scope"
failures = 0


def spin(condition, seconds=8.0) -> bool:
    context, deadline = GLib.MainContext.default(), time.monotonic() + seconds
    while time.monotonic() < deadline:
        while context.iteration(False):
            pass
        if condition():
            return True
        time.sleep(0.05)
    return False


def check(name: str, ok: bool) -> None:
    global failures
    failures += 0 if ok else 1
    print(f"{'PASS' if ok else 'FAIL'}  {name}")


def select(page, key: str) -> bool:
    store = page._table.store
    for position in range(store.get_n_items()):
        if store.get_item(position).key == key:
            page._table.selection.set_selected(position)
            return True
    return False


def calls() -> list[str]:
    return [line for line in LOG.read_text().splitlines() if line.startswith("SetAppPermission")]


Adw.init()
ctx = Context()
ctx.start()
window = Gtk.Window(default_width=1100, default_height=600)
page = ApplicationsPage(ctx)
window.set_child(page)
window.present()

check("the service is reachable", spin(lambda: ctx.status is not None))
page.refresh()
check("the terminal tab known to the service gets a row", spin(lambda: select(page, TAB)))
check("no button works before a row is selected",
      not ApplicationsPage(ctx)._level_buttons["internet"].get_sensitive())
check("the buttons work once a row is selected", page._level_buttons["internet"].get_sensitive())

page._duration.set_selected(2)                          # second preset
page._level_buttons["internet"].emit("clicked")
check("Internet with a time limit reaches the service",
      spin(lambda: any(TAB in c and "'internet'" in c and "duration_minutes" in c for c in calls())))
check("the row then shows the new permission",
      spin(lambda: select(page, TAB) and page._permission_text(page._table.selected()) == "Internet"))

page._level_buttons["blocked"].emit("clicked")
check("Block reaches the service without a duration",
      spin(lambda: any(TAB in c and "'blocked', {})" in c for c in calls())))

select(page, TAB)
page._level_buttons["local"].emit("clicked")
spin(lambda: any("'local'" in c for c in calls()))
before = len(calls())
page._reset.emit("clicked")
check("Reset permissions blocks whoever holds one",
      spin(lambda: len(calls()) > before and "'blocked'" in calls()[-1]))

print("all checks passed" if not failures else f"{failures} check(s) FAILED")
sys.exit(1 if failures else 0)
