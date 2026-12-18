#!/usr/bin/env python3
"""Drive the Network Activity page against the test double of the service.

    check-activity.py CALL_LOG     (inside tests/headless/run.sh)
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
from privacyos_control.pages.activity import ActivityPage  # noqa: E402

LOG = Path(sys.argv[1])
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


Adw.init()
ctx = Context()
ctx.start()
window = Gtk.Window(default_width=1100, default_height=700)
page = ActivityPage(ctx)
window.set_child(page)
window.present()

check("the service is reachable", spin(lambda: ctx.status is not None))
page.refresh()
check("blocked attempts from the service are listed", spin(lambda: page._blocked.store.get_n_items() == 2))
rows = [page._blocked.store.get_item(i).data for i in range(page._blocked.store.get_n_items())]
check("an identified application is shown by name",
      any(r.get("app_id") == "example-browser" for r in rows))
records = page._records()
check("the export contains the blocked attempts, marked as such",
      sum(1 for r in records if r["action"] == "blocked") == 2)
check("an unidentified attempt is exported as not identified, not under a made-up name",
      any("not identified" in r["application"] for r in records if r["action"] == "blocked"))
check("Clear log is offered", page._clear.get_sensitive())
page._clear.emit("clicked")
check("Clear log reaches the service", spin(lambda: "ClearActivity" in LOG.read_text()))
check("the table is empty afterwards", spin(lambda: page._blocked.store.get_n_items() == 0))

print("all checks passed" if not failures else f"{failures} check(s) FAILED")
sys.exit(1 if failures else 0)
