#!/usr/bin/env python3
"""What the application's pages claim in states the service really has.

    check-honesty.py unenforced|refused CALL_LOG     (inside tests/headless/run.sh)

unenforced: the test double runs with no mode on (a fresh development installation).
refused:    it refuses ListAppPermissions and GetActivity, as the real service does
            when polkit says no.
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
from privacyos_control.pages.applications import ApplicationsPage  # noqa: E402
from privacyos_control.pages.overview import OverviewPage  # noqa: E402
from privacyos_control.pages.vpn import VpnPage  # noqa: E402

CASE, LOG = sys.argv[1], Path(sys.argv[2])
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


def texts(widget) -> str:
    parts, stack = [], [widget]
    while stack:
        current = stack.pop()
        if isinstance(current, Gtk.Label):
            parts.append(current.get_text())
        child = current.get_first_child()
        while child is not None:
            stack.append(child)
            child = child.get_next_sibling()
    return "\n".join(parts)


def green(widget) -> list[str]:
    """Texts drawn in the secure colour anywhere below this widget."""
    found, stack = [], [widget]
    while stack:
        current = stack.pop()
        if isinstance(current, Gtk.Label) and current.has_css_class("pos-secure") and current.get_mapped():
            found.append(current.get_text())
        child = current.get_first_child()
        while child is not None:
            stack.append(child)
            child = child.get_next_sibling()
    return found


def calls(method: str) -> int:
    return sum(1 for line in LOG.read_text().splitlines() if line.startswith(method))


def shown(page_class):
    page = page_class(ctx)
    window.set_child(page)
    page.refresh()
    spin(lambda: False, 2.0)
    return page


Adw.init()
ctx = Context()
ctx.start()
window = Gtk.Window(default_width=1280, default_height=860)
window.present()
check("the service is reachable", spin(lambda: ctx.status is not None))

if CASE == "unenforced":
    check("the service reports that no mode is enforced", ctx.status.get("mode") == "none")
    applications = shown(ApplicationsPage)
    spin(lambda: applications._table.store.get_n_items() > 0, 8)
    rows = [applications._table.store.get_item(i).data for i in range(applications._table.store.get_n_items())]
    check("Applications: there are rows to judge", bool(rows))
    check("Applications: no row is called Blocked in green while nothing is enforced",
          all(applications._permission_severity(app) != "secure" for app in rows) and not green(applications))
    check("Applications: the rows say that it is not enforced",
          all("not enforced" in applications._permission_text(app).lower() for app in rows[:5]))
    overview = shown(OverviewPage)
    check("Overview: nothing about applications or the firewall is green", not [
        text for text in green(overview) if "AUTHORISED" in text or "BLOCKED" in text.upper()])
    check("Overview: it says that nothing is blocked", "nothing is blocked" in texts(overview).lower())
    vpn = shown(VpnPage)
    check("VPN: the kill switch is not called armed", "not armed" in texts(vpn._facts)
          and "armed" not in [text.strip() for text in green(vpn)])
else:
    applications = shown(ApplicationsPage)
    spin(lambda: bool(applications._permissions_error), 6)
    rows = [applications._table.store.get_item(i).data for i in range(applications._table.store.get_n_items())]
    check("Applications: a refused list is reported", "could not be read" in texts(applications))
    check("Applications: permissions read Unknown, not Blocked",
          bool(rows) and all(applications._permission_text(app) == "Unknown" for app in rows[:5])
          and not green(applications))
    for _ in range(4):                       # the page keeps refreshing, as the window makes it
        applications.refresh()
        spin(lambda: False, 2.2)
    check("Applications: after the refusal the service is not asked again and again "
          f"({calls('ListAppPermissions')} request)", calls("ListAppPermissions") == 1)
    before = calls("ListAppPermissions")
    applications.reload()                    # what the window does for Refresh and for opening a page
    spin(lambda: calls("ListAppPermissions") > before, 4)
    check("Applications: asked for by the user, the list is requested again",
          calls("ListAppPermissions") == before + 1)
    activity = shown(ActivityPage)
    for _ in range(3):
        activity.refresh()
        spin(lambda: False, 2.2)
    check("Activity: a refused record is reported as unreadable, not as empty",
          "could not be read" in texts(activity))
    overview = shown(OverviewPage)
    spin(lambda: "could not be read" in texts(overview), 6)
    check("Overview: the same for its one line", "could not be read" in texts(overview)
          and "No blocked connection is on record" not in texts(overview))
    check(f"neither page keeps asking for the record ({calls('GetActivity')} requests from two pages)",
          calls("GetActivity") <= 2)
    for page, name in ((activity, "Activity"), (overview, "Overview")):
        window.set_child(page)
        before = calls("GetActivity")
        page.reload()
        spin(lambda: calls("GetActivity") > before, 4)
        check(f"{name}: asked for by the user, the record is requested again", calls("GetActivity") == before + 1)

    from privacyos_control.window import Window        # the real window: which of the two it calls
    import inspect
    check("the window's Refresh button and opening a page are requests by the user (reload); "
          "the timer and status changes are not",
          "page.reload()" in inspect.getsource(Window._refresh_pressed)
          and "page.reload()" in inspect.getsource(Window._row_selected)
          and "reload" not in inspect.getsource(Window._tick)
          and "reload" not in inspect.getsource(Window._state_changed))

print("all checks passed" if not failures else f"{failures} check(s) FAILED")
sys.exit(1 if failures else 0)
