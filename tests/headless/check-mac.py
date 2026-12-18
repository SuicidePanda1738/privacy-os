#!/usr/bin/env python3
"""Drive the MAC Randomization page against the test double of the service.

Runs inside the headless test shell (tests/headless/run.sh). Builds the real
page with the real context, moves the real selectors, presses the real
buttons, and checks what arrived at the service and what the page shows.

The table's lines are made up (this machine's adapters must not decide the
check); everything else is the page as the application builds it.

    check-mac.py CALL_LOG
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

from privacyos.probe import mac as macprobe  # noqa: E402
from privacyos_control.context import Context  # noqa: E402
from privacyos_control.pages.mac import MacPage  # noqa: E402

LOG = Path(sys.argv[1])
failures = 0


def line(interface, kind="wifi", source="global default", randomized=True, note=""):
    return macprobe.MacStatus(
        interface=interface, kind=kind, active="3a:32:88:7b:3e:c4", permanent="00:11:22:33:44:55",
        randomized=randomized, locally_administered=True, configured_mode="stable", mode_source=source,
        scan_randomization=True if kind == "wifi" else None, scan_supported=True if kind == "wifi" else None,
        note=note)


LINES = [line("wlp9s0"), line("enp9s0", "ethernet", randomized=False),
         line("wlx9", source="not managed", note="Monitor mode: address is controlled by the capture application."),
         line("wlp8s0", source="connection"), line("wlp7s0")]
macprobe.mac_status = lambda interfaces, client=None: LINES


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


def calls(method: str) -> list[str]:
    return [entry for entry in LOG.read_text().splitlines() if entry.startswith(method)]


def select(page, name) -> None:
    store = page._table.store
    for position in range(store.get_n_items()):
        if store.get_item(position).key == name:
            page._table.selection.set_selected(position)
            return
    page._table.selection.set_selected(Gtk.INVALID_LIST_POSITION)


def reason(widget) -> str:
    return widget.get_tooltip_text() or ""


Adw.init()
ctx = Context()
ctx.start()
window = Gtk.Window(default_width=1200, default_height=860)
page = MacPage(ctx)
window.set_child(page)
window.present()
ctx.subscribe(page.refresh)          # as the window does for the page it shows, on every change of status

check("the service is reachable and offers MAC randomisation", spin(lambda: ctx.status is not None and ctx.can("mac")))
page.refresh()
check("the selectors show the policy the service reports",
      spin(lambda: page.chosen() == ("per-connection", "off", True)))
check("the policy as it is cannot be applied again, and the button says so",
      not page._apply.get_sensitive() and "already" in reason(page._apply))
check("with no interface selected there is nothing to regenerate, and the button says so",
      not page._regenerate.get_sensitive() and "Select an interface" in reason(page._regenerate))
# Strict mode is the service's: the page shows what the running service says (the test
# double: enforced) and is not a control.
check("strict mode cannot be switched from here, and says where it is set",
      not page._strict.get_sensitive() and "mac_randomization.strict" in reason(page._strict))
check("it shows what the running service says: on", spin(lambda: page._strict.get_active()))

page.choose("random", "per-boot", False)
check("a different choice can be applied", spin(lambda: page._apply.get_sensitive()))
page.refresh()                                   # the timer, while the user is choosing
check("the service's answer does not move the selectors back while the user is choosing",
      page.chosen() == ("random", "per-boot", False))
page._apply.emit("clicked")
check("Apply asks the service for exactly that policy, once",
      spin(lambda: calls("SetMacPolicy") == ["SetMacPolicy ('random', 'per-boot', False)"]))
check("the page says what the service said: nothing was reconnected",
      spin(lambda: "nothing was reconnected" in page._message.get_text()))
check("afterwards it is the policy: nothing left to apply",
      spin(lambda: not page._apply.get_sensitive()) and page.chosen() == ("random", "per-boot", False))
check("the scan switch is one that does something (the choice is sent with Apply)",
      page._scan.get_sensitive() and page._scan.get_active() is False)

# Changed from elsewhere (the command line, the installer): the page follows.
done = []
ctx.backend.call("SetMacPolicy", GLib.Variant("(ssb)", ("per-connection", "off", True)),
                 lambda ok, result: done.append(ok), "(as)")
check("a policy changed from elsewhere is followed by the selectors",
      spin(lambda: bool(done)) and spin(lambda: page.chosen() == ("per-connection", "off", True)))

select(page, "wlp9s0")
check("a Wi-Fi interface under a policy can be given a new address",
      spin(lambda: page._regenerate.get_sensitive()))
before = len(calls("RegenerateMac"))
page._regenerate.emit("clicked")
check("Regenerate asks before it does anything",
      spin(lambda: page.pending_regeneration == "wlp9s0") and len(calls("RegenerateMac")) == before)
page.confirm_regeneration()
check("after confirming, the service is asked for exactly that interface, once",
      spin(lambda: calls("RegenerateMac") == ["RegenerateMac ('wlp9s0',)"]))
check("the page says what the service said about it",
      spin(lambda: "wlp9s0 is being reconnected" in page._message.get_text())
      and "has a new address" not in page._message.get_text())

select(page, "enp9s0")
check("an interface whose kind has the policy \"off\" is not offered, and the button says why",
      spin(lambda: not page._regenerate.get_sensitive()) and "off for Ethernet" in reason(page._regenerate))
select(page, "wlx9")
check("an adapter NetworkManager does not manage (monitor mode) is never offered",
      spin(lambda: not page._regenerate.get_sensitive())
      and "not managed by NetworkManager" in reason(page._regenerate))
select(page, "wlp8s0")
check("an interface whose saved connection sets its own address is not offered",
      spin(lambda: not page._regenerate.get_sensitive()) and "saved connection" in reason(page._regenerate))

select(page, "wlp7s0")
spin(lambda: page._regenerate.get_sensitive())
page._regenerate.emit("clicked")
spin(lambda: page.pending_regeneration == "wlp7s0")
page.confirm_regeneration()
check("a refusal by the service is shown in its words, as a warning",
      spin(lambda: "Not done" in page._message.get_text() and "sets its own address" in page._message.get_text())
      and page._message.has_css_class("pos-warning"))
check("nothing else was asked of the service",
      len(calls("SetMacPolicy")) == 2 and len(calls("RegenerateMac")) == 2)

# A policy that is not known — no service, one that does not do this, a file edited by hand.
# Found by an independent read: the greyed selectors then showed their first entry, "One
# address per saved network", as if that were the policy.
known = ctx.backend.status
ctx.unsubscribe(page.refresh)
ctx.backend.status = dict(known, mac_randomization="unknown", mac_wifi="", mac_ethernet="", mac_scan=False)
page.refresh()
def shown(selector) -> str:
    item = selector.get_selected_item()
    return item.get_string() if item is not None else ""


check("a policy that is not known is shown as not known, not as the selectors' first entry",
      shown(page._wifi) == "Not known" and shown(page._ethernet) == "Not known" and page.chosen() is None)
check("and nothing can be chosen, applied or regenerated then, with the reason said",
      not page._wifi.get_sensitive() and not page._apply.get_sensitive() and not page._regenerate.get_sensitive()
      and "by hand" in page._message.get_text())
ctx.backend.status = known
page.refresh()
check("known again, the selectors show it again",
      page.chosen() == ("per-connection", "off", True) and shown(page._wifi) == "One address per saved network")

print("all checks passed" if not failures else f"{failures} check(s) FAILED")
sys.exit(1 if failures else 0)
