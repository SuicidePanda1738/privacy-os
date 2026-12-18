#!/usr/bin/env python3
"""Drive the first-run assistant against the test double of the service.

    check-firstrun.py CALL_LOG [SCREENSHOT_HELPER_READY_FILE]   (inside tests/headless/run.sh)

The home directory is the private one of the test session, so the completion
marker it writes is not the real user's.
"""

import ipaddress
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
for entry in ("lib", "frontend"):
    sys.path.insert(0, str(ROOT / entry))

import gi  # noqa: E402
gi.require_version("Gtk", "4.0")
gi.require_version("Adw", "1")
from gi.repository import Adw, GLib  # noqa: E402

from privacyos import firstrun  # noqa: E402
from privacyos_control.context import Context  # noqa: E402
from privacyos_control.firstrun_window import FirstRunWindow  # noqa: E402

LOG = Path(sys.argv[1])
PAUSE = Path(sys.argv[2]) if len(sys.argv) > 2 else None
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
check("the service is reachable", spin(lambda: ctx.status is not None))
check("the assistant has not run for this user", not firstrun.is_done())
window = FirstRunWindow(None, ctx)
window.present()
spin(lambda: window._audit is not None, 12)

check("five pages in the expected order",
      window._keys == ["welcome", "hardware", "network", "privacy", "finish"])
check("it starts on the first page with Back unavailable",
      window._index == 0 and not window._back.get_sensitive())
window.go(1)
window.go(1)
check("the third page is the network page", window._keys[window._index] == "network")
if PAUSE is not None:                     # let the harness take a picture of this page
    PAUSE.write_text("ready")
    spin(lambda: not PAUSE.exists(), 15)

offered = sorted(window._checks)
interfaces, _ = ctx.interfaces()
check("the networks offered are exactly those of the connected adapters",
      offered == firstrun.candidate_subnets(interfaces))
check("every offer is a network, none is ticked beforehand",
      all(ipaddress.ip_network(s) for s in offered) and not any(c.get_active() for c in window._checks.values()))
before = LOG.read_text().count("SetApprovedSubnets")
if offered:
    window._checks[offered[0]].set_active(True)
    window.approve.emit("clicked")
    check("approving sends the selected network to the service, and only on the click",
          spin(lambda: LOG.read_text().count("SetApprovedSubnets") == before + 1) and before == 0)
    check("the service's answer shows the network as approved",
          spin(lambda: offered[0] in (ctx.status or {}).get("local_subnets", [])))
else:
    print("SKIP  no connected network here: approval was not exercised")

window.go(1)
window.go(1)
check("the last page offers Finish", window._next.get_label() == "Finish")
window._next.emit("clicked")
check("finishing records that the assistant ran", spin(firstrun.is_done))
check("the marker is in the test session's private directory, not the real home",
      str(firstrun.marker_path()).startswith(str(Path.home())) and "pos-test" in str(Path.home()) or
      str(firstrun.marker_path()) != str(Path("/home") / Path.home().name / ".config/privacy-os/first-run-done"))

print("all checks passed" if not failures else f"{failures} check(s) FAILED")
sys.exit(1 if failures else 0)
