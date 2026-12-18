#!/usr/bin/env python3
"""No page may make the toolkit complain, however long the texts it has to show.

Found on the first real installation: the Diagnostics page had five other firewall
managers to list, the value was squeezed into a column a few characters wide (twelve
lines, words cut in the middle), and GTK logged "Trying to measure … for height of 236,
but it needs at least 2470". No value in the headless session had been that long.

Opens the application's real window against the test double of the service, at its
default size and at its smallest, shows every page, waits for what the page loads in the
background, and then puts a long text into every key/value field. Two things are looked
at: what GTK wrote to the log meanwhile, and how many lines the long value takes on the
Diagnostics page at the default size.

    check-layout.py        (inside tests/headless/run.sh, with the test double running)
"""

import os
import re
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
for entry in ("lib", "frontend"):
    sys.path.insert(0, str(ROOT / entry))

# GTK writes its complaints to the standard error stream. From before the toolkit is
# loaded that stream goes into a file, which is read again after every step.
_handle, LOG_PATH = tempfile.mkstemp(prefix="layout-", suffix=".log",
                                     dir=os.environ.get("POS_TEST_DIR") or None)
os.dup2(_handle, 2)


def _died(kind, value, trace) -> None:
    """This check's own failure belongs on the output that is read, not in that file."""
    import traceback
    print("".join(traceback.format_exception(kind, value, trace)))


sys.excepthook = _died

import gi  # noqa: E402
gi.require_version("Gtk", "4.0")
gi.require_version("Adw", "1")
from gi.repository import GLib, Gtk  # noqa: E402

from privacyos_control import widgets  # noqa: E402
from privacyos_control.app import Application  # noqa: E402
from privacyos_control.context import Context  # noqa: E402
from privacyos_control.window import Window  # noqa: E402

COMPLAINT = re.compile(r"(Gtk|Adwaita|Pango|GLib|GLib-GObject)-(WARNING|CRITICAL)"
                       r"|Trying to measure|Traceback|Error: ")
LONG = ("ufw: installed, rules not enabled; nftables.service: disabled, inactive; "
        "Docker: enabled, active; Tailscale: enabled, active; "
        "Podman (netavark): enabled, inactive")
MOST_LINES = 5                    # of LONG on the Diagnostics page at the default size
SIZES = (("default size", 1240, 720), ("smallest size", 720, 480))
failures = 0
_read_to = 0


def complaints() -> list[str]:
    """What has been logged since the last look, without the memory addresses."""
    global _read_to
    with open(LOG_PATH, errors="replace") as log:
        log.seek(_read_to)
        text = log.read()
        _read_to = log.tell()
    found = []
    for line in text.splitlines():
        if COMPLAINT.search(line):
            line = re.sub(r"0x[0-9a-f]+", "0x…", line.split("**: ", 1)[-1].strip())
            line = re.sub(r"^\d\d:\d\d:\d\d\.\d+: ", "", line)
            if line not in found:
                found.append(line)
    return found


def spin(seconds: float) -> None:
    context, deadline = GLib.MainContext.default(), time.monotonic() + seconds
    while time.monotonic() < deadline:
        while context.iteration(False):
            pass
        time.sleep(0.03)


def until(condition, seconds: float) -> bool:
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        spin(0.1)
        if condition():
            return True
    return False


def walk(widget):
    yield widget
    child = widget.get_first_child()
    while child is not None:
        yield from walk(child)
        child = child.get_next_sibling()


def check(name: str, ok: bool, detail: str = "") -> None:
    global failures
    failures += 0 if ok else 1
    print(f"{'PASS' if ok else 'FAIL'}  {name}" + (f"\n        {detail}" if detail and not ok else ""))


def lines_of(label: Gtk.Label) -> int:
    return label.get_layout().get_line_count()


# ── can this check see a complaint at all? ───────────────────────────────────
ctx = Context()
app = Application(ctx)
app.register(None)                 # start-up: styles, icons, the connection to the service
Gtk.CssProvider().load_from_string("* { colour: 1; }")      # no such property: GTK says so
if not any("parser error" in line.lower() for line in complaints()):
    print("FAIL  this check cannot see what GTK logs")
    sys.exit(1)
if not until(lambda: ctx.status is not None, 8):
    print("FAIL  the test double of the service is not reachable")
    sys.exit(1)

window = Window(app, ctx)
window.present()
spin(1.0)
early = complaints()
check("opening the window: nothing logged by the toolkit", not early, "; ".join(early))

for size_name, width, height in SIZES:
    window.set_default_size(width, height)
    spin(1.0)
    for key, page in window._pages.items():
        window.show_page(key)
        if key == "diagnostics":           # its checks run in the background and take a while
            settled = until(lambda: bool(page._results) and not page._busy, 120)
            if not settled:
                check(f"{page.title} ({size_name}): its checks finished", False)
        spin(2.0)
        said = complaints()
        check(f"{page.title} ({size_name}): nothing logged by the toolkit with what this machine has",
              not said, "; ".join(said))

        fields = [w for w in walk(page) if isinstance(w, widgets.KeyValues)]
        for field in fields:
            for value in field._values.values():
                value.set_text(LONG)
        if fields:
            spin(1.0)
            said = complaints()
            check(f"{page.title} ({size_name}): nor with a long text in every field",
                  not said, "; ".join(said))
        if key == "diagnostics" and size_name == "default size":
            value = page._system._values.get("Other firewall managers")
            taken = lines_of(value) if value is not None else -1
            check(f"{page.title} ({size_name}): a long list of firewall managers has room "
                  f"(at most {MOST_LINES} lines)", 0 < taken <= MOST_LINES,
                  f"it takes {taken} lines")

window.close()
spin(0.3)
print("all checks passed" if not failures else f"{failures} check(s) FAILED")
sys.exit(1 if failures else 0)
