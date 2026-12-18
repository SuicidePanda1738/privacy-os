#!/usr/bin/env python3
"""Drive the VPN page against the test double of the service.

Runs inside the headless test shell (tests/headless/run.sh). Builds the real
page with the real context, imports a made-up configuration the way the file
chooser would, presses the real buttons, and checks what arrived at the
service and what the page shows.

    check-vpn.py CALL_LOG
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
from privacyos_control.pages.vpn import VpnPage  # noqa: E402
from privacyos import vpn  # noqa: E402

LOG = Path(sys.argv[1])
PRIVATE = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="      # made up: 32 zero bytes
CONFIGURATION = f"""[Interface]
PrivateKey = {PRIVATE}
Address = 10.8.0.2/32
PostUp = touch /tmp/never-run

[Peer]
PublicKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAE=
Endpoint = 203.0.113.7:51820
AllowedIPs = 0.0.0.0/0, ::/0
"""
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


def calls(method: str) -> list[str]:
    return [line for line in LOG.read_text().splitlines() if line.startswith(method)]


def rows(page) -> dict:
    store = page._kept.store
    return {store.get_item(i).key: store.get_item(i).data for i in range(store.get_n_items())}


def select(page, name: str) -> bool:
    store = page._kept.store
    for position in range(store.get_n_items()):
        if store.get_item(position).key == name:
            page._kept.selection.set_selected(position)
            return True
    return False


def shown_text(widget) -> str:
    """Every piece of text the page currently shows, to search for a key in."""
    parts, stack = [], [widget]
    while stack:
        current = stack.pop()
        for getter in ("get_text", "get_label"):
            if hasattr(current, getter):
                try:
                    parts.append(str(getattr(current, getter)() or ""))
                except TypeError:
                    pass
        child = current.get_first_child()
        while child is not None:
            stack.append(child)
            child = child.get_next_sibling()
    return "\n".join(parts)


Adw.init()
ctx = Context()
ctx.start()
window = Gtk.Window(default_width=1200, default_height=760)
page = VpnPage(ctx)
system_dir = Path.home() / "system-wireguard"
system_dir.mkdir()
page._system_files = vpn.SystemTunnelFiles(system_dir)
window.set_child(page)
window.present()

check("the service is reachable and offers tunnels", spin(lambda: ctx.status is not None and ctx.can("vpn")))
page.refresh()
check("the import button works, nothing else does while nothing is stored",
      spin(lambda: page._import.get_sensitive()) and not page._connect.get_sensitive()
      and not page._disconnect.get_sensitive() and not page._remove.get_sensitive())

source = Path.home() / "Mullvad SE (Stockholm).conf"       # the test session's private home
source.write_text(CONFIGURATION)
check("a name the service accepts is suggested from the file name",
      page.suggested_name(str(source)) == "mullvad-se-stoc")
page.import_file(str(source), "home")
check("the file reaches the service as a handle under the chosen name",
      spin(lambda: len(calls("ImportTunnel")) == 1) and "'home'" in calls("ImportTunnel")[0])
check("the tunnel appears in the list", spin(lambda: "home" in rows(page)))
check("the page says what was left out of the file",
      spin(lambda: "PostUp" in page._message.get_text() and "never run" in page._message.get_text()))
check("neither the request log nor anything on the page contains the private key",
      PRIVATE not in LOG.read_text() and PRIVATE not in shown_text(page) and str(source) not in LOG.read_text())

select(page, "home")
check("a stored tunnel can be connected or removed, not disconnected",
      spin(lambda: page._connect.get_sensitive()) and page._remove.get_sensitive()
      and not page._disconnect.get_sensitive())
page._connect.emit("clicked")
check("Connect asks the service for exactly that tunnel",
      spin(lambda: calls("ConnectTunnel") == ["ConnectTunnel ('home',)"]))
check("the list shows it as connected", spin(lambda: rows(page).get("home", {}).get("active") is True))
check("the connected tunnel shows when the other side last answered",
      spin(lambda: " s ago" in shown_text(page._facts)) and "not reported" not in shown_text(page._facts))
check("while connected: Disconnect works, Connect and Remove do not",
      spin(lambda: page._disconnect.get_sensitive()) and not page._connect.get_sensitive()
      and not page._remove.get_sensitive())
check("the reason is given where a button does not work",
      "Disconnect" in (page._remove.get_tooltip_text() or ""))

page.import_file(str(source), "home")
check("a second import under the same name is refused and the page says why",
      spin(lambda: "already exists" in page._message.get_text()))

page._disconnect.emit("clicked")
check("Disconnect reaches the service", spin(lambda: len(calls("DisconnectTunnel")) == 1))
check("afterwards it is listed as not connected", spin(lambda: rows(page).get("home", {}).get("active") is False))
page.refresh()
check("and nothing is said about a handshake any more",
      spin(lambda: " s ago" not in shown_text(page._facts)))
select(page, "home")
spin(lambda: page._remove.get_sensitive())
page._remove.emit("clicked")
check("Remove asks before it removes", spin(lambda: page.pending_removal == "home") and not calls("RemoveTunnel"))
page.confirm_removal()
check("after confirming, the service is asked and the row goes",
      spin(lambda: calls("RemoveTunnel") == ["RemoveTunnel ('home',)"]) and spin(lambda: "home" not in rows(page)))

page.refresh()
check("system configurations are discovered by the service",
      spin(lambda: page._system_names == ["office", "travel"]))
page._system_choice.set_selected(page._system_names.index("travel"))
check("any discovered configuration can be selected", page._system_import.get_sensitive())
page._system_import.emit("clicked")
check("importing a system configuration sends its name, never a path or private key",
      spin(lambda: calls("ImportSystemTunnel") == ["ImportSystemTunnel ('travel',)"]))
check("the imported system configuration becomes controllable",
      spin(lambda: "travel" in rows(page)))
select(page, "travel")
check("importing alone does not connect", not rows(page)["travel"].get("active"))
check("the existing original is not offered for duplicate import",
      spin(lambda: not page._system_import.get_sensitive()))
page._connect.emit("clicked")
check("Connect controls the selected system configuration",
      spin(lambda: rows(page).get("travel", {}).get("active") is True))
page._disconnect.emit("clicked")
check("Disconnect controls that same tunnel",
      spin(lambda: rows(page).get("travel", {}).get("active") is False))

(system_dir / "local-vpn.conf").write_text(CONFIGURATION)
page._system_listed(False, "The service cannot read this user-owned directory.")
check("a user-owned directory is discovered even when the daemon cannot list it",
      "local-vpn" in page._system_names)
page._system_choice.set_selected(page._system_names.index("local-vpn"))
page._system_import.emit("clicked")
check("a user-readable system configuration is imported through a checked file handle",
      spin(lambda: "local-vpn" in rows(page)) and any("'local-vpn'" in c for c in calls("ImportTunnel")))
check("the private key never appears on the page or in the request log",
      PRIVATE not in LOG.read_text() and PRIVATE not in shown_text(page))

print("all checks passed" if not failures else f"{failures} check(s) FAILED")
sys.exit(1 if failures else 0)
