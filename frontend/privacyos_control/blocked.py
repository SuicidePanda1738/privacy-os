"""How an entry of the blocked-connection log is described on the page.

The service says what it knows: an application id, a unit, a user id, or none
of these. This module turns that into words without adding anything — an
attempt whose socket was already gone when it was looked up is shown as "not
identified", never under a guessed name.
"""

from __future__ import annotations

import time


def who(entry: dict) -> str:
    if entry.get("app_id"):
        return str(entry["app_id"])
    if entry.get("unit"):
        return str(entry["unit"])
    if entry.get("uid") is not None:
        return f"not identified (user {entry['uid']}; the socket was already closed)"
    return "no socket (kernel or forwarded)"


def far_end(entry: dict) -> tuple[str, int]:
    """(address of the other side, port that tells what was being reached)."""
    if entry.get("direction") == "in":
        return str(entry.get("src", "")), int(entry.get("dport", 0))
    return str(entry.get("dst", "")), int(entry.get("dport", 0))


# Where the resolver answers on this computer (network.resolver_stubs). What is sent there
# by something without a permission is refused: a name lookup that did not happen.
_RESOLVER = ("127.0.0.53", "127.0.0.54")


def address_text(entry: dict) -> str:
    """The other side, for the table: its address — or, for a question put to the resolver
    on this computer, what that was."""
    address, port = far_end(entry)
    if entry.get("direction") == "out" and address in _RESOLVER and port == 53 \
            and entry.get("proto") in ("tcp", "udp"):
        return "resolver (name lookup)"
    return address


def port_text(entry: dict) -> str:
    port = far_end(entry)[1]
    return str(port) if port and entry.get("proto") in ("tcp", "udp") else "—"


def key(entry: dict) -> tuple:
    return (entry.get("first_seen"), entry.get("direction"), entry.get("proto"), entry.get("dst"),
            entry.get("dport"), entry.get("app_id"), entry.get("unit"), entry.get("uid"))


def clock(seconds: int) -> str:
    return time.strftime("%H:%M:%S", time.localtime(int(seconds or 0)))


def export_row(entry: dict) -> dict:
    address, port = far_end(entry)
    stamp = "%Y-%m-%dT%H:%M:%S%z"
    return {
        "first_seen": time.strftime(stamp, time.localtime(int(entry.get("first_seen", 0)))),
        "last_seen": time.strftime(stamp, time.localtime(int(entry.get("last_seen", 0)))),
        "count": int(entry.get("count", 1)), "direction": entry.get("direction", ""),
        "application": who(entry), "unit": entry.get("unit", ""),
        "user": entry.get("uid", ""), "protocol": entry.get("proto", ""),
        "remote_address": address, "remote_port": port,
        "interface": entry.get("interface", ""), "action": "blocked",
    }


def overview_text(ok: bool, result) -> tuple[str, str | None]:
    """(text, severity) for the one line on the Overview page.

    "None on record" is said only when the service answered with an empty
    record — never because nobody asked, or because the answer did not come.
    """
    if not ok:
        return f"The record of blocked connections could not be read: {result}", "warning"
    entries = list(result)
    if not entries:
        return "No blocked connection is on record.", None
    attempts = sum(int(entry.get("count", 1) or 1) for entry in entries)
    destinations = len({far_end(entry) for entry in entries})
    latest = max(entries, key=lambda entry: int(entry.get("last_seen", 0) or 0))
    address, port = far_end(latest)
    where = f"{address} {latest.get('proto', '')}/{port}" if port else address
    return (f"{attempts} blocked attempt{'' if attempts == 1 else 's'} on record, to "
            f"{destinations} destination{'' if destinations == 1 else 's'}. Most recent: "
            f"{who(latest)} to {where} at {clock(latest.get('last_seen', 0))}."), None
