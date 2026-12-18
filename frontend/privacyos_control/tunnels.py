"""Logic behind the VPN page's controls.

Kept free of the toolkit so it can be tested on its own. The page draws what
these functions decide; whether a request is carried out is the service's
decision (and polkit's). Nothing here ever sees a private key: the service
does not hand one out.
"""

from __future__ import annotations

import os
import re

from privacyos import status as statuslib, vpn

_VPN_ONLY = "Leave VPN Only first: in that mode nothing may leave outside the tunnel."


def suggest_name(path: str) -> str:
    """A tunnel name the service accepts, taken from a file's name (never from its directory)."""
    stem = os.path.basename(str(path).replace("\\", "/"))
    if stem.lower().endswith(".conf"):
        stem = stem[:-len(".conf")]
    name = re.sub(r"-{2,}", "-", re.sub(r"[^a-z0-9_-]+", "-", stem.lower()))
    name = name.lstrip("-_")[:15].rstrip("-")
    if not name:
        return "tunnel"
    if name in vpn.RESERVED_NAMES:
        name = f"wg-{name}"[:15].rstrip("-")
    return name


def state_text(entry: dict) -> str:
    if not entry.get("usable", False):
        return "cannot be read"
    return "connected" if entry.get("active") else "not connected"


def route_text(entry: dict) -> str:
    if not entry.get("usable", False):
        return ""
    if entry.get("routes_everything"):
        return "all traffic"
    networks = list(entry.get("allowed_ips", []))
    return ", ".join(networks) if len(networks) <= 3 else f"{len(networks)} networks"


def endpoint_text(entry: dict) -> str:
    if not entry.get("usable", False):
        return ""
    return entry.get("endpoint") or "none: waits for the other side"


def key_text(entry: dict) -> str:
    """The peer's *public* key, shortened: enough to tell two tunnels apart."""
    key = str(entry.get("peer_public_key") or "")
    return f"{key[:8]}…" if key else ""


def note_text(entry: dict) -> str:
    if not entry.get("usable", False):
        return "The stored configuration cannot be read. Remove it and import it again."
    notes = []
    if int(entry.get("peers", 1)) > 1:
        notes.append(f"{entry['peers']} peers")
    if entry.get("has_preshared_key"):
        notes.append("pre-shared key")
    if entry.get("ignored"):
        notes.append(f"not taken over, commands from a file are never run: {', '.join(entry['ignored'])}")
    return "; ".join(notes)


handshake_text = statuslib.handshake_text            # one wording for the page and the command line
handshake_severity = statuslib.handshake_severity


def available(selected: dict | None, status: dict | None) -> dict[str, tuple[bool, str]]:
    """Which of connect, disconnect and remove make sense now, each with the reason if not."""
    if status is None:
        gone = (False, "The network policy service is not running.")
        return {"connect": gone, "disconnect": gone, "remove": gone}
    connected = str(status.get("vpn") or "")
    vpn_only = "vpn" in (status.get("mode"), status.get("previous_mode"))

    if selected is None:
        connect = remove = (False, "Select a tunnel.")
    else:
        name = selected.get("name", "")
        if not selected.get("usable", False):
            connect = (False, "The stored configuration cannot be read.")
        elif selected.get("active") or name == connected:
            connect = (False, "This tunnel is connected.")
        elif connected:
            connect = (False, f"{connected} is connected; disconnect it first.")
        else:
            connect = (True, "")
        remove = ((False, "Disconnect it before removing it.")
                  if selected.get("active") or name == connected else (True, ""))

    if not connected:
        disconnect = (False, "No tunnel is connected.")
    elif vpn_only:
        disconnect = (False, _VPN_ONLY)
    else:
        disconnect = (True, "")
    return {"connect": connect, "disconnect": disconnect, "remove": remove}


def imported_text(name: str, ignored: list[str]) -> str:
    text = f"{name}: stored. The keys are kept where only root can read them."
    if ignored:
        text += f" Not taken over, commands from a file are never run: {', '.join(ignored)}."
    return text
