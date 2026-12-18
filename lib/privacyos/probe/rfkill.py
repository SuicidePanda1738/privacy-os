"""Radio kill-switch state from /sys/class/rfkill.

Distinguishes a software block (rfkill soft, reversible from the desktop) from
a hardware block (physical switch or firmware, not reversible in software).
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from ..util import read_int, read_text

RFKILL = Path("/sys/class/rfkill")

# rfkill type → radio name used across the project
TYPES = {"wlan": "wifi", "bluetooth": "bluetooth", "wwan": "cellular"}

ON, SOFT, HARD, ABSENT = "on", "soft-blocked", "hard-blocked", "absent"


@dataclass(frozen=True)
class Switch:
    index: int
    name: str
    radio: str        # wifi | bluetooth | cellular | other rfkill type
    soft: bool
    hard: bool


def switches() -> list[Switch]:
    found = []
    try:
        entries = sorted(RFKILL.iterdir())
    except OSError:
        return found
    for entry in entries:
        kind = read_text(entry / "type")
        if kind is None:
            continue
        found.append(Switch(
            index=read_int(entry / "index", -1),
            name=read_text(entry / "name", "") or "",
            radio=TYPES.get(kind, kind),
            soft=bool(read_int(entry / "soft", 0)),
            hard=bool(read_int(entry / "hard", 0)),
        ))
    return found


def radio_state(radio: str, known: list[Switch] | None = None) -> str:
    """on | soft-blocked | hard-blocked | absent for 'wifi', 'bluetooth', 'cellular'."""
    mine = [s for s in (switches() if known is None else known) if s.radio == radio]
    if not mine:
        return ABSENT
    if any(s.hard for s in mine):
        return HARD
    if any(s.soft for s in mine):
        return SOFT
    return ON


STATE_TEXT = {
    ON: "Enabled",
    SOFT: "Disabled (software)",
    HARD: "Disabled (hardware switch)",
    ABSENT: "No hardware",
}
