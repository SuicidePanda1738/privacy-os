"""Logic behind the permission controls of the Applications page.

Kept free of the toolkit so it can be tested on its own. The page only draws
what these functions decide and sends what request() returns; whether a
request is allowed is the service's decision (and polkit's), not the page's.
"""

from __future__ import annotations

import time
from typing import Callable

_TERMINAL_PREFIXES = ("ptyxis-spawn-", "vte-spawn-", "gnome-terminal-", "kgx-")


def index(entries: list[dict]) -> dict[str, dict]:
    """Entries of ListAppPermissions by lower-cased id.

    The service may list an application twice: under its installed id and,
    lower-cased, under the id of its running scope. The entry that holds a
    permission wins.
    """
    result: dict[str, dict] = {}
    for entry in entries:
        key = str(entry.get("app_id") or "").lower()
        if not key:
            continue
        current = result.get(key)
        if current is None or (current.get("level", "blocked") == "blocked"
                               and entry.get("level", "blocked") != "blocked"):
            result[key] = entry
    return result


def duration_labels(presets: list[int]) -> list[str]:
    def text(minutes: int) -> str:
        if minutes % 60 == 0:
            hours = minutes // 60
            return f"For {hours} hour" + ("" if hours == 1 else "s")
        return f"For {minutes} minutes"
    return ["Until revoked"] + [text(m) for m in presets] + ["Until it exits",
                                                             "Until the computer restarts"]


def options_for(choice: int, presets: list[int]) -> dict:
    """SetAppPermission options for a position in duration_labels()."""
    if 1 <= choice <= len(presets):
        return {"duration_minutes": int(presets[choice - 1])}
    if choice == len(presets) + 1:
        return {"until": "exit"}
    if choice == 0:
        return {}
    # "Until the computer restarts" — and anything that is none of the choices (an empty
    # selection): no limit is the kind that is kept where keeping is on, so it has to be
    # chosen, not fallen into. Without keeping, the two are the same.
    return {"until": "reboot"}


def ends_text(entry: dict | None, now: int) -> str:
    """When a permission ends, in a word: a countdown, "exit", "restart" — or "kept",
    on the service's word only."""
    entry = entry or {}
    if entry.get("level", "blocked") == "blocked":
        return "—"
    expires = int(entry.get("expires", 0) or 0)
    if expires:
        remaining = max(0, expires - int(now))
        return f"{remaining // 60:02d}:{remaining % 60:02d}"
    if entry.get("temporary"):
        return "exit"
    return "kept" if entry.get("kept") else "restart"


def request(app_id: str, level: str, choice: int, presets: list[int]) -> tuple[str, str, dict]:
    """The arguments of SetAppPermission for a click on a level button."""
    return app_id, level, ({} if level == "blocked" else options_for(choice, presets))


def kind_of(app_id: str) -> str:
    if not app_id.startswith("unit:"):
        return "session"
    unit = app_id[5:]
    if unit.startswith(_TERMINAL_PREFIXES):
        return "terminal tab"
    return "system service" if unit.endswith(".service") else "scope"


def extra_entries(entries: list[dict], installed: set[str]) -> list[dict]:
    """Rows the service knows that no installed application stands for.

    Terminal tabs, system services and session helpers: shown when they run
    or hold a permission, so that they can be authorised or blocked too.
    """
    known = {app_id.lower() for app_id in installed}
    extra = []
    for entry in entries:
        app_id = str(entry.get("app_id") or "")
        if not app_id or app_id.lower() in known:
            continue
        if entry.get("running") or entry.get("level", "blocked") != "blocked":
            extra.append(entry)
    return sorted(extra, key=lambda e: str(e["app_id"]))


def holders(entries: list[dict]) -> list[str]:
    """Ids of the applications that hold a permission: what "reset" asks the service to block."""
    found: list[str] = []
    for entry in entries:
        app_id = str(entry.get("app_id") or "")
        if app_id and entry.get("level", "blocked") != "blocked" and app_id not in found:
            found.append(app_id)
    return found


def reset_request(entries: list[dict], known: bool, error: str) -> tuple[list[str], str]:
    """Who "Reset permissions" asks the service to block — or why it asks for nothing.

    Without a list from the service there is nobody to name, and that is not the same as
    nobody holding a permission: it is said as what it is.
    """
    if error:
        return [], f"The permissions could not be read ({error}). Nothing was taken back."
    if not known:
        return [], "The list of permissions has not arrived yet. Nothing was taken back; try again in a moment."
    found = holders(entries)
    return found, "" if found else "No application holds a permission."


class Outcome:
    """What came of the last thing the user did on a page.

    A page redraws itself every few seconds; the result of an action must not be gone with
    the next redraw. It stays until the user does the next thing (say() again) or, failing
    that, for a while.
    """

    def __init__(self, seconds: float = 20.0, clock: Callable[[], float] | None = None) -> None:
        self._seconds, self._clock = seconds, clock or time.monotonic
        self._text, self._until = "", float("-inf")

    def say(self, text: str) -> None:
        self._text, self._until = text, self._clock() + self._seconds

    def current(self) -> str:
        return self._text if self._text and self._clock() < self._until else ""


def reset_text(done: int, problems: list[str]) -> str:
    if not done and not problems:
        return "No application holds a permission."
    text = f"{done} permission{'' if done == 1 else 's'} taken back."
    if problems:
        text += " Not changed: " + "; ".join(problems) + "."
    return text
