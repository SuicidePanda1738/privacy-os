"""What the firewall does to one component of the privacy catalogue, in words a page may show.

"Blocked by the firewall" is a claim about enforcement. It is made for a component only
when all of this holds:

* the policy service reports a mode as enforced (status.display_state), which it does
  only after reading the rules back from the kernel;
* for every cgroup the component's traffic would come from — its services where they
  run or would run, the services it acts through, the shell for an extension — and for
  every application it runs as (started at login, started over the session bus, named
  in the catalogue), the service answered that no permission covers it (Reach);
* none of its open ways to start was left that could be tied to neither.

Anything short of that is said as what it is. Nothing here asks the service: the callers
do, and hand over what it answered.

The word is about the component's own services and programs. A program the user starts
from an application that holds a permission — `apt` in a terminal tab that may use the
internet — is that application's traffic, and the detail says so.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from . import status as statuslib
from .probe import services

BLOCKED, PERMITTED, UNENFORCED, UNKNOWN, UNATTRIBUTED, BELOW = (
    "blocked", "permitted", "unenforced", "unknown", "unattributed", "below")

# Kinds of permission that let a component's own traffic out. The resolver's ("dns")
# is not one: it reaches the configured DNS servers on the DNS ports and nothing else.
_OPEN_KINDS = ("internet", "vpn", "local")
# What the service takes for an application id (privacyos.policy.engine._APP_ID). A name
# it would refuse is never sent: one such name and it refuses the whole question.
_APP_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._@+-]{0,199}\Z")


@dataclass(frozen=True)
class Verdict:
    key: str
    text: str            # for a table cell
    detail: str          # one or two sentences
    severity: str        # secure | warning | error | neutral


def _judged(component) -> bool:
    return component.spec.get("firewall") != "none"


def _subjects(component) -> tuple[dict[str, str], list[str]]:
    """({what the service is asked: the name to show for it}, names that cannot be asked about)."""
    asked = {cgroup: cgroup.rsplit("/", 1)[-1] for cgroup in component.cgroups}
    untied = list(component.unattributed)
    for app in component.app_ids:
        if _APP_ID.match(app):
            asked[f"app:{app}"] = app
        else:
            untied.append(app)
    return asked, untied


def subjects_to_ask(components) -> list[str]:
    """Everything the service has to be asked about (Reach), once: cgroups, and
    applications as "app:" and their id."""
    return sorted({subject for component in components if _judged(component)
                   for subject in _subjects(component)[0]})


def judge(component, state: statuslib.DisplayState, reach: dict | None) -> Verdict:
    """reach: what was asked -> the service's answer (None: it was not asked, or did not
    answer)."""
    if not _judged(component):
        return Verdict(BELOW, "not its matter",
                       "This happens at the radio or link level, below the firewall: "
                       "no network mode stops it.", statuslib.NEUTRAL)
    if state.key in ("no-backend", "preview"):
        return Verdict(UNKNOWN, "unknown", state.detail, statuslib.NEUTRAL if state.key == "preview"
                       else statuslib.ERROR)
    if state.key == "unenforced":
        return Verdict(UNENFORCED, "not enforced",
                       "No network mode is enforced: nothing is blocked.", statuslib.WARNING)
    if not state.enforced:
        return Verdict(UNKNOWN, "unknown", state.detail, statuslib.ERROR)

    asked, untied = _subjects(component)
    answers = {subject: (reach or {}).get(subject) for subject in asked}
    permitted = [f"{asked[subject]} ({kind})" for subject, kind in answers.items() if kind in _OPEN_KINDS]
    if permitted:
        return Verdict(PERMITTED, "permitted", "Holds a permission: " + ", ".join(permitted) + ".",
                       statuslib.WARNING)
    if "unenforced" in answers.values():
        return Verdict(UNENFORCED, "not enforced",
                       "No network mode is enforced: nothing is blocked.", statuslib.WARNING)
    if any(kind not in ("blocked", "dns") for kind in answers.values()):
        return Verdict(UNKNOWN, "unknown",
                       "The policy service did not say what the rules in force give this.",
                       statuslib.ERROR)
    mode = statuslib.MODE_NAMES.get(state.key, state.label)
    if untied or not asked:
        what = f"Not tied to a program here ({', '.join(untied)})" if untied else "Not tied to one program"
        return Verdict(UNATTRIBUTED, "—",
                       f"{what}: whatever does it is blocked like everything else while {mode} "
                       "is enforced, unless it holds a permission.", statuslib.NEUTRAL)
    return Verdict(BLOCKED, "blocked",
                   f"Blocked: none of its own services and programs holds a permission, and {mode} "
                   "is enforced. They can open no connection and accept none. (What you start yourself "
                   "from an application that holds a permission counts as that application.)",
                   statuslib.SECURE)


def shown_state(component, verdict: Verdict) -> str:
    """The restriction state for the table: the audit's, unless the firewall settles it."""
    if verdict.key == BLOCKED and component.state in (services.RUNNING, services.ENABLED):
        return services.BLOCKED
    return component.state


def summary(state: statuslib.DisplayState, status: dict | None) -> tuple[str, str]:
    """(text, severity): what the network mode means for everything on the page."""
    if status is None or state.key in ("no-backend", "preview"):
        return (f"{state.detail} Whether anything listed here is blocked is not known.",
                statuslib.NEUTRAL if state.key == "preview" else statuslib.ERROR)
    if state.key == "unenforced":
        return ("No network mode is enforced: nothing is blocked. What runs here can use the "
                "network.", statuslib.WARNING)
    if not state.enforced:
        return (f"{state.detail} Nothing here is shown as blocked.", statuslib.ERROR)
    mode = statuslib.MODE_NAMES.get(state.key, state.label)
    holders = int(status.get("authorized_apps", 0) or 0)
    who = ("Nothing holds one now." if holders == 0 else
           f"{holders} application{'s' if holders != 1 else ''} hold{'s' if holders == 1 else ''} one now "
           "(Applications).")
    # Said only on the service's word: the setting can be switched off, and an older
    # service does not do it.
    lookups = ", and gets no name looked up," if status.get("lookups_guarded") is True else ""
    text = (f"{mode} is enforced: whatever runs here can open no connection and accepts none{lookups} "
            f"unless it holds a permission. {who}")
    if state.key == "maintenance":
        text += " The maintenance window is open: the package services are let out until it ends."
    return text, state.severity
