"""What the user is told about the current network policy.

One rule decides every status label in the system, here and (mirrored) in the
GNOME Shell extension:

    A protective label is shown only when the backend is reachable AND reports
    that the kernel ruleset for that mode has been verified. Everything else
    is PREVIEW, UNENFORCED, POLICY ERROR or NO BACKEND.

The interface never infers protection from configuration files.
"""

from __future__ import annotations

from dataclasses import dataclass

# mode key → panel label
MODE_LABELS = {
    "silent": "SILENT",
    "local": "LOCAL ONLY",
    "controlled": "CONTROLLED",
    "vpn": "VPN ONLY",
    "maintenance": "MAINTENANCE",
}

MODE_NAMES = {
    "silent": "Radio Silence",
    "local": "Local Network Only",
    "controlled": "Controlled Internet",
    "vpn": "VPN Only",
    "maintenance": "Temporary Maintenance",
}

MODE_SUMMARIES = {
    "silent": "All radios and interfaces disabled. Loopback only.",
    "local": "Approved local networks reachable. Internet blocked.",
    "controlled": "Internet for explicitly authorised applications only.",
    "vpn": "Authorised applications through the VPN tunnel only.",
    "maintenance": "Time-limited access for system updates.",
}

SECURE, WARNING, ERROR, NEUTRAL = "secure", "warning", "error", "neutral"


@dataclass(frozen=True)
class DisplayState:
    key: str          # stable identifier: a mode key, or preview/unenforced/error/no-backend
    label: str        # panel text
    severity: str     # secure | warning | error | neutral
    detail: str       # one sentence for tooltips and the overview page
    enforced: bool    # True only when the backend confirmed enforcement


def display_state(status: dict | None, profile: str | None) -> DisplayState:
    """Derive the label from backend status (None = backend unreachable)."""
    if status is None:
        if profile == "preview":
            return DisplayState(
                "preview", "PREVIEW", WARNING,
                "Preview profile: no network policy is enforced on this system.", False)
        if profile is None:
            return DisplayState(
                "no-backend", "NO BACKEND", ERROR,
                "Privacy OS is not installed; network policy state is unknown.", False)
        return DisplayState(
            "no-backend", "NO BACKEND", ERROR,
            "The network policy service is not reachable. Enforcement state is unknown.", False)

    error = str(status.get("error") or "")
    firewall = str(status.get("firewall") or "")
    mode = str(status.get("mode") or "")
    if error or firewall == "error":
        return DisplayState(
            "error", "POLICY ERROR", ERROR,
            error or "The firewall reported an error.", False)
    if mode in ("", "none"):
        return DisplayState(
            "unenforced", "UNENFORCED", WARNING,
            "The backend is running but no restrictive network mode is active.", False)
    if mode not in MODE_LABELS:
        return DisplayState(
            "error", "POLICY ERROR", ERROR, f"Unknown network mode '{mode}'.", False)
    if not status.get("enforced") or firewall != "active":
        return DisplayState(
            "error", "POLICY ERROR", ERROR,
            f"{MODE_NAMES[mode]} is selected but enforcement could not be verified.", False)
    severity = WARNING if mode == "maintenance" else SECURE
    return DisplayState(mode, MODE_LABELS[mode], severity, MODE_SUMMARIES[mode], True)



# ── what may be shown as secure ─────────────────────────────────────────────
# "Blocked", "armed" and the green colour are claims about enforcement. They are made
# only where display_state() says the service confirmed it — never from a list that
# could not be read, a mode that is merely selected, or no mode at all.

LEVEL_NAMES = {"blocked": "Blocked", "local": "Local only", "internet": "Internet", "vpn": "VPN only"}


def permission_view(status: dict | None, profile: str | None, level: str | None,
                    temporary: bool = False) -> tuple[str, str | None]:
    """(text, severity) for one application's permission. level None: the list is not known."""
    if status is None:
        return "Not enforced", WARNING
    if level is None:
        return "Unknown", WARNING
    if level != "blocked":
        return LEVEL_NAMES.get(level, str(level)), (WARNING if temporary else None)
    state = display_state(status, profile)
    if state.enforced:
        return "Blocked", SECURE
    if state.key == "unenforced":
        return "Blocked — not enforced", WARNING
    return "Blocked — not verified", ERROR


def authorised_view(status: dict, profile: str | None) -> tuple[str, str, str]:
    """(text, detail, severity) for the number of applications holding a permission."""
    count = int(status.get("authorized_apps", 0) or 0)
    text = f"{count} AUTHORISED"
    state = display_state(status, profile)
    if state.key == "unenforced":
        return text, "No mode is enforced: nothing is blocked, whatever is authorised.", WARNING
    if not state.enforced:
        return text, "Enforcement could not be verified.", ERROR
    return (text, "Applications currently holding a network permission.",
            WARNING if count else SECURE)


def after_restart_text(status: dict | None, configured: bool = False) -> str:
    """What a restart of the computer does to permissions: the running service's word.

    configured: what the configuration read here asks for. It is never taken for the
    service doing it — the service reads the system's configuration, at its own start.
    """
    if status is None:
        return "unknown: the policy service is not reachable"
    if status.get("keeps_permissions"):
        return ("kept: those given without an end to applications and system services; "
                "terminal tabs never")
    text = "all end; each has to be given again"
    if configured:
        text += (" (keeping them is asked for in the configuration, but the service is not doing it: "
                 "it reads /etc/privacy-os/local.yaml when it starts, and says in its notice "
                 "if saving fails)")
    return text


def kill_switch_view(status: dict | None, profile: str | None) -> tuple[str, str]:
    """(text, severity). "armed" only in VPN Only whose rules the service verified."""
    if status is None:
        return "not enforced", WARNING
    vpn_only = "vpn" in (status.get("mode"), status.get("previous_mode"))
    if not status.get("kill_switch") and not vpn_only:
        return "not armed", WARNING
    if status.get("mode") == "maintenance" or int(status.get("maintenance_remaining", 0) or 0) > 0:
        return "suspended: a maintenance window is open", WARNING
    if not display_state(status, profile).enforced:
        return "not verified: the firewall rules could not be confirmed", ERROR
    return ("armed", SECURE) if status.get("kill_switch") else ("not armed", WARNING)


def trial_remaining(status: dict | None) -> int:
    """Seconds until an unconfirmed change is undone by the backend; 0 = nothing is on trial."""
    value = (status or {}).get("rollback_remaining", 0)
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        return 0
    return value


def trial_text(seconds: int) -> str:
    return (f"This change is on trial. It is undone in {seconds} s unless you keep it.")


def has_capability(status: dict | None, capability: str) -> bool:
    """A control is usable only when the running backend advertises it."""
    if not status:
        return False
    return capability in (status.get("capabilities") or [])


def unavailable_reason(status: dict | None, profile: str | None, capability: str) -> str:
    """Text shown next to a disabled control."""
    if status is None:
        if profile == "preview":
            return "Unavailable in the preview profile (no backend installed)."
        return "Unavailable: the network policy service is not running."
    if not has_capability(status, capability):
        return "Not supported by the installed backend version."
    return ""


# WireGuard renews a session's handshake about every two minutes while there is traffic
# and gives the session up after three. An older handshake proves nothing about now.
_STALE_SECONDS = 180


def _age(entry: dict, now: float) -> int | None:
    if not entry.get("active") or "handshake" not in entry:
        return None
    stamp = int(entry["handshake"])
    return None if stamp <= 0 else max(0, int(now - stamp))


def handshake_text(entry: dict, now: float) -> str:
    """When the other side last answered. Evidence about then, never a promise about now."""
    if not entry.get("active"):
        return ""
    if "handshake" not in entry:
        return "not reported by the service"
    age = _age(entry, now)
    if age is None:
        return "none yet: nothing has come back from the other side"
    if age < _STALE_SECONDS:
        return f"{age} s ago"
    return f"{age // 60} min ago: no traffic since, or no answer"


def handshake_severity(entry: dict, now: float) -> str | None:
    if not entry.get("active") or "handshake" not in entry:
        return None
    age = _age(entry, now)
    return "warning" if age is None or age >= _STALE_SECONDS else None
