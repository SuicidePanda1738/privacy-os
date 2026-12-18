"""Local privacy audit report (spec §6).

The first audit on a machine is stored as the baseline. Later reports show the
baseline as "original configuration" next to the current one, so changes made
by privacy hardening are visible and reversible. Reports stay on the machine.

Reports written by root are readable by root and the local administrators'
group ("adm", the group that may already read the system logs); a user's own
reports are private to that user.
"""

from __future__ import annotations

import grp
import json
import os
import time
from pathlib import Path

from . import __version__, paths
from .probe import services


# 2: the report records whose desktop session was audited. Earlier root
#    reports described root's own (empty) session and are superseded.
SCHEMA = 2


def state_dir() -> Path:
    if os.geteuid() == 0:
        return Path("/var/lib/privacy-os/audit")
    return paths.user_state_dir() / "audit"


def _summary(component: dict) -> str:
    """One-line description of how a component is configured."""
    if component["state"] == services.NOT_INSTALLED:
        return "not installed"
    parts = [services.STATE_TEXT[component["state"]].lower()]
    open_paths = [f"{p['name']} ({p['state']})" for p in component["activation_paths"] if p["open"]]
    if open_paths:
        parts.append("open: " + ", ".join(open_paths))
    failing = [f"{c['description']} → {c['found']}" for c in component["checks"] if c["ok"] is False]
    if failing:
        parts.append("config: " + "; ".join(failing))
    unknown = [c["description"] for c in component["checks"] if c["ok"] is None]
    unknown += [p["name"] for p in component["activation_paths"] if p["open"] is None]
    if unknown:
        parts.append("unverified: " + ", ".join(unknown))
    return "; ".join(parts)


def access(euid: int | None = None, admin_gid: int | None = -1) -> tuple[int, int, int | None]:
    """(directory mode, file mode, group to own the files or None)."""
    euid = os.geteuid() if euid is None else euid
    if admin_gid == -1:
        try:
            admin_gid = grp.getgrnam("adm").gr_gid
        except KeyError:
            admin_gid = None
    if euid == 0 and admin_gid is not None:
        return 0o750, 0o640, admin_gid
    return 0o700, 0o600, None


def _protect(path: Path, directory: bool = False) -> None:
    dir_mode, file_mode, gid = access()
    if gid is not None:
        os.chown(path, -1, gid)
    os.chmod(path, dir_mode if directory else file_mode)


def snapshot(audit: list, unclassified: list[tuple[str, str]], facts: dict) -> dict:
    audited = facts.get("available") is True
    return {
        "schema": SCHEMA,
        "generated": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "session": {"audited": audited,
                    "user": str(facts.get("user")) if audited else None,
                    "reason": None if audited else str(facts.get("reason") or "not available")},
        "privacy_os_version": __version__,
        "profile": paths.current_profile(),
        "privileged": os.geteuid() == 0,
        "components": [c.to_dict() for c in audit],
        "unclassified_timers": [{"scope": scope, "unit": unit} for scope, unit in unclassified],
    }


def load_baseline() -> dict | None:
    try:
        return json.loads((state_dir() / "baseline.json").read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None


def save_baseline_if_missing(current: dict) -> bool:
    """Record the pre-hardening state once. Returns True if it was written now."""
    target = state_dir() / "baseline.json"
    existing = load_baseline()
    if existing is not None and existing.get("schema") == SCHEMA:
        return False
    target.parent.mkdir(parents=True, exist_ok=True)
    if target.exists():                    # unreadable or from an older schema: keep, do not trust
        target.rename(target.with_name(f"baseline.superseded-{time.strftime('%Y%m%d-%H%M%S')}.json"))
    target.write_text(json.dumps(current, indent=2) + "\n", encoding="utf-8")
    _protect(target)
    return True


def with_baseline(current: dict, baseline: dict | None) -> dict:
    """Add original/modified configuration text to every component."""
    original = {c["id"]: c for c in (baseline or {}).get("components", [])}
    for component in current["components"]:
        now = _summary(component)
        before = _summary(original[component["id"]]) if component["id"] in original else now
        component["original_configuration"] = before
        component["modified_configuration"] = "unchanged" if before == now else now
    current["baseline_generated"] = (baseline or {}).get("generated", current["generated"])
    return current


def render_markdown(report: dict) -> str:
    lines = [
        "# Privacy OS — privacy audit report",
        "",
        f"- Generated: {report['generated']}",
        f"- Baseline recorded: {report['baseline_generated']}",
        f"- Profile: {report['profile'] or 'none installed'}",
        f"- Run as root: {'yes' if report['privileged'] else 'no (root-only settings are reported as unverified)'}",
        ("- Desktop session audited: " + report["session"]["user"]) if report["session"]["audited"]
        else ("- Desktop session audited: none — " + report["session"]["reason"]
              + ". Per-user services and settings are reported as unknown."),
        "",
        "A component is listed as *Disabled* only when every activation path "
        "(service, timer, socket, path unit, D-Bus activation, autostart, shell "
        "extension) is closed and every configuration check passes. \"Verified\" "
        "refers to configuration, not to captured traffic: network silence is "
        "claimed only after independent capture on separate hardware.",
        "",
    ]
    counts: dict[str, int] = {}
    for component in report["components"]:
        counts[component["state"]] = counts.get(component["state"], 0) + 1
    lines.append("| State | Components |")
    lines.append("|---|---|")
    for state, count in sorted(counts.items()):
        lines.append(f"| {services.STATE_TEXT[state]} | {count} |")
    lines.append("")
    for component in report["components"]:
        lines += [
            f"## {component['name']}",
            "",
            f"- **Purpose:** {component['purpose']}",
            f"- **Potential network activity:** {component['network_activity']}",
            f"- **Original configuration:** {component['original_configuration']}",
            f"- **Modified configuration:** {component['modified_configuration']}",
            f"- **Current operational state:** {services.STATE_TEXT[component['state']]}"
            f" (running: {'yes' if component['running'] else 'no'}; "
            f"start-up: {component['autostart']}; schedule: {component['scheduled']})",
            f"- **Can be activated manually:** {component['manual_activation'] or 'not applicable'}",
            f"- **Configuration verified:** {'yes' if component['verified'] else 'no'}",
            f"- **Functionality affected when restricted:** {component['functionality_affected']}",
            "",
        ]
        if component["activation_paths"]:
            lines.append("| Activation path | Kind | Scope | State | Open |")
            lines.append("|---|---|---|---|---|")
            for path in component["activation_paths"]:
                is_open = "unknown" if path["open"] is None else "yes" if path["open"] else "no"
                lines.append(f"| `{path['name']}` | {path['kind']} | {path['scope']} "
                             f"| {path['state']} | {is_open} |")
            lines.append("")
        for check in component["checks"]:
            mark = "unverified" if check["ok"] is None else "ok" if check["ok"] else "NOT MET"
            lines.append(f"- Check — {check['description']}: {mark} ({check['found']})")
        if component["checks"]:
            lines.append("")
    if report["unclassified_timers"]:
        lines += ["## Unclassified timers", "",
                  "Enabled timers that are neither in the catalogue nor known to be local:", ""]
        lines += [f"- `{t['unit']}` ({t['scope']})" for t in report["unclassified_timers"]]
        lines.append("")
    return "\n".join(lines)


def write_report(directory: Path | None = None) -> tuple[Path, Path, dict]:
    """Run the audit and write Markdown and JSON reports. Read-only on the system."""
    from . import config
    catalog = config.load_services()
    facts = services.gather_user_facts(catalog)
    current = snapshot(services.audit(catalog, facts=facts),
                       services.unclassified_units(catalog, facts=facts), facts)
    save_baseline_if_missing(current)
    report = with_baseline(current, load_baseline())
    directory = directory or state_dir()
    directory.mkdir(parents=True, exist_ok=True)
    _protect(directory, directory=True)
    stamp = time.strftime("%Y%m%d-%H%M%S")
    markdown, data = directory / f"privacy-audit-{stamp}.md", directory / f"privacy-audit-{stamp}.json"
    markdown.write_text(render_markdown(report), encoding="utf-8")
    data.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    for path in (markdown, data):
        _protect(path)
    return markdown, data, report
