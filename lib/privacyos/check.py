"""privacy-os-check — local validation.

Result categories (spec §22):
    PASS            the check ran and the system is as intended
    FAIL            the check ran and found a problem
    WARNING         the check ran; the result needs attention but is not a failure
    NOT TESTED      the check exists but could not be run here (e.g. needs root)
    NOT SUPPORTED   nothing to test: not part of this profile or not implemented

A check reports PASS only for something it actually measured. Nothing here
contacts the network or changes the system.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from dataclasses import asdict, dataclass

from . import __version__, config, paths, status as statuslib, util
from .probe import desktop, firewall, hardware, interfaces, mac, nm, rfkill, services, system

PASS, FAIL, WARNING, NOT_TESTED, NOT_SUPPORTED = (
    "PASS", "FAIL", "WARNING", "NOT TESTED", "NOT SUPPORTED")
SECTIONS = ("system", "network", "privacy", "desktop", "iso")


@dataclass
class Result:
    section: str
    name: str
    status: str
    detail: str


def _backend_status(cfg: dict) -> dict | None:
    """One synchronous GetStatus; None when the service is not on the bus."""
    try:
        import gi
        gi.require_version("Gio", "2.0")
        from gi.repository import Gio, GLib
        from .backend_client import bus_type
        bus = Gio.bus_get_sync(bus_type(), None)
        name = cfg["branding"]["dbus_name"]
        reply = bus.call_sync(name, cfg["branding"]["dbus_path"], name, "GetStatus", None,
                              GLib.VariantType("(a{sv})"), Gio.DBusCallFlags.NO_AUTO_START,
                              3000, None)
        return reply.unpack()[0]
    except Exception:
        return None


def _nm_client():
    return nm.sync_client()


# ── sections ──────────────────────────────────────────────────────────────

def check_system(cfg: dict, profile: str | None) -> list[Result]:
    found = system.versions()
    results = []
    supported = system.is_supported_release(found)
    results.append(Result(
        "system", "Ubuntu version", PASS if supported else FAIL,
        f"{found.get('ubuntu_pretty')} ({found.get('architecture')})"
        + ("" if supported else f"; Privacy OS targets Ubuntu {system.SUPPORTED_RELEASE} amd64")))
    results.append(Result(
        "system", "Installation profile", PASS if profile else WARNING,
        profile or "no Privacy OS profile is installed"))
    results.append(Result("system", "Privacy OS version", PASS, __version__))
    return results


def backend_result(backend: dict, profile: str | None) -> Result:
    """The running service, and whether it is the version of the files this check comes from."""
    running = str(backend.get("version", "unknown"))
    if running == __version__:
        return Result("network", "Network backend", PASS, f"running, version {running}")
    mode = "--production" if profile == "production" else "--network"
    return Result("network", "Network backend", WARNING,
                  f"running version {running}, but these files are version {__version__}: the service "
                  f"was not upgraded or not restarted (sudo ./install.sh {mode})")


_PROBE_HINT = ("not run. Add --probe: a process without permission sends a packet to a documentation "
               "address (up to three, if the record does not show it); nothing leaves this computer "
               "if enforcement works")
_ENFORCEMENT = ("IPv4 enforcement", "IPv6 enforcement", "DNS enforcement", "Application enforcement",
                "Name-lookup enforcement")
_VERDICT = {"pass": PASS, "fail": FAIL, "no-route": NOT_TESTED, "not-run": NOT_TESTED}


def enforcement_results(backend: dict | None, probe, absent: str = "the network policy service is not running",
                        missing: str = FAIL) -> list[Result]:
    """The enforcement rows. PASS only on evidence from a probe that actually ran.

    probe(kind, address, port=None) -> enforcement.Outcome, or None when
    probing was not asked for.
    """
    from .probe import enforcement

    def all_four(status: str, detail: str) -> list[Result]:
        return [Result("network", name, status, detail) for name in _ENFORCEMENT]

    if backend is None:
        return all_four(NOT_SUPPORTED if missing == NOT_SUPPORTED else NOT_TESTED, absent)
    if backend.get("mode") in (None, "none") or not backend.get("enforced"):
        return all_four(NOT_TESTED, "no mode is enforced: there is nothing to test")
    if probe is None:
        return all_four(NOT_TESTED, _PROBE_HINT)
    if "activity-log" not in backend.get("capabilities", []):
        return all_four(NOT_TESTED, "needs the service's record of blocked connections as evidence "
                                    "(the running service does not offer it: it is older than these "
                                    "files, or monitoring.enabled is off)")
    v4 = probe("tcp", enforcement.TARGET4)
    v6 = probe("tcp", enforcement.TARGET6)
    dns = probe("udp", enforcement.RESOLVER4, port=53)
    results = [Result("network", name, _VERDICT[outcome.verdict], outcome.detail)
               for name, outcome in zip(_ENFORCEMENT, (v4, v6, dns))]
    passed = [outcome for outcome in (v4, v6) if outcome.verdict == "pass"]
    half = "that an authorised application gets through is not tested here"
    if any(outcome.verdict == "fail" for outcome in (v4, v6)):
        application = (FAIL, "a process without permission was not blocked")
    elif not passed:
        application = (NOT_TESTED, "no probe could show a blocked process")
    elif any(outcome.attributed for outcome in passed):
        application = (PASS, "a process without permission was blocked and the record names its "
                             f"own scope; {half}")
    else:
        application = (WARNING, "a process without permission was blocked, but the record does not "
                                f"name its scope; {half}")
    results.append(Result("network", _ENFORCEMENT[3], *application))
    # A question to the resolver on this computer leaves the computer: the resolver asks on
    # the asker's behalf. Probed only where the service says its rules guard it.
    if backend.get("lookups_guarded") is True:
        lookup = probe("tcp", enforcement.STUB, port=53)
        detail = lookup.detail + (" (a question put to the resolver on this computer)"
                                  if lookup.verdict == "pass" else "")
        results.append(Result("network", _ENFORCEMENT[4], _VERDICT[lookup.verdict], detail))
    else:
        results.append(Result("network", _ENFORCEMENT[4], WARNING,
                              "the rules in force do not guard the resolver on this computer "
                              "(network.resolver_stubs is empty, or the running service is older than "
                              "these files): a program without a permission can have names looked up, "
                              "and the lookup leaves the computer"))
    return results


def check_network(cfg: dict, profile: str | None, backend: dict | None, probe=None) -> list[Result]:
    results = []
    preview = profile in (None, "preview")
    absent = "not part of the preview profile" if preview else "the network policy service is not running"
    missing = NOT_SUPPORTED if preview else FAIL

    if backend is None:
        results.append(Result("network", "Network backend", missing, absent))
    else:
        results.append(backend_result(backend, profile))

    view = firewall.view()
    others = "; ".join(f"{name}: {state}" for name, state in view.managers) or "none detected"
    if not view.ruleset_readable:
        results.append(Result("network", "Firewall", NOT_SUPPORTED if preview else NOT_TESTED,
                              ("Privacy OS firewall is not installed in the preview profile"
                               if preview else "reading the ruleset requires root")
                              + f". Other managers: {others}"))
    elif view.own_table_present:
        results.append(Result("network", "Firewall", PASS,
                              f"table inet privacyos loaded. Other managers: {others}"))
    else:
        results.append(Result("network", "Firewall", missing,
                              f"table inet privacyos is not loaded. Other managers: {others}"))

    state = statuslib.display_state(backend, profile)
    if backend is None:
        results.append(Result("network", "Operating mode", missing, state.detail))
    else:
        results.append(Result("network", "Operating mode", PASS if state.enforced else FAIL,
                              f"{state.label}: {state.detail}"))

    results += enforcement_results(backend, probe, absent, missing)

    switches = rfkill.switches()
    client = _nm_client()
    found = interfaces.list_interfaces(client)
    for radio, label in (("wifi", "Wi-Fi"), ("bluetooth", "Bluetooth"), ("cellular", "Cellular")):
        radio_state = rfkill.radio_state(radio, switches)
        detail = rfkill.STATE_TEXT[radio_state]
        if radio == "wifi":
            up = [i.name for i in found if i.kind == "wifi" and i.nm_state == "connected"]
            detail += f"; connected: {', '.join(up)}" if up else "; not connected"
        results.append(Result("network", f"{label} state", *_radio_verdict(
            radio, radio_state, backend, detail)))
    wired = [i for i in found if i.kind == "ethernet"]
    wired_text = ", ".join(f"{i.name}: {i.nm_state or i.link}" for i in wired) or "no Ethernet interface"
    results.append(Result("network", "Ethernet state",
                          NOT_TESTED if wired else NOT_SUPPORTED,
                          wired_text + ("; no mode is enforced to compare against"
                                        if backend is None and wired else "")))

    statuses = mac.mac_status(found, client)
    active = [m for m in statuses if any(i.name == m.interface and i.admin_up for i in found)]
    if not statuses:
        results.append(Result("network", "MAC randomization", NOT_SUPPORTED,
                              "no physical network interface"))
    else:
        exposed = [m.interface for m in active if m.randomized is False]
        unknown = [m.interface for m in active if m.randomized is None]
        if exposed:
            verdict = FAIL if profile == "production" else WARNING
            detail = f"hardware address in use on: {', '.join(exposed)}"
        elif unknown:
            verdict, detail = WARNING, f"cannot be confirmed on: {', '.join(unknown)}"
        elif active:
            verdict, detail = PASS, "all active interfaces use a randomised address"
        else:
            verdict, detail = NOT_TESTED, "no interface is up"
        results.append(Result("network", "MAC randomization", verdict, detail))

    tunnels = [i.name for i in found if i.kind in ("wireguard", "tunnel")]
    if backend is None:
        note = f"; tunnel interfaces present: {', '.join(tunnels)}" if tunnels else ""
        results.append(Result("network", "VPN status", missing, absent + note))
        results.append(Result("network", "VPN kill switch", missing, absent))
    else:
        results.append(Result("network", "VPN status", PASS,
                              backend.get("vpn") or "no tunnel active"))
        armed = bool(backend.get("kill_switch"))
        expected = backend.get("mode") == "vpn"
        results.append(Result("network", "VPN kill switch",
                              PASS if armed == expected else FAIL,
                              "armed" if armed else "not armed"))
    return results


def _radio_verdict(radio: str, radio_state: str, backend: dict | None, detail: str) -> tuple[str, str]:
    if radio_state == rfkill.ABSENT:
        return NOT_SUPPORTED, detail
    if backend is None:
        return NOT_TESTED, detail + "; no mode is enforced to compare against"
    if backend.get("mode") == "silent":
        return (PASS if radio_state != rfkill.ON else FAIL), detail
    return PASS, detail


def check_privacy(cfg: dict, profile: str | None) -> list[Result]:
    catalog = config.load_services()
    facts = services.gather_user_facts(catalog)
    audit = services.audit(catalog, facts=facts)
    hardened = profile == "production"
    live = [c for c in audit if c.state in (services.RUNNING, services.ENABLED)]
    unknown = [c for c in audit if c.state == services.UNKNOWN]
    off = [c for c in audit if c.state == services.DISABLED]
    results = []
    if live:
        names = ", ".join(c.name for c in live[:6]) + (f" and {len(live) - 6} more" if len(live) > 6 else "")
        results.append(Result(
            "privacy", "Unexpected running services", FAIL if hardened else WARNING,
            f"{len(live)} of {len(audit)} catalogued components can start network activity"
            + ("" if hardened else " (privacy hardening is not applied in this profile)")
            + f": {names}"))
    else:
        results.append(Result("privacy", "Unexpected running services", PASS,
                              f"{len(off)} components verified restricted"))
    if unknown:
        results.append(Result("privacy", "Unverified components", WARNING,
                              ", ".join(c.name for c in unknown)))
    stray = services.unclassified_units(catalog, facts=facts)
    timers = [c.name for c in audit if c.scheduled in ("Timer active", "Timer enabled")]
    if stray:
        results.append(Result("privacy", "Unexpected scheduled tasks", WARNING,
                              "unclassified timers: " + ", ".join(f"{u} ({s})" for s, u in stray)))
    elif timers:
        results.append(Result("privacy", "Unexpected scheduled tasks",
                              FAIL if hardened else WARNING,
                              f"{len(timers)} catalogued components have an armed timer: "
                              + ", ".join(timers[:6]) + (" …" if len(timers) > 6 else "")))
    else:
        results.append(Result("privacy", "Unexpected scheduled tasks", PASS,
                              "no armed network timers"))
    return results


def check_desktop(cfg: dict, profile: str | None) -> list[Result]:
    if os.geteuid() == 0:
        return _desktop_as_invoking_user()
    results = []
    uuid = cfg["branding"]["extension_uuid"]
    ext = desktop.extension_state(uuid)
    if ext.state == "active":
        verdict = PASS
    elif ext.state in ("error", "out of date"):
        verdict = FAIL
    elif not ext.installed:
        verdict = FAIL if profile else NOT_SUPPORTED
    else:
        verdict = WARNING
    detail = ext.state + (f": {ext.error}" if ext.error else "")
    results.append(Result("desktop", "GNOME extension", verdict, detail))

    applied = desktop.theme_applied()
    missing = [key for key, value in applied.items() if value is False]
    if not profile and missing:
        results.append(Result("desktop", "Theme", NOT_SUPPORTED, "desktop theme is not installed"))
    else:
        results.append(Result("desktop", "Theme", PASS if not missing else WARNING,
                              "applied" if not missing else "not applied: " + ", ".join(missing)))
    shell = system.shell_major()
    results.append(Result(
        "desktop", "GNOME Shell version",
        PASS if shell == system.SUPPORTED_SHELL_MAJOR else WARNING,
        f"GNOME Shell {system.versions().get('gnome_shell')}, session "
        f"{system.session()['type']}"))
    results.append(first_run_result())
    return results


def first_run_result() -> Result:
    from . import firstrun
    if firstrun.is_done():
        return Result("desktop", "First-run assistant", PASS, "completed for this user")
    return Result("desktop", "First-run assistant", NOT_TESTED,
                  "not completed for this user yet (./install.sh --first-run opens it)")


def _desktop_as_invoking_user() -> list[Result]:
    """Under sudo, run the desktop checks as the user who owns the session."""
    target = util.invoking_user()
    if target is None:
        return [Result("desktop", "Desktop checks", NOT_TESTED,
                       "no desktop session: run privacy-os-check --desktop as the desktop user")]
    user, uid = target
    argv = util.session_argv(user, uid, [sys.executable, "-P", "-m", "privacyos.check", "--desktop", "--json"],
                             extra_env={"PYTHONPATH": str(paths.ROOT / "lib")})
    try:
        out = subprocess.run(argv, capture_output=True, text=True, timeout=30, check=False).stdout
        return [Result(**item) for item in json.loads(out)["results"]]
    except Exception as exc:      # the session may be gone; say so instead of guessing
        return [Result("desktop", "Desktop checks", NOT_TESTED,
                       f"could not query the session of {user}: {exc}")]


def check_iso(cfg: dict, profile: str | None) -> list[Result]:
    """Would an image made from this system carry what it must not? Read-only."""
    from . import iso
    status = {iso.PASS: PASS, iso.WARNING: WARNING, iso.FAIL: FAIL, iso.NOT_TESTED: NOT_TESTED}
    findings = iso.audit("/")
    results = [Result("iso", finding.title, status[finding.severity], finding.detail)
               for finding in findings]
    eggs = system.versions().get("penguins_eggs")
    results.append(Result(
        "iso", "Penguins' Eggs", NOT_TESTED,
        f"version {eggs} is installed; its commands and telemetry settings have not been verified"
        if eggs else "not installed; nothing about it has been verified"))
    results.append(Result(
        "iso", "Ready for an image", PASS if iso.ready(findings) else FAIL,
        "no residue found" if iso.ready(findings)
        else "residue found or not examined; clean a staging copy, never the running system "
             "(docs/ISO.md)"))
    return results


def _service_probe(cfg: dict):
    """The enforcement probe wired to the real service: its record and its drop counter."""
    import functools
    import gi
    gi.require_version("Gio", "2.0")
    from gi.repository import Gio, GLib
    from .backend_client import bus_type
    from .probe import enforcement
    bus = Gio.bus_get_sync(bus_type(), None)
    name, path = cfg["branding"]["dbus_name"], cfg["branding"]["dbus_path"]

    def call(method: str, parameters, reply: str):
        return bus.call_sync(name, path, name, method, parameters, GLib.VariantType(reply),
                             Gio.DBusCallFlags.NO_AUTO_START, 5000, None).unpack()[0]

    def activity() -> list:
        return call("GetActivity", GLib.Variant("(u)", (500,)), "(aa{sv})")

    return functools.partial(enforcement.attempt, activity=activity)


def run_checks(sections: tuple[str, ...] = SECTIONS, probe: bool = False) -> tuple[list[Result], dict]:
    cfg = config.load_config()
    profile = paths.current_profile()
    backend = _backend_status(cfg) if "network" in sections else None
    results: list[Result] = []
    if "system" in sections:
        results += check_system(cfg, profile)
    if "network" in sections:
        results += check_network(cfg, profile, backend,
                                 _service_probe(cfg) if probe and backend is not None else None)
    if "privacy" in sections:
        results += check_privacy(cfg, profile)
    if "desktop" in sections:
        results += check_desktop(cfg, profile)
    if "iso" in sections:
        results += check_iso(cfg, profile)
    return results, {"profile": profile, "version": __version__}


# ── command line ──────────────────────────────────────────────────────────

_COLOURS = {PASS: "32", FAIL: "31", WARNING: "33", NOT_TESTED: "90", NOT_SUPPORTED: "90"}


def main(argv: list[str] | None = None) -> int:
    import argparse
    parser = argparse.ArgumentParser(
        prog="privacy-os-check",
        description="Validate the local Privacy OS installation. Read-only; sends nothing unless "
                    "--probe is given.")
    parser.add_argument("--verbose", action="store_true", help="include hardware and versions")
    parser.add_argument("--json", action="store_true", help="machine-readable output")
    parser.add_argument("--privacy", action="store_true")
    parser.add_argument("--network", action="store_true")
    parser.add_argument("--desktop", action="store_true")
    parser.add_argument("--iso-ready", action="store_true")
    parser.add_argument("--probe", action="store_true",
                        help="with the network checks: test enforcement for real. A process without "
                             "permission sends one packet each to documentation addresses (192.0.2.1, "
                             "2001:db8::1, 192.0.2.53), and again up to twice if the service's record "
                             "does not show it; the check passes only if that record shows it was "
                             "dropped. If enforcement does not work, those packets reach the local "
                             "router and go no further")
    args = parser.parse_args(argv)

    chosen = tuple(s for s, on in (("privacy", args.privacy), ("network", args.network),
                                   ("desktop", args.desktop), ("iso", args.iso_ready)) if on)
    sections = (("system",) + chosen) if chosen else SECTIONS
    if args.json and chosen == ("desktop",):
        sections = ("desktop",)        # used by the sudo → user hand-off
    try:
        results, meta = run_checks(sections, probe=args.probe)
    except config.ConfigError as exc:
        print(f"configuration error: {exc}", file=sys.stderr)
        return 2

    if args.json:
        payload = {"meta": meta, "results": [asdict(r) for r in results]}
        if args.verbose:
            payload["versions"] = system.versions()
            payload["hardware"] = {
                "cpu": asdict(hardware.cpu()),
                "gpus": [asdict(g) for g in hardware.gpus()],
                "secure_boot": hardware.secure_boot(),
            }
        print(json.dumps(payload, indent=2))
    else:
        colour = sys.stdout.isatty()
        current = None
        for result in results:
            if result.section != current:
                current = result.section
                print(f"\n[{current}]")
            tag = f"{result.status:<13}"
            if colour:
                tag = f"\033[{_COLOURS[result.status]}m{tag}\033[0m"
            print(f"  {tag} {result.name}: {result.detail}")
        if args.verbose:
            print("\n[versions]")
            for key, value in system.versions().items():
                print(f"  {key}: {value}")
            print("\n[hardware]")
            cpu = hardware.cpu()
            print(f"  cpu: {cpu.model} ({cpu.vendor}, {cpu.architecture})")
            for gpu in hardware.gpus():
                print(f"  gpu: {gpu.vendor} {gpu.name} — driver {gpu.driver or 'none'}")
            print(f"  secure boot: {hardware.secure_boot()}")
        counts = {s: sum(1 for r in results if r.status == s)
                  for s in (PASS, FAIL, WARNING, NOT_TESTED, NOT_SUPPORTED)}
        print("\n" + "  ".join(f"{name}: {count}" for name, count in counts.items()))
    return 1 if any(r.status == FAIL for r in results) else 0


if __name__ == "__main__":
    raise SystemExit(main())
