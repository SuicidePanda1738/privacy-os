"""The first-run assistant's facts and wording.

Shown once to each user of a freshly installed system: what this computer now
does, what hardware it found, which network it could treat as local, and how
to check the result. Everything it says comes from the same probes and the
same status rule as the rest of the product — it never describes a protection
the service has not confirmed — and it changes nothing by itself: the one
thing it can do, approving a local network, is an explicit request to the
policy service.
"""

from __future__ import annotations

import ipaddress
from pathlib import Path

from . import paths, status as statuslib
from .probe import hardware

_LOCAL_KINDS = ("ethernet", "wifi")


def marker_path() -> Path:
    return paths.user_config_dir() / "first-run-done"


def is_done() -> bool:
    return marker_path().is_file()


def mark_done() -> None:
    marker_path().parent.mkdir(parents=True, exist_ok=True)
    marker_path().write_text("The first-run assistant was completed for this user.\n", encoding="utf-8")


def candidate_subnets(interfaces: list) -> list[str]:
    """Networks the connected Ethernet and Wi-Fi adapters are on. Offered, never approved."""
    found: set[str] = set()
    for interface in interfaces:
        if interface.kind not in _LOCAL_KINDS or interface.external or interface.monitor_mode:
            continue
        if interface.link not in ("up", "unknown"):
            continue
        for address in [*interface.ip4, *interface.ip6]:
            try:
                parsed = ipaddress.ip_interface(address)
            except ValueError:
                continue
            network = parsed.network
            if parsed.ip.is_link_local or network.prefixlen in (0, network.max_prefixlen):
                continue
            found.add(str(network))
    return sorted(found)


def _hardware_lines(facts: dict) -> list[str]:
    lines = []
    for interface in facts.get("interfaces", []):
        if interface.kind not in ("ethernet", "wifi", "bluetooth", "cellular"):
            continue
        name = interface.friendly or interface.kind
        model = interface.model or "adapter"
        driver = f", driver {interface.driver}" if interface.driver else ""
        state = " — in monitor mode, left alone" if interface.monitor_mode else ""
        lines.append(f"{name}: {model} ({interface.name}{driver}){state}")
    if not lines:
        lines.append("No network adapter was found.")
    gpus = facts.get("gpus", [])
    for gpu in gpus:
        lines.append(f"Graphics: {gpu.name} ({'driver ' + gpu.driver if gpu.driver else 'no driver in use'})")
    if hardware.nvidia_state(gpus) == "missing":
        lines.append("An NVIDIA card is not running on NVIDIA's own driver. Nothing is installed "
                     "for you: open a maintenance window (privacy-os-netctl maintenance 30) and use "
                     "Software & Updates > Additional Drivers if you want it.")
    return lines


def pages(facts: dict) -> list[dict]:
    """The assistant's pages as plain data: key, title, lines."""
    status, profile = facts.get("status"), facts.get("profile")
    shown = statuslib.display_state(status, profile)
    if status is None:
        state = "The network policy service is not reachable, so the current state is unknown."
    elif shown.enforced:
        state = f"The network policy service reports: {statuslib.MODE_NAMES.get(shown.key, shown.label)}. {shown.detail}"
    else:
        state = f"The network policy service reports: {shown.label}. {shown.detail}"
    welcome = [
        # The aim is stated as an aim; what holds right now is the next line, from the service.
        "Privacy OS is meant to let nothing leave this computer unless you allowed it: applications "
        "get network access one by one, and the panel at the top shows the current state.",
        state,
        "This assistant changes nothing by itself. It shows what was found and where to go next.",
    ]

    approved = list((status or {}).get("local_subnets", []))
    network = []
    if status is None:
        network.append("Without the policy service no network can be approved from here.")
    elif approved:
        network.append("Approved as local network: " + ", ".join(approved) + ".")
    else:
        network.append("No local network is approved. Until one is, a \"local network\" permission "
                       "reaches nothing — a private address range is not trusted just for being private.")
    subnets = facts.get("subnets", [])
    if subnets:
        network.append("This computer is currently connected to: " + ", ".join(subnets) +
                       ". Approve only a network you know.")
    else:
        network.append("No connected network was found to offer.")
    network.append("Modes: Radio Silence (nothing), Local Network Only, Controlled Internet "
                   "(authorised applications), VPN Only. They are switched from the panel.")

    audit = facts.get("audit")
    if audit is None:
        privacy = ["The privacy audit is still being read."]
    else:
        installed = [c for c in audit if c.get("state") != "not-installed"]
        restricted = [c for c in installed if c.get("state") == "disabled"]
        privacy = [f"{len(restricted)} of {len(installed)} system components that can start network "
                   "activity on their own are restricted.",
                   "The Privacy Services page lists each of them with what it does and what is lost "
                   "when it is restricted."]

    finish = [
        "To see what is and is not verified on this computer, run: sudo privacy-os-check",
        "Software alone cannot rule out every transmission; checking with separate equipment is "
        "described in the documentation.",
        "This assistant does not appear again for this user. It can be reopened with: "
        "privacy-os-control --first-run --force",
    ]
    return [
        {"key": "welcome", "title": "Welcome", "lines": welcome},
        {"key": "hardware", "title": "Hardware found", "lines": _hardware_lines(facts)},
        {"key": "network", "title": "Network", "lines": network},
        {"key": "privacy", "title": "Privacy", "lines": privacy},
        {"key": "finish", "title": "Finished", "lines": finish},
    ]
