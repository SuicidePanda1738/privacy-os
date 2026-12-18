"""What can be learned about packet filtering without changing anything.

Reading the kernel ruleset needs root. Unprivileged callers get the
configuration-level view (which firewall managers are installed and enabled)
and an explicit "not readable" for the ruleset itself.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field

from ..util import read_text, run
from .system import package_installed

OWN_TABLE = ("inet", "privacyos")


@dataclass
class FirewallView:
    ruleset_readable: bool
    own_table_present: bool | None          # None = not readable
    tables: list[str] = field(default_factory=list)   # "family name", when readable
    managers: list[tuple[str, str]] = field(default_factory=list)  # (name, state)


def _unit_state(unit: str) -> str:
    _, enabled = run(["systemctl", "is-enabled", unit])
    _, active = run(["systemctl", "is-active", unit])
    return f"{enabled.strip() or 'not installed'}, {active.strip() or 'unknown'}"


def other_managers() -> list[tuple[str, str]]:
    """Software that also programs netfilter and has to be co-ordinated with."""
    found = []
    if package_installed("ufw"):
        config = read_text("/etc/ufw/ufw.conf", "") or ""
        enabled = any(line.strip().upper() == "ENABLED=YES" for line in config.splitlines())
        found.append(("ufw", "rules enabled" if enabled else "installed, rules not enabled"))
    if package_installed("firewalld"):
        found.append(("firewalld", _unit_state("firewalld.service")))
    if package_installed("nftables"):
        found.append(("nftables.service", _unit_state("nftables.service")))
    for package, unit, label in (("docker.io", "docker.service", "Docker"),
                                 ("docker-ce", "docker.service", "Docker"),
                                 ("tailscale", "tailscaled.service", "Tailscale"),
                                 ("opensnitch", "opensnitchd.service", "OpenSnitch"),
                                 ("podman", "podman.service", "Podman (netavark)")):
        if package_installed(package) and not any(label == name for name, _ in found):
            found.append((label, _unit_state(unit)))
    return found


def view() -> FirewallView:
    managers = other_managers()
    if os.geteuid() != 0:
        return FirewallView(False, None, [], managers)
    status, out = run(["nft", "list", "tables"])
    if status != 0:
        return FirewallView(False, None, [], managers)
    tables = [line.split(None, 1)[1] for line in out.splitlines() if line.startswith("table ")]
    return FirewallView(True, " ".join(OWN_TABLE) in tables, tables, managers)
