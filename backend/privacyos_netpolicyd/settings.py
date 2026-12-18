"""From the configuration files to what the engine is started with."""

from __future__ import annotations

import sys

from .ports import resolver_upstreams

_BOOTABLE = ("none", "silent", "local", "controlled")

_STRICTNESS = {"silent": 0, "local": 1, "controlled": 2}


def from_config(cfg: dict, dns_source=resolver_upstreams) -> dict:
    network = cfg.get("network", {})
    maintenance = network.get("maintenance", {})
    return {
        "approved_local_subnets": [str(s) for s in network.get("approved_local_subnets", [])],
        "maintenance": {"max_minutes": int(maintenance.get("max_minutes", 240)),
                        "cgroups": [str(c) for c in maintenance.get("cgroups", [])]},
        "resolver_cgroups": [str(c) for c in network.get("resolver_cgroups", [])],
        "resolver_stubs": resolver_stubs(cfg),
        "dns_servers": dns_source,
        "containers_internal": bool(network.get("containers", {}).get("allow_internal", False)),
        "rollback": {"confirm_timeout_seconds":
                     int(network.get("rollback", {}).get("confirm_timeout_seconds", 0) or 0)},
        "log_group": log_group(cfg),
        # Only an explicit yes: by default every permission ends when the computer restarts.
        "keep_permissions": network.get("permissions_persist_across_reboot") is True,
    }


def resolver_stubs(cfg: dict) -> list[str]:
    """network.resolver_stubs: where the resolver answers on this computer itself. Only what
    holds a permission may ask it there. An empty list: whoever likes may ask."""
    stubs = cfg.get("network", {}).get("resolver_stubs", [])
    if not isinstance(stubs, list):
        print("network.resolver_stubs is not a list of addresses: nothing is done about who "
              "may ask the resolver", file=sys.stderr)
        return []
    return [str(stub) for stub in stubs]


def log_group(cfg: dict) -> int | None:
    """The kernel log group dropped packets are reported to; None = nothing is logged."""
    monitoring = cfg.get("monitoring", {})
    group = monitoring.get("nflog_group")
    if not monitoring.get("enabled", True) or isinstance(group, bool) or not isinstance(group, int):
        return None
    return group if 0 < group < 65536 else None


def boot_mode(cfg: dict) -> str:
    """The mode to enter at start. Anything not understood means Radio Silence.

    VPN Only cannot be entered at boot yet (no tunnel management): it also
    falls back to Radio Silence rather than to something more open.
    """
    network = cfg.get("network", {})
    mode = network.get("boot_mode")
    if mode not in _BOOTABLE:
        return "silent"
    if network.get("strict_boot") and mode != "none":
        return "silent"                        # start in Radio Silence instead of the usual mode
    return mode


def mac_strict(cfg: dict) -> bool:
    """mac_randomization.strict: on unless the configuration says no (anything that is not
    a plain yes is no)."""
    return cfg.get("mac_randomization", {}).get("strict", True) is True


def boot_radios(cfg: dict) -> dict:
    """network.radios_at_boot as written: {kind: off|on}, with "all" for every radio the
    kernel has a kill switch for. What it means is in privacyos_netpolicyd.bootradios."""
    wanted = cfg.get("network", {}).get("radios_at_boot", {})
    return dict(wanted) if isinstance(wanted, dict) else {}


def apply_boot_radios(cfg: dict, radios) -> list[str]:
    """Switch off the radios the profile wants off at start. Returns those switched off.

    Only ever switches off, and only where the profile says so (the development
    profile has no such setting). One radio failing does not keep the others on.
    """
    from .bootradios import BootRadios
    return BootRadios(radios, boot_radios(cfg)).begin()


def startup_mode(configured: str, kernel: dict) -> str:
    """What to enforce when the service starts, given what the kernel already holds.

    Rules left by an earlier run are never abandoned and never loosened: the
    service takes over the stricter of "what is configured" and "what is in
    force". Leftovers it cannot interpret mean Radio Silence.
    """
    if not kernel.get("present"):
        return configured
    existing = kernel.get("mode")
    if existing == "boot":
        # The placeholder loaded before the network started. It gives way to the
        # configured mode; without one it must not be opened by a mere start.
        return configured if configured in _STRICTNESS else "silent"
    if existing not in _STRICTNESS:
        return "silent"
    if configured not in _STRICTNESS:
        return existing
    return min(configured, existing, key=_STRICTNESS.__getitem__)
