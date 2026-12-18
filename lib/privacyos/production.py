"""What the production profile switches on, derived from its configuration.

The production profile is a composition of parts that exist on their own: the
network backend enforcing a mode from boot, and privacy hardening. This module
only answers "which hardening components does this configuration ask for", so
that the installer, its dry run and the tests agree.
"""

from __future__ import annotations

from .harden import Hardener


def hardening_components(cfg: dict, catalog: dict) -> list[str]:
    """Component ids, each once, in catalogue order."""
    network = cfg.get("network", {})
    wanted = set(Hardener(catalog, root="/nonexistent-root").components_for(
        cfg.get("privacy", {}).get("level", "standard")))
    mac = cfg.get("mac_randomization", {})
    if mac.get("scan") or mac.get("wifi", "off") != "off" or mac.get("ethernet", "off") != "off":
        wanted.add("mac-randomization")
    if not network.get("autoconnect_wifi", True):
        wanted.add("wifi-autoconnect")
    if not network.get("autoconnect_vpn", True):
        wanted.add("vpn-autoconnect")
    if not network.get("automatic_updates", True):
        # Updates then happen on demand, in a maintenance window.
        wanted.update(("apt-periodic", "unattended-upgrades", "snapd"))
    order = [component["id"] for component in catalog.get("components", [])]
    return [component for component in order if component in wanted]


def main(argv: list[str] | None = None) -> int:
    """`python3 -m privacyos.production components` prints the selection, comma-separated."""
    import sys
    from . import config
    argv = sys.argv[1:] if argv is None else argv
    if argv != ["components"]:
        print("usage: python3 -m privacyos.production components", file=sys.stderr)
        return 2
    print(",".join(hardening_components(config.load_config("production"), config.load_services())))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
