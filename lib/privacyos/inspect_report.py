"""Environment inspection (install.sh --inspect). Read-only.

Prints what spec §2 asks to be identified before development. Addresses and
network names are masked unless --full is given, so the output can be shared
without leaking identifiers.
"""

from __future__ import annotations

import argparse
import re

from . import config
from .probe import (desktop, firewall, hardware, interfaces, mac, nm, rfkill, services,
                    system, vpn, wifi)
from .util import run


def nvidia_line(cards: list) -> str:
    """Whether NVIDIA's driver is in use — not whether the hardware merely exists."""
    return f"{'NVIDIA driver':<21}{hardware.NVIDIA_STATE_TEXT[hardware.nvidia_state(cards)]}"


def _mask_mac(value: str | None, full: bool) -> str:
    if not value:
        return "—"
    return value if full else value[:8] + ":xx:xx:xx"


def _mask_ip(text: str, full: bool) -> str:
    return text if full else re.sub(r"\d+(/\d+)?$", r"x\1", text)


def _extensions() -> list[tuple[str, str]]:
    status, out = run(["gnome-extensions", "list"])
    result = []
    for uuid in (out.split() if status == 0 else []):
        result.append((uuid, desktop.extension_state(uuid).state))
    return result


def report(full: bool = False) -> str:
    lines: list[str] = []
    add = lines.append

    def section(title: str) -> None:
        add("")
        add(title)
        add("-" * len(title))

    versions = system.versions()
    session = system.session()
    section("Operating system and software")
    add(f"Ubuntu release       {versions['ubuntu_pretty']} ({versions['codename']})")
    add(f"Architecture         {versions['architecture']}")
    add(f"Kernel               {versions['kernel']}")
    add(f"GNOME Shell          {versions['gnome_shell']}")
    add(f"GTK 4                {versions['gtk4']}")
    add(f"libadwaita           {versions['libadwaita']}")
    add(f"systemd              {versions['systemd']}")
    add(f"NetworkManager       {versions['networkmanager']}")
    add(f"nftables             {versions['nftables']}")
    add(f"Python               {versions['python']}")
    add(f"snapd                {versions['snapd'] or 'not installed'}")
    add(f"Penguins' Eggs       {versions['penguins_eggs'] or 'not installed'}")
    add(f"Desktop session      {session['desktop']} on {session['type']} ({session['name']})")
    supported = system.is_supported_release(versions)
    add(f"Supported target     {'yes' if supported else 'NO — Privacy OS targets Ubuntu 26.04 amd64'}")
    shell = system.shell_major(versions)
    add(f"Shell compatibility  {'GNOME Shell 50: supported' if shell == 50 else f'GNOME Shell {shell}: extension not built for it'}")

    section("Hardware")
    cpu = hardware.cpu()
    add(f"CPU                  {cpu.model} ({cpu.vendor}, {cpu.logical_cpus} logical)")
    for gpu in hardware.gpus():
        add(f"Graphics             {gpu.vendor} {gpu.name} — driver: {gpu.driver or 'none bound'}"
            + (" [boot display]" if gpu.boot_vga else ""))
    add(nvidia_line(hardware.gpus()))
    add(f"Secure Boot          {hardware.secure_boot()}")
    for name, mode in hardware.connected_displays():
        add(f"Display              {name} {mode}")

    section("Network interfaces")
    client = nm.sync_client()
    found = interfaces.list_interfaces(client)
    for iface in found:
        state = iface.nm_state or iface.link
        addresses = ", ".join(_mask_ip(a, full) for a in iface.ip4) or "no IPv4"
        note = f" [{iface.external_reason}]" if iface.external else ""
        add(f"{iface.name:<18} {iface.kind_name:<11} {state:<13} {addresses:<22} "
            f"mac {_mask_mac(iface.mac, full)} driver {iface.driver or '—'}{note}")
    switches = rfkill.switches()
    for radio, label in (("wifi", "Wi-Fi"), ("bluetooth", "Bluetooth"), ("cellular", "Cellular")):
        add(f"{label + ' radio':<20} {rfkill.STATE_TEXT[rfkill.radio_state(radio, switches)]}")

    section("MAC randomisation")
    nm_mac = mac.nm_mac_config()
    add(f"NetworkManager defaults: wifi={nm_mac.wifi_cloned} ethernet={nm_mac.ethernet_cloned} "
        f"scan-randomisation={nm_mac.scan_randomization}")
    for status in mac.mac_status(found, client):
        randomized = {True: "randomised", False: "HARDWARE ADDRESS IN USE", None: "unknown"}[status.randomized]
        add(f"{status.interface:<18} {randomized}; mode {status.configured_mode} ({status.mode_source})")

    section("Existing firewall configuration")
    view = firewall.view()
    if view.ruleset_readable:
        add("nftables tables: " + (", ".join(view.tables) or "none"))
    else:
        add("nftables ruleset: not readable without root (run: sudo ./install.sh --inspect)")
    for name, state in view.managers:
        add(f"{name:<20} {state}")
    if not view.managers:
        add("No other firewall manager detected.")

    section("Existing VPN configuration (names only)")
    profiles = vpn.nm_vpn_profiles(client) if client is not None else []
    quick, note = vpn.wg_quick_profiles({i.name for i in found if i.admin_up})
    for profile in profiles + quick:
        name = profile.name if full else "<name hidden>"
        add(f"{profile.kind:<10} {profile.source:<15} {name} "
            f"({'active' if profile.active else 'inactive'})")
    if not profiles and not quick:
        add("No WireGuard or VPN profiles found.")
    if note:
        add(f"NOTE: {note}")
    for tunnel in vpn.tunnel_interfaces(found):
        add(f"tunnel interface     {tunnel.name} ({'managed' if tunnel.managed else 'external'})")
    if client is not None:
        saved = wifi.saved_networks(client)
        add(f"Saved Wi-Fi networks {len(saved)} "
            f"({sum(1 for n in saved if n.autoconnect)} auto-connect)")

    section("GNOME Shell extensions")
    for uuid, state in _extensions():
        add(f"{uuid:<44} {state}")
    user_extensions = desktop.gsetting("org.gnome.shell", "disable-user-extensions")
    add(f"User extensions      {'disabled (disable-user-extensions=true)' if user_extensions else 'allowed'}")

    section("Security- and privacy-related services")
    catalog = config.load_services()
    facts = services.gather_user_facts(catalog)
    if facts.get("available") is not True:
        add(f"(per-user services are unknown: {facts.get('reason')})")
    audit = services.audit(catalog, facts=facts)
    for component in audit:
        if component.state == services.NOT_INSTALLED:
            continue
        add(f"{component.name:<42} {component.state_text:<22} "
            f"start-up: {component.autostart:<12} schedule: {component.scheduled}")
    stray = services.unclassified_units(catalog, facts=facts)
    if stray:
        add("Unclassified enabled timers: " + ", ".join(f"{u} ({s})" for s, u in stray))
    _, apparmor = run(["systemctl", "is-active", "apparmor.service"])
    add(f"AppArmor             {apparmor.strip() or 'unknown'}")

    section("Compatibility notes")
    notes = compatibility_notes(view, nm_mac, user_extensions, found)
    lines.extend(f"- {n}" for n in notes) if notes else add("None.")
    return "\n".join(lines).lstrip("\n") + "\n"


def compatibility_notes(view, nm_mac, user_extensions_disabled, found) -> list[str]:
    """Conflicts the installer has to account for on this machine."""
    notes = []
    names = {name for name, _ in view.managers}
    if "Docker" in names:
        notes.append("Docker manages its own netfilter rules and bridges; container traffic is "
                     "forwarded, not locally generated, and needs its own policy.")
    if "Tailscale" in names:
        notes.append("Tailscale brings up tailscale0 and its own rules outside NetworkManager; "
                     "it is treated as an externally managed tunnel.")
    if "ufw" in names:
        notes.append("ufw is installed; Privacy OS uses its own nftables table and does not "
                     "flush ufw's rules.")
    if nm_mac.scan_randomization.lower() not in ("yes", "true", "1"):
        notes.append("NetworkManager has Wi-Fi scan MAC randomisation turned off in its "
                     "configuration; production overrides it with a drop-in.")
    if user_extensions_disabled:
        notes.append("User extensions are currently disabled in GNOME Shell; the desktop "
                     "profile re-enables them (recorded for rollback).")
    if any(i.monitor_mode for i in found):
        notes.append("An adapter is in monitor mode; it is left untouched.")
    if any(i.name.startswith(("eth", "wlan")) for i in found):
        notes.append("Interfaces use kernel names (eth0/wlan0); nothing may assume "
                     "predictable interface names.")
    return notes


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="privacy-os-inspect",
                                     description="Inspect this system. Read-only.")
    parser.add_argument("--full", action="store_true",
                        help="show full MAC/IP addresses and profile names")
    args = parser.parse_args(argv)
    try:
        print(report(args.full), end="")
    except config.ConfigError as exc:
        print(f"configuration error: {exc}")
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
