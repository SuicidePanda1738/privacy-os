"""Production entry point: root, system bus, polkit, the real machine.

Started by privacy-os-netpolicy.service. On start it enforces the configured
boot mode ("none" in the development profile: nothing is enforced until a
mode is chosen). On stop it leaves the kernel rules where they are, so a
crash or restart of this process never opens the firewall.
"""

from __future__ import annotations

import os
import signal
import sys
from pathlib import Path

import gi
gi.require_version("Gio", "2.0")
from gi.repository import Gio, GLib  # noqa: E402

from privacyos import config, paths  # noqa: E402
from privacyos.policy.engine import Engine  # noqa: E402
from privacyos.policy.firewall import Firewall  # noqa: E402

from . import kept as keptlib, service as servicelib, settings as settingslib, startup  # noqa: E402
from .authz import PolkitAuthorizer  # noqa: E402
from .macctl import MacControl  # noqa: E402
from .macguard import MacGuard, NmPort, sysfs_address  # noqa: E402
from .ports import IpLinks, NmSwitches, RfkillRadios, ScopeApps, SystemdWatchdog  # noqa: E402
from .statefile import StateFile, resume  # noqa: E402


def tunnel_control():
    """Tunnel management, or None where the WireGuard tool is not installed."""
    import shutil
    if shutil.which("wg") is None:
        print("VPN management is off: the wg tool (wireguard-tools) is not installed", file=sys.stderr)
        return None
    from privacyos.vpn import TunnelStore
    from .tunnel import TunnelControl
    state = Path(os.environ.get("STATE_DIRECTORY", "/var/lib/privacy-os").split(":")[0])
    return TunnelControl(TunnelStore(state / "vpn"))


def start_monitor(settings: dict, cfg: dict):
    """The activity monitor, or None (and no log rule in the ruleset) if it cannot run."""
    group = settings.get("log_group")
    if group is None:
        return None
    from privacyos.activity import open_store
    from .monitor import ActivityMonitor
    state = Path(os.environ.get("STATE_DIRECTORY", "/var/lib/privacy-os").split(":")[0])
    monitoring = cfg.get("monitoring", {})
    monitor = None
    try:                       # whatever is wrong with the record, the service starts without it
        store, note = open_store(state / "activity.db",
                                 retention_days=int(monitoring.get("retention_days", 14)),
                                 max_rows=int(monitoring.get("max_database_mb", 64)) * 4000)
        if note:
            print(note, file=sys.stderr)
        if store is not None:
            monitor = ActivityMonitor(group, store)
    except Exception as exc:
        print(f"the activity log is off: {exc}", file=sys.stderr)
        monitor = None
    if monitor is None:
        settings["log_group"] = None
        return None
    monitor.attach()
    return monitor


EX_CONFIG = 78             # sysexits.h: configuration error


def contract() -> str:
    return (paths.ROOT / "backend/dbus/org.privacyos.NetPolicy1.xml").read_text(encoding="utf-8")


def check() -> int:
    """Load everything that can be loaded without privileges or a bus."""
    profile = paths.current_profile() or "development"
    cfg = config.load_config(profile)
    settings = settingslib.from_config(cfg)
    Gio.DBusNodeInfo.new_for_xml(contract())
    print(f"profile: {profile}")
    print(f"boot mode: {settingslib.boot_mode(cfg)}")
    print(f"timed rollback: {settings['rollback']['confirm_timeout_seconds']} s")
    # What the configuration read here asks for. Whether the running service does it is
    # its own to say: privacy-os-netctl status.
    print(f"permissions kept across a restart, as configured here: {'yes' if settings['keep_permissions'] else 'no'}")
    return 0


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if argv == ["--check"]:
        return check()
    if argv:
        print("usage: privacy-os-netpolicyd [--check]", file=sys.stderr)
        return 2
    if os.geteuid() != 0:
        print("privacy-os-netpolicyd must run as root; it is started by "
              "privacy-os-netpolicy.service", file=sys.stderr)
        return 1

    profile = paths.current_profile() or "development"
    try:
        cfg = config.load_config(profile)
    except config.ConfigError as exc:
        # One line for the journal; EX_CONFIG tells systemd not to retry (see the unit).
        print(f"configuration error, not starting: {exc}", file=sys.stderr)
        return EX_CONFIG
    settings = settingslib.from_config(cfg)
    trial = settings["rollback"]["confirm_timeout_seconds"] > 0
    # systemd passes the unit's RuntimeDirectory= here.
    runtime = Path(os.environ.get("RUNTIME_DIRECTORY", "/run/privacy-os").split(":")[0])
    statefile = StateFile(runtime / "state.json")
    # systemd passes the unit's StateDirectory= here: what has to outlast a restart of the computer.
    lasting = Path(os.environ.get("STATE_DIRECTORY", "/var/lib/privacy-os").split(":")[0])
    kept = keptlib.KeptPermissions(lasting / "permissions.json", profile)
    firewall = Firewall()
    monitor = start_monitor(settings, cfg)
    connection = Gio.bus_get_sync(Gio.BusType.SYSTEM, None)
    switches = NmSwitches(connection)
    radios = RfkillRadios(network=switches)
    mac = MacControl(connection)
    if not mac.usable():                    # no NetworkManager here, or not as Ubuntu installs it
        print(f"MAC randomisation is not offered: {mac.path.parent} is not there", file=sys.stderr)
        mac = None
    engine = Engine(firewall=firewall, links=IpLinks(), radios=radios, apps=ScopeApps(),
                    settings=settings, profile=profile, tunnels=tunnel_control(), mac=mac,
                    watchdog=SystemdWatchdog(restore_file=str(runtime / "restore.json")) if trial else None)

    servicelib.Service(connection, engine, PolkitAuthorizer(connection), contract(),
                       monitor=monitor).export()
    loop = GLib.MainLoop()
    outcome = {"code": 0}

    def acquired(*_args) -> None:
        # The rules loaded before the network started are still there: the computer has just
        # started. Looked at before anything here loads rules of its own.
        just_started = firewall.state().get("mode") == "boot"
        # Decisions of an earlier run of this service (upgrade, crash) come first.
        resumed, message = resume(engine, statefile)
        print(message, file=sys.stderr)
        # Then, if that is switched on, the permissions kept from before the computer
        # restarted — before any mode is enforced, so that its first ruleset holds them.
        note = keptlib.start(engine, kept, keep=settings["keep_permissions"], resumed=resumed)
        if note:
            print(note, file=sys.stderr)
        # What is left to decide: the mode configured for start-up, or nothing if the
        # recovery tool left word (privacyos_netpolicyd.startup).
        startup.begin(engine, cfg, firewall, radios, runtime)
        if engine.boot_radios is not None:
            # NetworkManager starts next to this service and puts Wi-Fi back to what it had
            # saved as it does: the moment it is there, radios are switched off once more.
            def appeared() -> None:
                try:
                    engine.boot_radios.network_appeared()
                except Exception as exc:
                    print(f"radios at start: {exc}", file=sys.stderr)
            switches.on_appearing(appeared)
        # Strict mode for MAC addresses (privacyos_netpolicyd.macguard). In a running
        # session what is up now is left alone; when the computer has just started,
        # nothing is from before.
        if mac is not None and settingslib.mac_strict(cfg):
            guard = MacGuard(NmPort(connection), policy=mac.policy, address=sysfs_address,
                             judge_all=just_started,
                             # Not while the recovery tool's word stands: nothing is enforced then.
                             enabled=lambda: not (engine.mode == "none" and startup.held(runtime)))
            engine.mac_guard = guard
            guard.start()

            def sweep() -> bool:
                try:
                    guard.sweep()
                except Exception as exc:        # looked at again next time, whatever it was
                    print(f"strict mode: {exc}", file=sys.stderr)
                return True
            GLib.timeout_add_seconds(MacGuard.SWEEP_SECONDS, sweep)
            print("strict mode for MAC addresses: a connection that comes up with the adapter's own "
                  "address where the policy has it randomised is disconnected"
                  + ("" if just_started else "; what is up now is left as it is"), file=sys.stderr)

    def lost(*_args) -> None:
        print("the bus name was lost or could not be acquired", file=sys.stderr)
        outcome["code"] = 1
        loop.quit()

    Gio.bus_own_name_on_connection(connection, servicelib.NAME, Gio.BusNameOwnerFlags.NONE,
                                   acquired, lost)
    for number in (signal.SIGTERM, signal.SIGINT):
        GLib.unix_signal_add(GLib.PRIORITY_DEFAULT, number, loop.quit)
    loop.run()
    return outcome["code"]


if __name__ == "__main__":
    sys.exit(main())
