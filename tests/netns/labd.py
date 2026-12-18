#!/usr/bin/env python3
"""The policy service, assembled for the test namespace.

Same engine, firewall driver, link control, application tracking and D-Bus
object as in production. Three things differ, each because the production
part would reach *outside* the namespace:

    bus        a private session bus      (not the system bus)
    radios     written to a log file      (rfkill is global to the machine)
    watchdog   written to a log file      (systemd timers run on the host)

The MAC policy is written by the production part below a directory of the
test's; NetworkManager is not asked (the rehearsal container has a real one).

Never installed; lives in tests/.
"""

import argparse
import signal
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
for entry in ("lib", "backend"):
    sys.path.insert(0, str(HERE.parents[1] / entry))

import gi  # noqa: E402
gi.require_version("Gio", "2.0")
from gi.repository import Gio, GLib  # noqa: E402

from privacyos.policy.engine import Engine  # noqa: E402
from privacyos.policy.firewall import Firewall  # noqa: E402
from privacyos_netpolicyd import service as servicelib  # noqa: E402
from privacyos_netpolicyd.authz import SameUserAuthorizer  # noqa: E402
from privacyos_netpolicyd.ports import IpLinks, ScopeApps  # noqa: E402
from privacyos_netpolicyd.statefile import StateFile, resume  # noqa: E402


class LoggedRadios:
    def __init__(self, path: str) -> None:
        self.path, self.on = path, {"wifi": True, "bluetooth": True}

    def kinds(self):
        return sorted(self.on)

    def enabled(self, kind):
        return self.on[kind]

    def set_enabled(self, kind, enabled):
        self.on[kind] = enabled
        with open(self.path, "a", encoding="utf-8") as log:
            log.write(f"{kind} {'on' if enabled else 'off'}\n")


class LoggedWatchdog:
    def __init__(self, path: str) -> None:
        self.path = path

    def _write(self, line: str) -> None:
        with open(self.path, "a", encoding="utf-8") as log:
            log.write(line + "\n")

    def arm(self, seconds, restore):
        self._write(f"arm {seconds} {restore['mode']}")

    def disarm(self):
        self._write("disarm")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--apps-root", required=True)
    parser.add_argument("--radio-log", required=True)
    parser.add_argument("--watchdog-log", required=True)
    parser.add_argument("--rollback", type=int, default=0)
    parser.add_argument("--state-file", required=True)
    parser.add_argument("--log-group", type=int, default=0)
    parser.add_argument("--activity-db")
    parser.add_argument("--vpn-dir")
    parser.add_argument("--dns-log")
    parser.add_argument("--local-subnet", action="append", default=[])
    parser.add_argument("--kept-file", required=True)
    parser.add_argument("--keep-permissions", action="store_true")     # permissions_persist_across_reboot
    parser.add_argument("--mac-root")       # a directory tree standing in for / (NetworkManager's files)
    args = parser.parse_args()

    settings = {
        "approved_local_subnets": args.local_subnet,
        "maintenance": {"max_minutes": 240, "cgroups": []},
        "resolver_cgroups": [],
        "resolver_stubs": ["127.0.0.53", "127.0.0.54"],
        "dns_servers": [],
        "containers_internal": False,
        "rollback": {"confirm_timeout_seconds": args.rollback},
        "log_group": args.log_group or None,
    }
    monitor = None
    if args.log_group:
        from privacyos.activity import ActivityStore
        from privacyos_netpolicyd.monitor import ActivityMonitor
        monitor = ActivityMonitor(args.log_group, ActivityStore(args.activity_db))
        monitor.attach()
    tunnels = None
    if args.vpn_dir:
        from privacyos.vpn import TunnelStore
        from privacyos_netpolicyd.tunnel import TunnelControl

        def logged_dns(interface, servers, everything):     # the resolver is a host service
            with open(args.dns_log, "a", encoding="utf-8") as log:
                log.write(f"{interface} {' '.join(servers)} {everything}\n")
        tunnels = TunnelControl(TunnelStore(args.vpn_dir), dns=logged_dns)
    mac = None
    if args.mac_root:
        # The production part, writing below a directory of the test's instead of /etc. No
        # NetworkManager is asked: there is none in the namespace, and the host's is not ours.
        from privacyos_netpolicyd.macctl import MacControl
        mac = MacControl(None, root=args.mac_root)
    engine = Engine(
        tunnels=tunnels, mac=mac,
        firewall=Firewall(), links=IpLinks(hardware=lambda name: name in ("lan0", "tun0") or name.startswith("late")), radios=LoggedRadios(args.radio_log),
        apps=ScopeApps(roots=[args.apps_root], names={"labbrowser": "Lab Browser", "labfiles": "Lab Files"}),
        settings=settings, watchdog=LoggedWatchdog(args.watchdog_log))

    resumed, message = resume(engine, StateFile(args.state_file))
    print(message, file=sys.stderr)
    from privacyos_netpolicyd import kept as keptlib   # as the production entry point does, on or off
    note = keptlib.start(engine, keptlib.KeptPermissions(args.kept_file, engine.profile),
                         keep=args.keep_permissions, resumed=resumed)
    if note:
        print(note, file=sys.stderr)
    connection = Gio.bus_get_sync(Gio.BusType.SESSION, None)
    xml = (HERE.parents[1] / "backend/dbus/org.privacyos.NetPolicy1.xml").read_text(encoding="utf-8")
    servicelib.Service(connection, engine, SameUserAuthorizer(connection), xml, monitor=monitor).export()
    loop = GLib.MainLoop()
    Gio.bus_own_name_on_connection(
        connection, servicelib.NAME, Gio.BusNameOwnerFlags.NONE,
        lambda *_: print("ready", flush=True), lambda *_: loop.quit())
    GLib.unix_signal_add(GLib.PRIORITY_DEFAULT, signal.SIGTERM, loop.quit)
    loop.run()
    return 0


if __name__ == "__main__":
    sys.exit(main())
