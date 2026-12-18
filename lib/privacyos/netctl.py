"""privacy-os-netctl: the network policy service from a terminal or a TTY.

    privacy-os-netctl status
    privacy-os-netctl mode silent|local|controlled|vpn
    privacy-os-netctl confirm            keep the change that is on trial
    privacy-os-netctl revert             undo it now
    privacy-os-netctl off                stop enforcing (administrator)
    privacy-os-netctl emergency          block everything, switch everything off
    privacy-os-netctl maintenance MINUTES|stop
    privacy-os-netctl apps
    privacy-os-netctl grant APP internet|local|vpn [--minutes N | --until exit|restart]
    privacy-os-netctl grant-this-terminal internet|local|vpn [--minutes N | --until exit|restart]
    privacy-os-netctl block APP
    privacy-os-netctl approve-subnets [CIDR ...]     replaces the list; none = clear
    privacy-os-netctl interface NAME on|off
    privacy-os-netctl radio wifi|bluetooth|cellular on|off
    privacy-os-netctl vpn list
    privacy-os-netctl vpn import NAME FILE     a WireGuard configuration; keys are never shown again
    privacy-os-netctl vpn connect NAME | disconnect | remove NAME
    privacy-os-netctl mac                      the policy for randomising hardware addresses
    privacy-os-netctl mac set [--wifi MODE] [--ethernet MODE] [--scan on|off]
                                               MODE: per-connection | per-boot | random | off
    privacy-os-netctl mac new INTERFACE        a new address for one interface (it is reconnected,
                                               where NetworkManager can do that by itself)

Requests go to the service over the system bus and are authorised there.
Without a graphical session (a TTY), run it with sudo: root is always
authorised. If the service does not answer at all, the network can be
restored with:  sudo /usr/lib/privacy-os/privacy-os-rollback
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

import gi
gi.require_version("Gio", "2.0")
from gi.repository import Gio, GLib  # noqa: E402

from . import macpolicy, status as statuslib  # noqa: E402
from .backend_client import ACTION_TIMEOUT_MS, bus_type  # noqa: E402

NAME, PATH = "org.privacyos.NetPolicy1", "/org/privacyos/NetPolicy1"
LEVELS = ("internet", "local", "vpn")


def own_unit(cgroup_file: str = "/proc/self/cgroup") -> str | None:
    """The systemd unit this process runs in (for a terminal: the tab's scope)."""
    try:
        line = next(l for l in Path(cgroup_file).read_text().splitlines() if l.startswith("0::"))
    except (OSError, StopIteration):
        return None
    last = line[3:].rstrip("/").rsplit("/", 1)[-1]
    return last if last.endswith((".scope", ".service")) else None


class Client:
    def __init__(self) -> None:
        self.bus = Gio.bus_get_sync(bus_type(), None)

    def call(self, method: str, parameters: GLib.Variant | None = None):
        reply = self.bus.call_sync(
            NAME, PATH, NAME, method, parameters, None,
            Gio.DBusCallFlags.ALLOW_INTERACTIVE_AUTHORIZATION, ACTION_TIMEOUT_MS, None)
        return reply.unpack() if reply is not None else ()


def _show_status(status: dict) -> None:
    shown = statuslib.display_state(status, status.get("profile"))
    print(f"{shown.label}  —  {shown.detail}")
    rows = [("mode", status.get("mode")), ("firewall", status.get("firewall")),
            ("enforced", "yes" if status.get("enforced") else "no"),
            ("internet", status.get("internet")),
            ("authorised applications", status.get("authorized_apps"))
            if status.get("mode") not in ("none", "")
            else ("permissions on record",
                  f"{status.get('authorized_apps', 0)} (take effect when a mode is switched on)"),
            ("approved local subnets", ", ".join(status.get("local_subnets", [])) or "none"),
            *([("permissions after restart", statuslib.after_restart_text(status))]
              if "keeps_permissions" in status else []),      # an older service: no claim either way
            ("dropped packets (out/in)", f"{status.get('dropped_out', 0)}/{status.get('dropped_in', 0)}")]
    if statuslib.has_capability(status, "mac"):
        rows.append(("MAC address policy", mac_summary(status)))
    if status.get("vpn"):
        kill, _severity = statuslib.kill_switch_view(status, status.get("profile"))
        rows.append(("tunnel", f"{status['vpn']} (kill switch {kill})"))
    if status.get("maintenance_remaining"):
        rows.append(("maintenance ends in", f"{status['maintenance_remaining']} s"))
    if status.get("rollback_remaining"):
        rows.append(("UNCONFIRMED CHANGE", f"undone in {status['rollback_remaining']} s "
                                           "unless you run: privacy-os-netctl confirm"))
    if status.get("error"):
        rows.append(("error", status["error"]))
    if status.get("notice"):
        rows.append(("note", status["notice"]))
    for key, value in rows:
        print(f"  {key:<26}{value}")


_MAC_UNKNOWN = (f"The policy file ({macpolicy.DROPIN}) is not as Privacy OS writes it: changed by "
                "hand, or not readable. Nothing is said about a policy that is not known.")


def _mac_known(status: dict) -> bool:
    return (status.get("mac_wifi") in macpolicy.MODES and status.get("mac_ethernet") in macpolicy.MODES
            and status.get("mac_randomization") != "unknown")


def mac_summary(status: dict) -> str:
    """The policy in one line, for `status`."""
    if not _mac_known(status):
        return "not known: the policy file was changed by hand, or cannot be read"
    return (f"Wi-Fi {status['mac_wifi']}, Ethernet {status['mac_ethernet']}, "
            f"scanning {'randomised' if status.get('mac_scan') else 'not randomised'}")


def mac_lines(status: dict) -> list[str]:
    """The policy in words. It is the policy, not a statement about an address in use."""
    lines = ["MAC address randomisation: the policy NetworkManager is given. An interface uses it",
             "the next time it connects. Whether an address in use is a generated one:",
             "tools/privacy-os-check --network, or the MAC Randomization page.",
             "It does not make this computer anonymous."]
    for label, key in (("Wi-Fi", "mac_wifi"), ("Ethernet", "mac_ethernet")):
        lines.append(f"  {label:<10}{macpolicy.POLICY_TEXT[status[key]]}  ({status[key]})")
    lines.append(f"  {'scanning':<10}{'randomised' if status.get('mac_scan') else 'not randomised'}")
    if "mac_strict" in status:                 # a service from before 0.4.0-alpha.9 says nothing about it
        lines.append(f"  strict mode   {macpolicy.strict_text(False, bool(status['mac_strict']))}")
        for notice in status.get("mac_guard") or []:
            lines.append(f"    {notice}")
    return lines


def mac_request(args, status: dict) -> tuple[str, str, bool]:
    """What `mac set` asks the service for: what was given, the rest as it is.
    ValueError: it cannot be worked out (the text is for the user)."""
    if args.wifi is None and args.ethernet is None and args.scan is None:
        raise ValueError("mac set needs at least one of --wifi, --ethernet, --scan")
    if None in (args.wifi, args.ethernet, args.scan) and not _mac_known(status):
        raise ValueError("The present policy is not known, so nothing can be left as it is: "
                         "give --wifi, --ethernet and --scan.")
    return (args.wifi or status["mac_wifi"], args.ethernet or status["mac_ethernet"],
            bool(status.get("mac_scan")) if args.scan is None else args.scan == "on")


def _mac(client: "Client", args) -> int:
    status = client.call("GetStatus")[0]
    if not statuslib.has_capability(status, "mac"):
        print(f"The running service (version {status.get('version', 'unknown')}) does not manage MAC "
              "address randomisation.\nA newer one does: sudo ./install.sh --network", file=sys.stderr)
        return 1
    if args.action != "set" and (args.wifi, args.ethernet, args.scan) != (None, None, None):
        print("--wifi, --ethernet and --scan belong to: privacy-os-netctl mac set", file=sys.stderr)
        return 2
    if args.action == "new":
        if not args.interface:
            print("mac new needs an interface (they are listed by: privacy-os-netctl status, ip link)",
                  file=sys.stderr)
            return 2
        for note in client.call("RegenerateMac", GLib.Variant("(s)", (args.interface,)))[0]:
            print(note)
        return 0
    if args.interface:
        print(f"mac {args.action} takes no interface", file=sys.stderr)
        return 2
    if args.action == "set":
        try:
            wanted = mac_request(args, status)
        except ValueError as exc:
            print(exc, file=sys.stderr)
            return 2
        for note in client.call("SetMacPolicy", GLib.Variant("(ssb)", wanted))[0]:
            print(note)
        status = client.call("GetStatus")[0]
    if not _mac_known(status):
        print(_MAC_UNKNOWN, file=sys.stderr)
        return 1
    print("\n".join(mac_lines(status)))
    return 0


def format_app(entry: dict) -> str:
    extra = " (temporary)" if entry.get("temporary") else ""
    if entry.get("kept"):                 # the service's word: it is saved for after a restart
        extra += "  [kept across restarts]"
    running = "running" if entry.get("running") else "not running"
    # What the service says about this entry: on record is not the same as enforced.
    if entry.get("enforcement") in ("inactive", "unsupported"):
        extra += "  [not enforced]"
    return f"{entry['level']:<9} {entry['app_id']:<48}  {running}{extra}"


def _minutes(text: str) -> int:
    """A time limit in whole minutes. Zero is not "no limit": that is said by leaving it out."""
    try:
        minutes = int(text)
    except ValueError:
        raise argparse.ArgumentTypeError(f"{text!r} is not a number of minutes") from None
    if minutes < 1:
        raise argparse.ArgumentTypeError("a time limit is at least one minute; without --minutes "
                                         "the permission has no end")
    return minutes


def grant_options(args) -> dict:
    """SetAppPermission options for the end a permission was asked to have, if any."""
    if args.minutes:
        return {"duration_minutes": GLib.Variant("u", args.minutes)}
    if args.until:
        return {"until": GLib.Variant("s", {"restart": "reboot"}.get(args.until, args.until))}
    return {}


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="privacy-os-netctl", description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True, metavar="COMMAND")
    sub.add_parser("status")
    sub.add_parser("mode").add_argument("mode", choices=("silent", "local", "controlled", "vpn"))
    for name in ("confirm", "revert", "off", "emergency", "apps"):
        sub.add_parser(name)
    sub.add_parser("maintenance").add_argument("minutes")
    grant = sub.add_parser("grant")
    grant.add_argument("app")
    here = sub.add_parser("grant-this-terminal")
    for command in (grant, here):
        command.add_argument("level", choices=LEVELS)
        end = command.add_mutually_exclusive_group()
        end.add_argument("--minutes", type=_minutes)
        end.add_argument("--until", choices=("exit", "restart"))
    sub.add_parser("block").add_argument("app")
    sub.add_parser("approve-subnets").add_argument("subnets", nargs="*")
    for name, target in (("interface", "name"), ("radio", "kind")):
        command = sub.add_parser(name)
        command.add_argument(target)
        command.add_argument("state", choices=("on", "off"))
    vpn = sub.add_parser("vpn")
    vpn.add_argument("action", choices=("list", "import", "connect", "disconnect", "remove"))
    vpn.add_argument("name", nargs="?")
    vpn.add_argument("file", nargs="?")
    mac = sub.add_parser("mac")
    mac.add_argument("action", nargs="?", choices=("show", "set", "new"), default="show")
    mac.add_argument("interface", nargs="?")
    mac.add_argument("--wifi", choices=macpolicy.MODES)
    mac.add_argument("--ethernet", choices=macpolicy.MODES)
    mac.add_argument("--scan", choices=("on", "off"))
    return parser


def format_tunnel(entry: dict, now: float) -> str:
    """One line of `vpn list`. Never contains a key."""
    if not entry.get("usable", True):
        return f"{entry['name']:<16}unusable (stored file is damaged)"
    scope = "all traffic" if entry.get("routes_everything") else ", ".join(entry.get("allowed_ips", []))
    state = "connected" if entry.get("active") else "not connected"
    line = f"{entry['name']:<16}{state:<15}{entry.get('endpoint', ''):<24}{scope}"
    if entry.get("active") and "handshake" in entry:
        answer = statuslib.handshake_text(entry, now)
        line += f"   last answer {answer}" if answer[:1].isdigit() else f"   {answer}"
    return line


def _vpn(client: "Client", args) -> int:
    if args.action == "list":
        tunnels = client.call("ListTunnels")[0]
        if not tunnels:
            print("no tunnels are stored")
        import time
        for entry in tunnels:
            print(format_tunnel(entry, time.time()))
        return 0
    if args.action == "disconnect":
        client.call("DisconnectTunnel")
        return 0
    if not args.name:
        print(f"vpn {args.action} needs a tunnel name", file=sys.stderr)
        return 2
    if args.action == "import":
        if not args.file:
            print("vpn import needs a configuration file", file=sys.stderr)
            return 2
        import os
        try:
            descriptor = os.open(args.file, os.O_RDONLY)
        except OSError as exc:
            print(f"cannot open {args.file}: {exc.strerror}", file=sys.stderr)
            return 1
        try:
            fds = Gio.UnixFDList.new()
            index = fds.append(descriptor)
            reply, _ = client.bus.call_with_unix_fd_list_sync(
                NAME, PATH, NAME, "ImportTunnel", GLib.Variant("(sh)", (args.name, index)), None,
                Gio.DBusCallFlags.ALLOW_INTERACTIVE_AUTHORIZATION, ACTION_TIMEOUT_MS, fds, None)
        finally:
            os.close(descriptor)
        ignored = reply.unpack()[0]
        print(f"{args.name}: stored. The keys are kept where only root can read them.")
        if ignored:
            print(f"Not taken over (commands from a file are never run): {', '.join(ignored)}")
        return 0
    client.call({"connect": "ConnectTunnel", "remove": "RemoveTunnel"}[args.action],
                GLib.Variant("(s)", (args.name,)))
    return 0


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        client = Client()
        if args.command == "status":
            pass
        elif args.command == "mode":
            client.call("SetMode", GLib.Variant("(s)", (args.mode,)))
        elif args.command == "confirm":
            client.call("ConfirmChange")
        elif args.command == "revert":
            client.call("RevertChange")
        elif args.command == "off":
            client.call("Deactivate")
        elif args.command == "emergency":
            client.call("EmergencyDisconnect")
        elif args.command == "maintenance":
            if args.minutes == "stop":
                client.call("StopMaintenance")
            elif args.minutes.isdigit():
                client.call("StartMaintenance", GLib.Variant("(u)", (int(args.minutes),)))
            else:
                print("maintenance takes a number of minutes, or 'stop'", file=sys.stderr)
                return 2
        elif args.command == "apps":
            for entry in client.call("ListAppPermissions")[0]:
                if entry["level"] == "blocked" and not entry.get("running"):
                    continue
                print(format_app(entry))
            return 0
        elif args.command in ("grant", "grant-this-terminal"):
            app = args.app if args.command == "grant" else None
            if app is None:
                unit = own_unit()
                if unit is None:
                    print("cannot tell which unit this terminal runs in", file=sys.stderr)
                    return 1
                app = f"unit:{unit}"
            client.call("SetAppPermission",
                        GLib.Variant("(ssa{sv})", (app, args.level, grant_options(args))))
            print(f"{app}: {args.level}")
        elif args.command == "block":
            client.call("SetAppPermission", GLib.Variant("(ssa{sv})", (args.app, "blocked", {})))
        elif args.command == "approve-subnets":
            client.call("SetApprovedSubnets", GLib.Variant("(as)", (args.subnets,)))
        elif args.command == "vpn":
            code = _vpn(client, args)
            if code or args.action in ("list", "import", "remove"):
                return code
        elif args.command == "mac":
            return _mac(client, args)
        elif args.command == "interface":
            client.call("SetInterfaceEnabled", GLib.Variant("(sb)", (args.name, args.state == "on")))
        elif args.command == "radio":
            client.call("SetRadioEnabled", GLib.Variant("(sb)", (args.kind, args.state == "on")))
        _show_status(client.call("GetStatus")[0])
        return 0
    except GLib.Error as exc:
        message = exc.message or str(exc)
        if "ServiceUnknown" in message or "NameHasNoOwner" in message:
            print("The network policy service is not running; no policy state is known.\n"
                  "If the network is blocked: sudo /usr/lib/privacy-os/privacy-os-rollback",
                  file=sys.stderr)
            return 3
        print(message.split(": ", 1)[-1] if "Error.Refused" in message else message, file=sys.stderr)
        return 1
