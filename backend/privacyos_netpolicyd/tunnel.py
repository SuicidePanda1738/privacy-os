"""Bringing a stored WireGuard tunnel up and down — by fixed steps, never by wg-quick.

wg-quick runs the hook lines of a configuration file as shell commands and
installs firewall rules of its own. Here the same result is reached with a
fixed list of `ip` and `wg` calls whose only variable parts are values that
privacyos.vpn has validated. The key reaches `wg` on standard input, so it is
never part of a command line.

A tunnel that carries everything (AllowedIPs 0.0.0.0/0 or ::/0) is routed the
way wg-quick does it: the tunnel's own encrypted packets carry a mark and keep
using the main routing table; everything else is sent to a table whose only
route is the tunnel. Our mark and table differ from wg-quick's, so a tunnel
started by hand next to ours is not disturbed.

Telling the resolver about the tunnel's DNS servers acts on a system service,
so it is a function handed in (the test namespace hands in a recorder).
"""

from __future__ import annotations

import ipaddress
import json
import subprocess

from privacyos.vpn import SystemTunnelFiles, TunnelConfig, TunnelStore, VpnError, check_name

FWMARK = 20850
RULE_PRIORITY = 20849      # our two routing rules sit at this priority and the next; nothing else of ours
TABLE = 20850


def _run(argv: list[str], text: str | None = None) -> subprocess.CompletedProcess:
    return subprocess.run(argv, input=text, capture_output=True, text=True, timeout=30, check=False)


def resolved_dns(interface: str, servers: tuple[str, ...], everything: bool) -> None:
    """Hand the tunnel's DNS servers to systemd-resolved for that link."""
    _run(["resolvectl", "dns", interface, *servers])
    if everything:
        _run(["resolvectl", "domain", interface, "~."])
        _run(["resolvectl", "default-route", interface, "yes"])


class TunnelControl:
    def __init__(self, store: TunnelStore, dns=resolved_dns) -> None:
        self.system_files = SystemTunnelFiles()
        self.store = store
        self._dns = dns

    # ── helpers ───────────────────────────────────────────────────────────
    @staticmethod
    def _step(argv: list[str], text: str | None = None) -> None:
        done = _run(argv, text)
        if done.returncode != 0:
            # The command line holds no secret (the key goes over standard input).
            raise VpnError(f"{' '.join(argv[:4])} failed: {done.stderr.strip() or done.returncode}")

    @staticmethod
    def wireguard_links() -> list[str]:
        done = _run(["ip", "-j", "link", "show", "type", "wireguard"])
        try:
            return [link["ifname"] for link in json.loads(done.stdout or "[]")]
        except (ValueError, KeyError, TypeError):
            return []

    @staticmethod
    def _exists(name: str) -> bool:
        return _run(["ip", "link", "show", "dev", name]).returncode == 0

    @staticmethod
    def _families(tunnel: TunnelConfig) -> list[str]:
        versions = {ipaddress.ip_network(network).version
                    for peer in tunnel.peers for network in peer.allowed_ips
                    if ipaddress.ip_network(network).prefixlen == 0}
        return [f"-{version}" for version in sorted(versions)]

    def _route(self, network: str, name: str) -> None:
        """Route a network into the tunnel, unless the tunnel's own address already did."""
        done = _run(["ip", "route", "add", network, "dev", name])
        if done.returncode == 0:
            return
        through_us = _run(["ip", "-j", "route", "show", network, "dev", name])
        if through_us.returncode == 0 and through_us.stdout.strip() not in ("", "[]"):
            return
        raise VpnError(f"ip route add {network} failed: {done.stderr.strip() or done.returncode}")

    # ── up and down ───────────────────────────────────────────────────────
    def up(self, name: str) -> TunnelConfig:
        check_name(name)
        tunnel = self.store.load(name)
        if self._exists(name):
            raise VpnError(f"a network interface named {name} already exists")
        everything = tunnel.routes_everything
        try:
            self._step(["ip", "link", "add", "dev", name, "type", "wireguard"])
            self._step(["wg", "setconf", name, "/dev/stdin"],
                       tunnel.wg_text(fwmark=FWMARK if everything else 0))
            for address in tunnel.addresses:
                self._step(["ip", "address", "add", address, "dev", name])
            if tunnel.mtu:
                self._step(["ip", "link", "set", "mtu", str(tunnel.mtu), "dev", name])
            self._step(["ip", "link", "set", "up", "dev", name])
            for family in self._families(tunnel):
                self._step(["ip", family, "route", "add", "default", "dev", name, "table", str(TABLE)])
                self._step(["ip", family, "rule", "add", "priority", str(RULE_PRIORITY + 1),
                            "not", "fwmark", str(FWMARK), "table", str(TABLE)])
                self._step(["ip", family, "rule", "add", "priority", str(RULE_PRIORITY),
                            "table", "main", "suppress_prefixlength", "0"])
            for peer in tunnel.peers:
                for network in peer.allowed_ips:
                    if ipaddress.ip_network(network).prefixlen > 0:
                        self._route(network, name)
            if tunnel.dns:
                self._dns(name, tunnel.dns, everything)
        except BaseException:
            self.down(name)
            raise
        return tunnel

    def down(self, name: str) -> None:
        """Remove the tunnel and its routing. Safe to call when parts are already gone."""
        check_name(name)
        # Only the rules made here, recognised by their priority: a tunnel someone started
        # by hand with wg-quick has rules that read the same and must keep them.
        for family in ("-4", "-6"):
            _run(["ip", family, "rule", "del", "priority", str(RULE_PRIORITY + 1),
                  "not", "fwmark", str(FWMARK), "table", str(TABLE)])
            _run(["ip", family, "rule", "del", "priority", str(RULE_PRIORITY),
                  "table", "main", "suppress_prefixlength", "0"])
        if name in self.wireguard_links():      # never delete an interface that is not a tunnel
            _run(["ip", "link", "del", "dev", name])

    @staticmethod
    def handshake(name: str) -> int:
        """Time of the latest handshake on this tunnel (seconds since 1970); 0 if there was none.

        Evidence that the other side answered then. Without traffic there is
        no new handshake, so an old one does not mean the tunnel is broken.
        """
        done = _run(["wg", "show", name, "latest-handshakes"])
        if done.returncode != 0:
            return 0
        latest = 0
        for line in done.stdout.splitlines():
            fields = line.split()
            if len(fields) == 2 and fields[1].isdigit():
                latest = max(latest, int(fields[1]))
        return latest

    def active(self) -> str | None:
        """The stored tunnel whose interface is up, if any."""
        stored = {entry["name"] for entry in self.store.list()}
        return next((name for name in self.wireguard_links() if name in stored), None)
