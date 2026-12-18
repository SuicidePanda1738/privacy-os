"""The network policy as plain, validated data.

A Policy is the complete input of the firewall: the kernel ruleset is a pure
function of it (ruleset.render). Every string that later appears inside an
nftables script is checked here against a narrow pattern, so no application
id, interface name or address can add or alter rules.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass

MODES = ("silent", "local", "controlled", "vpn")

# What a cgroup may reach:
#   internet  any destination the current mode permits
#   local     approved local subnets only
#   vpn       only through the tunnel interface
#   dns       the configured DNS servers, on the DNS ports (for the resolver)
KINDS = ("internet", "local", "vpn", "dns")

MAX_DEPTH = 16                      # deepest cgroup that can be authorised
MAX_TIMEOUT = 7 * 24 * 3600         # a temporary permission lasts at most a week

# systemd unit names use letters, digits and ":-_.\@"; nothing else is accepted.
_COMPONENT = re.compile(r"^[A-Za-z0-9:_.@\\-]{1,255}\Z")
_INTERFACE = re.compile(r"^[A-Za-z0-9_.@-]{1,15}\Z")


class PolicyError(ValueError):
    """The policy cannot be turned into firewall rules."""


def _is_int(value) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def check_interface(name: str, what: str = "interface") -> str:
    if not isinstance(name, str) or not _INTERFACE.match(name) or name in (".", ".."):
        raise PolicyError(f"invalid {what} name: {name!r}")
    return name


def check_cgroup(path: str) -> str:
    """A cgroup path relative to the cgroup2 root, e.g. system.slice/foo.service."""
    if not isinstance(path, str) or not path or path.startswith("/") or path.endswith("/"):
        raise PolicyError(f"invalid cgroup path: {path!r}")
    parts = path.split("/")
    if len(parts) > MAX_DEPTH:
        raise PolicyError(f"cgroup is nested deeper than {MAX_DEPTH} levels: {path!r}")
    for part in parts:
        if part in (".", "..") or not _COMPONENT.match(part):
            raise PolicyError(f"invalid cgroup path: {path!r}")
    return path


def check_address(text: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    try:
        # A zone ("fe80::1%eth0") is valid for Python but has no place in a firewall set.
        if not isinstance(text, str) or "%" in text:
            raise ValueError
        return ipaddress.ip_address(text)
    except ValueError:
        raise PolicyError(f"invalid address: {text!r}") from None


def check_stub(text: str) -> ipaddress.IPv4Address:
    """An address of this computer itself on which a resolver answers (127.0.0.53)."""
    address = check_address(text)
    if address.version != 4 or not address.is_loopback:
        raise PolicyError(f"not an address of this computer itself: {text!r}")
    return address


def check_subnet(text: str) -> ipaddress.IPv4Network | ipaddress.IPv6Network:
    try:
        if not isinstance(text, str) or "%" in text:
            raise ValueError
        network = ipaddress.ip_network(text, strict=True)
    except ValueError:
        raise PolicyError(f"invalid subnet: {text!r}") from None
    if network.prefixlen == 0:
        raise PolicyError(f"{text} is the whole address space, not a local network")
    return network


@dataclass(frozen=True)
class Grant:
    """Permission for the sockets created inside one cgroup (and its children)."""
    cgroup: str
    kind: str
    timeout: int | None = None      # seconds from now, enforced by the kernel; None = until revoked

    @property
    def level(self) -> int:
        return len(self.cgroup.split("/"))

    def validate(self) -> None:
        check_cgroup(self.cgroup)
        if self.kind not in KINDS:
            raise PolicyError(f"unknown permission kind: {self.kind!r}")
        if self.timeout is not None and (
                not _is_int(self.timeout) or not 0 < self.timeout <= MAX_TIMEOUT):
            raise PolicyError(f"invalid timeout for {self.cgroup}: {self.timeout!r}")


@dataclass(frozen=True)
class Tunnel:
    """A VPN tunnel: its interface, and the UDP endpoints that carry it."""
    interface: str
    endpoints: tuple[tuple[str, int], ...] = ()

    def validate(self) -> None:
        check_interface(self.interface, "tunnel interface")
        if self.interface == "lo":
            raise PolicyError("the loopback device cannot be a tunnel")
        for endpoint in self.endpoints:
            if not isinstance(endpoint, tuple) or len(endpoint) != 2:
                raise PolicyError(f"invalid tunnel endpoint: {endpoint!r}")
            address, port = endpoint
            check_address(address)
            if not _is_int(port) or not 0 < port < 65536:
                raise PolicyError(f"invalid tunnel endpoint port: {port!r}")


@dataclass(frozen=True)
class Policy:
    mode: str
    # Destinations that count as "the local network". Explicit: a private
    # address range is not trusted merely for being private.
    local_subnets: tuple[str, ...] = ()
    # Servers the resolver ("dns" grants) may query.
    dns_servers: tuple[str, ...] = ()
    grants: tuple[Grant, ...] = ()
    tunnel: Tunnel | None = None
    # Physical devices that get a link-layer drop in Radio Silence.
    devices: tuple[str, ...] = ()
    # Bridges whose internal (container-to-container) traffic may be forwarded.
    bridges: tuple[str, ...] = ()
    # nfnetlink_log group for dropped packets; None = do not log.
    log_group: int | None = None
    # Where the resolver answers on this computer itself. Only what holds a permission
    # may ask it there: a name looked up for a blocked program would leave the computer
    # all the same, through the resolver. Empty: whoever likes may ask.
    resolver_stubs: tuple[str, ...] = ()

    def validate(self) -> "Policy":
        if self.mode not in MODES:
            raise PolicyError(f"unknown mode: {self.mode!r}")
        if self.mode == "vpn" and self.tunnel is None:
            raise PolicyError("VPN Only mode needs a tunnel")
        for subnet in self.local_subnets:
            check_subnet(subnet)
        for server in self.dns_servers:
            check_address(server)
        for stub in self.resolver_stubs:
            check_stub(stub)
        seen: set[str] = set()
        for grant in self.grants:
            grant.validate()
            if grant.cgroup in seen:
                raise PolicyError(f"{grant.cgroup} holds more than one permission")
            seen.add(grant.cgroup)
        if self.tunnel is not None:
            self.tunnel.validate()
        for device in self.devices:
            check_interface(device, "device")
        for bridge in self.bridges:
            check_interface(bridge, "bridge")
        if self.log_group is not None and (
                not _is_int(self.log_group) or not 0 <= self.log_group < 65536):
            raise PolicyError(f"invalid log group: {self.log_group!r}")
        return self

    def subnets(self, family: int) -> list[str]:
        return sorted(str(n) for n in map(check_subnet, self.local_subnets) if n.version == family)

    def stubs(self) -> list[str]:
        return sorted({str(check_stub(stub)) for stub in self.resolver_stubs})

    def dns(self, family: int) -> list[str]:
        return sorted(str(a) for a in map(check_address, self.dns_servers) if a.version == family)
