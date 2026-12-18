"""WireGuard tunnel configurations: read, checked, stored.

A configuration in the usual wg-quick format is parsed into plain, validated
data. Three rules:

* Keys go in and never come back out. Nothing here returns, prints or logs a
  private or pre-shared key; summary() is what the rest of the product may
  see. Error messages never quote a value that could be a key.
* Hook commands (PreUp, PostUp, PreDown, PostDown) are arbitrary shell lines.
  They are dropped and named in `ignored`; the tunnel is brought up by fixed
  steps of our own, never by running text from a file.
* The endpoint must be an address. Looking up a name would be a network
  request made before the tunnel exists.

Stored tunnels live in one directory that only root can read.
"""

from __future__ import annotations

import base64
import binascii
import ipaddress
import os
import re
import stat
from dataclasses import dataclass, field
from pathlib import Path

MAX_SIZE = 64 * 1024
_NAME = re.compile(r"^[a-z0-9][a-z0-9_-]{0,14}\Z")
_HOOKS = ("preup", "postup", "predown", "postdown")
_UNUSED = ("table", "saveconfig", "fwmark")      # routing is done by us; never written back
RESERVED_NAMES = ("lo",)


class VpnError(ValueError):
    """The configuration or request was refused. The message never contains a key."""


class SystemTunnelFiles:
    """Import named configurations from a fixed directory without running wg-quick.

    No caller supplies a path. Open the directory and file without following links;
    nonblocking open also makes a FIFO an immediate refusal instead of a hung service.
    """

    def __init__(self, directory: str | Path = "/etc/wireguard") -> None:
        self.directory = Path(directory)

    def _open_directory(self) -> int:
        return os.open(self.directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)

    def names(self) -> list[str]:
        try:
            directory = self._open_directory()
        except FileNotFoundError:
            return []
        except OSError:
            raise VpnError("The system WireGuard configuration directory cannot be read.") from None
        try:
            names = []
            for filename in os.listdir(directory):
                if not filename.endswith(".conf"):
                    continue
                name = filename[:-5]
                try:
                    check_name(name)
                    info = os.stat(filename, dir_fd=directory, follow_symlinks=False)
                except (OSError, VpnError):
                    continue
                if stat.S_ISREG(info.st_mode) and info.st_size <= MAX_SIZE:
                    names.append(name)
            return sorted(names)
        finally:
            os.close(directory)

    def open(self, name: str) -> int:
        """Open a checked handle; the caller owns it. No configuration bytes are read."""
        check_name(name)
        try:
            directory = self._open_directory()
            try:
                descriptor = os.open(name + ".conf", os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC
                                     | os.O_NONBLOCK, dir_fd=directory)
            finally:
                os.close(directory)
            try:
                info = os.fstat(descriptor)
                if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_SIZE:
                    raise VpnError("The configuration must be an ordinary file of at most 64 KiB.")
            except BaseException:
                os.close(descriptor)
                raise
        except OSError:
            raise VpnError("The selected system WireGuard configuration cannot be opened safely.") from None
        return descriptor

    def read(self, name: str) -> str:
        descriptor = self.open(name)
        try:
            data = os.read(descriptor, MAX_SIZE + 1)
            if len(data) > MAX_SIZE:
                raise VpnError("The configuration is larger than 64 KiB.")
        finally:
            os.close(descriptor)
        try:
            return data.decode("utf-8")
        except UnicodeDecodeError:
            raise VpnError("The configuration is not a UTF-8 text file.") from None


def _key(value: str, what: str) -> str:
    try:
        raw = base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError):
        raw = b""
    if len(raw) != 32 or len(value) != 44:
        raise VpnError(f"{what} is not a WireGuard key")
    return value


def _addresses(value: str, what: str) -> tuple[str, ...]:
    result = []
    for item in (part.strip() for part in value.split(",")):
        if not item:
            continue
        try:
            result.append(str(ipaddress.ip_interface(item)) if "/" in item
                          else str(ipaddress.ip_address(item)))
        except ValueError:
            raise VpnError(f"{what}: not an address") from None
    return tuple(result)


def _networks(value: str) -> tuple[str, ...]:
    result = []
    for item in (part.strip() for part in value.split(",")):
        if not item:
            continue
        try:
            result.append(str(ipaddress.ip_network(item, strict=False)))
        except ValueError:
            raise VpnError("AllowedIPs: not a network") from None
    return tuple(result)


def _number(value: str, what: str, low: int, high: int) -> int:
    if not (value.isascii() and value.isdigit()) or not low <= int(value) <= high:
        raise VpnError(f"{what}: must be a number between {low} and {high}")
    return int(value)


def _endpoint(value: str) -> tuple[str, int]:
    match = re.match(r"^\[([0-9A-Fa-f:.]+)\]:([0-9]+)\Z", value) or re.match(r"^([^:\s]+):([0-9]+)\Z", value)
    if not match:
        raise VpnError("Endpoint: expected address:port")
    try:
        address = str(ipaddress.ip_address(match.group(1)))
    except ValueError:
        raise VpnError("Endpoint: must be an address, not a name — a name would have to be looked "
                       "up over the network before the tunnel exists") from None
    return address, _number(match.group(2), "Endpoint port", 1, 65535)


@dataclass(frozen=True)
class Peer:
    public_key: str
    allowed_ips: tuple[str, ...]
    endpoint: tuple[str, int] | None = None
    keepalive: int = 0
    preshared_key: str = field(default="", repr=False)


@dataclass(frozen=True)
class TunnelConfig:
    private_key: str = field(repr=False)
    addresses: tuple[str, ...]
    peers: tuple[Peer, ...]
    dns: tuple[str, ...] = ()
    mtu: int = 0
    listen_port: int = 0
    ignored: tuple[str, ...] = ()

    @property
    def endpoints(self) -> tuple[tuple[str, int], ...]:
        return tuple(peer.endpoint for peer in self.peers if peer.endpoint)

    @property
    def routes_everything(self) -> bool:
        return any(ipaddress.ip_network(network).prefixlen == 0
                   for peer in self.peers for network in peer.allowed_ips)

    def summary(self, name: str) -> dict:
        """What may be shown and sent around: no private and no pre-shared key."""
        first = self.peers[0]
        return {
            "name": name,
            "usable": True,
            "addresses": list(self.addresses),
            "dns": list(self.dns),
            "endpoint": "" if not first.endpoint else
            (f"[{first.endpoint[0]}]:{first.endpoint[1]}" if ":" in first.endpoint[0]
             else f"{first.endpoint[0]}:{first.endpoint[1]}"),
            "peer_public_key": first.public_key,
            "peers": len(self.peers),
            "allowed_ips": [network for peer in self.peers for network in peer.allowed_ips],
            "routes_everything": self.routes_everything,
            "has_preshared_key": any(peer.preshared_key for peer in self.peers),
            "ignored": list(self.ignored),
        }

    def _text(self, quick: bool, fwmark: int = 0) -> str:
        lines = ["[Interface]", f"PrivateKey = {self.private_key}"]
        if self.listen_port:
            lines.append(f"ListenPort = {self.listen_port}")
        if fwmark and not quick:
            lines.append(f"FwMark = {fwmark}")
        if quick:
            if self.addresses:
                lines.append("Address = " + ", ".join(self.addresses))
            if self.dns:
                lines.append("DNS = " + ", ".join(self.dns))
            if self.mtu:
                lines.append(f"MTU = {self.mtu}")
        for peer in self.peers:
            lines += ["", "[Peer]", f"PublicKey = {peer.public_key}"]
            if peer.preshared_key:
                lines.append(f"PresharedKey = {peer.preshared_key}")
            if peer.endpoint:
                host, port = peer.endpoint
                lines.append(f"Endpoint = [{host}]:{port}" if ":" in host else f"Endpoint = {host}:{port}")
            lines.append("AllowedIPs = " + ", ".join(peer.allowed_ips))
            if peer.keepalive:
                lines.append(f"PersistentKeepalive = {peer.keepalive}")
        return "\n".join(lines) + "\n"

    def wg_text(self, fwmark: int = 0) -> str:
        """For `wg setconf` (given on standard input, never on a command line)."""
        return self._text(quick=False, fwmark=fwmark)

    def stored_text(self) -> str:
        """What is written to the root-only store: the configuration without hooks."""
        return self._text(quick=True)


def parse(text: str) -> TunnelConfig:
    if not isinstance(text, str) or len(text) > MAX_SIZE:
        raise VpnError("not a WireGuard configuration (too large)")
    interface: dict[str, str] = {}
    peers: list[dict[str, str]] = []
    ignored: list[str] = []
    section: dict[str, str] | None = None
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        if line.lower() == "[interface]":
            section = interface
        elif line.lower() == "[peer]":
            section = {}
            peers.append(section)
        elif "=" in line and section is not None:
            key, value = (part.strip() for part in line.split("=", 1))
            lowered = key.lower()
            if lowered in _HOOKS:
                if key not in ignored:
                    ignored.append(key)
            elif lowered not in _UNUSED:
                section[lowered] = value
        else:
            raise VpnError("not a WireGuard configuration")
    if "privatekey" not in interface:
        raise VpnError("no PrivateKey in [Interface]")
    if not peers:
        raise VpnError("no [Peer] section")
    built = []
    for peer in peers:
        if "publickey" not in peer:
            raise VpnError("a [Peer] has no PublicKey")
        built.append(Peer(
            public_key=_key(peer["publickey"], "PublicKey"),
            allowed_ips=_networks(peer.get("allowedips", "")),
            endpoint=_endpoint(peer["endpoint"]) if peer.get("endpoint") else None,
            keepalive=_number(peer["persistentkeepalive"], "PersistentKeepalive", 0, 65535)
            if peer.get("persistentkeepalive") else 0,
            preshared_key=_key(peer["presharedkey"], "PresharedKey") if peer.get("presharedkey") else ""))
    return TunnelConfig(
        private_key=_key(interface["privatekey"], "PrivateKey"),
        addresses=_addresses(interface.get("address", ""), "Address"),
        peers=tuple(built),
        dns=_addresses(interface.get("dns", ""), "DNS"),
        mtu=_number(interface["mtu"], "MTU", 576, 9000) if interface.get("mtu") else 0,
        listen_port=_number(interface["listenport"], "ListenPort", 1, 65535)
        if interface.get("listenport") else 0,
        ignored=tuple(ignored))


def check_name(name: str) -> str:
    """A tunnel name is also its interface name."""
    if not isinstance(name, str) or not _NAME.match(name) or name in RESERVED_NAMES:
        raise VpnError("a tunnel name is 1 to 15 lower-case letters, digits, '-' or '_', "
                       "starting with a letter or digit")
    return name


class TunnelStore:
    """Stored tunnels: one file each, in a directory only root can enter."""

    def __init__(self, directory: str | Path) -> None:
        self.directory = Path(directory)

    def _path(self, name: str) -> Path:
        return self.directory / f"{check_name(name)}.conf"

    def save(self, name: str, tunnel: TunnelConfig) -> None:
        path = self._path(name)
        self.directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        os.chmod(self.directory, 0o700)
        try:
            descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError:
            raise VpnError(f"a tunnel named {name} already exists; remove it first") from None
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            handle.write(tunnel.stored_text())

    def load(self, name: str) -> TunnelConfig:
        try:
            return parse(self._path(name).read_text(encoding="utf-8"))
        except OSError:
            raise VpnError(f"no tunnel named {name}") from None

    def remove(self, name: str) -> None:
        try:
            self._path(name).unlink()
        except OSError:
            raise VpnError(f"no tunnel named {name}") from None

    def list(self) -> list[dict]:
        entries = []
        if not self.directory.is_dir():
            return entries
        for path in sorted(self.directory.glob("*.conf")):
            name = path.stem
            try:
                entries.append(parse(path.read_text(encoding="utf-8")).summary(name))
            except (OSError, VpnError):
                entries.append({"name": name, "usable": False})
        return entries
