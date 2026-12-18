"""Open sockets from /proc/net, attributed to processes where permitted.

An unprivileged process can map a socket to a PID only for its own user's
processes. Sockets of other users are still listed (the kernel exposes their
owner uid) and are labelled by user instead of by application. Nothing is ever
guessed: when attribution is not available the fields stay empty.

No reverse DNS, geolocation or reputation lookups are performed.
"""

from __future__ import annotations

import ipaddress
import os
import pwd
import re
import socket
import struct
from dataclasses import dataclass

from .apps import UnitRef, process_name, unit_for_pid

_TCP_STATES = {
    1: "ESTABLISHED", 2: "SYN_SENT", 3: "SYN_RECV", 4: "FIN_WAIT1", 5: "FIN_WAIT2",
    6: "TIME_WAIT", 7: "CLOSE", 8: "CLOSE_WAIT", 9: "LAST_ACK", 10: "LISTEN", 11: "CLOSING",
}
_SOCKET_LINK = re.compile(r"^socket:\[(\d+)\]$")


@dataclass
class Connection:
    protocol: str            # TCP | UDP
    family: int              # 4 | 6
    local_address: str
    local_port: int
    remote_address: str      # "" for listening / unconnected sockets
    remote_port: int
    state: str
    uid: int
    user: str
    inode: int
    pid: int | None = None
    process: str = ""
    unit: UnitRef | None = None
    interface: str = ""

    @property
    def listening(self) -> bool:
        return not self.remote_address

    @property
    def loopback(self) -> bool:
        try:
            return ipaddress.ip_address(self.remote_address or self.local_address).is_loopback
        except ValueError:
            return False

    @property
    def key(self) -> tuple:
        return (self.protocol, self.local_address, self.local_port,
                self.remote_address, self.remote_port, self.inode)


def _decode(hex_address: str) -> str:
    raw = bytes.fromhex(hex_address)
    if len(raw) == 4:
        return socket.inet_ntop(socket.AF_INET, struct.pack("<I", *struct.unpack(">I", raw)))
    words = struct.unpack(">4I", raw)
    address = ipaddress.IPv6Address(struct.pack("<4I", *words))
    mapped = address.ipv4_mapped
    return str(mapped) if mapped else str(address)


def _user(uid: int, cache: dict[int, str]) -> str:
    if uid not in cache:
        try:
            cache[uid] = pwd.getpwuid(uid).pw_name
        except KeyError:
            cache[uid] = str(uid)
    return cache[uid]


def _read_table(path: str, protocol: str, family: int, users: dict[int, str]) -> list[Connection]:
    rows = []
    try:
        with open(path, encoding="ascii", errors="replace") as handle:
            next(handle, None)
            for line in handle:
                fields = line.split()
                if len(fields) < 10:
                    continue
                local, _, lport = fields[1].partition(":")
                remote, _, rport = fields[2].partition(":")
                state_code = int(fields[3], 16)
                uid, inode = int(fields[7]), int(fields[9])
                remote_port = int(rport, 16)
                remote_address = _decode(remote) if remote_port else ""
                if protocol == "TCP":
                    state = _TCP_STATES.get(state_code, f"0x{state_code:02X}")
                else:
                    state = "CONNECTED" if remote_address else "UNCONNECTED"
                rows.append(Connection(
                    protocol=protocol, family=family,
                    local_address=_decode(local), local_port=int(lport, 16),
                    remote_address=remote_address, remote_port=remote_port,
                    state=state, uid=uid, user=_user(uid, users), inode=inode,
                ))
    except (OSError, ValueError):
        pass
    return rows


def _socket_owners() -> dict[int, int]:
    """socket inode → pid, for processes whose fd table we may read."""
    owners: dict[int, int] = {}
    for entry in os.listdir("/proc"):
        if not entry.isdigit():
            continue
        fd_dir = f"/proc/{entry}/fd"
        try:
            names = os.listdir(fd_dir)
        except OSError:
            continue
        for name in names:
            try:
                target = os.readlink(f"{fd_dir}/{name}")
            except OSError:
                continue
            match = _SOCKET_LINK.match(target)
            if match:
                owners.setdefault(int(match.group(1)), int(entry))
    return owners


def list_connections(address_to_interface: dict[str, str] | None = None) -> list[Connection]:
    """Every TCP/UDP socket in this network namespace."""
    users: dict[int, str] = {}
    rows = (
        _read_table("/proc/net/tcp", "TCP", 4, users)
        + _read_table("/proc/net/tcp6", "TCP", 6, users)
        + _read_table("/proc/net/udp", "UDP", 4, users)
        + _read_table("/proc/net/udp6", "UDP", 6, users)
    )
    owners = _socket_owners()
    for row in rows:
        pid = owners.get(row.inode) if row.inode else None
        if pid is not None:
            row.pid = pid
            row.process = process_name(pid)
            row.unit = unit_for_pid(pid)
        if address_to_interface:
            row.interface = address_to_interface.get(row.local_address, "")
    return rows


def interface_address_map(interfaces) -> dict[str, str]:
    """local IP → interface name, for the Interface column."""
    mapping = {}
    for iface in interfaces:
        for address in iface.ip4 + iface.ip6:
            mapping[address.split("/")[0]] = iface.name
    return mapping
