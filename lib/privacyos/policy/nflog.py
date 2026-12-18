"""Reading what the firewall dropped, from the kernel's packet log (nfnetlink_log).

The ruleset logs dropped packets to a log group (`log group N prefix
"privacyos-<direction> "`, rate-limited). This module binds to that group and
turns each logged packet into a small record: direction, protocol, addresses,
ports, the socket owner's user id, the interface. Only the first bytes of a
packet are requested from the kernel — enough for the headers — and nothing of
the packet itself is kept.

The wire format is the kernel's (linux/netfilter/nfnetlink_log.h); it is
exercised against a real kernel in tests/netns/test_activity.py.
"""

from __future__ import annotations

import socket
import struct

NETLINK_NETFILTER = 12
_SUBSYS_ULOG = 4
_MSG_PACKET, _MSG_CONFIG = 0, 1
_NLMSG_ERROR = 2
_NLM_F_REQUEST, _NLM_F_ACK = 0x01, 0x04
# packet attributes
_A_OUTDEV, _A_INDEV, _A_PAYLOAD, _A_PREFIX, _A_UID = 5, 4, 9, 10, 11
# configuration attributes and commands
_CFG_CMD, _CFG_MODE, _CFG_QTHRESH = 1, 2, 5
_CMD_BIND, _CMD_PF_BIND, _CMD_PF_UNBIND = 1, 3, 4
_COPY_PACKET = 2

PREFIX = "privacyos-"
DIRECTIONS = ("out", "in", "forward")
COPY_RANGE = 64            # bytes per packet: an IPv6 header plus the ports, no more
_PROTOCOLS = {1: "icmp", 6: "tcp", 17: "udp", 58: "icmpv6"}


def parse_packet(data: bytes) -> dict | None:
    """Addresses, protocol and ports from the start of an IP packet; None if it is not one."""
    if not data:
        return None
    version = data[0] >> 4
    if version == 4:
        header = (data[0] & 0x0F) * 4
        if header < 20 or len(data) < header:
            return None
        protocol = data[9]
        source = socket.inet_ntop(socket.AF_INET, data[12:16])
        destination = socket.inet_ntop(socket.AF_INET, data[16:20])
        transport = data[header:]
    elif version == 6:
        if len(data) < 40:
            return None
        protocol = data[6]
        source = socket.inet_ntop(socket.AF_INET6, data[8:24])
        destination = socket.inet_ntop(socket.AF_INET6, data[24:40])
        transport = data[40:]
    else:
        return None
    sport = dport = 0
    if protocol in (6, 17) and len(transport) >= 4:
        sport, dport = struct.unpack("!HH", transport[:4])
    return {"proto": _PROTOCOLS.get(protocol, str(protocol)), "src": source, "sport": sport,
            "dst": destination, "dport": dport}


def _attributes(body: bytes) -> dict[int, bytes]:
    found: dict[int, bytes] = {}
    offset = 0
    while offset + 4 <= len(body):
        length, kind = struct.unpack_from("=HH", body, offset)
        if length < 4 or offset + length > len(body):
            break
        found[kind & 0x3FFF] = body[offset + 4:offset + length]
        offset += (length + 3) & ~3
    return found


def _interface(raw: bytes | None) -> str:
    if raw is None or len(raw) != 4:
        return ""
    try:
        return socket.if_indextoname(struct.unpack("!I", raw)[0])
    except OSError:
        return ""


def parse_messages(data: bytes) -> list[dict]:
    """Records for the packets in one read from the log socket.

    Packets logged under another prefix (other software sharing the group) and
    anything malformed are left out.
    """
    events: list[dict] = []
    offset = 0
    while offset + 16 <= len(data):
        length, kind = struct.unpack_from("=IH", data, offset)
        if length < 16 or offset + length > len(data):
            break
        body = data[offset + 16:offset + length]
        offset += (length + 3) & ~3
        if kind != (_SUBSYS_ULOG << 8 | _MSG_PACKET) or len(body) < 4:
            continue
        found = _attributes(body[4:])
        prefix = found.get(_A_PREFIX, b"").split(b"\0", 1)[0].decode("ascii", "replace").strip()
        direction = prefix[len(PREFIX):] if prefix.startswith(PREFIX) else ""
        if direction not in DIRECTIONS:
            continue
        packet = parse_packet(found.get(_A_PAYLOAD, b""))
        if packet is None:
            continue
        uid = found.get(_A_UID)
        events.append({
            "direction": direction, **packet,
            "uid": struct.unpack("!I", uid)[0] if uid is not None and len(uid) == 4 else None,
            "interface": _interface(found.get(_A_INDEV if direction == "in" else _A_OUTDEV)),
        })
    return events


class NflogReader:
    """A socket bound to one log group. fileno() can be watched; read() never blocks."""

    def __init__(self, group: int) -> None:
        if not 0 < group < 65536:
            raise ValueError(f"not a log group: {group}")
        self.group = group
        self._sequence = 0
        self.sock = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, NETLINK_NETFILTER)
        try:
            self.sock.bind((0, 0))
            self.sock.settimeout(2.0)
            for family in (socket.AF_INET, socket.AF_INET6):
                self._configure(family, 0, self._command(_CMD_PF_UNBIND), check=False)
                self._configure(family, 0, self._command(_CMD_PF_BIND))
            self._configure(0, group, self._command(_CMD_BIND))
            self._configure(0, group, self._attribute(_CFG_MODE, struct.pack("!IBB", COPY_RANGE, _COPY_PACKET, 0)))
            self._configure(0, group, self._attribute(_CFG_QTHRESH, struct.pack("!I", 1)))   # deliver at once
            self.sock.setblocking(False)
        except BaseException:
            self.sock.close()
            raise

    @staticmethod
    def _attribute(kind: int, payload: bytes) -> bytes:
        length = 4 + len(payload)
        return struct.pack("=HH", length, kind) + payload + b"\0" * ((4 - length % 4) % 4)

    def _command(self, command: int) -> bytes:
        return self._attribute(_CFG_CMD, struct.pack("=B", command))

    def _configure(self, family: int, group: int, attributes: bytes, check: bool = True) -> None:
        self._sequence += 1
        body = struct.pack("=BBH", family, 0, socket.htons(group)) + attributes
        self.sock.send(struct.pack("=IHHII", 16 + len(body), _SUBSYS_ULOG << 8 | _MSG_CONFIG,
                                   _NLM_F_REQUEST | _NLM_F_ACK, self._sequence, 0) + body)
        while True:                            # logged packets may arrive before the acknowledgement
            data = self.sock.recv(65535)
            if len(data) < 20:
                continue
            _length, kind, _flags, sequence = struct.unpack_from("=IHHI", data, 0)
            if kind != _NLMSG_ERROR or sequence != self._sequence:
                continue
            error = struct.unpack_from("=i", data, 16)[0]
            if error and check:
                raise OSError(-error, f"the kernel refused the log configuration ({-error})")
            return

    def fileno(self) -> int:
        return self.sock.fileno()

    def read(self) -> list[dict]:
        events: list[dict] = []
        while True:
            try:
                data = self.sock.recv(65535)
            except BlockingIOError:
                return events
            except OSError:                    # ENOBUFS: the kernel dropped log entries; carry on
                continue
            events.extend(parse_messages(data))

    def close(self) -> None:
        self.sock.close()
