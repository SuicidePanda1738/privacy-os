"""Small SOCKS5 CONNECT broker and in-namespace relay.

The browser has no host network. Its sole network exit is a Unix socket to
this broker. Resolve once, validate every answer, connect to that numeric
address: neither redirects nor DNS rebinding can change the destination
class. No BIND, UDP, authentication negotiation, shell commands or URL parsing.
"""
from __future__ import annotations

import ipaddress
import errno
import select
import socket
import socketserver
import struct
import threading
import time

# RFC1918, shared space used by Tailscale, and IPv6 unique-local addresses.
PRIVATE_RANGES = tuple(map(ipaddress.ip_network, (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "fc00::/7")))
# Transition/translation ranges can embed a private IPv4 target. Do not let
# their outer globally-routable IPv6 address cross the web/private boundary.
TRANSITION_RANGES = tuple(map(ipaddress.ip_network, (
    "64:ff9b::/96", "64:ff9b:1::/48", "2002::/16", "2001::/32")))
MAX_CONNECTIONS = 64


def allowed(mode: str, address: str) -> bool:
    if mode not in ("web", "private") or "%" in address:
        return False
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped:
            ip = ip.ipv4_mapped
        elif any(ip in network for network in TRANSITION_RANGES):
            return False
    private = any(ip.version == network.version and ip in network for network in PRIVATE_RANGES)
    if mode == "private":
        return private
    return (not private and ip.is_global and not ip.is_multicast
            and not ip.is_reserved and not ip.is_loopback and not ip.is_link_local)


def destinations(mode: str, host: str, port: int, resolver=None) -> list[tuple]:
    if not 1 <= port <= 65535 or not host or len(host) > 253 or any(
            ord(c) <= 32 or ord(c) >= 127 or c in "%/\\@[]" for c in host):
        raise PermissionError("Invalid destination")
    answers = (resolver or socket.getaddrinfo)(host, port, type=socket.SOCK_STREAM)
    if not answers or len(answers) > 64:
        raise PermissionError("No usable addresses")
    # Fail closed on mixed answers, not merely on the first candidate.
    if any(family not in (socket.AF_INET, socket.AF_INET6) or not allowed(mode, addr[0])
           for family, _, _, _, addr in answers):
        raise PermissionError("Destination is outside this browser's address ranges")
    return list(dict.fromkeys((family, socktype, protocol, addr)
                             for family, socktype, protocol, _, addr in answers))


def connect_destination(mode: str, host: str, port: int) -> socket.socket:
    candidates = destinations(mode, host, port)
    deadline = time.monotonic() + 15
    last_error = ConnectionError("Destination did not accept a connection")
    for family, socktype, protocol, addr in candidates:
        target = None
        try:
            target = socket.socket(family, socktype, protocol)
            target.settimeout(max(0.1, min(5, deadline - time.monotonic())))
            target.connect(addr)  # numeric sockaddr: never a second DNS lookup
            target.settimeout(None)
            return target
        except OSError as exc:
            last_error = exc
            if target is not None:
                target.close()
            if time.monotonic() >= deadline:
                break
    raise last_error


def failure_reply(error: Exception) -> int:
    """RFC 1928 reply codes; a failed lookup is not an address-policy denial."""
    if isinstance(error, PermissionError):
        return 2
    if isinstance(error, socket.gaierror):
        return 4
    if isinstance(error, TimeoutError):
        return 6
    return {errno.EACCES: 2, errno.EPERM: 2, errno.ENETUNREACH: 3,
            errno.ENETDOWN: 3, errno.EAFNOSUPPORT: 3, errno.EHOSTUNREACH: 4,
            errno.ECONNREFUSED: 5, errno.ETIMEDOUT: 6}.get(getattr(error, 'errno', None), 1)


def receive(sock: socket.socket, count: int) -> bytes:
    data = bytearray()
    while len(data) < count:
        part = sock.recv(count - len(data))
        if not part:
            raise ConnectionError("Closed connection")
        data.extend(part)
    return bytes(data)


def pump(left: socket.socket, right: socket.socket) -> None:
    """Bounded buffers, backpressure, half-close support and an idle deadline."""
    peers = {left: right, right: left}
    buffers = {left: bytearray(), right: bytearray()}
    reading = {left, right}
    for sock in peers:
        sock.setblocking(False)
    last = time.monotonic()
    while reading or any(buffers.values()):
        ready, writable, _ = select.select(
            [s for s in reading if len(buffers[peers[s]]) < 65536],
            [s for s in peers if buffers[s]], [], 5)
        if not ready and not writable:
            if time.monotonic() - last > 300:
                return
            continue
        last = time.monotonic()
        for sock in ready:
            try:
                data = sock.recv(16384)
            except BlockingIOError:
                continue
            if data:
                buffers[peers[sock]].extend(data)
            else:
                reading.remove(sock)
                if not buffers[peers[sock]]:
                    peers[sock].shutdown(socket.SHUT_WR)
        for sock in writable:
            try:
                sent = sock.send(buffers[sock])
            except BlockingIOError:
                continue
            del buffers[sock][:sent]
            if not buffers[sock] and peers[sock] not in reading:
                sock.shutdown(socket.SHUT_WR)


class BoundedThreads(socketserver.ThreadingMixIn):
    daemon_threads = True
    block_on_close = False

    def process_request(self, request, client_address):
        if not self.slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except Exception:
            self.slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.slots.release()

    def handle_error(self, request, client_address):
        pass  # no browsing history, hostnames, credentials or payloads in logs


class Broker(BoundedThreads, socketserver.UnixStreamServer):
    def __init__(self, path: str, mode: str):
        if mode not in ("web", "private"):
            raise ValueError("Unknown browser")
        self.mode = mode
        self.slots = threading.BoundedSemaphore(MAX_CONNECTIONS)
        super().__init__(path, SocksHandler)


class SocksHandler(socketserver.BaseRequestHandler):
    def handle(self):
        sock = self.request
        sock.settimeout(15)
        greeted = False
        try:
            version, count = receive(sock, 2)
            if version != 5 or count == 0:
                return
            if 0 not in receive(sock, count):
                sock.sendall(b"\x05\xff")
                return
            sock.sendall(b"\x05\x00")
            greeted = True
            version, command, reserved, kind = receive(sock, 4)
            if (version, command, reserved) != (5, 1, 0):
                raise PermissionError("Only CONNECT is supported")
            if kind == 1:
                host = socket.inet_ntop(socket.AF_INET, receive(sock, 4))
            elif kind == 4:
                host = socket.inet_ntop(socket.AF_INET6, receive(sock, 16))
            elif kind == 3:
                host = receive(sock, receive(sock, 1)[0]).decode("ascii")
            else:
                raise PermissionError("Unknown address type")
            port = struct.unpack("!H", receive(sock, 2))[0]
            with connect_destination(self.server.mode, host, port) as target:
                sock.sendall(b"\x05\x00\x00\x01" + b"\x00" * 6)
                greeted = False
                pump(sock, target)
        except (OSError, ValueError, UnicodeError) as exc:
            if greeted:
                try:
                    sock.sendall(bytes((5, failure_reply(exc), 0, 1)) + b"\x00" * 6)
                except OSError:
                    pass


class Relay(BoundedThreads, socketserver.TCPServer):
    allow_reuse_address = True

    def __init__(self, path: str, port: int = 8765):
        self.path = path
        self.slots = threading.BoundedSemaphore(MAX_CONNECTIONS)
        super().__init__(("127.0.0.1", port), RelayHandler)


class RelayHandler(socketserver.BaseRequestHandler):
    def handle(self):
        with socket.socket(socket.AF_UNIX) as target:
            target.settimeout(15)
            target.connect(self.server.path)
            pump(self.request, target)
