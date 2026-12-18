#!/usr/bin/env python3
"""Network client used by the namespace tests. It stands in for "an application".

    probe.py CGROUP tcp|udp ADDRESS PORT [TIMEOUT [SOURCE_PORT]]   one exchange; exit 0 if echoed
    probe.py CGROUP hold tcp|udp ADDRESS PORT        connect, then obey stdin:
        send            one exchange on the open socket  -> "ok" | "fail <why>"
        move CGROUP     move this process to another cgroup -> "moved"
        quit

The process first moves itself into CGROUP (a cgroup v2 directory), so the
socket it then creates belongs to that cgroup.
"""

import socket
import sys


def enter(cgroup: str) -> None:
    with open(f"{cgroup}/cgroup.procs", "w") as handle:
        handle.write("0")


def connect(kind: str, address: str, port: int, timeout: float, source_port: int = 0) -> socket.socket:
    family = socket.AF_INET6 if ":" in address else socket.AF_INET
    sock = socket.socket(family, socket.SOCK_STREAM if kind == "tcp" else socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    if source_port:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind(("", source_port))
    sock.connect((address, port))
    return sock


_counter = 0


def exchange(sock: socket.socket) -> None:
    """Send a fresh token and wait for its echo.

    Earlier tokens may still arrive (TCP retransmits what a firewall dropped
    once the path opens again), so read until this one shows up.
    """
    global _counter
    _counter += 1
    token = b"<%d>" % _counter
    sock.send(token)
    seen = b""
    while token not in seen:
        data = sock.recv(256)
        if not data:
            raise OSError("closed by peer")
        seen += data


def main(argv: list[str]) -> int:
    cgroup, action = argv[0], argv[1]
    enter(cgroup)
    if action in ("tcp", "udp"):
        timeout = float(argv[4]) if len(argv) > 4 else 1.5
        source_port = int(argv[5]) if len(argv) > 5 else 0
        try:
            exchange(connect(action, argv[2], int(argv[3]), timeout, source_port))
        except OSError as exc:
            print(f"fail {exc}")
            return 1
        print("ok")
        return 0
    if action == "hold":
        try:
            sock = connect(argv[2], argv[3], int(argv[4]), 1.5)
            exchange(sock)
        except OSError as exc:
            print(f"fail {exc}", flush=True)
            return 1
        print("ok", flush=True)
        for line in sys.stdin:
            words = line.split()
            if not words or words[0] == "quit":
                break
            if words[0] == "send":
                try:
                    exchange(sock)
                    print("ok", flush=True)
                except OSError as exc:
                    print(f"fail {exc}", flush=True)
            elif words[0] == "move":
                enter(words[1])
                print("moved", flush=True)
        return 0
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
