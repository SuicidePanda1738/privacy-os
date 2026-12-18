#!/usr/bin/env python3
"""TCP and UDP echo on the given addresses of the peer namespace ("the network").

One UDP socket per address, so a reply leaves from the address it was sent to.
"""

import selectors
import socket
import sys


def main(ports: list[int], addresses: list[str]) -> None:
    selector = selectors.DefaultSelector()
    for address in addresses:
        family = socket.AF_INET6 if ":" in address else socket.AF_INET
        for port in ports:
            for kind in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
                sock = socket.socket(family, kind)
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                sock.bind((address, port))
                if kind == socket.SOCK_STREAM:
                    sock.listen(64)
                selector.register(sock, selectors.EVENT_READ,
                                  "listen" if kind == socket.SOCK_STREAM else "udp")
    print("ready", flush=True)
    while True:
        for key, _ in selector.select():
            sock = key.fileobj
            try:
                if key.data == "listen":
                    conn, _ = sock.accept()
                    selector.register(conn, selectors.EVENT_READ, "tcp")
                elif key.data == "udp":
                    data, peer = sock.recvfrom(2048)
                    sock.sendto(data, peer)
                else:
                    data = sock.recv(2048)
                    if data:
                        sock.send(data)
                    else:
                        selector.unregister(sock)
                        sock.close()
            except OSError:
                if key.data == "tcp":
                    selector.unregister(sock)
                    sock.close()


if __name__ == "__main__":
    main([int(p) for p in sys.argv[1].split(",")], sys.argv[2:])
