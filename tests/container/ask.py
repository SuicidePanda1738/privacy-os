#!/usr/bin/env python3
"""One question to the resolver on this computer (127.0.0.53), for the rehearsal.

Exit status: 0 an answer came; 3 refused at once — what the firewall does to a unit
without a permission: the kernel tells the sender on the spot ("operation not
permitted" when the packet is sent, or "connection refused" when it reads); 4 no
answer within four seconds; 5 anything else. The name asked for is "localhost",
which systemd-resolved answers by itself: nothing leaves the container.
"""

import socket
import sys

QUERY = (b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"
         b"\x09localhost\x00\x00\x01\x00\x01")

sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.settimeout(4)
try:
    sock.connect(("127.0.0.53", 53))
    sock.send(QUERY)
    sock.recv(512)
except (PermissionError, ConnectionRefusedError):
    sys.exit(3)
except TimeoutError:
    sys.exit(4)
except OSError:
    sys.exit(5)
sys.exit(0)
