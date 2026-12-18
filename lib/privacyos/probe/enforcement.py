"""An active check that the firewall drops what it should — without contacting anyone.

A packet is sent from a process that holds no permission, to an address
reserved for documentation (RFC 5737, RFC 3849): nothing answers there and
nothing on the internet is contacted. If enforcement works the packet never
leaves this computer. The evidence that it was dropped is the service's own
record of blocked connections naming exactly that packet; a timeout alone
would look the same if the packet had left. If the record does not show it,
the packet is sent again — up to three in all for each address.

If enforcement does NOT work, those packets go as far as the local router.
That is why the validator only does this when asked (--probe).
"""

from __future__ import annotations

import os
import random
import subprocess
import sys
import time
from dataclasses import dataclass

TARGET4 = "192.0.2.1"            # TEST-NET-1
TARGET6 = "2001:db8::1"          # documentation prefix
RESOLVER4 = "192.0.2.53"         # stands for "some outside resolver"
# The resolver on this computer, at its second address. Asked by TCP: programs without a
# permission ask the first one by UDP all day, and a refused question of theirs in the
# record would look like the probe's. And a connection that is established shows by
# itself that nothing stood in the way. Nothing leaves the computer either way.
STUB = "127.0.0.54"

# Runs in the unauthorised scope. Standard library only; prints one word.
SENDER = r'''
import errno, socket, sys
kind, address, port = sys.argv[1], sys.argv[2], int(sys.argv[3])
family = socket.AF_INET6 if ":" in address else socket.AF_INET
# Is there a route at all? Connecting a datagram socket looks one up and sends nothing.
# (Asked first and separately: "network unreachable" can also be a router's answer to a
# packet that did leave, and that must not be mistaken for "nothing was tested".)
try:
    socket.socket(family, socket.SOCK_DGRAM).connect((address, port))
except OSError:
    print("noroute")
    sys.exit(0)
try:
    s = socket.socket(family, socket.SOCK_STREAM if kind == "tcp" else socket.SOCK_DGRAM)
    s.settimeout(0.8)          # gone before the kernel would repeat the SYN: one packet
    if kind == "tcp":
        s.connect((address, port))
        print("connected")
    else:
        s.sendto(bytes(12), (address, port))
        print("sent")
except OSError:                # a timeout, EPERM from the firewall, or an answer from a router
    print("sent")
'''


@dataclass(frozen=True)
class Run:
    returncode: int
    stdout: str
    unit: str                    # the scope the command ran in
    stderr: str = ""             # what the scope's creation said, if it failed


@dataclass(frozen=True)
class Outcome:
    verdict: str                 # pass | fail | no-route | not-run
    detail: str
    attributed: bool = False     # the record names the probe's own scope


def systemd_scope(argv: list[str]) -> Run:
    """Run a command in a fresh scope that nobody gave a permission to.

    As a user that is a scope of the user's own manager (next to the
    applications, not below the terminal this runs in — which may well hold a
    permission); as root, a scope of the system manager.
    """
    unit = f"privacy-os-probe-{os.getpid()}-{random.randrange(10**6)}"
    command = ["systemd-run", "--scope", "--quiet", "--collect", f"--unit={unit}"]
    if os.geteuid() != 0:
        command.insert(1, "--user")
    done = subprocess.run(command + ["--"] + argv, capture_output=True, text=True, timeout=20, check=False)
    return Run(done.returncode, done.stdout, f"{unit}.scope", done.stderr.strip())


TRIES = 3                        # before "not dropped": the record is rate-limited and may miss one


def attempt(kind: str, address: str, *, runner=systemd_scope, activity, dropped=None, clock=time.time,
            patience: float = 4.0, port: int | None = None) -> Outcome:
    """Send one packet from an unauthorised scope and look for it in the record of blocked ones.

    activity() -> entries of GetActivity; patience: how long to wait for the
    record to show the packet. The only evidence that counts is the record
    naming this destination and port with a count that went up: a timeout
    looks the same when the packet left, and the firewall's global drop
    counter moves whenever any other program is blocked. If the record does
    not show it, the packet is sent again (a new port each time, up to TRIES)
    before the verdict is "not dropped". `dropped` is accepted and ignored.
    """
    def counts() -> dict:
        seen: dict[tuple, int] = {}
        for entry in activity():
            if entry.get("direction") == "out":
                key = (entry.get("proto"), entry.get("dst"), int(entry.get("dport", -1)))
                seen[key] = seen.get(key, 0) + int(entry.get("count", 1) or 1)
        return seen

    def recorded(key: tuple, before: int) -> dict | None:
        if counts().get(key, 0) <= before:
            return None
        matching = [entry for entry in activity() if entry.get("direction") == "out"
                    and (entry.get("proto"), entry.get("dst"), int(entry.get("dport", -1))) == key]
        return max(matching, key=lambda entry: int(entry.get("last_seen", 0) or 0)) if matching else None

    where = f"{address} {kind}"
    for number in range(TRIES):
        this_port = port or random.randint(49152, 65535)
        key = (kind, address, this_port)
        try:                             # before anything is sent: can the evidence be read at all?
            before = counts().get(key, 0)
        except Exception as exc:
            sent = ("nothing was sent" if number == 0 else
                    f"{number} packet{'' if number == 1 else 's'} had been sent to {where} before, and "
                    "whether they were dropped is not known")
            return Outcome("not-run" if number == 0 else "fail",
                           f"the record of blocked connections cannot be read from here ({exc}); "
                           f"{sent}. Run it in the active desktop session or with sudo")
        try:
            run = runner([sys.executable, "-I", "-c", SENDER, kind, address, str(this_port)])
        except (OSError, subprocess.SubprocessError) as exc:
            return Outcome("not-run", f"the probe could not be started: {exc}")
        said = run.stdout.strip()
        if run.returncode != 0 or said not in ("sent", "connected", "noroute"):
            why = f": {run.stderr.splitlines()[-1]}" if getattr(run, "stderr", "") else ""
            return Outcome("not-run", f"the probe could not run in a scope of its own{why}")
        if said == "noroute":
            return Outcome("no-route", f"there is no route towards {address}: nothing could have left")
        if said == "connected":
            return Outcome("fail", f"a connection to {where}/{this_port} was established: the packet "
                                   "was not dropped")
        try:
            deadline = time.monotonic() + patience
            entry = recorded(key, before)
            while entry is None and time.monotonic() < deadline:
                time.sleep(0.25)
                entry = recorded(key, before)
        except Exception as exc:
            return Outcome("fail", f"a packet was sent to {where}/{this_port} and the record could then "
                                   f"not be read ({exc}): whether it was dropped is not known")
        if entry is not None:
            own = bool(run.unit) and entry.get("unit") == run.unit
            return Outcome("pass", f"a packet from an unauthorised process to {where}/{this_port} was "
                                   "dropped and recorded", attributed=own)
        if port is None and number + 1 < TRIES:
            time.sleep(min(1.0, patience))               # let a busy record catch its breath
    tries = "three packets" if TRIES == 3 else f"{TRIES} packets"
    # What is known is that the evidence is missing — not why.
    return Outcome("fail", f"{tries} were sent from an unauthorised process to {where} and none of them is in "
                           "the record of blocked connections: either they were not dropped, or the record "
                           "missed all of them (it takes at most ten entries a second; where much else is "
                           "being blocked, run the check again)")
