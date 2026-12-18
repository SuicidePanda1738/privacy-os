"""A two-namespace laboratory for firewall tests.

    this namespace ("the computer under test")        peer namespace ("the network")
      lan0  10.77.0.2/24  fd77::2/64   <── veth ──>    up0   10.77.0.1/24  fd77::1/64
      tun0  10.99.0.2/24  fd99::2/64   <── veth ──>    tunp  10.99.0.1/24  fd99::1/64
      default route via lan0                            lo    203.0.113.10   2001:db8::10
      198.51.100.10, 2001:db8:99::10 via tun0                 198.51.100.10  2001:db8:99::10
                                                        echo service, TCP+UDP, ports 7000 53 67 51820

10.77.0.0/24 and fd77::/64 play the local network. 203.0.113.10 and
2001:db8::10 (documentation ranges) play the internet. tun0 plays a VPN tunnel
whose far side is 198.51.100.10 / 2001:db8:99::10; the tunnel's "endpoint" is
UDP 10.77.0.1:51820. Port 53 stands for a DNS server and 67 for a DHCP server.
Must run inside tests/netns/enter.sh.
"""

from __future__ import annotations

import atexit
import os
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
LAN4, LAN6 = "10.77.0.1", "fd77::1"
NET4, NET6 = "203.0.113.10", "2001:db8::10"
VPN4, VPN6 = "198.51.100.10", "2001:db8:99::10"
TUNNEL, ENDPOINT_PORT = "tun0", 51820
PORT, DNS_PORT, DHCP_PORT = 7000, 53, 67


def inside() -> bool:
    return os.environ.get("POS_NETNS") in ("root", "rootless")


def sh(*argv: str, check: bool = True, input: str | None = None) -> subprocess.CompletedProcess:
    return subprocess.run(argv, check=check, capture_output=True, text=True, input=input)


def own_cgroup() -> Path:
    relative = Path("/proc/self/cgroup").read_text().strip().split("::", 1)[1]
    return Path("/sys/fs/cgroup") / relative.lstrip("/")


def level(cgroup: Path) -> int:
    """Depth of a cgroup below the root, as nft's `socket cgroupv2 level N` counts it."""
    return len(cgroup.relative_to("/sys/fs/cgroup").parts)


def nft_path(cgroup: Path) -> str:
    return str(cgroup.relative_to("/sys/fs/cgroup"))


class Lab:
    def __init__(self) -> None:
        self.base = own_cgroup()
        self.peer: subprocess.Popen | None = None
        self.server: subprocess.Popen | None = None
        self._cgroups: list[Path] = []

    # ── topology ──────────────────────────────────────────────────────────
    def start(self) -> "Lab":
        try:
            return self._start()
        except BaseException:
            self.stop()
            raise

    def _start(self) -> "Lab":
        self.peer = subprocess.Popen(["unshare", "--net", "sleep", "infinity"],
                                     stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                     stderr=subprocess.DEVNULL)
        ours = os.readlink("/proc/self/ns/net")
        for _ in range(200):
            try:
                if os.readlink(f"/proc/{self.peer.pid}/ns/net") != ours:
                    break
            except OSError:
                pass
            time.sleep(0.01)
        pid = str(self.peer.pid)
        for stale in ("lan0", TUNNEL):         # a previous lab in this namespace
            sh("ip", "link", "del", stale, check=False)
        sh("ip", "link", "set", "lo", "up")
        sh("ip", "link", "add", "lan0", "type", "veth", "peer", "name", "up0", "netns", pid)
        sh("ip", "addr", "add", "10.77.0.2/24", "dev", "lan0")
        sh("ip", "-6", "addr", "add", "fd77::2/64", "dev", "lan0", "nodad")
        sh("ip", "link", "set", "lan0", "up")
        sh("ip", "link", "add", TUNNEL, "type", "veth", "peer", "name", "tunp", "netns", pid)
        sh("ip", "addr", "add", "10.99.0.2/24", "dev", TUNNEL)
        sh("ip", "-6", "addr", "add", "fd99::2/64", "dev", TUNNEL, "nodad")
        sh("ip", "link", "set", TUNNEL, "up")
        for argv in (["ip", "link", "set", "lo", "up"],
                     ["ip", "addr", "add", "10.77.0.1/24", "dev", "up0"],
                     ["ip", "-6", "addr", "add", "fd77::1/64", "dev", "up0", "nodad"],
                     ["ip", "link", "set", "up0", "up"],
                     ["ip", "addr", "add", "10.99.0.1/24", "dev", "tunp"],
                     ["ip", "-6", "addr", "add", "fd99::1/64", "dev", "tunp", "nodad"],
                     ["ip", "link", "set", "tunp", "up"],
                     ["ip", "addr", "add", f"{NET4}/32", "dev", "lo"],
                     ["ip", "-6", "addr", "add", f"{NET6}/128", "dev", "lo", "nodad"],
                     ["ip", "addr", "add", f"{VPN4}/32", "dev", "lo"],
                     ["ip", "-6", "addr", "add", f"{VPN6}/128", "dev", "lo", "nodad"]):
            self.in_peer(*argv)
        self.routes()
        # Counts what arrives at the peer for the "internet" addresses, however it got there.
        self.in_peer("nft", "-f", "-", input=f"""
table inet probe {{
	counter internet {{ }}
	counter frames {{ }}
	chain pre {{
		type filter hook prerouting priority -300; policy accept;
		iifname "up0" counter name "frames"
		ip daddr {NET4} counter name "internet"
		ip6 daddr {NET6} counter name "internet"
	}}
}}
""")
        self.server = subprocess.Popen(
            ["nsenter", "-t", pid, "-n", sys.executable, str(HERE / "echo_server.py"),
             f"{PORT},{DNS_PORT},{DHCP_PORT},{ENDPOINT_PORT}", LAN4, LAN6, NET4, NET6, VPN4, VPN6],
            stdout=subprocess.PIPE, text=True)
        assert self.server.stdout.readline().strip() == "ready"
        # Neighbour discovery on a fresh link takes a moment; start from a known state.
        for address in (LAN4, NET4, LAN6, NET6, VPN4, VPN6):
            for _ in range(20):
                if sh("ping", "-c1", "-W1", address, check=False).returncode == 0:
                    break
                time.sleep(0.1)
            else:
                raise RuntimeError(f"lab network is not usable: {address} does not answer\n"
                                   + sh("ip", "route", check=False).stdout
                                   + sh("ip", "-6", "route", check=False).stdout)
        return self

    def stop(self) -> None:
        for proc in (self.server, self.peer):
            if proc is not None:
                proc.kill()
                proc.wait()
                if proc.stdout is not None:
                    proc.stdout.close()
        self.server = self.peer = None
        for link in ("lan0", TUNNEL):          # removes both ends of each pair, synchronously
            sh("ip", "link", "del", link, check=False)
        sh("nft", "flush", "ruleset", check=False)
        for cgroup in reversed(self._cgroups):
            try:
                cgroup.rmdir()
            except OSError:
                pass

    def routes(self) -> None:
        """(Re)install what vanishes when a link goes down: IPv6 addresses and the routes."""
        for argv in (["ip", "-6", "addr", "replace", "fd77::2/64", "dev", "lan0", "nodad"],
                     ["ip", "-6", "addr", "replace", "fd99::2/64", "dev", TUNNEL, "nodad"],
                     ["ip", "route", "replace", "default", "via", LAN4],
                     ["ip", "-6", "route", "replace", "default", "via", LAN6],
                     ["ip", "route", "replace", VPN4, "via", "10.99.0.1", "dev", TUNNEL],
                     ["ip", "-6", "route", "replace", VPN6, "via", "fd99::1", "dev", TUNNEL]):
            sh(*argv, check=False)

    def in_peer(self, *argv: str, check: bool = True,
                input: str | None = None) -> subprocess.CompletedProcess:
        return sh("nsenter", "-t", str(self.peer.pid), "-n", *argv, check=check, input=input)

    def _counter(self, name: str) -> int:
        import json
        listing = json.loads(self.in_peer("nft", "-j", "list", "counter", "inet", "probe", name).stdout)
        return next(o["counter"]["packets"] for o in listing["nftables"] if "counter" in o)

    def internet_arrivals(self) -> int:
        """Packets that reached the peer addressed to the "internet"."""
        return self._counter("internet")

    def frames_on_lan(self) -> int:
        """IP packets of any kind the peer received on the LAN link."""
        return self._counter("frames")

    def link_frames(self) -> int:
        """Every frame the peer's LAN interface received, including ARP."""
        import json
        stats = json.loads(self.in_peer("ip", "-s", "-j", "link", "show", "up0").stdout)
        return stats[0]["stats64"]["rx"]["packets"]

    # ── applications ──────────────────────────────────────────────────────
    def cgroup(self, name: str) -> Path:
        path = self.base / name
        path.mkdir(parents=True, exist_ok=True)
        if path not in self._cgroups:
            self._cgroups.append(path)
        return path

    def reaches(self, cgroup: Path, kind: str, address: str, port: int = PORT,
                timeout: float = 1.0, source_port: int = 0) -> bool:
        """True if a process in `cgroup` gets an echo from address over tcp/udp."""
        done = sh(sys.executable, str(HERE / "probe.py"), str(cgroup), kind, address, str(port),
                  str(timeout), str(source_port), check=False)
        return done.returncode == 0

    def run_in(self, cgroup: Path, *argv: str) -> subprocess.CompletedProcess:
        """Run a command as a member of `cgroup`."""
        script = 'echo $$ > "$0/cgroup.procs" && exec "$@"'
        return sh("sh", "-c", script, str(cgroup), *argv, check=False)

    def hold(self, cgroup: Path, kind: str, address: str) -> "Held":
        return Held(cgroup, kind, address)

    # ── firewall ──────────────────────────────────────────────────────────
    def nft(self, text: str, check: bool = True) -> subprocess.CompletedProcess:
        return sh("nft", "-f", "-", input=text, check=check)


class Held:
    """A probe that keeps its socket open and acts on request."""

    def __init__(self, cgroup: Path, kind: str, address: str) -> None:
        self.proc = subprocess.Popen(
            [sys.executable, str(HERE / "probe.py"), str(cgroup), "hold", kind, address, str(PORT)],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        self.connected = self.proc.stdout.readline().strip() == "ok"

    def send(self) -> bool:
        self.proc.stdin.write("send\n")
        self.proc.stdin.flush()
        return self.proc.stdout.readline().strip() == "ok"

    def move(self, cgroup: Path) -> None:
        self.proc.stdin.write(f"move {cgroup}\n")
        self.proc.stdin.flush()
        assert self.proc.stdout.readline().strip() == "moved"

    def close(self) -> None:
        try:
            self.proc.stdin.write("quit\n")
            self.proc.stdin.flush()
        except OSError:
            pass
        self.proc.wait(timeout=5)
        for stream in (self.proc.stdin, self.proc.stdout):
            stream.close()


_shared: Lab | None = None


def shared() -> Lab:
    """One laboratory for the whole test run, torn down when the interpreter exits."""
    global _shared
    if _shared is None:
        _shared = Lab().start()
        atexit.register(_shared.stop)
    return _shared
