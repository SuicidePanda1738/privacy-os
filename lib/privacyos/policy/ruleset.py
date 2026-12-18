"""The nftables script a Policy stands for.

render(policy) returns one script that replaces our tables in a single
transaction. It never touches a table it does not own, and it is a pure
function: the same policy always gives the same text, so the kernel state can
be compared with what was intended.

How it enforces (each point is exercised against a real kernel by
tests/netns/test_ruleset.py):

* Default deny. The output, input and forward chains drop whatever no rule
  accepted. Loopback is always open.
* Applications are identified by the cgroup their *socket* was created in
  (`socket cgroupv2 level N`), looked up in sets of authorised cgroups. A
  cgroup that is in no set matches nothing: unknown software is denied without
  a rule being written for it. Child cgroups share their parent's entry.
* No blanket "established" rule. Each packet of a flow is matched again, in
  both directions, so removing a set element stops a running connection.
* Temporary permissions are set elements with a timeout the kernel enforces.
* The mode decides what a permission is worth (see _FLOWS): an "internet"
  permission reaches only approved subnets in Local Network Only, and only the
  tunnel in VPN Only.
* Radio Silence additionally drops ARP and, on the listed devices, every
  outgoing frame at the link layer (which also covers packet sockets).
* Loopback is open, with one exception: the resolver's own addresses on it
  (127.0.0.53). A question put there leaves the computer — the resolver asks
  upstream on the asker's behalf. So only what holds a permission that reaches
  something may ask; everyone else is refused at once, counted and logged.

Known limits, by construction:
* Connections *to* this computer are not accepted (a listening socket's
  handshake reply carries no cgroup). Loopback is unaffected.
* The tunnel endpoint rule and the DHCP rules match addresses and ports, not
  an application: the kernel's WireGuard socket and DHCP's packet sockets have
  no application cgroup.
* The resolver can also be asked over its local sockets (D-Bus, Varlink), which
  no packet filter sees. The C library's lookups do not go that way here.
"""

from __future__ import annotations

from .model import Grant, Policy

TABLE = "privacyos"
DNS_PORTS = "{ 53, 853 }"

# kind of permission -> what it may reach in each mode
#   any     every destination
#   local   approved local subnets
#   tunnel  whatever is routed into the tunnel interface
#   dns     configured DNS servers, DNS ports  (+local / +tunnel narrow it further)
_FLOWS = {
    "local":      {"internet": "local", "local": "local", "dns": "dns+local"},
    "controlled": {"internet": "any", "local": "local", "vpn": "tunnel", "dns": "dns"},
    "vpn":        {"internet": "tunnel", "vpn": "tunnel", "dns": "dns+tunnel"},
    "silent":     {},
}

_ND_OUT = "{ nd-router-solicit, nd-neighbor-solicit, nd-neighbor-advert }"
_ND_IN = "{ nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert }"
_MLD_OUT = "{ mld-listener-report, mld2-listener-report, mld-listener-done }"
_ICMP_ERRORS = "{ destination-unreachable, time-exceeded, parameter-problem }"
_ICMP6_ERRORS = "{ destination-unreachable, packet-too-big, time-exceeded, parameter-problem }"


def set_name(level: int, kind: str) -> str:
    return f"cg{level}_{kind}"


def _elements(items: list[str]) -> list[str]:
    if not items:
        return []
    return ["elements = { " + ",\n\t\t             ".join(items) + " }"]


def _block(kind: str, name: str, body: list[str]) -> list[str]:
    return [f"\t{kind} {name} {{"] + [f"\t\t{line}" for line in body] + ["\t}"]


def _grant_sets(grants: tuple[Grant, ...]) -> dict[tuple[int, str], list[str]]:
    sets: dict[tuple[int, str], list[str]] = {}
    for grant in sorted(grants, key=lambda g: (g.level, g.kind, g.cgroup)):
        timeout = f" timeout {grant.timeout}s" if grant.timeout is not None else ""
        sets.setdefault((grant.level, grant.kind), []).append(f'"{grant.cgroup}"{timeout}')
    return sets


def _flow_rules(policy: Policy, direction: str, sets: dict) -> list[str]:
    """Accept rules for authorised cgroups, for one direction (out|in)."""
    address = "daddr" if direction == "out" else "saddr"
    port = "dport" if direction == "out" else "sport"
    ifname = "oifname" if direction == "out" else "iifname"
    tunnel = policy.tunnel.interface if policy.tunnel else None
    flows = _FLOWS[policy.mode]
    rules: list[str] = []
    for (level, kind) in sorted(sets):
        reach = flows.get(kind)
        if reach is None:
            continue
        who = f"socket cgroupv2 level {level} @{set_name(level, kind)}"
        base, *narrow = reach.split("+")
        via = ""
        if base == "tunnel" or "tunnel" in narrow:
            if tunnel is None:
                continue                      # no tunnel: the permission reaches nothing
            via = f'{ifname} "{tunnel}" '
        if base == "any" or base == "tunnel":
            rules.append(f"{via}{who} accept")
        elif base == "local":
            rules.append(f"ip {address} @local4 {who} accept")
            rules.append(f"ip6 {address} @local6 {who} accept")
        elif base == "dns":
            for family, version in (("ip", 4), ("ip6", 6)):
                local = f"{family} {address} @local{version} " if "local" in narrow else ""
                rules.append(f"{via}{family} {address} @dns{version} {local}"
                             f"meta l4proto {{ tcp, udp }} th {port} {DNS_PORTS} {who} accept")
    return rules


def _reaches_something(policy: Policy, kind: str) -> bool:
    """Is a permission of this kind worth anything under this policy?"""
    reach = _FLOWS[policy.mode].get(kind)
    if reach is None:
        return False
    return policy.tunnel is not None or "tunnel" not in reach.split("+")


def _resolver_chain(policy: Policy, sets: dict) -> list[str]:
    """Who may put a question to the resolver on this computer. See the module text."""
    rules = [f"socket cgroupv2 level {level} @{set_name(level, kind)} accept"
             for (level, kind) in sorted(sets)
             if kind != "dns" and _reaches_something(policy, kind)]
    # Dropped here, at the end of this chain: back in the output chain the packet would be
    # accepted as loopback. The asker still learns at once — the kernel answers the send of
    # a datagram that a rule on this computer dropped with "operation not permitted". (No
    # "reject": that is a kernel module of its own, and rules that cannot be loaded at a
    # start of the computer end in everything being blocked.)
    return rules + _tail(policy, "out") + ["drop"]


def _link_rules(direction: str) -> list[str]:
    """What an interface needs to obtain and keep an address. No application data."""
    if direction == "out":
        return [
            "udp sport 68 udp dport 67 accept",
            "ip6 saddr fe80::/10 udp sport 546 udp dport 547 accept",
            f"ip6 hoplimit 255 icmpv6 type {_ND_OUT} accept",
            f"icmpv6 type {_MLD_OUT} accept",
        ]
    return [
        "udp sport 67 udp dport 68 accept",
        "ip6 saddr fe80::/10 udp sport 547 udp dport 546 accept",
        f"ip6 hoplimit 255 icmpv6 type {_ND_IN} accept",
        "ip6 saddr fe80::/10 icmpv6 type mld-listener-query accept",
        # Errors and echo replies belonging to a flow that was allowed out.
        f"ct state related icmp type {_ICMP_ERRORS} accept",
        f"ct state related icmpv6 type {_ICMP6_ERRORS} accept",
        "ct state established icmp type echo-reply accept",
        "ct state established icmpv6 type echo-reply accept",
    ]


def _endpoint_rules(policy: Policy, direction: str) -> list[str]:
    """The tunnel's own encrypted packets to and from its endpoint.

    Needed wherever a connected tunnel may carry anything: in VPN Only, and in
    Controlled Internet (where a "VPN only" permission, or a tunnel that routes
    everything, would otherwise wait for a handshake that can never leave).
    Not in Local Network Only: the endpoint is not the local network.
    """
    if policy.mode not in ("vpn", "controlled") or policy.tunnel is None:
        return []
    address = "daddr" if direction == "out" else "saddr"
    port = "dport" if direction == "out" else "sport"
    ifname = "oifname" if direction == "out" else "iifname"
    rules = []
    for host, number in sorted(policy.tunnel.endpoints):
        family = "ip6" if ":" in host else "ip"
        rules.append(f'{ifname} != "{policy.tunnel.interface}" {family} {address} {host} '
                     f"udp {port} {number} accept")
    return rules


def _tail(policy: Policy, direction: str) -> list[str]:
    rules = []
    if policy.log_group is not None:
        rules.append(f'limit rate 10/second burst 20 packets log group {policy.log_group} '
                     f'prefix "privacyos-{direction} "')
    rules.append(f'counter name "dropped_{direction}"')
    return rules


def _inet_table(policy: Policy, label: str | None = None) -> list[str]:
    silent = policy.mode == "silent"
    sets = {} if silent else _grant_sets(policy.grants)
    lines = [f"table inet {TABLE} {{", f'\tcomment "Privacy OS network policy: {label or policy.mode}"']
    for name in ("dropped_out", "dropped_in", "dropped_forward"):
        lines += [f"\tcounter {name} {{", "\t}"]
    if not silent:
        for version in (4, 6):
            kind = "ipv4_addr" if version == 4 else "ipv6_addr"
            lines += _block("set", f"local{version}", [f"type {kind}", "flags interval", "auto-merge"]
                            + _elements(policy.subnets(version)))
            lines += _block("set", f"dns{version}", [f"type {kind}"] + _elements(policy.dns(version)))
        for (level, kind), members in sorted(sets.items()):
            lines += _block("set", set_name(level, kind),
                            ["type cgroupsv2", "flags timeout"] + _elements(members))

    stubs = [] if silent else policy.stubs()
    if stubs:
        lines += _block("chain", "resolver", _resolver_chain(policy, sets))
    for direction, hook, ifname in (("out", "output", "oifname"), ("in", "input", "iifname")):
        body = [f"type filter hook {hook} priority filter; policy drop;"]
        if stubs and direction == "out":
            body.append(f'oifname "lo" ip daddr {{ {", ".join(stubs)} }} '
                        "meta l4proto { tcp, udp } th dport 53 jump resolver")
        body.append(f'{ifname} "lo" accept')
        if not silent:
            body += _link_rules(direction)
            body += _endpoint_rules(policy, direction)
            body += _flow_rules(policy, direction, sets)
        lines += _block("chain", hook, body + _tail(policy, direction))

    forward = ["type filter hook forward priority filter; policy drop;"]
    if not silent:
        forward += [f'iifname "{bridge}" oifname "{bridge}" accept' for bridge in sorted(policy.bridges)]
    lines += _block("chain", "forward", forward + _tail(policy, "forward"))
    return lines + ["}"]


def _replace(family: str, body: list[str] | None) -> list[str]:
    """Statements that atomically replace (body) or remove (None) one of our tables."""
    lines = [f"table {family} {TABLE}", f"delete table {family} {TABLE}"]
    return lines + (body or [])


def render(policy: Policy) -> str:
    """The complete script for `nft -f`: replaces every Privacy OS table at once."""
    policy.validate()
    lines = ["# Generated by Privacy OS. Changes made here are overwritten."]
    lines += _replace("inet", _inet_table(policy))
    arp = netdev = None
    if policy.mode == "silent":
        arp = [f"table arp {TABLE} {{"]
        for hook in ("input", "output"):
            arp += _block("chain", hook, [f"type filter hook {hook} priority filter; policy drop;"])
        arp.append("}")
        if policy.devices:
            netdev = [f"table netdev {TABLE} {{"]
            for device in sorted(policy.devices):
                netdev += _block("chain", f"egress_{_chain_suffix(device)}", [
                    f'type filter hook egress device "{device}" priority filter; policy drop;'])
            netdev.append("}")
    lines += _replace("arp", arp)
    lines += _replace("netdev", netdev)
    return "\n".join(lines) + "\n"


def render_boot() -> str:
    """The ruleset loaded before the network starts: everything but loopback is dropped.

    It is static — no device, no cgroup, nothing that may not exist yet that
    early — and it is labelled "boot", so the policy service recognises it as
    a placeholder and replaces it with the configured mode when it starts.
    """
    lines = ["# Generated by Privacy OS. Loaded before the network starts (the early boot firewall unit)."]
    lines += _replace("inet", _inet_table(Policy(mode="silent"), label="boot"))
    return "\n".join(lines) + "\n"


def _chain_suffix(device: str) -> str:
    """A chain name for a device: letters and digits as they are, everything else as _XX.

    Two devices never share one ("eth0.1" and "eth0_1" used to), which would
    make the whole table fail to load.
    """
    return "".join(ch if ch.isascii() and ch.isalnum() else f"_{ord(ch):02x}" for ch in device)


def render_removal() -> str:
    """Script that removes every Privacy OS table (and nothing else)."""
    lines: list[str] = []
    for family in ("inet", "arp", "netdev"):
        lines += _replace(family, None)
    return "\n".join(lines) + "\n"
