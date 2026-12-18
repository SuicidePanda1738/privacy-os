"""Properties of the generated script that can be checked without a kernel.

What the rules do to packets is tested in tests/netns/test_ruleset.py; these
tests pin the invariants a reviewer would look for in the text.
"""

import re
import unittest

from tests import ROOT  # noqa: F401
from privacyos.policy import ruleset
from privacyos.policy.model import Grant, Policy, PolicyError, Tunnel

APP = "user.slice/user-1000.slice/user@1000.service/app.slice/app-gnome-firefox-4242.scope"
RESOLVER = "system.slice/systemd-resolved.service"
EVERYTHING = dict(
    local_subnets=("192.168.7.0/24", "fd00:7::/64"), dns_servers=("192.168.7.1",),
    grants=(Grant(APP, "internet", timeout=300), Grant(RESOLVER, "dns")),
    tunnel=Tunnel("wg0", (("192.0.2.1", 51820),)), devices=("enp3s0",), bridges=("docker0",),
    log_group=3)


def render(mode: str, **settings) -> str:
    return ruleset.render(Policy(mode=mode, **settings))


def rules(text: str) -> list[str]:
    return [line.strip() for line in text.splitlines()]


class Shape(unittest.TestCase):
    def test_same_policy_same_text(self):
        self.assertEqual(render("controlled", **EVERYTHING), render("controlled", **EVERYTHING))

    def test_grant_order_does_not_change_the_text(self):
        a = render("controlled", grants=(Grant(APP, "internet"), Grant(RESOLVER, "dns")))
        b = render("controlled", grants=(Grant(RESOLVER, "dns"), Grant(APP, "internet")))
        self.assertEqual(a, b)

    def test_script_ends_with_a_newline(self):
        self.assertTrue(render("silent").endswith("}\n") or render("silent").endswith("\n"))

    def test_only_our_own_tables_are_named(self):
        for mode in ("silent", "local", "controlled", "vpn"):
            for line in rules(render(mode, **EVERYTHING)):
                if line.startswith(("table ", "delete table ")):
                    self.assertRegex(line, r"^(delete )?table (inet|arp|netdev) privacyos( \{)?$")

    def test_nothing_is_flushed(self):
        for mode in ("silent", "local", "controlled", "vpn"):
            self.assertNotIn("flush", render(mode, **EVERYTHING))

    def test_each_table_is_replaced_in_the_same_transaction(self):
        text = render("controlled", **EVERYTHING)
        for family in ("inet", "arp", "netdev"):
            self.assertIn(f"table {family} privacyos\ndelete table {family} privacyos\n", text)

    def test_an_invalid_policy_is_never_rendered(self):
        with self.assertRaises(PolicyError):
            render("controlled", grants=(Grant('a"\n\taccept\n"', "internet"),))


class DefaultDeny(unittest.TestCase):
    def test_every_base_chain_drops_by_default(self):
        for mode in ("silent", "local", "controlled", "vpn"):
            hooks = [l for l in rules(render(mode, **EVERYTHING)) if l.startswith("type filter hook")]
            self.assertGreaterEqual(len(hooks), 3)
            for hook in hooks:
                self.assertIn("policy drop;", hook, f"{mode}: {hook}")

    def test_silent_mode_accepts_loopback_and_nothing_else(self):
        accepts = [l for l in rules(render("silent", **EVERYTHING)) if "accept" in l]
        self.assertEqual(sorted(accepts), ['iifname "lo" accept', 'oifname "lo" accept'])

    def test_silent_mode_drops_at_the_link_layer_on_listed_devices(self):
        text = render("silent", devices=("enp3s0", "wlp2s0"))
        self.assertIn('hook egress device "enp3s0" priority filter; policy drop;', text)
        self.assertIn('hook egress device "wlp2s0" priority filter; policy drop;', text)
        self.assertIn("table arp privacyos {", text)

    def test_other_modes_remove_the_link_layer_tables(self):
        text = render("controlled", **EVERYTHING)
        self.assertNotIn("table arp privacyos {", text)
        self.assertNotIn("table netdev privacyos {", text)
        self.assertIn("delete table netdev privacyos", text)

    def test_no_rule_accepts_established_traffic_wholesale(self):
        for mode in ("local", "controlled", "vpn"):
            for line in rules(render(mode, **EVERYTHING)):
                if "ct state" in line:
                    self.assertRegex(line, r"icmp(v6)? type", f"{mode}: {line}")

    def test_every_application_rule_names_a_cgroup_set(self):
        allowed_without_cgroup = re.compile(
            r'^(oifname "lo"|iifname "lo"|udp sport 6[78] |ip6 saddr fe80::/10 |ip6 hoplimit 255 icmpv6 '
            r'|icmpv6 type |ct state (related|established) icmp|iifname "docker0" oifname "docker0" '
            r'|[io]ifname != "wg0" ip [sd]addr 192\.0\.2\.1 udp [sd]port 51820 )')
        for mode in ("local", "controlled", "vpn"):
            for line in rules(render(mode, **EVERYTHING)):
                if line.endswith(" accept") and not allowed_without_cgroup.match(line):
                    self.assertIn("socket cgroupv2 level", line, f"{mode}: {line}")

    def test_forwarding_is_denied_except_inside_a_listed_bridge(self):
        text = render("controlled", bridges=("docker0",))
        forward = text[text.index("chain forward"):]
        self.assertIn('iifname "docker0" oifname "docker0" accept', forward)
        self.assertEqual(forward.count("accept"), 1)


class Permissions(unittest.TestCase):
    def test_temporary_grants_carry_a_kernel_timeout(self):
        text = render("controlled", grants=(Grant(APP, "internet", timeout=300),))
        self.assertIn(f'"{APP}" timeout 300s', text)

    def test_grants_are_grouped_by_cgroup_depth(self):
        text = render("controlled", grants=(Grant(APP, "internet"), Grant(RESOLVER, "dns")))
        self.assertIn("set cg5_internet {", text)
        self.assertIn("set cg2_dns {", text)
        self.assertIn("socket cgroupv2 level 5 @cg5_internet accept", text)

    def test_local_mode_never_gives_unrestricted_reach(self):
        for line in rules(render("local", **EVERYTHING)):
            if "socket cgroupv2" in line:
                self.assertRegex(line, r"@local[46] ", line)

    def test_vpn_mode_binds_every_application_rule_to_the_tunnel(self):
        for line in rules(render("vpn", **EVERYTHING)):
            if "socket cgroupv2" in line:
                self.assertRegex(line, r'^[io]ifname "wg0" ', line)

    def test_the_tunnels_own_packets_may_leave_where_a_tunnel_can_be_used(self):
        endpoint = 'oifname != "wg0" ip daddr 192.0.2.1 udp dport 51820 accept'
        answer = 'iifname != "wg0" ip saddr 192.0.2.1 udp sport 51820 accept'
        for mode in ("vpn", "controlled"):                  # otherwise it could never shake hands
            text = render(mode, **EVERYTHING)
            self.assertIn(endpoint, text, mode)
            self.assertIn(answer, text, mode)
        for mode in ("local", "silent"):                    # the endpoint is not the local network
            self.assertNotIn("192.0.2.1", render(mode, **EVERYTHING), mode)
        self.assertNotIn("51820", render("controlled", grants=(Grant(APP, "internet"),)))   # no tunnel, no rule

    def test_devices_whose_names_differ_only_in_punctuation_get_chains_of_their_own(self):
        from privacyos.policy import ruleset
        names = ("eth0.1", "eth0_1", "eth0-1", "eth0@1", "eth01")
        chains = [ruleset._chain_suffix(name) for name in names]
        self.assertEqual(len(set(chains)), len(names), chains)
        for chain in chains:
            self.assertRegex(chain, r"^[A-Za-z0-9_]+\Z")
        text = render("silent", devices=("eth0.1", "eth0_1"))
        self.assertEqual(text.count("hook egress device"), 2)

    def test_tunnel_permission_without_a_tunnel_produces_no_rule(self):
        text = render("controlled", grants=(Grant(APP, "vpn"),))
        self.assertNotIn("socket cgroupv2", text)

    def test_silent_mode_ignores_every_grant(self):
        text = render("silent", **EVERYTHING)
        self.assertNotIn("socket cgroupv2", text)
        self.assertNotIn(APP, text)

    def test_dropped_packets_are_counted(self):
        text = render("controlled")
        for name in ("dropped_out", "dropped_in", "dropped_forward"):
            self.assertIn(f'counter name "{name}"', text)

    def test_logging_is_off_unless_a_group_is_given(self):
        self.assertNotIn("log group", render("controlled"))
        self.assertIn("log group 3", render("controlled", log_group=3))


class NameLookups(unittest.TestCase):
    """The resolver answers on this computer, so "everything on loopback is open" would let
    a program without a permission have names looked up — and the lookup leaves the computer."""

    STUBS = ("127.0.0.53", "127.0.0.54")

    def chain(self, text: str, name: str) -> list[str]:
        lines = text.splitlines()
        start = lines.index(f"\tchain {name} {{")
        return [line.strip() for line in lines[start + 1:lines.index("\t}", start)]]

    def test_asking_the_resolver_is_decided_before_loopback_is_opened(self):
        output = self.chain(render("controlled", resolver_stubs=self.STUBS, **EVERYTHING), "output")
        jump = ('oifname "lo" ip daddr { 127.0.0.53, 127.0.0.54 } meta l4proto { tcp, udp } '
                'th dport 53 jump resolver')
        self.assertIn(jump, output)
        self.assertLess(output.index(jump), output.index('oifname "lo" accept'))

    def test_the_question_is_judged_where_it_is_sent_and_nowhere_else(self):
        text = render("controlled", resolver_stubs=self.STUBS, **EVERYTHING)
        self.assertEqual(text.count("jump resolver"), 1)
        self.assertEqual(self.chain(text, "input")[1], 'iifname "lo" accept')

    def test_only_what_holds_a_permission_may_ask(self):
        text = render("controlled", resolver_stubs=self.STUBS, **EVERYTHING)
        resolver = self.chain(text, "resolver")
        self.assertEqual([line for line in resolver if line.endswith(" accept")],
                         ["socket cgroupv2 level 5 @cg5_internet accept"])
        # The chain ends by dropping: a packet that fell off its end would go back to
        # "loopback is open" and be accepted.
        self.assertEqual(resolver[-1], "drop")

    def test_it_needs_nothing_of_the_kernel_that_the_rest_of_the_rules_do_not(self):
        """An independent read: "reject" lives in a kernel module of its own. Were that
        missing at a start of the computer, the rules would be refused, and what the
        firewall falls back to is everything blocked. A drop tells the sender on this
        computer just the same (the kernel answers the send with "not permitted")."""
        text = render("controlled", resolver_stubs=self.STUBS, **EVERYTHING)
        self.assertNotIn("reject", text)

    def test_a_refused_lookup_is_counted_and_logged_like_any_blocked_packet(self):
        resolver = self.chain(render("controlled", resolver_stubs=self.STUBS, **EVERYTHING), "resolver")
        self.assertIn('counter name "dropped_out"', resolver)
        self.assertTrue(any(line.startswith("limit rate") and 'prefix "privacyos-out "' in line
                            for line in resolver), resolver)

    def test_the_resolvers_own_permission_is_not_one_for_asking_it(self):
        text = render("controlled", resolver_stubs=self.STUBS, grants=(Grant(RESOLVER, "dns"),))
        self.assertFalse([line for line in self.chain(text, "resolver") if "accept" in line])

    def test_a_permission_that_reaches_nothing_in_this_mode_does_not_resolve_either(self):
        text = render("local", resolver_stubs=self.STUBS, grants=(Grant(APP, "vpn"),))
        self.assertFalse([line for line in self.chain(text, "resolver") if "accept" in line])
        text = render("controlled", resolver_stubs=self.STUBS, grants=(Grant(APP, "vpn"),))   # no tunnel
        self.assertFalse([line for line in self.chain(text, "resolver") if "accept" in line])

    def test_every_kind_that_reaches_something_may_ask(self):
        other = APP.replace("firefox", "files")
        text = render("controlled", resolver_stubs=self.STUBS, local_subnets=("192.168.7.0/24",),
                      tunnel=Tunnel("wg0", (("192.0.2.1", 51820),)),
                      grants=(Grant(APP, "vpn"), Grant(other, "local")))
        accepts = [line for line in self.chain(text, "resolver") if "accept" in line]
        self.assertEqual(accepts, ["socket cgroupv2 level 5 @cg5_local accept",
                                   "socket cgroupv2 level 5 @cg5_vpn accept"])

    def test_without_stub_addresses_loopback_is_as_open_as_before(self):
        text = render("controlled", **EVERYTHING)
        self.assertNotIn("resolver", text)
        self.assertNotIn("reject", text)

    def test_radio_silence_and_the_boot_placeholder_have_no_such_chain(self):
        self.assertNotIn("resolver", render("silent", resolver_stubs=self.STUBS, **EVERYTHING))
        self.assertNotIn("resolver", ruleset.render_boot())

    def test_only_addresses_of_this_computer_itself_are_taken(self):
        for bad in ("192.168.7.1", "::1", "127.0.0.53/8", "localhost", 53):
            with self.assertRaises(PolicyError, msg=repr(bad)):
                render("controlled", resolver_stubs=(bad,))


class BootRuleset(unittest.TestCase):
    """What is loaded before the network starts, when a profile enforces a mode at boot."""

    def test_it_accepts_loopback_and_nothing_else(self):
        accepts = [l for l in rules(ruleset.render_boot()) if "accept" in l]
        self.assertEqual(sorted(accepts), ['iifname "lo" accept', 'oifname "lo" accept'])

    def test_it_names_nothing_that_may_not_exist_yet_at_boot(self):
        text = ruleset.render_boot()
        for absent in ("socket cgroupv2", "egress", "device ", ".slice", ".scope", ".service"):
            self.assertNotIn(absent, text)

    def test_it_is_recognisable_as_the_boot_placeholder(self):
        self.assertIn('comment "Privacy OS network policy: boot"', ruleset.render_boot())

    def test_it_is_the_same_every_time(self):
        self.assertEqual(ruleset.render_boot(), ruleset.render_boot())


class Removal(unittest.TestCase):
    def test_removal_script_deletes_only_our_tables(self):
        text = ruleset.render_removal()
        self.assertEqual(text.count("delete table"), 3)
        for line in rules(text):
            self.assertRegex(line, r"^(delete )?table (inet|arp|netdev) privacyos$")


if __name__ == "__main__":
    unittest.main()
