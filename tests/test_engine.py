"""Decisions of the policy engine, with the kernel and the hardware replaced by recorders.

What the resulting policies do to packets is covered by tests/netns. Here the
question is which policy the engine asks for, in which order it acts, and
what it reports.
"""

import unittest
from unittest import mock

from tests import ROOT  # noqa: F401
from privacyos.policy.engine import Engine, EngineError
from privacyos.policy.firewall import Applied, FirewallError
from privacyos.policy.model import Policy, PolicyError

FIREFOX = "user.slice/user-1000.slice/user@1000.service/app.slice/app-gnome-firefox-10.scope"
FIREFOX2 = "user.slice/user-1000.slice/user@1000.service/app.slice/app-gnome-firefox-11.scope"
FILES = "user.slice/user-1000.slice/user@1000.service/app.slice/app-gnome-files-20.scope"
RESOLVER = "system.slice/systemd-resolved.service"
SNAPD = "system.slice/snapd.service"


class Clock:
    def __init__(self):
        self.now = 1_000_000.0

    def __call__(self):
        return self.now

    def advance(self, seconds):
        self.now += seconds


class Firewall:
    def __init__(self, log):
        self.log, self.policies, self.applied = log, [], None
        self.verdict, self.fail, self.degrade = (True, ""), False, ""

    def apply(self, policy: Policy):
        policy.validate()
        if self.fail:
            raise FirewallError("no ruleset could be loaded")
        self.log.append(f"firewall:{policy.mode}")
        self.policies.append(policy)
        effective = Policy(mode="silent") if self.degrade else policy
        self.applied = Applied(policy, effective, (), self.degrade, 0.0, {})
        return self.applied

    def panic(self):
        if self.fail:
            raise FirewallError("no ruleset could be loaded")
        self.log.append("firewall:panic")
        self.applied = Applied(Policy(mode="silent"), Policy(mode="silent"), (), "", 0.0, {})
        return self.applied

    def verify(self):
        self.verifications = getattr(self, "verifications", 0) + 1
        return self.verdict if self.applied else (False, "no policy has been applied by this service")

    def state(self):
        # kernel_mode: what an earlier run, or the unit that runs before the network, left there.
        left = getattr(self, "kernel_mode", None)
        return {"present": self.applied is not None or left is not None, "mode": left,
                "dropped": {"out": 7, "in": 1}}

    def remove(self):
        self.log.append("firewall:remove")
        self.applied = None


class Links:
    def __init__(self, log):
        self.log, self.up = log, {"enp3s0": True, "wlp2s0": True}

    def names(self):
        return sorted(self.up)

    def bridges(self):
        return ["docker0"]

    def enabled(self, name):
        return self.up[name]

    def set_enabled(self, name, enabled):
        self.log.append(f"link:{name}:{'up' if enabled else 'down'}")
        self.up[name] = enabled


class Radios:
    def __init__(self, log):
        self.log, self.blocked = log, {"wifi": False, "bluetooth": False}

    def kinds(self):
        return sorted(self.blocked)

    def enabled(self, radio):
        return not self.blocked[radio]

    def set_enabled(self, radio, enabled):
        self.log.append(f"radio:{radio}:{'on' if enabled else 'off'}")
        self.blocked[radio] = not enabled


class Watchdog:
    """Stands for the independent timer that undoes a change if this service hangs."""

    def __init__(self, log):
        self.log, self.armed = log, None

    def arm(self, seconds, restore):
        self.log.append(f"watchdog:arm:{seconds}")
        self.armed = (seconds, restore)

    def update(self, restore):
        if self.armed is not None:
            self.armed = (self.armed[0], restore)

    def disarm(self):
        self.log.append("watchdog:disarm")
        self.armed = None


class Apps:
    def __init__(self):
        self.running = {"firefox": [FIREFOX], "org.gnome.Nautilus": [FILES]}
        self.system = {RESOLVER, SNAPD}

    def cgroups(self, app_id):
        return list(self.running.get(app_id, []))

    def known(self):
        return {"firefox": "Firefox", "org.gnome.Nautilus": "Files", "org.gnome.TextEditor": "Text Editor"}

    def exists(self, cgroup):
        return cgroup in self.system


SETTINGS = {
    "approved_local_subnets": ["192.168.7.0/24"],
    "maintenance": {"max_minutes": 240, "cgroups": [SNAPD, "system.slice/packagekit.service"]},
    "resolver_cgroups": [RESOLVER],
    "dns_servers": ["192.168.7.1"],
    "containers_internal": True,
}


class Case(unittest.TestCase):
    settings = SETTINGS

    def setUp(self):
        self.log, self.clock = [], Clock()
        self.firewall, self.links = Firewall(self.log), Links(self.log)
        self.radios, self.apps = Radios(self.log), Apps()
        self.watchdog = Watchdog(self.log)
        self.engine = Engine(firewall=self.firewall, links=self.links, radios=self.radios,
                             apps=self.apps, settings=self.settings, clock=self.clock,
                             watchdog=self.watchdog)

    @property
    def policy(self) -> Policy:
        return self.firewall.policies[-1]

    def grants(self) -> dict:
        return {g.cgroup: (g.kind, g.timeout) for g in self.policy.grants}


class Modes(Case):
    def test_nothing_is_enforced_until_a_mode_is_chosen(self):
        status = self.engine.status()
        self.assertEqual((status["mode"], status["firewall"], status["enforced"], status["internet"]),
                         ("none", "inactive", False, "open"))
        self.assertEqual(self.firewall.policies, [])

    def test_choosing_a_mode_applies_its_policy(self):
        self.engine.set_mode("controlled")
        self.assertEqual(self.policy.mode, "controlled")
        self.assertEqual(self.policy.local_subnets, ("192.168.7.0/24",))
        self.assertEqual(self.policy.bridges, ("docker0",))
        status = self.engine.status()
        self.assertEqual((status["mode"], status["firewall"], status["enforced"], status["internet"]),
                         ("controlled", "active", True, "controlled"))
        self.assertEqual(status["error"], "")

    def test_local_mode_reports_the_internet_as_blocked(self):
        self.engine.set_mode("local")
        self.assertEqual(self.engine.status()["internet"], "blocked")

    def test_an_unknown_mode_is_refused(self):
        for mode in ("open", "none", "maintenance", "", "CONTROLLED"):
            with self.assertRaises(EngineError, msg=mode):
                self.engine.set_mode(mode)
        self.assertEqual(self.firewall.policies, [])

    def test_vpn_mode_is_refused_while_no_tunnel_is_configured(self):
        with self.assertRaises(EngineError):
            self.engine.set_mode("vpn")
        self.assertEqual(self.engine.status()["mode"], "none")

    def test_radio_silence_blocks_first_and_then_switches_everything_off(self):
        self.engine.set_mode("silent")
        self.assertEqual(self.log[0], "firewall:silent")
        self.assertEqual(sorted(self.log[1:]), ["link:enp3s0:down", "link:wlp2s0:down",
                                                "radio:bluetooth:off", "radio:wifi:off"])
        self.assertEqual(self.policy.devices, ("enp3s0", "wlp2s0"))

    def test_leaving_radio_silence_switches_nothing_back_on(self):
        self.engine.set_mode("silent")
        del self.log[:]
        self.engine.set_mode("local")
        self.assertEqual(self.log, ["firewall:local"])

    def test_if_the_firewall_cannot_load_the_mode_does_not_change(self):
        self.engine.set_mode("local")
        self.firewall.fail = True
        with self.assertRaises(EngineError):
            self.engine.set_mode("controlled")
        self.assertEqual(self.engine.status()["mode"], "local")

    def test_a_degraded_load_is_tried_again_and_not_left_as_it_fell(self):
        """Found by an independent read: the kernel refused the full ruleset once, the mode
        was loaded without the permissions — and stayed that way, because nothing about the
        policy had changed. An authorised terminal stayed offline until something else did."""
        self.firewall.degrade = "the full ruleset was refused; the mode is enforced without application permissions"
        self.engine.set_mode("controlled")
        self.engine.confirm_change()
        self.assertFalse(self.engine.status()["enforced"])
        loads = len(self.firewall.policies)
        self.engine.tick(verify=False)                  # the cheap tick in between leaves it
        self.assertEqual(len(self.firewall.policies), loads)
        self.engine.tick()                              # still refused: tried, still said
        self.assertEqual(len(self.firewall.policies), loads + 1)
        self.assertFalse(self.engine.status()["enforced"])
        self.firewall.degrade = ""                      # whatever was in the way is gone
        heard = []
        self.engine.on_change(lambda: heard.append(self.engine.status()["enforced"]))
        self.engine.tick()
        status = self.engine.status()
        self.assertEqual((status["enforced"], status["error"]), (True, ""))
        self.assertEqual(heard, [True])                 # and the front ends hear of it
        loads = len(self.firewall.policies)
        self.engine.tick()                              # in order again: nothing is loaded for nothing
        self.assertEqual(len(self.firewall.policies), loads)

    def test_a_degraded_load_is_never_reported_as_enforced(self):
        self.firewall.degrade = "the mode's ruleset was refused; everything is blocked"
        self.engine.set_mode("controlled")
        status = self.engine.status()
        self.assertFalse(status["enforced"])
        self.assertIn("refused", status["error"])

    def test_a_ruleset_changed_behind_our_back_is_reported_and_repaired(self):
        self.engine.set_mode("controlled")
        self.firewall.verdict = (False, "inet chain output differs from the applied policy")
        status = self.engine.status()
        self.assertEqual((status["enforced"], status["firewall"]), (False, "error"))
        self.assertIn("output", status["error"])
        self.firewall.verdict = (True, "")
        applied_before = len(self.firewall.policies)
        self.firewall.verdict = (False, "table inet privacyos is missing")
        self.engine.tick()
        self.assertEqual(len(self.firewall.policies), applied_before + 1)

    def test_cheap_ticks_follow_applications_without_reading_the_kernel_tables(self):
        self.engine.set_mode("controlled")
        self.engine.set_app_permission("firefox", "internet", {})
        self.firewall.verifications = 0
        self.apps.running["firefox"] = [FIREFOX2]
        self.engine.tick(verify=False)
        self.assertEqual(self.firewall.verifications, 0)
        self.assertIn(FIREFOX2, self.grants())            # the restarted application is still followed

    def test_a_permission_given_before_any_mode_is_counted_and_waits(self):
        # Seen on the first real use: the grant was accepted, the status said 0.
        self.engine.set_app_permission("firefox", "internet", {})
        status = self.engine.status()
        self.assertEqual((status["mode"], status["enforced"], status["authorized_apps"]), ("none", False, 1))
        self.assertEqual(self.firewall.policies, [])
        self.engine.set_mode("controlled")
        self.assertEqual(self.grants()[FIREFOX], ("internet", None))

    def test_deactivating_removes_the_tables_and_says_so(self):
        self.engine.set_mode("controlled")
        self.engine.deactivate()
        self.assertEqual(self.log[-1], "firewall:remove")
        status = self.engine.status()
        self.assertEqual((status["mode"], status["enforced"], status["firewall"]), ("none", False, "inactive"))


class Permissions(Case):
    def setUp(self):
        super().setUp()
        self.engine.set_mode("controlled")

    def test_no_application_holds_a_permission_by_default(self):
        self.assertEqual(self.policy.grants, ())
        self.assertEqual(self.engine.status()["authorized_apps"], 0)

    def test_granting_authorises_every_running_instance(self):
        self.apps.running["firefox"] = [FIREFOX, FIREFOX2]
        self.engine.set_app_permission("firefox", "internet", {})
        self.assertEqual(self.grants()[FIREFOX], ("internet", None))
        self.assertEqual(self.grants()[FIREFOX2], ("internet", None))
        self.assertEqual(self.engine.status()["authorized_apps"], 1)

    def test_levels_map_to_what_the_firewall_understands(self):
        self.engine.set_app_permission("org.gnome.Nautilus", "local", {})
        self.assertEqual(self.grants()[FILES], ("local", None))
        self.engine.set_app_permission("org.gnome.Nautilus", "vpn", {})
        self.assertEqual(self.grants()[FILES], ("vpn", None))

    def test_the_resolver_may_query_only_while_some_application_is_authorised(self):
        self.assertNotIn(RESOLVER, self.grants())
        self.engine.set_app_permission("firefox", "internet", {})
        self.assertEqual(self.grants()[RESOLVER], ("dns", None))
        self.assertEqual(self.policy.dns_servers, ("192.168.7.1",))
        self.engine.set_app_permission("firefox", "blocked", {})
        self.assertNotIn(RESOLVER, self.grants())

    def test_blocking_removes_the_grant(self):
        self.engine.set_app_permission("firefox", "internet", {})
        self.engine.set_app_permission("firefox", "blocked", {})
        self.assertNotIn(FIREFOX, self.grants())

    def test_a_temporary_permission_is_given_to_the_kernel_with_its_remaining_time(self):
        self.engine.set_app_permission("firefox", "internet", {"duration_minutes": 5})
        self.assertEqual(self.grants()[FIREFOX], ("internet", 300))
        self.clock.advance(120)
        self.engine.set_app_permission("org.gnome.Nautilus", "local", {})      # any re-render
        self.assertEqual(self.grants()[FIREFOX], ("internet", 180))

    def test_an_expired_temporary_permission_is_forgotten(self):
        self.engine.set_app_permission("firefox", "internet", {"duration_minutes": 5})
        self.clock.advance(301)
        self.engine.tick()
        self.assertNotIn(FIREFOX, self.grants())
        listed = {p["app_id"]: p for p in self.engine.list_app_permissions()}
        self.assertEqual(listed["firefox"]["level"], "blocked")

    def test_a_permission_waits_for_an_application_that_is_not_running(self):
        self.engine.set_app_permission("org.gnome.TextEditor", "internet", {})
        self.assertEqual([g for g in self.grants() if "TextEditor" in g], [])
        scope = FILES.replace("files-20", "org.gnome.TextEditor-30")
        self.apps.running["org.gnome.TextEditor"] = [scope]
        self.engine.tick()
        self.assertEqual(self.grants()[scope], ("internet", None))

    def test_a_restarted_application_keeps_its_permission(self):
        self.engine.set_app_permission("firefox", "internet", {})
        self.apps.running["firefox"] = [FIREFOX2]
        self.engine.tick()
        self.assertEqual(set(self.grants()) - {RESOLVER}, {FIREFOX2})

    def test_nothing_is_reloaded_while_nothing_changes(self):
        self.engine.set_app_permission("firefox", "internet", {})
        count = len(self.firewall.policies)
        self.engine.tick()
        self.engine.tick()
        self.assertEqual(len(self.firewall.policies), count)

    def test_bad_requests_are_refused(self):
        for app_id, level, options in (
                ("firefox", "everything", {}), ("fire fox", "internet", {}), ("", "internet", {}),
                ('a"b', "internet", {}), ("firefox", "internet", {"duration_minutes": 0}),
                ("firefox", "internet", {"duration_minutes": 99999}),
                ("firefox", "internet", {"until": "forever"}),
                ("firefox", "internet", {"surprise": 1})):
            with self.assertRaises(EngineError, msg=(app_id, level, options)):
                self.engine.set_app_permission(app_id, level, options)

    def test_the_list_shows_every_known_application(self):
        self.engine.set_app_permission("firefox", "internet", {"duration_minutes": 5})
        listed = {p["app_id"]: p for p in self.engine.list_app_permissions()}
        self.assertEqual(set(listed), {"firefox", "org.gnome.Nautilus", "org.gnome.TextEditor"})
        self.assertEqual((listed["firefox"]["level"], listed["firefox"]["temporary"]), ("internet", True))
        self.assertEqual(listed["firefox"]["expires"], int(self.clock.now) + 300)
        self.assertEqual(listed["firefox"]["name"], "Firefox")
        self.assertEqual(listed["org.gnome.Nautilus"]["level"], "blocked")

    def test_a_permission_is_worth_nothing_in_radio_silence(self):
        self.engine.set_app_permission("firefox", "internet", {})
        self.engine.set_mode("silent")
        self.assertEqual(self.policy.grants, ())
        self.assertEqual(self.engine.status()["authorized_apps"], 0)


class SingleScopes(Case):
    TAB = "ptyxis-spawn-0a0b.scope"

    def test_one_scope_can_be_authorised_by_its_unit_name(self):
        path = f"user.slice/user-1000.slice/user@1000.service/app.slice/{self.TAB}"
        self.apps.running[f"unit:{self.TAB}"] = [path]
        self.engine.set_mode("controlled")
        self.engine.set_app_permission(f"unit:{self.TAB}", "internet", {})
        self.assertEqual(self.grants()[path], ("internet", None))

    def test_unit_ids_cannot_carry_a_path_or_odd_characters(self):
        for bad in ("unit:", "unit:../x.scope", "unit:a/b.scope", 'unit:a"b.scope', "unit:a b.scope"):
            with self.assertRaises(EngineError, msg=bad):
                self.engine.set_app_permission(bad, "internet", {})


class LocalNetwork(Case):
    def test_approved_subnets_can_be_replaced(self):
        self.engine.set_mode("local")
        self.engine.set_local_subnets(["10.1.0.0/16", "fd00:1::/64"])
        self.assertEqual(self.policy.local_subnets, ("10.1.0.0/16", "fd00:1::/64"))
        self.assertEqual(self.engine.status()["local_subnets"], ["10.1.0.0/16", "fd00:1::/64"])

    def test_bad_subnets_are_refused_and_change_nothing(self):
        self.engine.set_mode("local")
        for bad in (["0.0.0.0/0"], ["10.1.0.9/16"], ["example.org"], ["10.0.0.0/8; accept"]):
            with self.assertRaises(EngineError, msg=bad):
                self.engine.set_local_subnets(bad)
        self.assertEqual(self.policy.local_subnets, ("192.168.7.0/24",))

    def test_dns_servers_can_follow_the_live_resolver_configuration(self):
        current = ["192.168.7.1"]
        engine = Engine(firewall=self.firewall, links=self.links, radios=self.radios, apps=self.apps,
                        settings=dict(SETTINGS, dns_servers=lambda: current), clock=self.clock)
        engine.set_mode("controlled")
        engine.set_app_permission("firefox", "internet", {})
        self.assertEqual(self.policy.dns_servers, ("192.168.7.1",))
        current[:] = ["10.9.9.9", "fe80::1%eth0", "not an address"]
        engine.tick()
        self.assertEqual(self.policy.dns_servers, ("10.9.9.9",))


class Maintenance(Case):
    def test_it_opens_the_package_services_for_a_limited_time(self):
        self.engine.set_mode("controlled")
        self.engine.start_maintenance(15)
        self.assertEqual(self.grants()[SNAPD], ("internet", 900))
        self.assertNotIn("system.slice/packagekit.service", self.grants())    # not running
        self.assertEqual(self.grants()[RESOLVER], ("dns", 900))
        status = self.engine.status()
        self.assertEqual((status["mode"], status["previous_mode"], status["maintenance_remaining"],
                          status["internet"]), ("maintenance", "controlled", 900, "maintenance"))

    def test_from_local_mode_applications_stay_capped_at_the_local_network(self):
        self.engine.set_mode("local")
        self.engine.set_app_permission("firefox", "internet", {})
        self.engine.start_maintenance(15)
        self.assertEqual(self.policy.mode, "controlled")
        self.assertEqual(self.grants()[FIREFOX], ("local", None))
        self.assertEqual(self.grants()[SNAPD], ("internet", 900))

    def test_it_ends_by_itself_and_restores_the_previous_mode(self):
        self.engine.set_mode("local")
        self.engine.start_maintenance(15)
        self.clock.advance(901)
        self.engine.tick()
        self.assertEqual(self.policy.mode, "local")
        self.assertNotIn(SNAPD, self.grants())
        status = self.engine.status()
        self.assertEqual((status["mode"], status["maintenance_remaining"]), ("local", 0))

    def test_it_can_be_stopped_early(self):
        self.engine.set_mode("controlled")
        self.engine.start_maintenance(15)
        self.engine.stop_maintenance()
        self.assertNotIn(SNAPD, self.grants())
        self.assertEqual(self.engine.status()["mode"], "controlled")

    def test_changing_the_mode_ends_it(self):
        self.engine.set_mode("controlled")
        self.engine.start_maintenance(15)
        self.engine.set_mode("local")
        self.assertNotIn(SNAPD, self.grants())
        self.assertEqual(self.engine.status()["maintenance_remaining"], 0)

    def test_it_is_refused_where_it_makes_no_sense(self):
        with self.assertRaises(EngineError):
            self.engine.start_maintenance(15)             # nothing is enforced yet
        self.engine.set_mode("silent")
        with self.assertRaises(EngineError):
            self.engine.start_maintenance(15)
        self.engine.set_mode("controlled")
        for minutes in (0, -1, 241, 10 ** 6):
            with self.assertRaises(EngineError, msg=minutes):
                self.engine.start_maintenance(minutes)


class Emergency(Case):
    def test_it_blocks_first_and_then_switches_everything_off(self):
        self.engine.set_mode("controlled")
        self.engine.set_app_permission("firefox", "internet", {"duration_minutes": 5})
        self.engine.start_maintenance(15)
        del self.log[:]
        self.engine.emergency_disconnect()
        self.assertEqual(self.log[0], "firewall:panic")
        self.assertEqual(sorted(self.log[1:5]), ["link:enp3s0:down", "link:wlp2s0:down",
                                                 "radio:bluetooth:off", "radio:wifi:off"])
        status = self.engine.status()
        self.assertEqual((status["mode"], status["maintenance_remaining"], status["authorized_apps"]),
                         ("silent", 0, 0))
        self.assertEqual(self.policy.mode, "silent")

    def test_it_works_before_any_mode_was_chosen(self):
        self.engine.emergency_disconnect()
        self.assertEqual(self.engine.status()["mode"], "silent")
        self.assertFalse(any(self.links.up.values()))

    def test_interfaces_go_down_even_when_the_firewall_cannot_be_loaded(self):
        self.firewall.fail = True
        with self.assertRaises(EngineError):
            self.engine.emergency_disconnect()
        self.assertFalse(any(self.links.up.values()))
        self.assertTrue(all(self.radios.blocked.values()))
        status = self.engine.status()
        self.assertFalse(status["enforced"])
        self.assertNotEqual(status["error"], "")

    def test_it_proceeds_whatever_goes_wrong_with_the_firewall(self):
        def broken():
            raise RuntimeError("unexpected")
        self.firewall.panic = broken
        with self.assertRaises(EngineError):
            self.engine.emergency_disconnect()
        self.assertFalse(any(self.links.up.values()))
        self.assertTrue(all(self.radios.blocked.values()))

    def test_an_oddly_named_interface_cannot_prevent_radio_silence(self):
        self.links.up["we!rd0"] = True
        self.engine.set_mode("silent")
        self.assertEqual(self.policy.devices, ("enp3s0", "wlp2s0"))     # not expressible in a rule …
        self.assertFalse(self.links.up["we!rd0"])                        # … but switched off all the same
        self.engine.emergency_disconnect()
        self.assertEqual(self.engine.status()["mode"], "silent")

    def test_temporary_permissions_do_not_survive_it(self):
        self.engine.set_mode("controlled")
        self.engine.set_app_permission("firefox", "internet", {"duration_minutes": 5})
        self.engine.emergency_disconnect()
        self.engine.set_mode("controlled")
        self.assertNotIn(FIREFOX, self.grants())


class TimedRollback(Case):
    """On a development machine a change that can cut the connection undoes itself
    unless it is confirmed."""
    settings = dict(SETTINGS, rollback={"confirm_timeout_seconds": 60})

    def test_without_the_setting_changes_are_final(self):
        engine = Engine(firewall=self.firewall, links=self.links, radios=self.radios, apps=self.apps,
                        settings=SETTINGS, clock=self.clock, watchdog=self.watchdog)
        engine.set_mode("local")
        self.assertEqual(engine.status()["rollback_remaining"], 0)
        self.assertIsNone(self.watchdog.armed)

    def test_a_mode_change_starts_a_countdown_and_arms_the_independent_timer(self):
        self.engine.set_mode("local")
        self.assertEqual(self.engine.status()["rollback_remaining"], 60)
        seconds, restore = self.watchdog.armed
        self.assertGreater(seconds, 60)               # the backstop fires after our own deadline
        self.assertEqual(restore["mode"], "none")
        self.assertLess(self.log.index("watchdog:arm:%d" % seconds), self.log.index("firewall:local"))

    def test_confirming_keeps_the_change(self):
        self.engine.set_mode("local")
        self.engine.confirm_change()
        self.clock.advance(600)
        self.engine.tick()
        status = self.engine.status()
        self.assertEqual((status["mode"], status["rollback_remaining"]), ("local", 0))
        self.assertIsNone(self.watchdog.armed)

    def test_an_unconfirmed_first_activation_is_removed_again(self):
        self.engine.set_mode("controlled")
        self.clock.advance(61)
        self.engine.tick()
        self.assertEqual(self.log[-2:], ["firewall:remove", "watchdog:disarm"])
        status = self.engine.status()
        self.assertEqual((status["mode"], status["enforced"], status["rollback_remaining"]),
                         ("none", False, 0))

    def test_an_unconfirmed_change_returns_to_the_confirmed_mode(self):
        self.engine.set_mode("local")
        self.engine.confirm_change()
        self.engine.set_mode("controlled")
        self.clock.advance(61)
        self.engine.tick()
        self.assertEqual(self.engine.status()["mode"], "local")
        self.assertEqual(self.policy.mode, "local")

    def test_radios_are_given_back_before_links(self):
        # A Wi-Fi link cannot be brought up while its radio is blocked (RF-kill).
        self.engine.set_mode("silent")
        del self.log[:]
        self.engine.revert_change()
        given = [entry for entry in self.log if entry.endswith((":on", ":up"))]
        self.assertEqual(sorted(given), ["link:enp3s0:up", "link:wlp2s0:up", "radio:bluetooth:on", "radio:wifi:on"])
        self.assertLess(max(given.index("radio:wifi:on"), given.index("radio:bluetooth:on")),
                        min(given.index("link:enp3s0:up"), given.index("link:wlp2s0:up")))

    def test_one_thing_that_does_not_come_back_does_not_stop_the_rest(self):
        self.engine.set_mode("local")
        self.engine.confirm_change()
        self.engine.set_mode("silent")
        real_link, real_radio = self.links.set_enabled, self.radios.set_enabled

        def link(name, enabled):
            if name == "enp3s0" and enabled:
                raise RuntimeError("RTNETLINK answers: Network is down")
            real_link(name, enabled)

        def radio(kind, enabled):
            if kind == "bluetooth" and enabled:
                raise RuntimeError("rfkill failed")
            real_radio(kind, enabled)
        with mock.patch.object(self.links, "set_enabled", side_effect=link), \
                mock.patch.object(self.radios, "set_enabled", side_effect=radio):
            self.clock.advance(61)
            self.engine.tick()                            # the trial ends here; nothing may escape
        self.assertTrue(self.links.up["wlp2s0"])
        self.assertFalse(self.radios.blocked["wifi"])
        self.assertIsNone(self.watchdog.armed)            # the timer must not fire on top of this
        status = self.engine.status()
        self.assertEqual((status["mode"], status["enforced"], status["rollback_remaining"]), ("local", True, 0))
        self.assertEqual(status["error"], "")             # the firewall is as it should be
        self.assertIn("enp3s0", status["notice"])         # and what did not come back is said
        self.assertIn("bluetooth", status["notice"])

    def test_the_notice_goes_with_the_next_change_of_mode(self):
        self.engine.set_mode("silent")
        with mock.patch.object(self.links, "set_enabled", side_effect=RuntimeError("no")):
            self.engine.revert_change()
        self.assertTrue(self.engine.status()["notice"])
        self.engine.set_mode("local")
        self.assertEqual(self.engine.status()["notice"], "")

    def test_the_independent_timer_is_told_what_was_in_force_before(self):
        self.engine.set_mode("controlled")
        self.engine.confirm_change()
        self.apps.running["firefox"] = [FIREFOX]
        self.engine.set_app_permission("firefox", "internet", {})
        self.engine.emergency_disconnect()
        _seconds, record = self.watchdog.armed
        self.assertEqual(record["mode"], "controlled")
        before = record["state"]
        self.assertEqual((before["mode"], before["trial"]), ("controlled", None))
        self.assertEqual(before["permissions"]["firefox"]["level"], "internet")
        # and a service that starts from it is back where the user was
        other = Engine(firewall=Firewall([]), links=self.links, radios=self.radios, apps=self.apps,
                       settings=self.settings, clock=self.clock)
        other.import_state(before)
        self.assertEqual(other.status()["mode"], "controlled")

    def test_a_trial_survives_a_restart_with_its_record_intact(self):
        self.engine.set_mode("controlled")
        self.engine.confirm_change()
        self.engine.set_mode("silent")
        saved = self.engine.export_state()
        other = Engine(firewall=Firewall([]), links=self.links, radios=self.radios, apps=self.apps,
                       settings=self.settings, clock=self.clock)
        other.import_state(saved)
        other.revert_change()
        self.assertEqual(other.status()["mode"], "controlled")

    def test_what_the_timer_would_resume_follows_what_happens_during_the_trial(self):
        # The engine's own undo keeps restrictions made meanwhile. So must the timer's record.
        self.engine.set_mode("controlled")
        self.engine.confirm_change()
        self.apps.running["firefox"] = [FIREFOX]
        self.engine.set_app_permission("firefox", "internet", {"duration_minutes": 30})
        self.engine.set_app_permission("org.gnome.Nautilus", "local", {})
        self.engine.start_maintenance(10)
        self.engine.emergency_disconnect()                   # drops what was temporary
        record = self.watchdog.armed[1]["state"]
        self.assertEqual(record["mode"], "controlled")
        self.assertNotIn("firefox", record["permissions"])   # as after the engine's own undo
        self.assertEqual(record["maintenance_until"], 0)
        self.assertIsNone(record["trial"])
        self.engine.set_app_permission("org.gnome.Nautilus", "blocked", {})    # a restriction during the trial
        record = self.watchdog.armed[1]["state"]
        self.assertNotIn("org.gnome.Nautilus", record["permissions"])
        # and it is what the engine's own undo gives
        self.engine.revert_change()
        after = self.engine.export_state()
        self.assertEqual((after["mode"], sorted(after["permissions"])), ("controlled", sorted(record["permissions"])))

    def test_undoing_back_into_radio_silence_switches_nothing_on(self):
        self.engine.set_mode("silent")
        self.engine.confirm_change()
        self.engine.emergency_disconnect()                   # a new trial, from Radio Silence
        self.links.up["enp3s0"] = True                       # something came on and the hold took it off
        self.radios.blocked["wifi"] = False
        self.engine.tick()
        del self.log[:]
        self.engine.revert_change()
        self.assertEqual([e for e in self.log if e.endswith((":up", ":on"))], [])
        self.assertEqual(self.engine.status()["mode"], "silent")

    def test_reverting_also_gives_back_what_radio_silence_switched_off_later(self):
        self.engine.set_mode("silent")
        self.links.up["enx0a1b2c3d4e5f"] = True        # plugged in while the change is on trial
        self.radios.blocked["wifi"] = False            # and a radio switched on behind the service
        self.engine.tick()
        self.assertFalse(self.links.up["enx0a1b2c3d4e5f"])
        self.engine.revert_change()
        self.assertTrue(self.links.up["enx0a1b2c3d4e5f"])
        self.assertEqual(self.radios.blocked, {"wifi": False, "bluetooth": False})
        self.assertEqual(self.log.count("link:enp3s0:up"), 1)      # nothing is given back twice

    def test_radio_silence_gives_back_what_it_switched_off(self):
        self.links.up["wlp2s0"] = False               # was already off before the change
        self.engine.set_mode("silent")
        self.assertFalse(self.links.up["enp3s0"])
        self.clock.advance(61)
        self.engine.tick()
        self.assertTrue(self.links.up["enp3s0"])
        self.assertFalse(self.links.up["wlp2s0"])      # stays as the user had it
        self.assertEqual(self.radios.blocked, {"wifi": False, "bluetooth": False})
        self.assertEqual(self.engine.status()["mode"], "none")

    def test_emergency_disconnect_is_undone_the_same_way(self):
        self.engine.emergency_disconnect()
        self.assertEqual(self.engine.status()["rollback_remaining"], 60)
        self.engine.revert_change()
        self.assertTrue(all(self.links.up.values()))
        self.assertEqual(self.engine.status()["mode"], "none")

    def test_further_changes_keep_the_original_restore_point(self):
        self.engine.set_mode("local")
        self.clock.advance(30)
        self.engine.set_mode("controlled")
        self.assertEqual(self.engine.status()["rollback_remaining"], 60)     # countdown restarts
        self.clock.advance(61)
        self.engine.tick()
        self.assertEqual(self.engine.status()["mode"], "none")

    def test_the_countdown_never_reads_zero_while_a_change_is_still_on_trial(self):
        self.engine.set_mode("local")
        self.clock.advance(60.5)                  # past the deadline, before the next tick
        self.assertGreaterEqual(self.engine.status()["rollback_remaining"], 1)
        self.engine.tick()
        self.assertEqual(self.engine.status()["rollback_remaining"], 0)

    def test_deactivating_ends_the_trial(self):
        self.engine.set_mode("local")
        self.engine.deactivate()
        self.assertEqual(self.engine.status()["rollback_remaining"], 0)
        self.assertIsNone(self.watchdog.armed)
        self.clock.advance(120)
        self.engine.tick()
        self.assertEqual(self.engine.status()["mode"], "none")

    def test_without_the_independent_timer_the_change_is_not_made(self):
        def broken(seconds, restore):
            raise RuntimeError("systemd-run failed")
        self.watchdog.arm = broken
        with self.assertRaises(EngineError) as caught:
            self.engine.set_mode("local")
        self.assertIn("rollback timer", str(caught.exception))
        self.assertEqual(self.firewall.policies, [])
        self.assertEqual(self.engine.status()["mode"], "none")

    def test_an_emergency_does_not_wait_for_the_independent_timer(self):
        def broken(seconds, restore):
            raise RuntimeError("systemd-run failed")
        self.watchdog.arm = broken
        self.engine.emergency_disconnect()
        self.assertEqual(self.engine.status()["mode"], "silent")
        self.assertFalse(any(self.links.up.values()))

    def test_reverting_is_possible_at_once(self):
        self.engine.set_mode("local")
        self.engine.revert_change()
        self.assertEqual(self.engine.status()["mode"], "none")
        self.assertIsNone(self.watchdog.armed)

    def test_confirming_or_reverting_nothing_is_harmless(self):
        self.engine.confirm_change()
        self.engine.revert_change()
        self.assertEqual(self.log, [])

    def test_a_change_that_failed_to_load_leaves_no_countdown(self):
        self.firewall.fail = True
        with self.assertRaises(EngineError):
            self.engine.set_mode("local")
        self.assertEqual(self.engine.status()["rollback_remaining"], 0)
        self.assertIsNone(self.watchdog.armed)


class SurvivingARestart(Case):
    """The service can stop and start again (upgrade, crash) without forgetting decisions.

    State is plain data handed to a second engine. It is meant for a file
    under /run: it survives a restart of the service, not a reboot.
    """
    settings = dict(SETTINGS, rollback={"confirm_timeout_seconds": 60})

    def restarted(self) -> Engine:
        import json
        state = json.loads(json.dumps(self.engine.export_state()))     # as it would come from a file
        self.firewall2 = Firewall(self.log)
        self.firewall2.applied = self.firewall.applied                 # the kernel kept its rules
        engine = Engine(firewall=self.firewall2, links=self.links, radios=self.radios, apps=self.apps,
                        settings=self.settings, clock=self.clock, watchdog=self.watchdog)
        engine.import_state(state)
        return engine

    def grants2(self) -> dict:
        return {g.cgroup: (g.kind, g.timeout) for g in self.firewall2.policies[-1].grants}

    def other_profile(self, profile: str) -> Engine:
        return Engine(firewall=Firewall(self.log), links=self.links, radios=self.radios, apps=self.apps,
                      settings=self.settings, clock=self.clock, profile=profile)

    def test_state_whose_rules_cannot_be_loaded_is_taken_over_all_the_same(self):
        """Found by the review: the engine took such a state over and then raised, so the
        service logged "saved state not used" about a state it was using — and went on to
        treat the start as one after a restart of the computer."""
        self.engine.set_mode("controlled")
        self.engine.confirm_change()
        self.engine.set_app_permission("firefox", "internet", {})
        state = self.engine.export_state()
        firewall = Firewall(self.log)
        firewall.fail = True
        engine = Engine(firewall=firewall, links=self.links, radios=self.radios, apps=self.apps,
                        settings=self.settings, clock=self.clock, watchdog=self.watchdog)
        engine.import_state(state)                                    # must not raise
        status = engine.status()
        self.assertEqual((engine.mode, status["authorized_apps"]), ("controlled", 1))
        self.assertFalse(status["enforced"])
        self.assertIn("no ruleset could be loaded", status["error"])    # the firewall's own words
        firewall.fail = False
        engine.tick()                                                  # and it is tried again
        self.assertTrue(engine.status()["enforced"])

    def test_nor_does_anything_unforeseen_while_loading_them_undo_that(self):
        self.engine.set_mode("controlled")
        self.engine.confirm_change()
        state = self.engine.export_state()
        engine = Engine(firewall=Firewall(self.log), links=self.links, radios=self.radios, apps=self.apps,
                        settings=self.settings, clock=self.clock, watchdog=self.watchdog)
        real = self.links.names

        def failing():
            raise RuntimeError("the ip tool did not answer")
        self.links.names = failing
        try:
            engine.import_state(state)                                # must not raise
        finally:
            self.links.names = real
        self.assertEqual(engine.mode, "controlled")
        self.assertIn("did not answer", engine.status()["error"])

    def test_decisions_made_under_one_profile_are_not_resumed_under_another(self):
        # e.g. the production profile installed over a development installation in the same boot:
        # it must start as production starts, not in whatever development was left in.
        self.engine.set_mode("controlled")
        self.engine.confirm_change()
        saved = self.engine.export_state()
        self.assertEqual(saved["profile"], "development")
        production = self.other_profile("production")
        with self.assertRaises(EngineError):
            production.import_state(saved)
        self.assertEqual(production.status()["mode"], "none")           # untouched: start-up decides

    def test_state_from_a_version_that_recorded_no_profile_is_only_taken_in_development(self):
        self.engine.set_mode("controlled")
        self.engine.confirm_change()
        saved = self.engine.export_state()
        del saved["profile"]
        self.other_profile("development").import_state(saved)           # an upgrade keeps the mode
        with self.assertRaises(EngineError):
            self.other_profile("production").import_state(saved)

    def test_mode_and_permissions_come_back(self):
        self.engine.set_mode("controlled")
        self.engine.confirm_change()
        self.engine.set_app_permission("firefox", "internet", {})
        engine = self.restarted()
        self.assertEqual(engine.status()["mode"], "controlled")
        self.assertEqual(self.grants2()[FIREFOX], ("internet", None))
        self.assertEqual(engine.status()["authorized_apps"], 1)

    def test_a_temporary_permission_keeps_its_original_end(self):
        self.engine.set_mode("controlled")
        self.engine.confirm_change()
        self.engine.set_app_permission("firefox", "internet", {"duration_minutes": 5})
        self.clock.advance(200)
        self.restarted()
        self.assertEqual(self.grants2()[FIREFOX], ("internet", 100))

    def test_a_permission_that_ran_out_meanwhile_is_not_restored(self):
        self.engine.set_mode("controlled")
        self.engine.confirm_change()
        self.engine.set_app_permission("firefox", "internet", {"duration_minutes": 5})
        self.clock.advance(400)
        self.restarted()
        self.assertNotIn(FIREFOX, self.grants2())

    def test_approved_subnets_and_maintenance_come_back(self):
        self.engine.set_mode("local")
        self.engine.confirm_change()
        self.engine.set_local_subnets(["10.1.0.0/16"])
        self.engine.start_maintenance(15)
        self.clock.advance(300)
        engine = self.restarted()
        status = engine.status()
        self.assertEqual((status["mode"], status["previous_mode"], status["maintenance_remaining"]),
                         ("maintenance", "local", 600))
        self.assertEqual(status["local_subnets"], ["10.1.0.0/16"])

    def test_a_change_on_trial_is_still_on_trial_and_still_undone(self):
        self.engine.set_mode("controlled")
        self.clock.advance(20)
        engine = self.restarted()
        self.assertEqual(engine.status()["rollback_remaining"], 40)
        self.clock.advance(41)
        engine.tick()
        self.assertEqual(engine.status()["mode"], "none")
        self.assertEqual(self.log[-2:], ["firewall:remove", "watchdog:disarm"])

    def test_nothing_enforced_stays_nothing_enforced(self):
        self.engine.set_app_permission("firefox", "internet", {})
        engine = self.restarted()
        self.assertEqual(engine.status()["mode"], "none")
        self.assertEqual(self.firewall2.policies, [])
        self.assertEqual(engine.status()["authorized_apps"], 1)

    def test_damaged_state_is_refused_as_a_whole(self):
        self.engine.set_mode("controlled")
        good = self.engine.export_state()
        for damage in ({"mode": "wide-open"}, {"permissions": {"fire fox": {"level": "internet"}}},
                       {"permissions": {"firefox": {"level": "everything"}}},
                       {"permissions": "none"}, {"local_subnets": ["0.0.0.0/0"]},
                       {"maintenance_until": "soon"}, {"version": 99}):
            engine = Engine(firewall=Firewall(self.log), links=self.links, radios=self.radios,
                            apps=self.apps, settings=self.settings, clock=self.clock)
            with self.assertRaises(EngineError, msg=damage):
                engine.import_state(dict(good, **damage))
            self.assertEqual(engine.status()["mode"], "none", damage)

    def test_state_that_is_not_even_a_mapping_is_refused(self):
        for junk in (None, [], "controlled", 7):
            with self.assertRaises(EngineError, msg=repr(junk)):
                self.engine.import_state(junk)


class SystemServices(Case):
    def test_a_system_service_can_be_authorised_by_its_unit_name(self):
        self.apps.running["unit:tailscaled.service"] = ["system.slice/tailscaled.service"]
        self.engine.set_mode("controlled")
        self.engine.set_app_permission("unit:tailscaled.service", "internet", {})
        self.assertEqual(self.grants()["system.slice/tailscaled.service"], ("internet", None))


VPN_PRIVATE = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
VPN_PUBLIC = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE="
VPN_CONFIG = (f"[Interface]\nPrivateKey = {VPN_PRIVATE}\nAddress = 10.200.0.2/24\nPostUp = echo hi\n"
              f"[Peer]\nPublicKey = {VPN_PUBLIC}\nEndpoint = 192.0.2.7:51820\nAllowedIPs = 0.0.0.0/0\n")


class Tunnels:
    """Stands for the tunnel control: a real store in a scratch directory, recorded up/down."""

    def __init__(self, log, directory):
        from privacyos import vpn
        self.log, self.store, self.up_name, self.fail = log, vpn.TunnelStore(directory), None, False
        self.handshakes: dict | None = {}

    def up(self, name):
        from privacyos import vpn
        if self.fail:
            raise vpn.VpnError("ip link add failed")
        self.log.append(f"tunnel:up:{name}")
        self.up_name = name
        return self.store.load(name)

    def down(self, name):
        self.log.append(f"tunnel:down:{name}")
        self.up_name = None

    def handshake(self, name):
        if self.handshakes is None:
            raise RuntimeError("wg failed")
        return self.handshakes.get(name, 0)

    def active(self):
        return self.up_name


class Vpn(Case):
    def setUp(self):
        import tempfile
        super().setUp()
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.tunnels = Tunnels(self.log, self.tmp.name + "/vpn")
        self.engine = Engine(firewall=self.firewall, links=self.links, radios=self.radios, apps=self.apps,
                             settings=SETTINGS, clock=self.clock, tunnels=self.tunnels)

    def test_an_imported_tunnel_is_listed_without_any_key(self):
        ignored = self.engine.import_tunnel("home", VPN_CONFIG)
        self.assertEqual(ignored, ["PostUp"])
        [entry] = self.engine.list_tunnels()
        self.assertEqual((entry["name"], entry["endpoint"], entry["active"]), ("home", "192.0.2.7:51820", False))
        self.assertNotIn(VPN_PRIVATE, repr(entry))

    def test_the_connected_tunnel_is_listed_with_the_time_of_its_latest_handshake(self):
        self.engine.import_tunnel("home", VPN_CONFIG)
        self.engine.import_tunnel("work", VPN_CONFIG)
        self.engine.connect_tunnel("home")
        self.tunnels.handshakes = {"home": 1_800_000_000, "work": 1_700_000_000}
        listed = {entry["name"]: entry for entry in self.engine.list_tunnels()}
        self.assertEqual(listed["home"]["handshake"], 1_800_000_000)
        self.assertEqual(listed["work"]["handshake"], 0)          # not connected: nothing to report

    def test_a_handshake_that_cannot_be_read_does_not_break_the_list(self):
        self.engine.import_tunnel("home", VPN_CONFIG)
        self.engine.connect_tunnel("home")
        self.tunnels.handshakes = None                            # reading it fails
        [entry] = self.engine.list_tunnels()
        self.assertEqual((entry["active"], entry["handshake"]), (True, 0))

    def test_a_bad_configuration_is_refused_without_echoing_it(self):
        with self.assertRaises(EngineError) as caught:
            self.engine.import_tunnel("home", VPN_CONFIG.replace(VPN_PRIVATE, "secret-looking-thing"))
        self.assertNotIn("secret-looking-thing", str(caught.exception))
        self.assertEqual(self.engine.list_tunnels(), [])

    def test_vpn_only_needs_a_connected_tunnel(self):
        self.engine.import_tunnel("home", VPN_CONFIG)
        with self.assertRaises(EngineError):
            self.engine.set_mode("vpn")
        self.engine.connect_tunnel("home")
        self.engine.set_mode("vpn")
        self.assertEqual(self.policy.mode, "vpn")
        self.assertEqual((self.policy.tunnel.interface, self.policy.tunnel.endpoints),
                         ("home", (("192.0.2.7", 51820),)))
        status = self.engine.status()
        self.assertEqual((status["vpn"], status["kill_switch"], status["internet"]), ("home", True, "vpn"))

    def test_connecting_while_a_mode_is_enforced_reloads_the_policy_with_the_tunnel(self):
        self.engine.import_tunnel("home", VPN_CONFIG)
        self.engine.set_mode("controlled")
        self.engine.connect_tunnel("home")
        self.assertEqual(self.policy.tunnel.interface, "home")
        self.assertTrue(self.engine.list_tunnels()[0]["active"])

    def test_the_tunnel_cannot_be_dropped_while_vpn_only_is_on(self):
        self.engine.import_tunnel("home", VPN_CONFIG)
        self.engine.connect_tunnel("home")
        self.engine.set_mode("vpn")
        with self.assertRaises(EngineError):
            self.engine.disconnect_tunnel()
        self.assertEqual(self.tunnels.up_name, "home")
        self.engine.set_mode("controlled")
        self.engine.disconnect_tunnel()
        self.assertIsNone(self.tunnels.up_name)
        self.assertIsNone(self.policy.tunnel)
        self.assertEqual(self.engine.status()["vpn"], "")

    def test_an_active_tunnel_cannot_be_removed_and_only_one_is_up_at_a_time(self):
        self.engine.import_tunnel("home", VPN_CONFIG)
        self.engine.import_tunnel("work", VPN_CONFIG)
        self.engine.connect_tunnel("home")
        with self.assertRaises(EngineError):
            self.engine.remove_tunnel("home")
        with self.assertRaises(EngineError):
            self.engine.connect_tunnel("work")
        self.engine.remove_tunnel("work")
        self.assertEqual([t["name"] for t in self.engine.list_tunnels()], ["home"])

    def test_a_tunnel_that_fails_to_come_up_leaves_everything_as_it_was(self):
        self.engine.import_tunnel("home", VPN_CONFIG)
        self.engine.set_mode("controlled")
        self.tunnels.fail = True
        with self.assertRaises(EngineError):
            self.engine.connect_tunnel("home")
        self.assertEqual(self.engine.status()["vpn"], "")
        self.assertIsNone(self.policy.tunnel)

    def test_a_policy_that_cannot_load_with_the_tunnel_takes_the_tunnel_down_again(self):
        self.engine.import_tunnel("home", VPN_CONFIG)
        self.engine.set_mode("controlled")
        self.firewall.fail = True
        with self.assertRaises(EngineError):
            self.engine.connect_tunnel("home")
        self.assertIsNone(self.tunnels.up_name)
        self.assertEqual(self.engine.status()["vpn"], "")

    def test_the_tunnel_is_taken_over_again_after_a_restart_of_the_service(self):
        import json
        self.engine.import_tunnel("home", VPN_CONFIG)
        self.engine.connect_tunnel("home")
        self.engine.set_mode("vpn")
        state = json.loads(json.dumps(self.engine.export_state()))
        self.assertNotIn(VPN_PRIVATE, json.dumps(state))
        engine = Engine(firewall=self.firewall, links=self.links, radios=self.radios, apps=self.apps,
                        settings=SETTINGS, clock=self.clock, tunnels=self.tunnels)
        engine.import_state(state)
        self.assertEqual((engine.status()["mode"], engine.status()["vpn"]), ("vpn", "home"))

    def test_saved_vpn_only_without_its_tunnel_is_not_resumed(self):
        self.engine.import_tunnel("home", VPN_CONFIG)
        self.engine.connect_tunnel("home")
        self.engine.set_mode("vpn")
        state = self.engine.export_state()
        self.tunnels.up_name = None                      # the interface is gone (for example a reboot)
        engine = Engine(firewall=self.firewall, links=self.links, radios=self.radios, apps=self.apps,
                        settings=SETTINGS, clock=self.clock, tunnels=self.tunnels)
        with self.assertRaises(EngineError):
            engine.import_state(state)

    def test_the_engine_says_whether_it_can_manage_tunnels(self):
        self.assertIn("vpn", self.engine.status()["capabilities"])
        plain = Engine(firewall=self.firewall, links=self.links, radios=self.radios, apps=self.apps,
                       settings=SETTINGS, clock=self.clock)
        self.assertNotIn("vpn", plain.status()["capabilities"])
        with self.assertRaises(EngineError):
            plain.import_tunnel("home", VPN_CONFIG)


class Hardware(Case):
    def test_an_interface_can_be_switched(self):
        self.engine.set_interface_enabled("enp3s0", False)
        self.assertEqual(self.log, ["link:enp3s0:down"])

    def test_only_interfaces_that_exist_are_accepted(self):
        for name in ("eth9", "lo", "enp3s0; reboot", ""):
            with self.assertRaises(EngineError, msg=name):
                self.engine.set_interface_enabled(name, True)
        self.assertEqual(self.log, [])

    def test_a_radio_can_be_switched(self):
        self.engine.set_radio_enabled("wifi", False)
        self.assertEqual(self.log, ["radio:wifi:off"])
        with self.assertRaises(EngineError):
            self.engine.set_radio_enabled("microwave", True)

    def test_nothing_can_be_switched_on_during_radio_silence(self):
        self.engine.set_mode("silent")
        with self.assertRaises(EngineError):
            self.engine.set_radio_enabled("wifi", True)
        with self.assertRaises(EngineError):
            self.engine.set_interface_enabled("enp3s0", True)
        self.engine.set_radio_enabled("wifi", False)          # switching off is always allowed


class HoldingRadioSilence(Case):
    """Radio Silence is a state the service keeps, not an event at the moment it was chosen."""

    def setUp(self):
        super().setUp()
        self.engine.set_mode("silent")
        del self.log[:]

    def switched(self) -> list[str]:
        return [entry for entry in self.log if entry.startswith(("link:", "radio:"))]

    def test_while_everything_is_off_a_tick_touches_nothing(self):
        self.engine.tick()
        self.engine.tick()
        self.assertEqual(self.switched(), [])
        self.assertTrue(self.engine.status()["enforced"])

    def test_an_adapter_that_appears_is_covered_by_the_rules_and_switched_off(self):
        self.links.up["enx0a1b2c3d4e5f"] = True            # plugged in after the mode was chosen
        self.assertNotIn("enx0a1b2c3d4e5f", self.policy.devices)
        self.engine.tick()
        self.assertIn("enx0a1b2c3d4e5f", self.policy.devices)
        self.assertEqual(self.switched(), ["link:enx0a1b2c3d4e5f:down"])
        self.assertFalse(self.links.up["enx0a1b2c3d4e5f"])

    def test_a_link_brought_up_behind_the_service_goes_down_again(self):
        self.links.up["enp3s0"] = True                     # NetworkManager, a resume, or root by hand
        self.engine.tick()
        self.assertEqual(self.switched(), ["link:enp3s0:down"])

    def test_a_radio_unblocked_behind_the_service_is_blocked_again(self):
        self.radios.blocked["wifi"] = False                # the desktop's own Wi-Fi switch
        self.engine.tick()
        self.assertEqual(self.switched(), ["radio:wifi:off"])
        self.assertTrue(self.radios.blocked["wifi"])

    def test_it_is_held_on_the_quick_ticks_too(self):
        self.radios.blocked["bluetooth"] = False
        self.engine.tick(verify=False)
        self.assertTrue(self.radios.blocked["bluetooth"])

    def test_what_stays_on_is_reported_and_the_mode_is_not_called_enforced(self):
        self.links.up["enp3s0"] = True
        refuse = mock.patch.object(self.links, "set_enabled", side_effect=RuntimeError("device busy"))
        with refuse:
            self.engine.tick()
            status = self.engine.status()
            self.assertFalse(status["enforced"])
            self.assertIn("enp3s0", status["error"])
            self.assertIn("device busy", status["error"])
        self.engine.tick()                                 # it works again: the report goes away
        status = self.engine.status()
        self.assertTrue(status["enforced"])
        self.assertEqual(status["error"], "")

    def test_a_radio_that_stays_on_is_reported_too(self):
        self.radios.blocked["wifi"] = False
        with mock.patch.object(self.radios, "set_enabled", side_effect=RuntimeError("rfkill failed")):
            self.engine.tick()
            status = self.engine.status()
        self.assertFalse(status["enforced"])
        self.assertIn("wifi", status["error"])

    def test_the_report_does_not_outlive_the_mode(self):
        self.links.up["enp3s0"] = True
        with mock.patch.object(self.links, "set_enabled", side_effect=RuntimeError("device busy")):
            self.engine.tick()
        self.engine.set_mode("local")
        self.engine.tick()
        status = self.engine.status()
        self.assertEqual((status["enforced"], status["error"]), (True, ""))

    def test_subscribers_hear_about_it(self):
        heard = []
        self.engine.on_change(lambda: heard.append(1))
        self.radios.blocked["wifi"] = False
        self.engine.tick()
        self.assertTrue(heard)

    def test_what_an_emergency_could_not_switch_off_is_retried_and_the_report_clears(self):
        self.engine.set_mode("controlled")
        self.links.up.update({"enp3s0": True, "wlp2s0": True})
        with mock.patch.object(self.links, "set_enabled", side_effect=RuntimeError("device busy")):
            with self.assertRaises(EngineError):
                self.engine.emergency_disconnect()
            status = self.engine.status()
            self.assertIn("Not switched off", status["error"])
            self.assertFalse(status["enforced"])
        self.engine.tick()
        status = self.engine.status()
        self.assertEqual(self.links.up, {"enp3s0": False, "wlp2s0": False})
        self.assertEqual((status["mode"], status["enforced"], status["error"]), ("silent", True, ""))

    def test_what_could_not_be_switched_off_on_entering_is_known_at_once(self):
        self.engine.set_mode("controlled")
        self.links.up.update({"enp3s0": True, "wlp2s0": True})
        with mock.patch.object(self.links, "set_enabled", side_effect=RuntimeError("device busy")):
            self.engine.set_mode("silent")
            status = self.engine.status()                  # before any tick
        self.assertFalse(status["enforced"])
        self.assertIn("enp3s0", status["error"])

    def test_it_also_holds_after_an_emergency_disconnect(self):
        self.engine.set_mode("controlled")
        self.engine.emergency_disconnect()
        del self.log[:]
        self.radios.blocked["wifi"] = False
        self.links.up["wlp2s0"] = True
        self.engine.tick()
        self.assertEqual(sorted(self.switched()), ["link:wlp2s0:down", "radio:wifi:off"])


class NamesThatCannotBeWritten(Case):
    """Names come from the running system. One that cannot go into a rule must cost only itself.

    Any user can create a directory below their own app.slice; a container tool
    can name a bridge anything. Neither may freeze the engine.
    """

    ODD = "user.slice/user-1001.slice/user@1001.service/app.slice/app-gnome-firefox-x y.scope"

    def test_a_cgroup_that_cannot_be_written_gets_no_permission_and_stops_nothing_else(self):
        self.engine.set_mode("controlled")
        self.apps.running["firefox"] = [FIREFOX, self.ODD]
        self.engine.set_app_permission("firefox", "internet", {})
        self.assertEqual(self.grants()[FIREFOX], ("internet", None))
        self.assertNotIn(self.ODD, self.grants())
        self.apps.running["org.gnome.Nautilus"] = [FILES]
        self.engine.set_app_permission("org.gnome.Nautilus", "local", {})       # other requests still work
        self.assertIn(FILES, self.grants())
        self.engine.set_app_permission("firefox", "blocked", {})               # and so does taking it back
        self.assertNotIn(FIREFOX, self.grants())
        self.engine.set_mode("silent")                                         # and tightening
        self.assertEqual(self.engine.status()["mode"], "silent")

    def test_it_appearing_later_does_not_make_every_tick_fail(self):
        self.engine.set_mode("controlled")
        self.apps.running["firefox"] = [FIREFOX]
        self.engine.set_app_permission("firefox", "internet", {})
        self.apps.running["firefox"] = [FIREFOX, self.ODD]
        self.engine.tick()
        status = self.engine.status()
        self.assertEqual((status["enforced"], status["error"]), (True, ""))
        self.assertEqual(self.grants()[FIREFOX], ("internet", None))
        self.assertNotIn(self.ODD, self.grants())

    def test_an_oddly_named_bridge_is_left_out_and_blocks_no_mode(self):
        self.links.bridges = lambda: ["docker0", "br-my bridge", "br\"x"]
        engine = Engine(firewall=self.firewall, links=self.links, radios=self.radios, apps=self.apps,
                        settings=dict(SETTINGS, containers_internal=True), clock=self.clock)
        for mode in ("controlled", "local", "silent"):
            engine.set_mode(mode)
            self.assertEqual(engine.status()["mode"], mode)
        engine.set_mode("controlled")
        self.assertEqual(self.policy.bridges, ("docker0",))

    def test_a_policy_that_cannot_be_built_is_an_error_in_the_status_not_a_silent_one(self):
        self.engine.set_mode("controlled")
        with mock.patch.object(self.engine, "_build", side_effect=PolicyError("something unforeseen")):
            self.engine.tick()
        status = self.engine.status()
        self.assertFalse(status["enforced"])
        self.assertIn("something unforeseen", status["error"])
        self.engine.tick()                                                     # it recovers by itself
        status = self.engine.status()
        self.assertEqual((status["enforced"], status["error"]), (True, ""))


class OnlyHardwareIsSwitchedOff(Case):
    """Radio Silence switches off what can transmit: hardware. A tunnel, a bridge or another
    virtual interface sends nothing without it — and taking one down destroys its routes,
    which nobody puts back. After an undo, traffic meant for the tunnel would go direct."""

    def setUp(self):
        super().setUp()
        self.links.up.update({"wg0": True, "tailscale0": True, "docker0": True})
        self.links.physical = lambda name: name in ("enp3s0", "wlp2s0")

    def touched(self) -> list[str]:
        return [entry for entry in self.log if entry.startswith("link:")]

    def test_entering_radio_silence_leaves_virtual_interfaces_up(self):
        self.engine.set_mode("silent")
        self.assertEqual(sorted(self.touched()), ["link:enp3s0:down", "link:wlp2s0:down"])
        self.assertTrue(self.links.up["wg0"] and self.links.up["tailscale0"] and self.links.up["docker0"])

    def test_they_are_still_under_the_link_layer_drop(self):
        self.engine.set_mode("silent")
        self.assertIn("wg0", self.policy.devices)

    def test_the_emergency_disconnect_does_the_same(self):
        self.engine.set_mode("controlled")
        del self.log[:]
        self.engine.emergency_disconnect()
        self.assertEqual(sorted(self.touched()), ["link:enp3s0:down", "link:wlp2s0:down"])

    def test_holding_radio_silence_does_not_take_them_down_either(self):
        self.engine.set_mode("silent")
        del self.log[:]
        self.engine.tick()
        self.assertEqual(self.touched(), [])
        self.links.up["enp3s0"] = True                         # hardware that came back is still caught
        self.engine.tick()
        self.assertEqual(self.touched(), ["link:enp3s0:down"])

    def test_without_knowing_what_is_hardware_everything_is_switched_off_as_before(self):
        del self.links.physical
        self.engine.set_mode("silent")
        self.assertEqual(len(self.touched()), 5)


class OtherModesLeaveHardwareAlone(Case):
    def test_no_other_mode_switches_links_or_radios_off_on_a_tick(self):
        for mode in ("local", "controlled"):
            self.engine.set_mode(mode)
            self.links.up["enx0a1b2c3d4e5f"] = True
            del self.log[:]
            self.engine.tick()
            self.assertEqual([e for e in self.log if e.startswith(("link:", "radio:"))], [], mode)
            self.assertTrue(self.links.up["enp3s0"])
            self.assertEqual(self.radios.blocked, {"wifi": False, "bluetooth": False})


class NameLookups(Case):
    """Who may ask the resolver on this computer: part of every policy that is loaded."""

    settings = dict(SETTINGS, resolver_stubs=["127.0.0.53", "127.0.0.54"])

    def test_the_resolvers_addresses_are_part_of_the_policy(self):
        self.engine.set_mode("controlled")
        self.assertEqual(self.policy.resolver_stubs, ("127.0.0.53", "127.0.0.54"))

    def test_an_address_that_is_not_this_computers_own_is_left_out_not_fatal(self):
        engine = Engine(firewall=self.firewall, links=self.links, radios=self.radios, apps=self.apps,
                        settings=dict(SETTINGS, resolver_stubs=["127.0.0.53", "192.168.7.1", "nonsense", 7]),
                        clock=self.clock)
        engine.set_mode("controlled")
        self.assertEqual(self.policy.resolver_stubs, ("127.0.0.53",))

    def test_without_the_setting_nothing_is_asked_of_the_firewall(self):
        engine = Engine(firewall=self.firewall, links=self.links, radios=self.radios, apps=self.apps,
                        settings=SETTINGS, clock=self.clock)
        engine.set_mode("controlled")
        self.assertEqual(self.policy.resolver_stubs, ())
        self.assertIs(engine.status()["lookups_guarded"], False)

    def test_the_status_says_whether_lookups_are_guarded_by_the_rules_in_force(self):
        """The pages say "gets no name looked up" on this word only."""
        self.assertIs(self.engine.status()["lookups_guarded"], False)        # no mode, no rules
        self.engine.set_mode("controlled")
        self.assertIs(self.engine.status()["lookups_guarded"], True)
        self.firewall.verdict = (False, "inet chain resolver differs from the applied policy")
        self.assertIs(self.engine.status()["lookups_guarded"], False)        # not what was loaded
        self.firewall.verdict = (True, "")
        self.engine.set_mode("silent")                                       # nothing leaves at all
        self.assertIs(self.engine.status()["lookups_guarded"], True)

    def test_a_load_that_fell_back_to_radio_silence_guards_them_too_but_is_not_enforced(self):
        self.firewall.degrade = "the mode's ruleset was refused; everything is blocked"
        self.engine.set_mode("controlled")
        status = self.engine.status()
        self.assertFalse(status["enforced"])
        self.assertIs(status["lookups_guarded"], True)       # what the kernel holds lets nothing out
        self.assertTrue(status["error"])


class BetweenTwoTicks(Case):
    """An application that holds a permission and starts somewhere new is not in the rules
    until they are loaded again. Until then its packets are dropped — and, since programs
    without a permission get no name looked up, its first lookup fails for good instead of
    merely being repeated. So new scopes are looked for several times a second."""

    def setUp(self):
        super().setUp()
        self.engine.set_mode("controlled")
        self.engine.set_app_permission("firefox", "internet", {})
        self.loads = len(self.firewall.policies)

    def test_a_permitted_application_started_somewhere_new_is_let_out_at_once(self):
        self.apps.running["firefox"] = [FIREFOX, FIREFOX2]
        self.engine.follow()
        self.assertEqual(self.grants()[FIREFOX2], ("internet", None))
        self.assertEqual(len(self.firewall.policies), self.loads + 1)

    def test_the_listeners_hear_of_it(self):
        heard = []
        self.engine.on_change(lambda: heard.append(True))
        self.apps.running["firefox"] = [FIREFOX, FIREFOX2]
        self.engine.follow()
        self.assertEqual(heard, [True])

    def test_when_nothing_is_new_nothing_is_loaded_read_back_or_announced(self):
        heard = []
        self.engine.on_change(lambda: heard.append(True))
        checked = getattr(self.firewall, "verifications", 0)
        for _ in range(5):
            self.engine.follow()
        self.assertEqual(len(self.firewall.policies), self.loads)
        self.assertEqual(getattr(self.firewall, "verifications", 0), checked)
        self.assertEqual(heard, [])

    def test_it_looks_for_nothing_where_no_permission_could_matter(self):
        looked = []
        original = self.apps.cgroups
        self.apps.cgroups = lambda app_id: looked.append(app_id) or original(app_id)
        self.engine.set_app_permission("firefox", "blocked", {})          # nothing holds one
        looked.clear()
        self.engine.follow()
        self.engine.set_app_permission("firefox", "internet", {})
        self.engine.set_mode("silent")                                     # a permission is worth nothing
        looked.clear()
        self.engine.follow()
        self.engine.deactivate()                                           # no mode at all
        looked.clear()
        self.engine.follow()
        self.assertEqual(looked, [])

    def attempts(self) -> list:
        """Every load the firewall is asked for from here on, also those it refuses."""
        tried, apply = [], self.firewall.apply

        def counted(policy):
            tried.append(policy.mode)
            return apply(policy)
        self.firewall.apply = counted
        return tried

    def test_a_load_that_fails_is_said_and_left_to_the_next_tick(self):
        self.apps.running["firefox"] = [FIREFOX, FIREFOX2]
        self.firewall.fail = True
        self.engine.follow()                                               # does not raise
        self.assertFalse(self.engine.status()["enforced"])
        self.assertIn("no ruleset could be loaded", self.engine.status()["error"])
        self.firewall.fail = False
        self.engine.tick()
        self.assertTrue(self.engine.status()["enforced"])
        self.assertEqual(self.grants()[FIREFOX2], ("internet", None))

    def test_it_never_tries_again_what_failed_that_is_the_ticks(self):
        """Found by the second independent read: after a load that failed, every call tried
        it again — four loads and four announcements a second for as long as no ruleset
        could be loaded, each with its runs of nft, a rewritten state file and a question
        from every open page."""
        tried, heard = self.attempts(), []
        self.engine.on_change(lambda: heard.append(True))
        self.apps.running["firefox"] = [FIREFOX, FIREFOX2]
        self.firewall.fail = True
        for _ in range(20):
            self.engine.follow()
        self.assertEqual(len(tried), 1)
        self.assertEqual(heard, [True])

    def test_nor_what_a_tick_could_not_load(self):
        tried, heard = self.attempts(), []
        self.firewall.fail = True
        self.engine.tick()                                                 # the rules were found damaged, say
        self.engine.on_change(lambda: heard.append(True))
        tried.clear()
        for _ in range(4):
            self.engine.follow()
        self.assertEqual((tried, heard), ([], []))
        self.firewall.fail = False
        self.engine.tick()
        self.assertTrue(self.engine.status()["enforced"])

    def test_a_load_that_fell_back_is_the_ticks_to_retry_too(self):
        tried = self.attempts()
        self.firewall.degrade = "the full ruleset was refused; the mode is enforced without application permissions"
        self.engine.set_app_permission("org.gnome.Nautilus", "local", {})   # a load, and it falls back
        self.assertFalse(self.engine.status()["enforced"])
        tried.clear()
        self.apps.running["firefox"] = [FIREFOX, FIREFOX2]
        for _ in range(4):
            self.engine.follow()
        self.assertEqual(tried, [])

    def test_it_asks_nothing_but_where_the_applications_are(self):
        """Four times a second: the links and the resolver's servers are the tick's to ask
        (each is a program run)."""
        asked = []
        names, self.links.names = self.links.names, lambda: asked.append("links") or names()
        bridges, self.links.bridges = self.links.bridges, lambda: asked.append("bridges") or bridges()
        for _ in range(5):
            self.engine.follow()
        self.assertEqual(asked, [])
        self.apps.running["firefox"] = [FIREFOX, FIREFOX2]                 # something new: now it loads
        self.engine.follow()
        self.assertEqual(self.grants()[FIREFOX2], ("internet", None))

    def test_a_change_on_trial_is_not_disturbed(self):
        engine = Engine(firewall=self.firewall, links=self.links, radios=self.radios, apps=self.apps,
                        settings=dict(SETTINGS, rollback={"confirm_timeout_seconds": 30}), clock=self.clock,
                        watchdog=self.watchdog)
        engine.set_mode("controlled")
        engine.set_app_permission("firefox", "internet", {})
        left = engine.status()["rollback_remaining"]
        self.apps.running["firefox"] = [FIREFOX, FIREFOX2]
        engine.follow()
        self.assertEqual(engine.status()["rollback_remaining"], left)
        self.assertEqual(self.grants()[FIREFOX2], ("internet", None))


class Reach(Case):
    """What the rules in force give a cgroup — asked by the pages that say "blocked"."""

    AVAHI = "system.slice/avahi-daemon.service"

    def test_with_no_mode_nothing_is_blocked_and_it_says_so(self):
        self.assertEqual(self.engine.reach([self.AVAHI, FIREFOX]), ["unenforced", "unenforced"])

    def test_a_cgroup_without_a_permission_is_blocked(self):
        self.engine.set_mode("controlled")
        self.assertEqual(self.engine.reach([self.AVAHI]), ["blocked"])

    def test_a_permission_is_reported_by_its_kind(self):
        self.engine.set_mode("controlled")
        self.engine.set_app_permission("firefox", "internet", {})
        self.engine.set_app_permission("org.gnome.Nautilus", "local", {})
        self.assertEqual(self.engine.reach([FIREFOX, FILES, RESOLVER, self.AVAHI]),
                         ["internet", "local", "dns", "blocked"])

    def test_a_permission_covers_what_is_below_it_and_nothing_beside_it(self):
        self.engine.set_mode("controlled")
        self.engine.set_app_permission("firefox", "internet", {})
        self.assertEqual(self.engine.reach([FIREFOX + "/tab-1.scope", FIREFOX + "x",
                                            FIREFOX.rsplit("/", 1)[0]]),
                         ["internet", "blocked", "blocked"])

    def test_a_leading_slash_is_the_same_cgroup(self):
        self.engine.set_mode("controlled")
        self.engine.set_app_permission("firefox", "internet", {})
        self.assertEqual(self.engine.reach(["/" + FIREFOX]), ["internet"])

    def test_a_permission_that_ended_is_gone_from_the_answer_with_it(self):
        """What is on record counts — and only what is on record now. The kernel's set may
        still hold the cgroup for the moment until the rules are loaded again."""
        self.engine.set_mode("controlled")
        self.engine.set_app_permission("firefox", "internet", {"duration_minutes": 1})
        self.assertEqual(self.engine.reach([FIREFOX]), ["internet"])
        self.clock.advance(61)
        self.engine.tick()
        self.assertEqual(self.engine.reach([FIREFOX, "app:firefox"]), ["blocked", "blocked"])

    def test_a_load_that_fell_back_answers_nothing(self):
        self.engine.set_mode("controlled")
        self.firewall.degrade = "the full ruleset was refused"
        self.engine.set_app_permission("firefox", "internet", {})
        self.assertEqual(self.engine.reach([FIREFOX]), ["unknown"])

    def test_rules_that_are_not_intact_answer_nothing(self):
        self.engine.set_mode("controlled")
        self.firewall.verdict = (False, "inet chain output differs from the applied policy")
        self.assertEqual(self.engine.reach([self.AVAHI]), ["unknown"])

    def test_radio_silence_blocks_whatever_was_given(self):
        self.engine.set_app_permission("firefox", "internet", {})
        self.engine.set_mode("silent")
        self.assertEqual(self.engine.reach([FIREFOX]), ["blocked"])

    def test_the_maintenance_window_shows_as_a_permission(self):
        self.engine.set_mode("controlled")
        self.engine.start_maintenance(10)
        self.assertEqual(self.engine.reach([SNAPD, self.AVAHI]), ["internet", "blocked"])

    def test_a_service_with_a_permission_on_record_is_not_called_blocked_between_its_runs(self):
        """Found by an independent read. A service a timer starts holds a permission and is
        not running: nothing of it is in the kernel, and one tick after it starts it is
        let out. "Blocked", in green, would be untrue of it."""
        self.engine.set_mode("controlled")
        self.engine.set_app_permission("unit:apt-daily.service", "internet", {})
        self.engine.set_app_permission("unit:cups.service", "local", {})
        self.assertEqual(self.engine.reach(["system.slice/apt-daily.service",
                                            "system.slice/apt-daily-upgrade.service",
                                            "system.slice/system-cups.slice/cups.service",
                                            "system.slice/cups.service.d"]),
                         ["internet", "blocked", "local", "blocked"])

    def test_nor_is_a_package_service_that_is_not_running_while_the_window_is_open(self):
        self.engine.set_mode("controlled")
        packagekit = "system.slice/packagekit.service"            # in the configuration, not running
        self.assertEqual(self.engine.reach([packagekit]), ["blocked"])
        self.engine.start_maintenance(10)
        self.assertEqual(self.engine.reach([packagekit, packagekit + "/helper.scope", self.AVAHI]),
                         ["internet", "internet", "blocked"])
        self.engine.stop_maintenance()
        self.assertEqual(self.engine.reach([packagekit]), ["blocked"])

    def test_a_unit_that_is_an_application_is_judged_by_that_applications_permission_too(self):
        """Found by the second independent read. The App Center's notifier is asked about as
        a unit of the session; a permission for it is held under the application id its
        unit name stands for. Not running, it was called blocked."""
        self.engine.set_mode("controlled")
        unit = ("user.slice/user-1000.slice/user@1000.service/app.slice/"
                "snap.firmware-updater.firmware-notifier.service")
        self.assertEqual(self.engine.reach([unit]), ["blocked"])
        self.engine.set_app_permission("firmware-updater_firmware-notifier", "internet", {})
        self.assertEqual(self.engine.reach([unit, "app:firmware-updater_firmware-notifier"]),
                         ["internet", "internet"])
        # A service of the system is nobody's application.
        self.assertEqual(self.engine.reach([self.AVAHI]), ["blocked"])

    def test_in_radio_silence_what_is_on_record_is_worth_nothing(self):
        self.engine.set_app_permission("unit:apt-daily.service", "internet", {})
        self.engine.set_mode("silent")
        self.assertEqual(self.engine.reach(["system.slice/apt-daily.service"]), ["blocked"])

    def test_an_application_is_judged_by_the_cgroups_it_runs_in(self):
        self.engine.set_mode("controlled")
        self.assertEqual(self.engine.reach(["app:firefox", "app:org.gnome.Nautilus"]), ["blocked", "blocked"])
        self.engine.set_app_permission("firefox", "internet", {})
        self.assertEqual(self.engine.reach(["app:firefox", "app:org.gnome.Nautilus"]), ["internet", "blocked"])

    def test_a_permission_given_to_its_scope_by_name_counts_for_the_application(self):
        """As a terminal tab is given one: by the name of the unit, not of the application.
        The list of application permissions says "blocked" for it then; the rules do not."""
        self.engine.set_mode("controlled")
        self.apps.running["unit:app-gnome-files-20.scope"] = [FILES]
        self.engine.set_app_permission("unit:app-gnome-files-20.scope", "internet", {})
        levels = {entry["app_id"]: entry["level"] for entry in self.engine.list_app_permissions()}
        self.assertEqual(levels["org.gnome.Nautilus"], "blocked")
        self.assertEqual(self.engine.reach(["app:org.gnome.Nautilus"]), ["internet"])

    def test_one_of_its_windows_with_a_permission_is_enough(self):
        self.engine.set_mode("controlled")
        self.apps.running["firefox"] = [FIREFOX, FIREFOX2]
        self.apps.running["unit:app-gnome-firefox-11.scope"] = [FIREFOX2]
        self.engine.set_app_permission("unit:app-gnome-firefox-11.scope", "local", {})
        self.assertEqual(self.engine.reach(["app:firefox"]), ["local"])

    def test_an_application_that_is_not_running_is_judged_by_what_is_on_record_for_it(self):
        # Nothing of it is in the kernel's sets yet; the moment it starts, its permission is.
        self.engine.set_mode("controlled")
        self.engine.set_app_permission("org.gnome.TextEditor", "local", {})
        self.assertEqual(self.engine.reach(["app:org.gnome.TextEditor", "app:org.gnome.texteditor",
                                            "app:never-heard-of-it"]), ["local", "local", "blocked"])

    def test_an_application_with_a_permission_on_record_is_never_called_blocked(self):
        """Its scope may be a moment old and not in the kernel's sets yet. For that moment
        its packets are dropped; it is still not "blocked" in any sense a page should show
        in green — asked about as the application, or as the scope it runs in."""
        self.engine.set_mode("controlled")
        self.engine.set_app_permission("firefox", "internet", {})
        asked = self.firewall.applied.policy
        self.firewall.applied = Applied(asked, Policy(mode="controlled"), (FIREFOX,), "", 0.0, {})
        self.assertEqual(self.engine.reach([FIREFOX, "app:firefox"]), ["internet", "internet"])
        # A scope of another application beside it gets nothing from that.
        self.assertEqual(self.engine.reach([FILES]), ["blocked"])

    def test_applications_too_are_blocked_in_radio_silence_and_unjudged_without_a_mode(self):
        self.engine.set_app_permission("firefox", "internet", {})
        self.assertEqual(self.engine.reach(["app:firefox"]), ["unenforced"])
        self.engine.set_mode("silent")
        self.assertEqual(self.engine.reach(["app:firefox"]), ["blocked"])

    def test_what_is_not_an_application_id_is_refused(self):
        self.engine.set_mode("controlled")
        for bad in (["app:"], ["app:../etc"], ["app:a b"], ["app:unit:x.service"], ["app:" + "x" * 300]):
            with self.assertRaises(EngineError, msg=repr(bad)[:40]):
                self.engine.reach(bad)

    def test_what_is_not_a_cgroup_is_refused(self):
        self.engine.set_mode("controlled")
        for bad in (["../etc"], ["a b"], [""], "system.slice", [7], [self.AVAHI] * 2000):
            with self.assertRaises(EngineError, msg=repr(bad)[:40]):
                self.engine.reach(bad)


class Reporting(Case):
    def test_status_carries_every_key_of_the_contract(self):
        self.engine.set_mode("controlled")
        status = self.engine.status()
        for key in ("version", "profile", "mode", "previous_mode", "firewall", "enforced", "error",
                    "internet", "authorized_apps", "maintenance_remaining", "vpn", "kill_switch",
                    "mac_randomization", "rollback_remaining", "capabilities", "notice"):
            self.assertIn(key, status)
        self.assertEqual(sorted(status["capabilities"]),
                         ["app-permissions", "confirm", "deactivate", "emergency", "interfaces",
                          "maintenance", "radios", "reach", "set-mode"])

    def test_capabilities_can_be_extended_by_what_is_attached_to_the_engine(self):
        self.engine.capabilities.append("activity-log")
        self.assertIn("activity-log", self.engine.status()["capabilities"])
        other = Engine(firewall=self.firewall, links=self.links, radios=self.radios, apps=self.apps,
                       settings=SETTINGS, clock=self.clock)
        self.assertNotIn("activity-log", other.status()["capabilities"])

    def test_listeners_hear_about_changes(self):
        heard = []
        self.engine.on_change(lambda: heard.append(self.engine.status()["mode"]))
        self.engine.set_mode("local")
        self.engine.set_mode("controlled")
        self.assertEqual(heard, ["local", "controlled"])

    def test_dropped_packets_are_reported(self):
        self.engine.set_mode("controlled")
        self.assertEqual(self.engine.status()["dropped_out"], 7)


if __name__ == "__main__":
    unittest.main()
