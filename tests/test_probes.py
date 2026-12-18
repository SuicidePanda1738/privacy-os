"""Probe logic that can be tested without touching the system."""

import unittest
from unittest import mock

from tests import ROOT
from privacyos import config
from privacyos.probe import apps, connections, interfaces, rfkill, services


class CgroupAttribution(unittest.TestCase):
    BASE = "/user.slice/user-1000.slice/user@1000.service/app.slice/"

    def test_desktop_launched_application(self):
        ref = apps.parse_cgroup(self.BASE + "app-gnome-org.gnome.Nautilus-1234.scope")
        self.assertEqual((ref.app_id, ref.kind), ("org.gnome.Nautilus", "app"))

    def test_escaped_dashes_in_the_application_id(self):
        ref = apps.parse_cgroup(self.BASE + r"app-gnome-update\x2dnotifier-16796.scope")
        self.assertEqual(ref.app_id, "update-notifier")

    def test_snap_scope(self):
        ref = apps.parse_cgroup(
            self.BASE + "snap.firefox.firefox-0b1c2d3e-aaaa-bbbb-cccc-0123456789ab.scope")
        self.assertEqual((ref.app_id, ref.kind), ("firefox_firefox", "snap"))

    def test_snap_hooks_are_not_applications(self):
        ref = apps.parse_cgroup(
            self.BASE + "snap.firefox.hook.configure-0b1c2d3e-aaaa-bbbb-cccc-0123456789ab.scope")
        self.assertIsNone(ref.app_id)

    def test_flatpak_scope(self):
        ref = apps.parse_cgroup(self.BASE + "app-flatpak-org.mozilla.firefox-99.scope")
        self.assertEqual((ref.app_id, ref.kind), ("org.mozilla.firefox", "flatpak"))

    def test_terminal_tabs_are_their_own_scope(self):
        for path, terminal in (
                ("ptyxis-spawn-0a0b0c0d-1111-4222-8333-444455556666.scope", "org.gnome.Ptyxis"),
                ("app-org.gnome.Terminal.slice/vte-spawn-1b2c.scope", "org.gnome.Terminal")):
            ref = apps.parse_cgroup(self.BASE + path)
            self.assertEqual((ref.app_id, ref.kind), (terminal, "terminal-tab"), path)

    def test_dbus_activated_application(self):
        ref = apps.parse_cgroup(self.BASE + "dbus-:1.2-org.gnome.Calculator@0.service")
        self.assertEqual(ref.app_id, "org.gnome.Calculator")

    def test_system_service_has_no_application(self):
        ref = apps.parse_cgroup("/system.slice/systemd-resolved.service")
        self.assertEqual((ref.app_id, ref.kind, ref.unit),
                         (None, "system-service", "systemd-resolved.service"))

    def test_unknown_layout_is_never_attributed(self):
        for path in ("/", "", "/init.scope", "/user.slice/user-1000.slice/session-2.scope"):
            self.assertIsNone(apps.parse_cgroup(path).app_id, path)


class SocketTable(unittest.TestCase):
    def test_ipv4_address_decoding(self):
        self.assertEqual(connections._decode("0100007F"), "127.0.0.1")
        self.assertEqual(connections._decode("0A01A8C0"), "192.168.1.10")

    def test_ipv6_address_decoding(self):
        self.assertEqual(connections._decode("00000000000000000000000001000000"), "::1")

    def test_ipv4_mapped_ipv6_is_shown_as_ipv4(self):
        self.assertEqual(connections._decode("0000000000000000FFFF00000100007F"), "127.0.0.1")

    def test_loopback_and_listening_flags(self):
        listening = connections.Connection("TCP", 4, "0.0.0.0", 22, "", 0, "LISTEN", 0, "root", 1)
        self.assertTrue(listening.listening)
        local = connections.Connection("TCP", 4, "127.0.0.1", 5, "127.0.0.53", 53, "ESTABLISHED", 0, "root", 2)
        self.assertTrue(local.loopback)
        remote = connections.Connection("TCP", 4, "10.0.0.2", 5, "93.184.216.34", 443, "ESTABLISHED", 0, "root", 3)
        self.assertFalse(remote.loopback or remote.listening)


class MacAddresses(unittest.TestCase):
    def test_locally_administered_bit(self):
        self.assertTrue(interfaces.locally_administered("02:00:00:00:00:01"))
        self.assertTrue(interfaces.locally_administered("da:a1:19:00:00:01"))
        self.assertFalse(interfaces.locally_administered("00:11:22:00:00:01"))
        self.assertIsNone(interfaces.locally_administered(None))
        self.assertIsNone(interfaces.locally_administered("garbage"))

    def test_randomised_means_different_from_permanent(self):
        iface = interfaces.Interface(name="w", mac="02:11:22:33:44:55", perm_mac="00:11:22:00:00:01")
        self.assertTrue(iface.mac_randomized)
        iface.mac = "00:11:22:00:00:01"
        self.assertFalse(iface.mac_randomized)

    def test_unknown_permanent_address_is_not_reported_as_randomised(self):
        self.assertIsNone(interfaces.Interface(name="w", mac="02:11:22:33:44:55").mac_randomized)


class RadioState(unittest.TestCase):
    def make(self, **kwargs):
        return rfkill.Switch(index=0, name="x", radio="wifi", soft=False, hard=False).__class__(
            **{"index": 0, "name": "x", "radio": "wifi", "soft": False, "hard": False, **kwargs})

    def test_hardware_block_wins_over_software_block(self):
        switches = [self.make(soft=True), self.make(hard=True)]
        self.assertEqual(rfkill.radio_state("wifi", switches), rfkill.HARD)

    def test_any_soft_block_disables_the_radio(self):
        self.assertEqual(rfkill.radio_state("wifi", [self.make(), self.make(soft=True)]), rfkill.SOFT)

    def test_absent_radio(self):
        self.assertEqual(rfkill.radio_state("bluetooth", [self.make()]), rfkill.ABSENT)


class ActivationPaths(unittest.TestCase):
    """A component counts as restricted only when every way to start it is closed."""

    def path(self, name, table):
        return services._unit_path(name, "system", table)

    def test_missing_unit_is_ignored(self):
        self.assertIsNone(self.path("x.service", {"x.service": {"LoadState": "not-found"}}))

    def test_masked_unit_is_closed(self):
        path = self.path("x.service", {"x.service": {"LoadState": "masked", "ActiveState": "inactive"}})
        self.assertIs(path.open, False)

    def test_running_service_is_open_and_live(self):
        path = self.path("x.service", {"x.service": {
            "LoadState": "loaded", "ActiveState": "active", "SubState": "running",
            "UnitFileState": "disabled"}})
        self.assertTrue(path.open and path.live)

    def test_finished_oneshot_is_not_running(self):
        path = self.path("x.service", {"x.service": {
            "LoadState": "loaded", "ActiveState": "active", "SubState": "exited",
            "UnitFileState": "enabled"}})
        self.assertTrue(path.open)
        self.assertFalse(path.live)

    def test_disabled_service_with_an_armed_timer_is_still_open(self):
        table = {
            "x.service": {"LoadState": "loaded", "ActiveState": "inactive",
                          "UnitFileState": "static", "TriggeredBy": "x.timer"},
            "x.timer": {"LoadState": "loaded", "ActiveState": "active", "UnitFileState": "enabled"},
        }
        self.assertIs(self.path("x.service", table).open, True)

    def test_static_service_is_closed_once_its_timer_is_masked(self):
        table = {
            "x.service": {"LoadState": "loaded", "ActiveState": "inactive",
                          "UnitFileState": "static", "TriggeredBy": "x.timer"},
            "x.timer": {"LoadState": "masked", "ActiveState": "inactive"},
        }
        self.assertIs(self.path("x.service", table).open, False)

    def test_unknown_trigger_state_is_reported_as_unknown(self):
        table = {"x.service": {"LoadState": "loaded", "ActiveState": "inactive",
                               "UnitFileState": "static", "TriggeredBy": "x.socket"}}
        self.assertIsNone(self.path("x.service", table).open)

    def test_unqueried_unit_is_unknown_not_closed(self):
        self.assertIsNone(self.path("x.service", {}).open)

    def test_dbus_activation_keeps_a_component_open(self):
        index = {"org.x": {"file": "f", "systemd": "x.service", "exec": "/usr/bin/x"}}
        units = {"x.service": {"LoadState": "loaded"}}
        self.assertIs(services._dbus_path("org.x", "system", index, units).open, True)
        units = {"x.service": {"LoadState": "masked"}}
        self.assertIs(services._dbus_path("org.x", "system", index, units).open, False)


class WhereItRuns(unittest.TestCase):
    """The cgroup a unit's processes are in, or would be in once it runs: what the firewall
    is asked about before a component is called blocked."""

    LOADED = {"LoadState": "loaded", "ActiveState": "inactive", "UnitFileState": "disabled"}

    def test_a_running_service_is_where_systemd_says_it_is(self):
        props = dict(self.LOADED, ControlGroup="/system.slice/avahi-daemon.service", Slice="system.slice")
        self.assertEqual(services.unit_cgroup("avahi-daemon.service", props),
                         "system.slice/avahi-daemon.service")

    def test_a_service_that_is_not_running_is_placed_by_its_slice(self):
        props = dict(self.LOADED, ControlGroup="", Slice="system.slice")
        self.assertEqual(services.unit_cgroup("apt-daily.service", props), "system.slice/apt-daily.service")

    def test_a_slice_inside_a_slice_is_spelled_out(self):
        props = dict(self.LOADED, ControlGroup="", Slice="system-cups.slice")
        self.assertEqual(services.unit_cgroup("cups.service", props),
                         "system.slice/system-cups.slice/cups.service")

    def test_a_users_service_is_below_that_users_manager(self):
        props = dict(self.LOADED, ControlGroup="", Slice="app.slice")
        manager = "/user.slice/user-1000.slice/user@1000.service"
        self.assertEqual(services.unit_cgroup("ubuntu-insights-upload.service", props, manager),
                         "user.slice/user-1000.slice/user@1000.service/app.slice/ubuntu-insights-upload.service")

    def test_where_systemd_said_nothing_nothing_is_made_up(self):
        self.assertEqual(services.unit_cgroup("x.service", dict(self.LOADED)), "")
        self.assertEqual(services.unit_cgroup("x.service", dict(self.LOADED, Slice="nonsense")), "")

    def test_a_timer_has_no_processes_of_its_own(self):
        props = dict(self.LOADED, ControlGroup="", Slice="system.slice")
        self.assertEqual(services.unit_cgroup("apt-daily.timer", props), "")

    def test_a_path_carries_the_cgroup_of_its_service(self):
        table = {"x.service": dict(self.LOADED, ControlGroup="/system.slice/x.service", Slice="system.slice")}
        self.assertEqual(services._unit_path("x.service", "system", table).cgroup, "system.slice/x.service")

    def test_a_timer_carries_the_cgroup_of_what_it_starts(self):
        table = {
            "x.timer": dict(self.LOADED, UnitFileState="enabled", Triggers="x.service"),
            "x.service": dict(self.LOADED, ControlGroup="", Slice="system.slice"),
        }
        self.assertEqual(services._unit_path("x.timer", "system", table).cgroup, "system.slice/x.service")

    def test_a_timer_whose_service_is_not_known_carries_none(self):
        table = {"x.timer": dict(self.LOADED, UnitFileState="enabled", Triggers="x.service")}
        self.assertEqual(services._unit_path("x.timer", "system", table).cgroup, "")

    def test_bus_activation_through_a_unit_carries_that_units_cgroup(self):
        index = {"org.x": {"file": "f", "systemd": "x.service", "exec": "/usr/bin/x"}}
        units = {"x.service": dict(self.LOADED, ControlGroup="", Slice="system.slice")}
        self.assertEqual(services._dbus_path("org.x", "system", index, units).cgroup,
                         "system.slice/x.service")


class WhatAComponentIsJudgedBy(unittest.TestCase):
    """audit() collects, per component, the cgroups and application ids its traffic would
    come from — and says which of its open ways to start could not be tied to either."""

    RUNNING = {"LoadState": "loaded", "ActiveState": "active", "SubState": "running",
               "UnitFileState": "enabled", "Slice": "system.slice"}

    def audit(self, component, tables, facts=None, dbus=None):
        catalog = {"components": [dict({"id": "x", "name": "X"}, **component)]}
        with mock.patch.object(services, "_show_units", side_effect=lambda names, user: {
                name: tables[name] for name in names if name in tables}), \
             mock.patch.object(services, "_dbus_index", side_effect=lambda bus, home=True: (dbus or {}).get(bus, {})), \
             mock.patch.object(services, "installed_snaps", return_value=set()):
            [status] = services.audit(catalog, facts=facts or services.NO_USER)
        return status

    def test_the_services_of_a_component(self):
        status = self.audit({"units": ["x.service", "x.timer"]}, {
            "x.service": dict(self.RUNNING, ControlGroup="/system.slice/x.service"),
            "x.timer": {"LoadState": "loaded", "ActiveState": "active", "UnitFileState": "enabled",
                        "Triggers": "x.service"}})
        self.assertEqual(status.cgroups, ["system.slice/x.service"])
        self.assertEqual(status.unattributed, [])

    def test_what_it_acts_through(self):
        status = self.audit({"through": ["NetworkManager.service"],
                             "checks": [{"type": "does-not-exist"}]},
                            {"NetworkManager.service": dict(self.RUNNING,
                                                            ControlGroup="/system.slice/NetworkManager.service")})
        self.assertEqual(status.cgroups, ["system.slice/NetworkManager.service"])

    def test_applications_named_in_the_catalogue_and_started_at_login(self):
        with mock.patch.object(services, "_desktop_hidden", return_value=False):
            status = self.audit({"apps": ["firefox_firefox"], "autostart": ["update-notifier.desktop"]}, {})
        self.assertEqual(status.app_ids, ["firefox_firefox", "update-notifier"])

    def test_a_bus_name_without_a_unit_runs_where_the_session_bus_puts_it(self):
        """Two bus programs, two places (an independent read looked at a real session): the
        classic daemon starts such a program as its own child, in its own cgroup; the
        broker starts a unit named after the bus name. Both are asked about."""
        bus = "/user.slice/user-1000.slice/user@1000.service/session.slice/dbus.service"
        facts = {"available": True, "units": {}, "dbus": {"org.x.Daemon": {"file": "f", "systemd": "", "exec": "/usr/libexec/x"}},
                 "autostart_hidden": {}, "extensions": {}, "checks": {}, "timers": [], "bus_cgroups": [bus]}
        status = self.audit({"dbus_session": ["org.x.Daemon"]}, {}, facts=facts)
        self.assertEqual(status.app_ids, ["org.x.Daemon"])
        self.assertEqual(status.cgroups, [bus.strip("/")])
        self.assertEqual(status.unattributed, [])

    def test_without_knowing_where_the_session_bus_runs_such_a_name_is_tied_to_nothing(self):
        for known in ({}, {"bus_cgroups": []}, {"bus_cgroups": ["/a b/../x"]}, {"bus_cgroups": "nonsense"}):
            facts = dict({"available": True, "units": {}, "autostart_hidden": {}, "extensions": {}, "checks": {},
                          "timers": [], "dbus": {"org.x.Daemon": {"file": "f", "systemd": "", "exec": "/usr/libexec/x"}}},
                         **known)
            status = self.audit({"dbus_session": ["org.x.Daemon"]}, {}, facts=facts)
            self.assertEqual((status.cgroups, status.unattributed), ([], ["org.x.Daemon"]), known)

    def test_a_unit_known_by_another_name_is_placed_under_its_own(self):
        """A bus name that starts "dbus-org.freedesktop.Avahi.service": an alias. Its cgroup
        is that of the unit it stands for; one of the alias's name never exists."""
        index = {"org.freedesktop.Avahi": {"file": "f", "systemd": "dbus-org.freedesktop.Avahi.service", "exec": "/bin/false-not"}}
        units = {"dbus-org.freedesktop.Avahi.service": {
            "Id": "avahi-daemon.service", "LoadState": "loaded", "ActiveState": "inactive",
            "UnitFileState": "enabled", "Slice": "system.slice", "ControlGroup": ""}}
        path = services._dbus_path("org.freedesktop.Avahi", "system", index, units)
        self.assertEqual(path.cgroup, "system.slice/avahi-daemon.service")

    def test_a_system_bus_name_without_a_unit_cannot_be_tied_to_anything(self):
        status = self.audit({"dbus_system": ["org.x.Daemon"]}, {},
                            dbus={"system": {"org.x.Daemon": {"file": "f", "systemd": "", "exec": "/usr/libexec/x"}}})
        self.assertEqual(status.unattributed, ["org.x.Daemon"])

    def test_an_extension_runs_in_the_shell(self):
        facts = {"available": True, "units": {}, "dbus": {}, "autostart_hidden": {}, "checks": {}, "timers": [],
                 "extensions": {"ext@example": {"present": True, "state": 1}},
                 "shell_cgroup": "/user.slice/user-1000.slice/user@1000.service/session.slice/org.gnome.Shell@ubuntu.service"}
        status = self.audit({"extensions": ["ext@example"]}, {}, facts=facts)
        self.assertEqual(status.cgroups,
                         ["user.slice/user-1000.slice/user@1000.service/session.slice/org.gnome.Shell@ubuntu.service"])
        del facts["shell_cgroup"]
        status = self.audit({"extensions": ["ext@example"]}, {}, facts=facts)
        self.assertEqual((status.cgroups, status.unattributed), ([], ["ext@example"]))

    def test_an_open_unit_systemd_placed_nowhere_is_named(self):
        status = self.audit({"units": ["x.service"]}, {
            "x.service": {"LoadState": "loaded", "ActiveState": "inactive", "UnitFileState": "enabled"}})
        self.assertEqual((status.cgroups, status.unattributed), ([], ["x.service"]))

    def test_what_is_closed_needs_no_place(self):
        status = self.audit({"units": ["x.service"]}, {
            "x.service": {"LoadState": "masked", "ActiveState": "inactive"}})
        self.assertEqual(status.unattributed, [])


class Catalogue(unittest.TestCase):
    KNOWN_CHECKS = {
        "keyfile", "file_exists", "file_absent_or_empty", "apt_config", "snap_refresh_held",
        "nm_connectivity_disabled", "nm_no_autoconnect", "no_enabled_instances",
        "resolved_property", "resolved_no_fallback", "gsettings", "gsettings_not",
        "rfkill_blocked", "insights_consent", "firefox_policies", "nm_mac_randomized",
    }

    def setUp(self):
        self.catalog = config.load_services()

    def test_component_ids_are_unique(self):
        ids = [c["id"] for c in self.catalog["components"]]
        self.assertEqual(len(ids), len(set(ids)))

    def test_every_component_documents_what_the_report_needs(self):
        for component in self.catalog["components"]:
            for field in ("name", "category", "purpose", "network", "affects"):
                self.assertTrue(component.get(field), f"{component['id']}: missing {field}")
            self.assertIn("manual", component, component["id"])
            self.assertIn(component["category"], self.catalog["categories"], component["id"])

    def test_every_check_type_is_implemented(self):
        for component in self.catalog["components"]:
            for check in component.get("checks", []):
                self.assertIn(check["type"], self.KNOWN_CHECKS, component["id"])

    def test_unsupported_check_is_reported_unknown_not_passed(self):
        result = services._run_check({"type": "does-not-exist"}, services._Context())
        self.assertIsNone(result.ok)

    def test_what_a_component_acts_through_is_a_service_of_the_system(self):
        for component in self.catalog["components"]:
            for unit in component.get("through", []):
                self.assertRegex(unit, r"^[A-Za-z0-9:_.@-]+\.service\Z", component["id"])
            self.assertIn(component.get("firewall", "judged"), ("judged", "none"), component["id"])
            for app in component.get("apps", []):
                self.assertRegex(app, r"^[A-Za-z0-9][A-Za-z0-9._@+-]*\Z", component["id"])

    def test_what_happens_below_the_firewall_is_marked_so(self):
        by_id = {c["id"]: c for c in self.catalog["components"]}
        for below in ("mac-randomization", "wifi-autoconnect", "bluetooth", "modemmanager"):
            self.assertEqual(by_id[below].get("firewall"), "none", below)
        self.assertEqual(by_id["nm-connectivity"]["through"], ["NetworkManager.service"])
        self.assertEqual(by_id["resolved-multicast"]["through"], ["systemd-resolved.service"])
        self.assertIn("firefox_firefox", by_id["firefox-policy"]["apps"])

    def test_a_component_is_judged_by_the_program_that_does_its_talking(self):
        """Found by an independent read of the catalogue against a real system: the search
        extension runs in the shell, but it is snapd that asks the Snap Store; the App
        Center's notifiers fetch through snapd and fwupd; a VPN that connects by itself is
        brought up by NetworkManager."""
        by_id = {c["id"]: c for c in self.catalog["components"]}
        self.assertEqual(by_id["search-providers"]["through"], ["snapd.service"])
        self.assertEqual(by_id["app-center"]["through"], ["snapd.service", "fwupd.service"])
        self.assertEqual(by_id["vpn-autoconnect"]["through"], ["NetworkManager.service"])

    def test_spec_components_are_covered(self):
        ids = {c["id"] for c in self.catalog["components"]}
        for required in ("ubuntu-insights", "crash-reporting", "ubuntu-pro", "motd-news",
                         "release-upgrade-check", "apt-periodic", "unattended-upgrades",
                         "packagekit", "snapd", "fwupd", "flatpak", "nm-connectivity",
                         "wifi-autoconnect", "vpn-autoconnect", "avahi", "resolved-multicast",
                         "dns-fallback", "time-sync", "printer-discovery", "modemmanager",
                         "proxy-autodiscovery", "geoclue", "online-accounts", "remote-desktop",
                         "bluetooth", "search-providers", "firefox-policy", "penguins-eggs"):
            self.assertIn(required, ids)


class FirefoxPolicyCheck(unittest.TestCase):
    def check(self, text):
        from unittest import mock
        with mock.patch.object(services, "read_text", return_value=text):
            return services._run_check({"type": "firefox_policies"}, services._Context())

    def test_no_policy_file_fails(self):
        self.assertIs(self.check(None).ok, False)

    def test_a_file_with_the_configured_set_passes_whatever_else_it_holds(self):
        import json
        from privacyos import harden
        policies = dict(harden.firefox_policies(), Homepage={"URL": "https://intranet.example"})
        self.assertIs(self.check(json.dumps({"policies": policies})).ok, True)

    def test_one_different_value_fails_and_is_named(self):
        import json
        from privacyos import harden
        policies = harden.firefox_policies()
        policies["DisableTelemetry"] = False
        result = self.check(json.dumps({"policies": policies}))
        self.assertIs(result.ok, False)
        self.assertIn("DisableTelemetry", result.found)

    def test_an_unreadable_file_is_unknown(self):
        self.assertIsNone(self.check("{ broken").ok)


class NvidiaDriver(unittest.TestCase):
    """Whether NVIDIA's own driver is in use — not merely whether the hardware is there."""

    def card(self, vendor, driver):
        from privacyos.probe.hardware import Gpu
        return Gpu(slot="0000:01:00.0", vendor=vendor, name="card", driver=driver, boot_vga=False)

    def test_three_states(self):
        from privacyos.probe import hardware
        self.assertEqual(hardware.nvidia_state([self.card("Intel", "i915")]), "absent")
        self.assertEqual(hardware.nvidia_state([]), "absent")
        self.assertEqual(hardware.nvidia_state([self.card("Intel", "i915"), self.card("NVIDIA", "nvidia")]), "loaded")
        self.assertEqual(hardware.nvidia_state([self.card("NVIDIA", "nouveau")]), "missing")
        self.assertEqual(hardware.nvidia_state([self.card("NVIDIA", None)]), "missing")

    def test_one_card_without_it_is_enough_to_say_missing(self):
        from privacyos.probe import hardware
        self.assertEqual(hardware.nvidia_state([self.card("NVIDIA", "nvidia"), self.card("NVIDIA", None)]), "missing")

    def test_the_inspection_report_says_which_it_is(self):
        from privacyos import inspect_report
        from privacyos.probe import hardware
        for cards, expected in (([self.card("NVIDIA", "nvidia")], "NVIDIA driver        in use"),
                                ([self.card("NVIDIA", "nouveau")], "NVIDIA driver        not in use"),
                                ([self.card("Intel", "i915")], "NVIDIA driver        no NVIDIA hardware")):
            self.assertEqual(inspect_report.nvidia_line(cards), expected)
        self.assertNotIn("needed", inspect_report.nvidia_line([self.card("NVIDIA", "nvidia")]))


if __name__ == "__main__":
    unittest.main()
