"""MAC address randomisation as NetworkManager configuration.

Syntax and precedence follow the NetworkManager.conf manual installed with
NetworkManager 1.54: files in /etc/NetworkManager/conf.d are read last and win;
within a file sections are searched top to bottom.
"""

import configparser
import json
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from tests import ROOT  # noqa: F401
from privacyos import harden, macpolicy
from privacyos.probe import services

UBUNTU_MAIN = "[main]\nplugins=ifupdown,keyfile\n\n[ifupdown]\nmanaged=false\n\n[device]\nwifi.scan-rand-mac-address=no\n"
UBUNTU_EXCEPTION = ("[device-31-mac-addr-change]\nmatch-device=driver:eagle_sdio,driver:wl\n"
                    "wifi.scan-rand-mac-address=no\n")
DEFAULT = {"wifi": "per-connection", "ethernet": "per-boot", "scan": True, "strict": True}


def sections(text: str) -> configparser.ConfigParser:
    parser = configparser.ConfigParser(strict=False, interpolation=None)
    parser.optionxform = str
    parser.read_string(text)
    return parser


class Rendering(unittest.TestCase):
    def test_per_connection_means_one_stable_address_per_saved_network(self):
        parser = sections(macpolicy.render(DEFAULT, []))
        wifi = parser["connection-privacy-os-wifi"]
        self.assertEqual((wifi["match-device"], wifi["wifi.cloned-mac-address"]), ("type:wifi", "stable"))
        self.assertNotIn("connection.stable-id", wifi)

    def test_per_boot_changes_the_address_with_every_start(self):
        ethernet = sections(macpolicy.render(DEFAULT, []))["connection-privacy-os-ethernet"]
        self.assertEqual(ethernet["ethernet.cloned-mac-address"], "stable")
        self.assertEqual(ethernet["connection.stable-id"], "${CONNECTION}/${BOOT}")

    def test_per_activation_is_fully_random(self):
        wifi = sections(macpolicy.render(dict(DEFAULT, wifi="random"), []))["connection-privacy-os-wifi"]
        self.assertEqual(wifi["wifi.cloned-mac-address"], "random")

    def test_off_writes_nothing_for_that_kind_of_device(self):
        parser = sections(macpolicy.render(dict(DEFAULT, ethernet="off"), []))
        self.assertFalse(parser.has_section("connection-privacy-os-ethernet"))

    def test_scan_randomisation_follows_the_setting(self):
        self.assertEqual(sections(macpolicy.render(DEFAULT, []))["device-privacy-os-scan"]
                         ["wifi.scan-rand-mac-address"], "yes")
        self.assertEqual(sections(macpolicy.render(dict(DEFAULT, scan=False), []))["device-privacy-os-scan"]
                         ["wifi.scan-rand-mac-address"], "no")

    def test_driver_exceptions_of_the_distribution_keep_precedence(self):
        text = macpolicy.render(DEFAULT, ["driver:eagle_sdio,driver:wl"])
        parser = sections(text)
        names = parser.sections()
        # searched top to bottom: the exception must come before our general sections
        self.assertLess(names.index("device-privacy-os-exception-1"), names.index("device-privacy-os-scan"))
        self.assertLess(names.index("connection-privacy-os-exception-1"), names.index("connection-privacy-os-wifi"))
        self.assertEqual(parser["device-privacy-os-exception-1"]["wifi.scan-rand-mac-address"], "no")
        self.assertEqual(parser["connection-privacy-os-exception-1"]["wifi.cloned-mac-address"], "preserve")
        self.assertEqual(parser["connection-privacy-os-exception-1"]["match-device"], "driver:eagle_sdio,driver:wl")

    def test_an_unknown_mode_is_refused(self):
        for bad in (dict(DEFAULT, wifi="always"), dict(DEFAULT, ethernet=""), dict(DEFAULT, scan="yes")):
            with self.assertRaises(macpolicy.MacPolicyError, msg=bad):
                macpolicy.render(bad, [])

    def test_a_match_specification_cannot_smuggle_in_lines(self):
        with self.assertRaises(macpolicy.MacPolicyError):
            macpolicy.render(DEFAULT, ["driver:wl\nwifi.scan-rand-mac-address=yes"])


T1, T2, T3 = "00000000000000a1", "00000000000000b2", "00000000000000c3"      # tokens, as new_token() draws them


class Regenerating(unittest.TestCase):
    """A new address for one interface while the policy keeps addresses stable.

    Tried against NetworkManager 1.54.3: a section that matches one interface and
    sets only the stable-id changes that interface's generated address and no other;
    the address itself still comes from the policy's section further down.

    What is added to the stable-id is drawn at random each time, not counted: a count
    can be set back (a file restored from a copy, a file removed and written anew) and
    then gives an address that was already used.
    """

    def test_the_interface_gets_a_stable_id_of_its_own(self):
        section = sections(macpolicy.render(DEFAULT, [], {"wlan0": ("wifi", T2)}))[
            "connection-privacy-os-regenerated-wifi-1"]
        self.assertEqual(section["match-device"], "interface-name:=wlan0")
        self.assertEqual(section["connection.stable-id"], "${CONNECTION}/" + T2)
        self.assertEqual(sorted(section), ["connection.stable-id", "match-device"])

    def test_under_a_per_boot_policy_it_still_changes_with_every_start(self):
        section = sections(macpolicy.render(DEFAULT, [], {"enp3s0": ("ethernet", T1)}))[
            "connection-privacy-os-regenerated-ethernet-1"]
        self.assertEqual(section["connection.stable-id"], "${CONNECTION}/${BOOT}/" + T1)

    def test_it_is_searched_before_the_policy_and_after_the_exceptions(self):
        text = macpolicy.render(DEFAULT, ["driver:wl"], {"wlan0": ("wifi", T1)})
        order = [line for line in text.splitlines() if line.startswith("[connection-")]
        self.assertEqual(order, ["[connection-privacy-os-exception-1]",
                                 "[connection-privacy-os-regenerated-wifi-1]",
                                 "[connection-privacy-os-wifi]", "[connection-privacy-os-ethernet]"])

    def test_it_is_kept_under_every_policy_so_that_an_earlier_address_does_not_come_back(self):
        # Dropped while addresses are drawn at random or left alone, the interface would be
        # back at the very first address when the policy returns to stable ones.
        for mode in ("random", "off"):
            section = sections(macpolicy.render(dict(DEFAULT, wifi=mode), [], {"wlan0": ("wifi", T3)}))[
                "connection-privacy-os-regenerated-wifi-1"]
            self.assertEqual(section["connection.stable-id"], "${CONNECTION}/" + T3, mode)
            self.assertNotIn("wifi.cloned-mac-address", section, mode)

    def test_several_interfaces_are_numbered_in_a_fixed_order(self):
        parser = sections(macpolicy.render(dict(DEFAULT, ethernet="per-connection"), [],
                                           {"wlan1": ("wifi", T1), "eth0": ("ethernet", T2), "wlan0": ("wifi", T3)}))
        self.assertEqual(parser["connection-privacy-os-regenerated-ethernet-1"]["match-device"],
                         "interface-name:=eth0")
        self.assertEqual(parser["connection-privacy-os-regenerated-wifi-1"]["match-device"],
                         "interface-name:=wlan0")
        self.assertEqual(parser["connection-privacy-os-regenerated-wifi-2"]["match-device"],
                         "interface-name:=wlan1")

    def test_a_name_or_a_token_that_is_not_one_is_refused(self):
        for generations in ({"wlan0\nwifi.cloned-mac-address=permanent": ("wifi", T1)},
                            {"wl*": ("wifi", T1)}, {"": ("wifi", T1)}, {"..": ("wifi", T1)}, {".": ("wifi", T1)},
                            {"wlan0": ("wifi", 1)}, {"wlan0": ("wifi", True)}, {"wlan0": ("wifi", "2")},
                            {"wlan0": ("wifi", T1.upper())}, {"wlan0": ("wifi", T1 + "0")},
                            {"wlan0": ("wifi", T1[:-1] + "\n")}, {"wlan0": ("wifi", "${BOOT}/0000000000")},
                            {"wlan0": ("bluetooth", T1)}, {"wlan0": T1}):
            with self.assertRaises(macpolicy.MacPolicyError, msg=repr(generations)):
                macpolicy.render(DEFAULT, [], generations)

    def test_a_token_is_sixteen_hexadecimal_digits_drawn_anew_each_time(self):
        drawn = {macpolicy.new_token() for _ in range(200)}
        self.assertEqual(len(drawn), 200)
        for token in drawn:
            self.assertRegex(token, r"^[0-9a-f]{16}\Z")
            macpolicy.render(DEFAULT, [], {"wlan0": ("wifi", token)})

    def test_more_interfaces_than_anybody_has_are_refused_rather_than_written(self):
        # The file must stay one the service can read back (it refuses large files).
        many = {f"if{number}": ("wifi", T1) for number in range(macpolicy.MAX_REGENERATED + 1)}
        with self.assertRaisesRegex(macpolicy.MacPolicyError, "too many"):
            macpolicy.render(DEFAULT, [], many)
        macpolicy.render(DEFAULT, [], dict(list(many.items())[:macpolicy.MAX_REGENERATED]))


class ReadingOurFileBack(unittest.TestCase):
    """What the file of ours says, for whoever shows or changes the policy later."""

    def test_every_policy_comes_back_as_it_was_written(self):
        generations = {"wlan0": ("wifi", T2), "enp3s0": ("ethernet", T3)}
        for wifi in macpolicy.MODES:
            for ethernet in macpolicy.MODES:
                for scan in (True, False):
                    settings = {"wifi": wifi, "ethernet": ethernet, "scan": scan}
                    text = macpolicy.render(settings, ["driver:wl"], generations)
                    self.assertEqual(macpolicy.parse(text), dict(settings, generations=generations),
                                     (wifi, ethernet, scan))

    def test_the_file_the_installer_wrote_before_this_version_is_understood(self):
        self.assertEqual(macpolicy.parse(macpolicy.render(DEFAULT, [])),
                         {"wifi": "per-connection", "ethernet": "per-boot", "scan": True, "generations": {}})

    def test_a_file_that_is_not_ours_is_not_guessed_at(self):
        for text in ("", "[connection]\nwifi.cloned-mac-address=random\n",
                     "[connection-privacy-os-wifi]\nmatch-device=type:wifi\nwifi.cloned-mac-address=permanent\n"
                     "[device-privacy-os-scan]\nwifi.scan-rand-mac-address=yes\n",
                     "[device-privacy-os-scan]\nwifi.scan-rand-mac-address=maybe\n",
                     "[device-privacy-os-scan\n", "\x00"):
            with self.assertRaises(macpolicy.MacPolicyError, msg=repr(text)):
                macpolicy.parse(text)

    def test_a_section_added_by_hand_is_not_silently_dropped_by_the_next_change(self):
        text = macpolicy.render(DEFAULT, []) + "\n[connection-mine]\nipv6.ip6-privacy=2\n"
        with self.assertRaises(macpolicy.MacPolicyError):
            macpolicy.parse(text)

    def test_nor_is_a_line_added_to_a_section_of_ours(self):
        """Found by an independent read: an exception section with extra lines of somebody's
        (even "managed=0") counted as ours and was dropped at the next write."""
        good = macpolicy.render(DEFAULT, ["driver:wl"], {"wlan0": ("wifi", T1)})
        for addition in ("[device-privacy-os-exception-1]\nmatch-device=driver:wl\nwifi.scan-rand-mac-address=no\nmanaged=0\n",
                         "[connection-privacy-os-exception-1]\nmatch-device=driver:wl\nipv6.ip6-privacy=2\n",
                         "[device-privacy-os-exception-2]\nmatch-device=driver:b43\nwifi.scan-rand-mac-address=yes\n",
                         "[DEFAULT]\nmanaged=0\n"):
            with self.assertRaises(macpolicy.MacPolicyError, msg=addition):
                macpolicy.parse(good + "\n" + addition)

    def test_what_networkmanager_itself_would_not_read_is_not_ours(self):
        # "key: value" is a line to Python's parser and an error to NetworkManager's.
        good = macpolicy.render(DEFAULT, [])
        with self.assertRaises(macpolicy.MacPolicyError):
            macpolicy.parse(good.replace("wifi.scan-rand-mac-address=yes", "wifi.scan-rand-mac-address: yes"))

    def test_a_damaged_entry_for_one_interface_is_not_ours_either(self):
        good = macpolicy.render(DEFAULT, [], {"wlan0": ("wifi", T2)})
        for damaged in (good.replace("/" + T2, "/g2"), good.replace("/" + T2, ""),
                        good.replace("/" + T2, "/" + T2.upper()),
                        good.replace("interface-name:=wlan0", "interface-name:wl*"),
                        good.replace("interface-name:=wlan0", "interface-name:=.."),
                        good.replace("regenerated-wifi-1", "regenerated-cellular-1")):
            with self.assertRaises(macpolicy.MacPolicyError, msg=damaged):
                macpolicy.parse(damaged)

    def test_ours_means_exactly_what_would_be_written_not_merely_readable_as_such(self):
        """Found by a second independent read: text after a section header (which NetworkManager
        rejects), a comment of somebody's, other spaces around a value — each read as ours, and
        each dropped at the next write."""
        good = macpolicy.render(DEFAULT, ["driver:wl"], {"wlan0": ("wifi", T1)})
        for edited in (good.replace("[device-privacy-os-scan]", "[device-privacy-os-scan] stop-match=yes"),
                       good + "# a note of mine\n",
                       good.replace("wifi.scan-rand-mac-address=yes", "wifi.scan-rand-mac-address=yes\u00a0"),
                       good.replace("wifi.scan-rand-mac-address=yes", "wifi.scan-rand-mac-address = yes"),
                       good.replace("match-device=type:wifi", "match-device=type:wifi\n  stop-match=yes"),
                       good.replace("\n", "\r\n"),
                       good.replace("[connection-privacy-os-wifi]", "[connection-privacy-os-wifi]\n[connection-privacy-os-wifi]"),
                       good.replace("Privacy OS (MAC", "privacy os (MAC")):
            self.assertNotEqual(edited, good)
            with self.assertRaises(macpolicy.MacPolicyError, msg=edited):
                macpolicy.parse(edited)
        self.assertEqual(macpolicy.parse(good)["wifi"], "per-connection")

    def test_the_file_released_versions_wrote_is_ours_too(self):
        """Their header was another one. An installation that has it must not find its policy
        "changed by hand" after an update."""
        released = macpolicy.render(DEFAULT, ["driver:eagle_sdio,driver:wl"]).replace(
            macpolicy._HEADER, macpolicy._RELEASED_HEADER)
        self.assertIn("Removed again by: sudo ./install.sh --privacy --revert --only mac-randomization", released)
        self.assertEqual(macpolicy.parse(released),
                         {"wifi": "per-connection", "ethernet": "per-boot", "scan": True, "generations": {}})

    def test_a_count_in_the_place_of_a_token_is_not_ours(self):
        """An unreleased state of this code counted regenerations ("/g7"). Nothing was ever
        installed with it; such a file is somebody's experiment, not a policy of ours."""
        text = macpolicy.render(DEFAULT, [], {"wlan0": ("wifi", T1)}).replace("/" + T1, "/g7")
        with self.assertRaises(macpolicy.MacPolicyError):
            macpolicy.parse(text)


class Reading(unittest.TestCase):
    def test_the_distribution_default_is_no_randomisation(self):
        effective = macpolicy.evaluate(UBUNTU_EXCEPTION + UBUNTU_MAIN)
        self.assertEqual(effective, {"scan": "no", "wifi": "preserve", "ethernet": "preserve"})
        self.assertFalse(macpolicy.satisfied(effective, DEFAULT))

    def test_our_file_read_last_takes_effect(self):
        merged = UBUNTU_EXCEPTION + UBUNTU_MAIN + macpolicy.render(DEFAULT, ["driver:eagle_sdio,driver:wl"])
        effective = macpolicy.evaluate(merged)
        self.assertEqual(effective, {"scan": "yes", "wifi": "stable", "ethernet": "stable"})
        self.assertTrue(macpolicy.satisfied(effective, DEFAULT))

    def test_a_policy_of_off_is_satisfied_by_anything(self):
        off = {"wifi": "off", "ethernet": "off", "scan": False}
        self.assertTrue(macpolicy.satisfied(macpolicy.evaluate(UBUNTU_MAIN), off))

    def test_partial_configuration_is_not_satisfied(self):
        only_wifi = macpolicy.render(dict(DEFAULT, ethernet="off"), [])
        self.assertFalse(macpolicy.satisfied(macpolicy.evaluate(UBUNTU_MAIN + only_wifi), DEFAULT))


class Tree(unittest.TestCase):
    """A scratch directory with NetworkManager's files as Ubuntu ships them."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="pos-mac-")
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.root = Path(self.tmp)
        for relative, text in {
            "usr/lib/NetworkManager/conf.d/no-mac-addr-change.conf": UBUNTU_EXCEPTION,
            "etc/NetworkManager/NetworkManager.conf": UBUNTU_MAIN,
            "etc/NetworkManager/conf.d/default-wifi-powersave-on.conf": "[connection]\nwifi.powersave = 3\n",
        }.items():
            path = self.root / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text)
        self.catalog = {"components": [{"id": "mac-randomization", "name": "MAC", "level": "manual",
                                        "checks": [{"type": "nm_mac_randomized"}]}]}

    def hardener(self, **mac) -> "harden.Hardener":
        return harden.Hardener(self.catalog, root=str(self.root), state_dir=self.root / "state",
                               config={"mac_randomization": dict(DEFAULT, **mac)})



class Files(Tree):
    def test_driver_exceptions_are_found_in_the_distribution_files(self):
        self.assertEqual(macpolicy.driver_exceptions(self.root), ["driver:eagle_sdio,driver:wl"])

    def test_an_exception_the_administrator_switched_off_is_not_imposed_again(self):
        """Found by an independent read. NetworkManager.conf(5): a file in /etc (or /run) of
        the same name replaces the distribution's; an empty one, or a link to /dev/null,
        switches it off."""
        masked = self.root / "etc/NetworkManager/conf.d/no-mac-addr-change.conf"
        masked.write_text("")
        self.assertEqual(macpolicy.driver_exceptions(self.root), [])
        masked.unlink()
        masked.symlink_to("/dev/null")
        self.assertEqual(macpolicy.driver_exceptions(self.root), [])
        masked.unlink()
        run = self.root / "run/NetworkManager/conf.d/no-mac-addr-change.conf"
        run.parent.mkdir(parents=True)
        run.write_text("")
        self.assertEqual(macpolicy.driver_exceptions(self.root), [])

    def test_a_list_separated_by_semicolons_or_with_spaces_is_the_same_list(self):
        extra = self.root / "etc/NetworkManager/conf.d/50-mine.conf"
        for written in ("driver:rtl8xxxu;driver:b43", "driver:rtl8xxxu, driver:b43", " driver:rtl8xxxu ; driver:b43 ;"):
            extra.write_text(f"[device-mine]\nmatch-device={written}\nwifi.scan-rand-mac-address=no\n")
            self.assertEqual(macpolicy.driver_exceptions(self.root),          # the file read last comes first
                             ["driver:rtl8xxxu,driver:b43", "driver:eagle_sdio,driver:wl"], written)

    def test_an_exception_that_cannot_be_repeated_is_an_error_not_an_exception_dropped(self):
        """Dropped, our policy would decide the address of the very adapter that was exempted."""
        extra = self.root / "etc/NetworkManager/conf.d/50-mine.conf"
        extra.write_text("[device-mine]\nmatch-device=interface-name:~wl(an|x).*\nwifi.scan-rand-mac-address=no\n")
        with self.assertRaisesRegex(macpolicy.MacPolicyError, r"\[device-mine\].*cannot be repeated"):
            macpolicy.driver_exceptions(self.root)

    def test_what_the_other_files_say_about_scanning(self):
        # Ubuntu's NetworkManager.conf: no. The service must not turn a "yes" somebody set
        # into a "no" merely because it has no file of its own yet.
        self.assertIs(macpolicy.scan_default(self.root), False)
        (self.root / "etc/NetworkManager/conf.d/50-mine.conf").write_text("[device]\nwifi.scan-rand-mac-address=yes\n")
        self.assertIs(macpolicy.scan_default(self.root), True)
        self.hardener(scan=False).apply("mac-randomization")              # our own file is not "the other files"
        self.assertIs(macpolicy.scan_default(self.root), True)

    def test_the_files_are_weighed_as_the_manual_says(self):
        """Found by a second independent read. NetworkManager.conf(5): /usr/lib is read first,
        then /run, then NetworkManager.conf, then /etc — later files win; within a file the
        sections count in order of appearance, the plain [device] last. It was read with
        NetworkManager.conf first: a "yes" from /usr/lib won over the administrator's "no"."""
        (self.root / "usr/lib/NetworkManager/conf.d/10-scan.conf").write_text("[device]\nwifi.scan-rand-mac-address=yes\n")
        self.assertIs(macpolicy.scan_default(self.root), False)          # NetworkManager.conf says no, and is read later
        run = self.root / "run/NetworkManager/conf.d"
        run.mkdir(parents=True)
        (run / "20-scan.conf").write_text("[device]\nwifi.scan-rand-mac-address=yes\n")
        self.assertIs(macpolicy.scan_default(self.root), False)
        (self.root / "etc/NetworkManager/conf.d/30-scan.conf").write_text("[device]\nwifi.scan-rand-mac-address=yes\n")
        self.assertIs(macpolicy.scan_default(self.root), True)           # /etc is read after NetworkManager.conf
        (self.root / "etc/NetworkManager/conf.d/30-scan.conf").write_text(
            "[device]\nwifi.scan-rand-mac-address=yes\n[device-first]\nwifi.scan-rand-mac-address=no\n")
        self.assertIs(macpolicy.scan_default(self.root), False)          # the named section comes before the plain one

    def test_the_plain_section_is_weighed_last_of_all_not_last_in_its_file(self):
        """Found by a third independent read: a named section in a file read earlier comes
        before the plain [device] of a file read later (NetworkManager merges the files into
        one configuration and looks at the plain section last)."""
        (self.root / "usr/lib/NetworkManager/conf.d/10-a.conf").write_text(
            "[device-named]\nwifi.scan-rand-mac-address=yes\n")
        self.assertIs(macpolicy.scan_default(self.root), True)           # over NetworkManager.conf's plain "no"

    def test_sections_of_one_name_in_several_files_are_one_section(self):
        """The later file's line replaces the earlier one's: a distribution's exception can be
        taken back in /etc under the same name — and was imposed again all the same."""
        (self.root / "etc/NetworkManager/conf.d/50-mine.conf").write_text(
            "[device-31-mac-addr-change]\nwifi.scan-rand-mac-address=yes\n")
        self.assertEqual(macpolicy.driver_exceptions(self.root), [])

    def test_a_section_for_every_device_counts_as_one_without_a_match(self):
        (self.root / "etc/NetworkManager/conf.d/50-mine.conf").write_text(
            "[device-all]\nmatch-device=*\nwifi.scan-rand-mac-address=yes\n")
        self.assertIs(macpolicy.scan_default(self.root), True)
        self.assertEqual(macpolicy.driver_exceptions(self.root), ["driver:eagle_sdio,driver:wl"])
        # ... also where it says no: that is the rule for scanning, not an adapter taken out
        # of address changes (repeated as one, it would take every adapter out).
        (self.root / "etc/NetworkManager/conf.d/50-mine.conf").write_text(
            "[device-all]\nmatch-device=*\nwifi.scan-rand-mac-address=no\n")
        self.assertIs(macpolicy.scan_default(self.root), False)
        self.assertEqual(macpolicy.driver_exceptions(self.root), ["driver:eagle_sdio,driver:wl"])

    def test_a_section_that_ends_the_search_ends_it(self):
        (self.root / "etc/NetworkManager/conf.d/50-mine.conf").write_text(
            "[device-stop]\nstop-match=yes\n")
        self.assertIs(macpolicy.scan_default(self.root), True)           # NetworkManager's own default: nothing later is looked at

    def test_what_networkmanager_prints_as_its_configuration_is_weighed_the_same_way(self):
        printed = ("# NetworkManager configuration: /etc/NetworkManager/NetworkManager.conf\n\n"
                   "[main]\nplugins=ifupdown,keyfile\n\n[device]\nwifi.scan-rand-mac-address=no\n\n"
                   "[device-named]\nwifi.scan-rand-mac-address=yes\n")
        self.assertIs(macpolicy.scan_in(printed), True)
        self.assertIs(macpolicy.scan_in("[main]\nplugins=keyfile\n"), True)
        self.assertIs(macpolicy.scan_in("[device]\nwifi.scan-rand-mac-address=no\n"), False)
        self.assertIs(macpolicy.scan_in("[device-x]\nmatch-device=driver:wl\nwifi.scan-rand-mac-address=no\n"), True)

    def test_a_named_section_of_a_file_read_later_comes_before_one_of_a_file_read_earlier(self):
        """Found by a fourth check: the sections were weighed in the order the files are read.
        NetworkManager has the file read last first."""
        (self.root / "usr/lib/NetworkManager/conf.d/10-a.conf").write_text(
            "[device-a]\nwifi.scan-rand-mac-address=no\n")
        (self.root / "etc/NetworkManager/conf.d/50-b.conf").write_text(
            "[device-b]\nwifi.scan-rand-mac-address=yes\n")
        self.assertIs(macpolicy.scan_default(self.root), True)
        (self.root / "usr/lib/NetworkManager/conf.d/10-a.conf").write_text(
            "[device-a]\nwifi.scan-rand-mac-address=yes\n")
        (self.root / "etc/NetworkManager/conf.d/50-b.conf").write_text(
            "[device-b]\nwifi.scan-rand-mac-address=no\n")
        self.assertIs(macpolicy.scan_default(self.root), False)

    def test_a_section_for_every_wifi_adapter_is_the_rule_for_scanning(self):
        (self.root / "etc/NetworkManager/conf.d/50-b.conf").write_text(
            "[device-wifi]\nmatch-device=type:wifi\nwifi.scan-rand-mac-address=yes\n")
        self.assertIs(macpolicy.scan_default(self.root), True)

    def test_a_line_that_begins_with_spaces_is_a_line_not_the_rest_of_the_one_before(self):
        """To NetworkManager's reader; to Python's it was a continuation, and the exemption in
        such a file was silently missed."""
        (self.root / "etc/NetworkManager/conf.d/50-mine.conf").write_text(
            "[device-mine]\nmatch-device=driver:b43\n  wifi.scan-rand-mac-address=no\n")
        self.assertIn("driver:b43", macpolicy.driver_exceptions(self.root))

    def test_with_nothing_said_anywhere_networkmanager_randomises_while_scanning(self):
        (self.root / "etc/NetworkManager/NetworkManager.conf").write_text("[main]\nplugins=keyfile\n")
        self.assertIs(macpolicy.scan_default(self.root), True)

    def test_our_own_file_is_not_read_back_as_an_exception(self):
        self.hardener().apply("mac-randomization")
        self.assertEqual(macpolicy.driver_exceptions(self.root), ["driver:eagle_sdio,driver:wl"])

    def test_hardening_writes_one_file_of_ours_and_removes_it_again(self):
        target = self.root / "etc/NetworkManager/conf.d/99-privacy-os-mac.conf"
        hardener = self.hardener()
        [action] = hardener.plan("mac-randomization")
        self.assertEqual((action["kind"], action["path"]), ("file", "/etc/NetworkManager/conf.d/99-privacy-os-mac.conf"))
        hardener.apply("mac-randomization")
        self.assertIn("wifi.cloned-mac-address=stable", target.read_text())
        self.assertIn("match-device=driver:eagle_sdio,driver:wl", target.read_text())
        self.assertEqual(self.hardener().plan("mac-randomization"), [])
        self.assertEqual((self.root / "etc/NetworkManager/NetworkManager.conf").read_text(), UBUNTU_MAIN)
        self.hardener().revert("mac-randomization")
        self.assertFalse(target.exists())

    def test_a_changed_setting_rewrites_the_file(self):
        self.hardener().apply("mac-randomization")
        changed = self.hardener(wifi="random")
        self.assertEqual(len(changed.plan("mac-randomization")), 1)
        changed.apply("mac-randomization")
        target = self.root / "etc/NetworkManager/conf.d/99-privacy-os-mac.conf"
        self.assertIn("wifi.cloned-mac-address=random", target.read_text())
        changed.revert("mac-randomization")
        self.assertFalse(target.exists())


@unittest.skipUnless(shutil.which("NetworkManager"), "NetworkManager is not installed")
class TheInstallerAndAPolicySetThroughTheService(Tree):
    """Both write the same file. The installer's component must not lose what was set from
    the application: the addresses given on request stay, and reverting the component puts
    back the policy that was there before it."""

    def setUp(self):
        super().setUp()
        self.target = self.root / "etc/NetworkManager/conf.d/99-privacy-os-mac.conf"
        self.exceptions = ["driver:eagle_sdio,driver:wl"]
        self.chosen = {"wifi": "random", "ethernet": "off", "scan": False}
        self.generations = {"wlan0": ("wifi", T3)}
        self.target.write_text(macpolicy.render(self.chosen, self.exceptions, self.generations))

    def test_it_writes_the_configured_policy_and_keeps_the_addresses_given_on_request(self):
        self.hardener().apply("mac-randomization")
        self.assertEqual(macpolicy.parse(self.target.read_text()),
                         {"wifi": "per-connection", "ethernet": "per-boot", "scan": True,
                          "generations": self.generations})

    def test_applied_once_there_is_nothing_more_to_do(self):
        self.hardener().apply("mac-randomization")
        self.assertEqual(self.hardener().plan("mac-randomization"), [])

    def test_reverting_puts_back_the_policy_that_was_set_before_it(self):
        self.hardener().apply("mac-randomization")
        self.hardener().revert("mac-randomization")
        self.assertEqual(macpolicy.parse(self.target.read_text()), dict(self.chosen, generations=self.generations))

    def test_also_after_the_configured_policy_was_changed_and_applied_again(self):
        self.hardener().apply("mac-randomization")
        self.hardener(wifi="off").apply("mac-randomization")
        self.assertEqual(macpolicy.parse(self.target.read_text())["wifi"], "off")
        said = self.hardener().revert("mac-randomization")
        self.assertEqual(macpolicy.parse(self.target.read_text()), dict(self.chosen, generations=self.generations))
        self.assertFalse([line for line in said if "not restored" in line], said)    # one copy, restored once

    def test_networkmanager_is_told_when_the_earlier_policy_comes_back(self):
        told = []
        self.hardener().apply("mac-randomization")
        reverting = harden.Hardener(self.catalog, root=str(self.root), state_dir=self.root / "state",
                                    config={"mac_randomization": DEFAULT}, live=told.append, running_system=True)
        with mock.patch.object(harden.os, "geteuid", return_value=0):
            reverting.revert("mac-randomization")
        self.assertIn(["nmcli", "general", "reload", "conf"], told)

    # ── found by an independent read: what the component did to a policy set afterwards ──
    def from_the_window(self, **policy) -> str:
        """The service writes a policy, as it does at a request from the window."""
        text = macpolicy.render(dict(self.chosen, **policy), self.exceptions, self.generations)
        self.target.write_text(text)
        return text

    def test_a_policy_set_through_the_service_afterwards_is_not_removed_by_the_revert(self):
        self.target.unlink()                             # the component first, on a machine without a policy
        self.hardener().apply("mac-randomization")
        chosen = self.from_the_window(wifi="per-boot")
        said = self.hardener().revert("mac-randomization")
        self.assertEqual(self.target.read_text(), chosen)
        self.assertTrue([line for line in said if "changed since" in line and "left" in line], said)
        self.assertEqual(self.hardener().applied(), {})  # and the component has nothing left to take back

    def test_nor_is_the_copy_of_what_was_there_before_put_over_it(self):
        self.hardener().apply("mac-randomization")
        chosen = self.from_the_window(wifi="per-boot")
        said = self.hardener().revert("mac-randomization")
        self.assertEqual(self.target.read_text(), chosen)
        self.assertTrue([line for line in said if "changed since" in line], said)

    def test_nor_is_it_overwritten_when_the_component_is_applied_again(self):
        """An update applies the components that are applied once more: that must not put the
        configured policy back over what was chosen in the window since."""
        self.hardener().apply("mac-randomization")
        chosen = self.from_the_window(wifi="off")
        plan = self.hardener().plan("mac-randomization")
        self.assertEqual([action["kind"] for action in plan], ["manual"])
        self.assertIn("changed", plan[0]["text"])
        self.hardener().apply("mac-randomization")
        self.assertEqual(self.target.read_text(), chosen)

    # ── found by a second independent read: "changed since" was a comparison of bytes ──
    def regenerated(self, token: str) -> None:
        """The service gives wlan0 a new address: the policy stays, a token changes."""
        found = macpolicy.parse(self.target.read_text())
        settings = {key: found[key] for key in ("wifi", "ethernet", "scan")}
        self.target.write_text(macpolicy.render(settings, self.exceptions, dict(found["generations"], wlan0=("wifi", token))))

    def test_a_new_address_given_since_does_not_make_the_components_policy_somebody_elses(self):
        """It was left in force by the revert, with no record left to take it back by."""
        self.target.unlink()
        self.hardener().apply("mac-randomization")
        self.regenerated(T1)
        self.hardener().revert("mac-randomization")
        self.assertFalse(self.target.exists())
        self.assertEqual(self.hardener().applied(), {})

    def test_reverting_puts_the_earlier_policy_back_with_the_addresses_given_since(self):
        self.hardener().apply("mac-randomization")
        self.regenerated(T1)
        self.hardener().revert("mac-randomization")
        self.assertEqual(macpolicy.parse(self.target.read_text()),
                         dict(self.chosen, generations={"wlan0": ("wifi", T1)}))

    def test_a_copy_that_was_not_put_back_does_not_come_back_at_a_later_revert(self):
        """Window policy A, component, window policy B, revert (B stays), component, revert:
        it was A that came back — and with it an address used before."""
        first = self.target.read_text()
        self.hardener().apply("mac-randomization")
        second = self.from_the_window(wifi="per-boot")
        self.hardener().revert("mac-randomization")
        self.assertEqual(self.target.read_text(), second)
        self.hardener().apply("mac-randomization")
        self.hardener().revert("mac-randomization")
        self.assertEqual(self.target.read_text(), second)
        self.assertNotEqual(first, second)

    def test_a_record_from_a_version_that_did_not_note_what_it_wrote_is_judged_by_the_configuration(self):
        """Released versions recorded only that they wrote the file. What they wrote was the
        configured policy: a file that says something else was set anew since."""
        self.target.unlink()
        self.hardener().apply("mac-randomization")
        manifest = self.root / "state/manifest.json"
        data = json.loads(manifest.read_text())
        for record in data["components"]["mac-randomization"]["actions"]:
            record.pop("policy", None)
        manifest.write_text(json.dumps(data))
        chosen = self.from_the_window(wifi="random")
        self.assertEqual([action["kind"] for action in self.hardener().plan("mac-randomization")], ["manual"])
        self.hardener().revert("mac-randomization")
        self.assertEqual(self.target.read_text(), chosen)

    def test_a_link_stops_the_component_before_it_has_changed_anything(self):
        """Found by the same read: it stopped half way, with part of the component applied."""
        catalog = {"components": [{"id": "two", "name": "Two", "level": "manual",
                                   "checks": [{"type": "nm_connectivity_disabled"}, {"type": "nm_mac_randomized"}]}]}
        self.target.unlink()
        self.target.symlink_to("/dev/null")
        hardener = harden.Hardener(catalog, root=str(self.root), state_dir=self.root / "state",
                                   config={"mac_randomization": DEFAULT})
        kinds = [action["kind"] for action in hardener.plan("two")]
        self.assertIn("manual", kinds)                      # the link is planned around, and said
        hardener.apply("two")
        self.assertTrue(self.target.is_symlink())

    def test_a_marker_file_is_not_created_through_a_dangling_link_and_nothing_else_is_done_first(self):
        """A step that would create a file where a link leads nowhere: before, the link's
        target was created; then the component stopped half way. Now it refuses as a whole."""
        catalog = {"components": [{"id": "two", "name": "Two", "level": "manual",
                                   "checks": [{"type": "nm_connectivity_disabled"},
                                              {"type": "file_exists", "path": "/etc/cloud/cloud-init.disabled"}]}]}
        marker, elsewhere = self.root / "etc/cloud/cloud-init.disabled", self.root / "elsewhere"
        marker.parent.mkdir(parents=True)
        marker.symlink_to(elsewhere)
        hardener = harden.Hardener(catalog, root=str(self.root), state_dir=self.root / "state",
                                   config={"mac_randomization": DEFAULT}, live=lambda argv: None, running_system=True)
        before = sorted(path.name for path in (self.root / "etc/NetworkManager/conf.d").iterdir())
        with mock.patch.object(harden.os, "geteuid", return_value=0):
            with self.assertRaisesRegex(harden.HardenError, "never written through one"):
                hardener.apply("two")
        self.assertFalse(elsewhere.exists())
        self.assertEqual(sorted(path.name for path in (self.root / "etc/NetworkManager/conf.d").iterdir()), before)

    # ── found by a third independent read: the revert, when things are not as it left them ──
    def victim(self):
        victim = self.root / "victim"
        victim.write_text("somebody's\n")
        victim.chmod(0o600)
        return victim

    def test_reverting_never_writes_through_a_link_put_in_the_files_place_since(self):
        """A policy from the window, the component over it (a copy is kept), then the
        administrator switches the file off with a link — and the revert wrote the copy
        through the link and set its target's mode. As root, with /dev/null, that is
        /dev/null's mode."""
        self.hardener().apply("mac-randomization")
        victim = self.victim()
        self.target.unlink()
        self.target.symlink_to(victim)
        said = self.hardener().revert("mac-randomization")
        self.assertTrue(self.target.is_symlink())
        self.assertEqual((victim.read_text(), victim.stat().st_mode & 0o777), ("somebody's\n", 0o600))
        self.assertTrue([line for line in said if "link" in line and "left" in line], said)
        self.assertEqual(self.hardener().applied(), {})

    def test_nor_removes_such_a_link(self):
        self.target.unlink()
        self.hardener().apply("mac-randomization")           # the component wrote the file itself
        victim = self.victim()
        self.target.unlink()
        self.target.symlink_to(victim)
        self.hardener().revert("mac-randomization")
        self.assertTrue(self.target.is_symlink() and victim.exists())

    def test_a_file_its_owner_removed_since_is_not_brought_back(self):
        self.hardener().apply("mac-randomization")
        self.target.unlink()
        said = self.hardener().revert("mac-randomization")
        self.assertFalse(self.target.exists())
        self.assertTrue([line for line in said if "no longer there" in line], said)

    def test_the_tokens_given_since_survive_also_when_the_component_was_applied_twice(self):
        """Its records were undone one by one, latest first: the later one removed the file,
        and the earlier one then put the copy back as it was — without the token."""
        self.hardener().apply("mac-randomization")
        self.hardener(wifi="random").apply("mac-randomization")
        self.regenerated(T1)
        self.hardener().revert("mac-randomization")
        self.assertEqual(macpolicy.parse(self.target.read_text()),
                         dict(self.chosen, generations={"wlan0": ("wifi", T1)}))
        self.assertEqual(list((self.root / "state/backups").rglob("*99-privacy-os-mac.conf")), [])

    def test_a_file_a_released_version_wrote_and_nobody_touched_is_still_the_components(self):
        """Also after the configured policy was changed: it was judged by the configuration as
        it is now, found different, and called "changed since" — which it was not."""
        self.target.unlink()
        self.hardener().apply("mac-randomization")
        self.target.write_text(self.target.read_text().replace(macpolicy._HEADER, macpolicy._RELEASED_HEADER))
        manifest = self.root / "state/manifest.json"
        data = json.loads(manifest.read_text())
        for record in data["components"]["mac-randomization"]["actions"]:
            record.pop("policy", None)
        manifest.write_text(json.dumps(data))
        changed = self.hardener(wifi="random")
        self.assertEqual([action["kind"] for action in changed.plan("mac-randomization")], ["file"])
        changed.revert("mac-randomization")
        self.assertFalse(self.target.exists())

    def test_the_reverts_of_the_other_files_of_its_own_do_not_go_through_a_link_either(self):
        """Found by a fourth check: fixed for the MAC policy file only. The same held for the
        other files this tool writes itself (here: the one that switches the connectivity
        check off), with a file of that name there before and a link in its place since."""
        catalog = {"components": [{"id": "connectivity", "name": "C", "level": "manual",
                                   "checks": [{"type": "nm_connectivity_disabled"}]}]}

        def hardener():
            made = harden.Hardener(catalog, root=str(self.root), state_dir=self.root / "state",
                                   config={"mac_randomization": DEFAULT}, live=lambda argv: None, running_system=True)
            made.offline = False                 # as on the running system: there a link is otherwise followed
            return made
        hardener().plan("connectivity")
        [action] = hardener().plan("connectivity")
        ours = self.root / action["path"].lstrip("/")
        for earlier in ("# somebody's, before\n", None):          # a file there before; or none
            ours.unlink(missing_ok=True)
            if earlier is not None:
                ours.write_text(earlier)
            with mock.patch.object(harden.os, "geteuid", return_value=0):
                hardener().apply("connectivity")
            victim = self.victim()
            ours.unlink()
            ours.symlink_to(victim)
            with mock.patch.object(harden.os, "geteuid", return_value=0):
                said = hardener().revert("connectivity")
            self.assertTrue(ours.is_symlink(), earlier)
            self.assertEqual((victim.read_text(), victim.stat().st_mode & 0o777), ("somebody's\n", 0o600), earlier)
            self.assertTrue([line for line in said if "link" in line and "left" in line], said)
            self.assertEqual(hardener().applied(), {})
            ours.unlink()
            victim.unlink()

    def test_untouched_since_the_component_changes_it_as_before(self):
        self.hardener().apply("mac-randomization")
        self.hardener(wifi="random").apply("mac-randomization")
        self.assertEqual(macpolicy.parse(self.target.read_text())["wifi"], "random")

    def test_a_link_in_its_place_is_never_written_through_nor_its_target_given_other_permissions(self):
        """Found by the same read, in what was there before: on a running system the file was
        written through a link and its target's mode set to 0644. A link to /dev/null is how a
        file of NetworkManager's is switched off; as root that would have changed /dev/null."""
        victim = self.root / "victim"
        victim.write_text("somebody's\n")
        victim.chmod(0o600)
        self.target.unlink()
        self.target.symlink_to(victim)
        plan = self.hardener().plan("mac-randomization")
        self.assertEqual([action["kind"] for action in plan], ["manual"])
        self.assertIn("link", plan[0]["text"])
        live = harden.Hardener(self.catalog, root=str(self.root), state_dir=self.root / "state",
                               config={"mac_randomization": DEFAULT}, live=lambda argv: None, running_system=True)
        with mock.patch.object(harden.os, "geteuid", return_value=0):
            live.apply("mac-randomization")
        self.assertTrue(self.target.is_symlink())
        self.assertEqual((victim.read_text(), victim.stat().st_mode & 0o777), ("somebody's\n", 0o600))

    def test_a_file_changed_by_hand_is_replaced_only_with_its_copy_kept(self):
        edited = self.target.read_text() + "\n[connection-mine]\nipv6.ip6-privacy=2\n"
        self.target.write_text(edited)
        self.hardener().apply("mac-randomization")
        self.assertEqual(macpolicy.parse(self.target.read_text())["generations"], {})    # not readable: none taken over
        self.hardener().revert("mac-randomization")
        self.assertEqual(self.target.read_text(), edited)


class InstalledNetworkManager(unittest.TestCase):
    """The installed NetworkManager reads our file from a scratch directory.
    The running daemon and its configuration are not involved."""

    def test_it_loads_our_file_and_reads_it_after_the_main_configuration(self):
        import subprocess
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "conf.d").mkdir()
            (Path(tmp) / "NetworkManager.conf").write_text(UBUNTU_MAIN)
            (Path(tmp) / "conf.d" / Path(macpolicy.DROPIN).name).write_text(
                macpolicy.render(DEFAULT, ["driver:eagle_sdio,driver:wl"]))
            done = subprocess.run(["NetworkManager", "--print-config", "--config",
                                   f"{tmp}/NetworkManager.conf", "--config-dir", f"{tmp}/conf.d"],
                                  capture_output=True, text=True)
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(done.stderr.strip(), "")
        self.assertEqual(macpolicy.evaluate(done.stdout), {"scan": "yes", "wifi": "stable", "ethernet": "stable"})


class AgainstTheInstalledNetworkManager(unittest.TestCase):
    """The files are weighed here, not by asking NetworkManager: asking would mean running a
    program from the service at every request for its status (a fourth check found exactly
    that in an earlier fix). So the weighing has to be NetworkManager's — and is held
    against what the installed one prints for the same files, on trees made up for it.
    Nothing of the running daemon or its configuration is involved."""

    VALUES = ("yes", "no")
    NAMES = ("device", "device-a", "device-b", "device-c")

    def tree(self, number: int, root: Path) -> None:
        """A tree of configuration files, different for every number, the same every time."""
        import random
        draw = random.Random(number)
        usr, etc = root / "usr/lib/NetworkManager/conf.d", root / "etc/NetworkManager/conf.d"
        usr.mkdir(parents=True)
        etc.mkdir(parents=True)
        files = [usr / "10-one.conf", usr / "20-two.conf", root / "etc/NetworkManager/NetworkManager.conf",
                 etc / "30-three.conf", etc / "40-four.conf"]
        for path in files:
            lines = ["[main]", "plugins=keyfile", ""] if path.name == "NetworkManager.conf" else []
            for name in draw.sample(self.NAMES, draw.randint(0, 3)):
                lines.append(f"[{name}]")
                if draw.random() < 0.25 and name != "device":
                    lines.append("match-device=" + draw.choice(("*", "driver:wl", "type:wifi")))
                if draw.random() < 0.8:
                    lines.append("wifi.scan-rand-mac-address=" + draw.choice(self.VALUES))
                if draw.random() < 0.15:
                    lines.append("stop-match=yes")
                lines.append("")
            path.write_text("\n".join(lines) + "\n")

    def printed(self, root: Path) -> str | None:
        import shutil as which
        import subprocess
        if which.which("NetworkManager") is None:
            return None
        done = subprocess.run(
            ["NetworkManager", "--print-config", "--config", str(root / "etc/NetworkManager/NetworkManager.conf"),
             "--config-dir", str(root / "etc/NetworkManager/conf.d"),
             "--system-config-dir", str(root / "usr/lib/NetworkManager/conf.d"),
             "--intern-config", str(root / "intern.conf")], capture_output=True, text=True)
        return done.stdout if done.returncode == 0 else None

    def test_two_hundred_trees_are_weighed_as_it_prints_them(self):
        different = []
        for number in range(200):
            with tempfile.TemporaryDirectory() as scratch:
                root = Path(scratch)
                self.tree(number, root)
                printed = self.printed(root)
                if printed is None:
                    self.skipTest("NetworkManager is not installed, or does not print its configuration here")
                if macpolicy.scan_default(root) != macpolicy.scan_in(printed):
                    different.append(number)
        self.assertEqual(different, [])


class Audit(unittest.TestCase):
    def check(self, text: str | None):
        with mock.patch.object(services.macprobe, "effective_config", return_value=(
                None if text is None else macpolicy.evaluate(text))):
            return services._run_check({"type": "nm_mac_randomized"}, services._Context())

    def test_the_distribution_default_fails_the_check(self):
        result = self.check(UBUNTU_MAIN)
        self.assertIs(result.ok, False)
        self.assertIn("scan", result.found)

    def test_our_configuration_passes(self):
        self.assertIs(self.check(UBUNTU_MAIN + macpolicy.render(DEFAULT, [])).ok, True)

    def test_unreadable_configuration_is_unknown_not_passed(self):
        self.assertIsNone(self.check(None).ok)


if __name__ == "__main__":
    unittest.main()
