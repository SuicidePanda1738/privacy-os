"""How a blocked attempt is described on the Network Activity page (no toolkit needed)."""

import unittest

from tests import ROOT  # noqa: F401
from privacyos_control import blocked


class Who(unittest.TestCase):
    def test_an_application_is_named_by_its_id(self):
        self.assertEqual(blocked.who({"app_id": "chatgpt", "unit": "app-gnome-chatgpt-1.scope", "uid": 1000}),
                         "chatgpt")

    def test_a_unit_without_an_application_is_named_as_the_unit(self):
        self.assertEqual(blocked.who({"app_id": "", "unit": "tailscaled.service", "uid": 0}),
                         "tailscaled.service")

    def test_a_socket_that_was_gone_is_not_given_a_name(self):
        text = blocked.who({"app_id": "", "unit": "", "uid": 1000})
        self.assertIn("user 1000", text)
        self.assertIn("not identified", text)

    def test_a_packet_without_any_socket(self):
        self.assertEqual(blocked.who({"app_id": "", "unit": ""}), "no socket (kernel or forwarded)")


class Presentation(unittest.TestCase):
    ENTRY = {"first_seen": 1000, "last_seen": 1090, "count": 7, "direction": "out", "proto": "tcp",
             "src": "192.168.7.20", "sport": 50000, "dst": "203.0.113.10", "dport": 443,
             "interface": "wlp2s0", "uid": 1000, "app_id": "chatgpt", "unit": "x.scope", "cgroup": "a/x.scope"}

    def test_destination_is_the_far_end_whichever_way_the_packet_went(self):
        self.assertEqual(blocked.far_end(self.ENTRY), ("203.0.113.10", 443))
        inbound = dict(self.ENTRY, direction="in", src="198.51.100.7", sport=40000,
                       dst="192.168.7.20", dport=22)
        self.assertEqual(blocked.far_end(inbound), ("198.51.100.7", 22))     # their address, our port

    def test_a_refused_name_lookup_is_called_what_it_is(self):
        # Sent to the resolver on this computer by something without a permission, and refused
        # there: the address alone ("127.0.0.53") would read like a connection to somewhere.
        for address in ("127.0.0.53", "127.0.0.54"):
            entry = {"direction": "out", "proto": "udp", "dst": address, "dport": 53, "interface": "lo"}
            self.assertEqual(blocked.address_text(entry), "resolver (name lookup)")
        self.assertEqual(blocked.far_end(entry)[0], "127.0.0.54")          # the export keeps the address

    def test_every_other_address_is_shown_as_it_is(self):
        for entry in ({"direction": "out", "proto": "udp", "dst": "192.0.2.53", "dport": 53},
                      {"direction": "out", "proto": "tcp", "dst": "127.0.0.53", "dport": 443},
                      {"direction": "in", "proto": "udp", "src": "192.0.2.9", "dst": "127.0.0.53", "dport": 53},
                      {"direction": "out", "proto": "icmp", "dst": "127.0.0.53", "dport": 53}):
            self.assertEqual(blocked.address_text(entry), blocked.far_end(entry)[0], entry)

    def test_ports_are_blank_for_protocols_without_them(self):
        self.assertEqual(blocked.port_text(dict(self.ENTRY, proto="icmp", dport=0)), "—")
        self.assertEqual(blocked.port_text(self.ENTRY), "443")

    def test_entries_have_a_stable_key_for_the_table(self):
        self.assertEqual(blocked.key(self.ENTRY), blocked.key(dict(self.ENTRY, count=8, last_seen=1100)))
        self.assertNotEqual(blocked.key(self.ENTRY), blocked.key(dict(self.ENTRY, dport=80)))

    def test_export_rows_carry_no_more_than_the_log_holds(self):
        row = blocked.export_row(self.ENTRY)
        self.assertEqual(row["application"], "chatgpt")
        self.assertEqual(row["action"], "blocked")
        self.assertEqual(set(row), {"first_seen", "last_seen", "count", "direction", "application", "unit",
                                    "user", "protocol", "remote_address", "remote_port", "interface", "action"})


class OverviewLine(unittest.TestCase):
    """One line on the Overview page. It says "none" only when the service said so."""

    ENTRY = {"direction": "out", "proto": "tcp", "dst": "203.0.113.10", "dport": 443, "count": 7,
             "app_id": "example-browser", "last_seen": 1797000090}

    def test_none_on_record_is_said_only_on_the_services_word(self):
        self.assertEqual(blocked.overview_text(True, []), ("No blocked connection is on record.", None))

    def test_a_record_that_could_not_be_read_is_not_none(self):
        text, severity = blocked.overview_text(False, "Not authorised.")
        self.assertIn("could not be read", text)
        self.assertIn("Not authorised", text)
        self.assertEqual(severity, "warning")
        self.assertNotIn("No blocked", text)

    def test_what_is_on_record_is_counted_and_the_latest_is_named(self):
        other = dict(self.ENTRY, dst="198.51.100.53", dport=53, proto="udp", count=2, app_id="",
                     last_seen=1797000050)
        text, severity = blocked.overview_text(True, [other, self.ENTRY])
        self.assertIn("9 blocked attempts", text)
        self.assertIn("2 destinations", text)
        self.assertIn("example-browser", text)                      # the most recent one, whatever the order
        self.assertIn("203.0.113.10", text)
        self.assertIsNone(severity)

    def test_one_is_one(self):
        self.assertIn("1 blocked attempt ", blocked.overview_text(True, [dict(self.ENTRY, count=1)])[0])


if __name__ == "__main__":
    unittest.main()
