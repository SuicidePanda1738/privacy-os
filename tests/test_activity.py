"""Blocked-connection log: parsing what the kernel reports, finding the application,
and keeping a bounded local record. No packet content is kept."""

import socket
import struct
import tempfile
import unittest
from unittest import mock
from pathlib import Path

from tests import ROOT  # noqa: F401
from privacyos import activity
from privacyos.policy import nflog

# First bytes of a real packet the kernel logged in the test namespace:
# TCP 10.77.0.2:46354 -> 203.0.113.10:7000
IPV4_TCP = bytes.fromhex("4500003c99fd400040065a650a4d0002cb00710ab5121b58a4855d99")


def ipv6(next_header: int, transport: bytes) -> bytes:
    return (struct.pack("!IHBB", 0x60000000, len(transport), next_header, 64)
            + socket.inet_pton(socket.AF_INET6, "fd77::2")
            + socket.inet_pton(socket.AF_INET6, "2001:db8::10") + transport)


def attribute(kind: int, payload: bytes) -> bytes:
    length = 4 + len(payload)
    return struct.pack("=HH", length, kind) + payload + b"\0" * ((4 - length % 4) % 4)


def message(family: int, group: int, attributes: bytes) -> bytes:
    body = struct.pack("=BBH", family, 0, socket.htons(group)) + attributes
    return struct.pack("=IHHII", 16 + len(body), 0x0400, 0, 0, 0) + body


class Headers(unittest.TestCase):
    def test_ipv4_tcp(self):
        self.assertEqual(nflog.parse_packet(IPV4_TCP),
                         {"proto": "tcp", "src": "10.77.0.2", "sport": 46354,
                          "dst": "203.0.113.10", "dport": 7000})

    def test_ipv6_udp(self):
        packet = ipv6(17, struct.pack("!HHHH", 5353, 53, 8, 0))
        self.assertEqual(nflog.parse_packet(packet),
                         {"proto": "udp", "src": "fd77::2", "sport": 5353,
                          "dst": "2001:db8::10", "dport": 53})

    def test_a_protocol_without_ports(self):
        packet = bytes.fromhex("45000054000040004001") + b"\0\0" + socket.inet_aton("10.77.0.2") \
            + socket.inet_aton("203.0.113.10") + b"\x08\x00\0\0"
        parsed = nflog.parse_packet(packet)
        self.assertEqual((parsed["proto"], parsed["sport"], parsed["dport"]), ("icmp", 0, 0))

    def test_an_unnamed_protocol_keeps_its_number(self):
        packet = bytearray(IPV4_TCP)
        packet[9] = 132
        self.assertEqual(nflog.parse_packet(bytes(packet))["proto"], "132")

    def test_truncated_or_foreign_data_is_not_guessed_at(self):
        for junk in (b"", b"\x45\x00", IPV4_TCP[:19], b"\x00" * 40, ipv6(6, b"")[:30]):
            self.assertIsNone(nflog.parse_packet(junk), junk.hex())

    def test_ports_are_absent_when_the_transport_header_is_cut_off(self):
        self.assertEqual(nflog.parse_packet(IPV4_TCP[:22])["dport"], 0)


class Messages(unittest.TestCase):
    def packet(self, prefix=b"privacyos-out \0", uid=1000, extra=b"") -> bytes:
        return message(socket.AF_INET, 28, attribute(1, struct.pack("!HBB", 0x0800, 3, 0))
                       + attribute(5, struct.pack("!I", 1)) + attribute(9, IPV4_TCP)
                       + attribute(10, prefix)
                       + (attribute(11, struct.pack("!I", uid)) if uid is not None else b"") + extra)

    def test_a_logged_packet_becomes_one_event(self):
        [event] = nflog.parse_messages(self.packet())
        self.assertEqual((event["direction"], event["proto"], event["dst"], event["dport"], event["uid"]),
                         ("out", "tcp", "203.0.113.10", 7000, 1000))
        self.assertEqual(event["sport"], 46354)

    def test_direction_comes_from_our_own_prefix(self):
        self.assertEqual(nflog.parse_messages(self.packet(b"privacyos-in \0"))[0]["direction"], "in")
        self.assertEqual(nflog.parse_messages(self.packet(b"privacyos-forward \0"))[0]["direction"], "forward")

    def test_packets_logged_by_other_software_are_ignored(self):
        self.assertEqual(nflog.parse_messages(self.packet(b"ufw-block \0")), [])

    def test_a_packet_without_a_socket_has_no_user(self):
        self.assertIsNone(nflog.parse_messages(self.packet(uid=None))[0]["uid"])

    def test_several_messages_in_one_read(self):
        self.assertEqual(len(nflog.parse_messages(self.packet() + self.packet())), 2)

    def test_garbage_does_not_raise(self):
        for junk in (b"", b"\x01", b"\xff" * 23, self.packet()[:30]):
            self.assertEqual(nflog.parse_messages(junk), [])

    def test_the_payload_itself_is_not_part_of_the_event(self):
        [event] = nflog.parse_messages(self.packet())
        self.assertNotIn("payload", event)
        self.assertFalse(any(isinstance(value, (bytes, bytearray)) for value in event.values()))


class Attribution(unittest.TestCase):
    LISTING = (
        "tcp   SYN-SENT 0      1      192.168.7.20:51568   172.64.150.28:443   "
        "cgroup:/user.slice/user-1000.slice/user@1000.service/app.slice/app-gnome-chatgpt-22110.scope\n"
        "udp   UNCONN   0      0            0.0.0.0:5353        0.0.0.0:*      "
        "cgroup:/system.slice/avahi-daemon.service\n"
        "tcp   ESTAB    0      0      [fd00::2]:40000   [2001:db8::1]:443   cgroup:/user.slice/x.scope\n")

    def test_the_cgroup_of_a_local_port_is_found(self):
        self.assertEqual(activity.cgroup_of(self.LISTING, "tcp", 51568),
                         "user.slice/user-1000.slice/user@1000.service/app.slice/app-gnome-chatgpt-22110.scope")
        self.assertEqual(activity.cgroup_of(self.LISTING, "udp", 5353), "system.slice/avahi-daemon.service")
        self.assertEqual(activity.cgroup_of(self.LISTING, "tcp", 40000), "user.slice/x.scope")

    def test_protocol_and_port_must_both_match(self):
        self.assertIsNone(activity.cgroup_of(self.LISTING, "udp", 51568))
        self.assertIsNone(activity.cgroup_of(self.LISTING, "tcp", 1))

    def test_an_application_is_named_only_when_the_cgroup_says_so(self):
        named = activity.identify("user.slice/user-1000.slice/user@1000.service/app.slice/app-gnome-chatgpt-22110.scope")
        self.assertEqual((named["app_id"], named["unit"]), ("chatgpt", "app-gnome-chatgpt-22110.scope"))
        service = activity.identify("system.slice/avahi-daemon.service")
        self.assertEqual((service["app_id"], service["unit"]), ("", "avahi-daemon.service"))
        self.assertEqual(activity.identify(None), {"app_id": "", "unit": "", "cgroup": ""})


class Store(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name) / "activity.db"
        self.store = activity.ActivityStore(self.path, retention_days=14, max_rows=5)
        self.addCleanup(self.store.close)

    def event(self, **changes) -> dict:
        base = {"direction": "out", "proto": "tcp", "src": "192.168.7.20", "sport": 50000,
                "dst": "203.0.113.10", "dport": 443, "uid": 1000, "interface": "wlp2s0",
                "app_id": "chatgpt", "unit": "app-gnome-chatgpt-1.scope", "cgroup": "user.slice/x"}
        base.update(changes)
        return base

    def test_an_event_is_kept_and_read_back(self):
        self.store.record(self.event(), now=1000)
        [row] = self.store.recent()
        self.assertEqual((row["app_id"], row["dst"], row["dport"], row["count"], row["first_seen"]),
                         ("chatgpt", "203.0.113.10", 443, 1, 1000))

    def test_retries_of_the_same_attempt_are_counted_not_repeated(self):
        for second in range(5):
            self.store.record(self.event(sport=50000 + second), now=1000 + second)
        [row] = self.store.recent()
        self.assertEqual((row["count"], row["first_seen"], row["last_seen"]), (5, 1000, 1004))

    def test_a_different_destination_application_or_a_later_time_is_a_new_entry(self):
        self.store.record(self.event(), now=1000)
        self.store.record(self.event(dport=80), now=1001)
        self.store.record(self.event(app_id="firefox"), now=1002)
        self.store.record(self.event(), now=1000 + activity.MERGE_SECONDS + 1)
        self.assertEqual(len(self.store.recent()), 4)

    def test_newest_first_and_limited(self):
        for number in range(4):
            self.store.record(self.event(dport=1000 + number), now=2000 + number)
        self.assertEqual([row["dport"] for row in self.store.recent(limit=2)], [1003, 1002])

    def test_old_entries_are_dropped(self):
        self.store.record(self.event(), now=1000)
        self.store.record(self.event(dport=80), now=1000 + 15 * 86400)
        self.store.prune(now=1000 + 15 * 86400)
        self.assertEqual([row["dport"] for row in self.store.recent()], [80])

    def test_the_log_cannot_grow_without_bound(self):
        for number in range(12):
            self.store.record(self.event(dport=2000 + number), now=3000 + number)
        self.store.prune(now=3100)
        rows = self.store.recent(limit=100)
        self.assertEqual(len(rows), 5)
        self.assertEqual(rows[0]["dport"], 2011)                 # the newest are the ones kept

    def test_clearing_removes_everything(self):
        self.store.record(self.event(), now=1000)
        self.assertEqual(self.store.clear(), 1)
        self.assertEqual(self.store.recent(), [])

    def test_the_database_is_private(self):
        self.store.record(self.event(), now=1000)
        self.assertEqual(self.path.stat().st_mode & 0o777, 0o600)

    def test_entries_survive_reopening(self):
        self.store.record(self.event(), now=1000)
        self.store.close()
        again = activity.ActivityStore(self.path)
        self.addCleanup(again.close)
        self.assertEqual(len(again.recent()), 1)

    def test_only_known_fields_are_stored(self):
        self.store.record(self.event(payload=b"secret", note="x"), now=1000)
        [row] = self.store.recent()
        self.assertNotIn("payload", row)
        self.assertNotIn("note", row)


class ADamagedDatabase(unittest.TestCase):
    """The record of blocked connections is a convenience. A broken file must never be the
    reason the policy service does not start."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name) / "activity.db"

    def test_sqlite_really_refuses_such_a_file(self):
        import sqlite3
        self.path.write_bytes(b"this is not a database " * 200)
        with self.assertRaises(sqlite3.Error):
            activity.ActivityStore(self.path)

    def test_it_is_put_aside_and_a_new_record_is_started(self):
        self.path.write_bytes(b"this is not a database " * 200)
        store, note = activity.open_store(self.path)
        self.assertIsNotNone(store)
        self.assertIn("damaged", note)
        self.assertEqual(store.recent(), [])
        store.record({"direction": "out", "proto": "tcp", "dst": "192.0.2.1", "dport": 443})
        self.assertEqual(len(store.recent()), 1)
        aside = [p.name for p in Path(self.tmp.name).iterdir() if p.name != "activity.db"]
        self.assertEqual([name for name in aside if "damaged" in name], ["activity.db.damaged"])

    def test_damage_further_into_the_file_is_found_when_it_is_opened_too(self):
        # A file whose first page is intact opens without complaint; before, such a record
        # was taken as good and failed on every later read or write.
        store, _note = activity.open_store(self.path)
        for number in range(4000):
            store.record({"direction": "out", "proto": "tcp", "dst": f"198.51.{number // 250}.{number % 250}",
                          "dport": 1024 + number}, now=1_900_000_000 + number)
        store.close()
        data = bytearray(self.path.read_bytes())
        self.assertGreater(len(data), 64 * 1024)
        middle = (len(data) // 2 // 4096) * 4096
        data[middle:middle + 8192] = b"\xff" * 8192          # two pages in the middle, not the header
        self.path.write_bytes(bytes(data))
        store, note = activity.open_store(self.path)
        self.assertIsNotNone(store)
        self.assertIn("damaged", note)
        self.assertEqual(store.recent(), [])                 # a new record, usable
        store.record({"direction": "out", "proto": "tcp", "dst": "192.0.2.1", "dport": 443})
        self.assertEqual(len(store.recent()), 1)
        self.assertTrue((Path(self.tmp.name) / "activity.db.damaged").exists())

    def test_only_one_damaged_copy_is_ever_kept(self):
        for _ in range(3):
            self.path.write_bytes(b"this is not a database " * 200)
            store, _note = activity.open_store(self.path)
            store.close()
        self.assertEqual(sorted(p.name for p in Path(self.tmp.name).glob("*damaged*")), ["activity.db.damaged"])

    def test_a_database_someone_else_is_writing_to_is_not_damaged(self):
        import sqlite3
        first, _note = activity.open_store(self.path)
        first.record({"direction": "out", "proto": "tcp", "dst": "192.0.2.1", "dport": 443})
        real_connect = sqlite3.connect
        other = real_connect(self.path, timeout=0)
        other.execute("BEGIN EXCLUSIVE")                       # held by another process, as it were
        try:
            with mock.patch.object(activity.sqlite3, "connect",
                                   side_effect=lambda *a, **k: real_connect(self.path, timeout=0)):
                store, note = activity.open_store(self.path)
        finally:
            other.rollback()
            other.close()
        self.assertEqual(sorted(p.name for p in Path(self.tmp.name).glob("*damaged*")), [])
        self.assertTrue(self.path.exists())
        if store is None:
            self.assertIn("cannot be used", note)
        again, _note = activity.open_store(self.path)
        self.assertEqual(len(again.recent()), 1)               # the record is still what it was

    def test_a_healthy_one_is_opened_as_it_is(self):
        first, note = activity.open_store(self.path)
        self.assertEqual(note, "")
        first.record({"direction": "out", "proto": "tcp", "dst": "192.0.2.1", "dport": 443})
        first.close()
        again, note = activity.open_store(self.path)
        self.assertEqual((len(again.recent()), note), (1, ""))

    def test_where_nothing_can_be_written_there_is_no_record_and_no_exception(self):
        store, note = activity.open_store("/proc/privacy-os-nonexistent/activity.db")
        self.assertIsNone(store)
        self.assertTrue(note)

    def test_the_service_start_up_goes_through_this(self):
        source = (ROOT / "backend/privacyos_netpolicyd/__main__.py").read_text()
        self.assertIn("open_store(", source)
        self.assertNotIn("ActivityStore(state", source)


if __name__ == "__main__":
    unittest.main()
