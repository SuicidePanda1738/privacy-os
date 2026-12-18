"""Named imports read only regular configurations in a fixed directory, never hooks."""

import os
import tempfile
import unittest
from pathlib import Path

from tests.test_vpn import CONFIG, PRIVATE
from tests.test_engine import Case
from privacyos import vpn
from privacyos_netpolicyd import authz
from privacyos_netpolicyd.tunnel import TunnelControl


class SystemImports(Case):
    def setUp(self):
        super().setUp()
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name)
        self.source = self.root / "wireguard"
        self.source.mkdir()
        self.files = vpn.SystemTunnelFiles(self.source)
        self.control = TunnelControl(vpn.TunnelStore(self.root / "stored"))
        self.control.system_files = self.files
        self.engine.tunnels = self.control
        (self.source / "office.conf").write_text(CONFIG)

    def test_discovers_multiple_configs_without_reading_or_returning_their_keys(self):
        (self.source / "travel.conf").write_text(CONFIG)
        self.assertEqual(self.engine.list_system_tunnels(), ["office", "travel"])
        self.assertNotIn(PRIVATE, repr(self.engine.list_system_tunnels()))

    def test_named_import_stores_a_private_copy_and_drops_hooks_without_connecting(self):
        before = (self.source / "office.conf").read_bytes()
        self.assertEqual(self.engine.import_system_tunnel("office"), ["PostUp"])
        stored = self.control.store.load("office")
        self.assertNotIn("PostUp", stored.stored_text())
        self.assertNotIn(PRIVATE, repr(stored.summary("office")))
        self.assertEqual((self.source / "office.conf").read_bytes(), before)
        self.assertIsNone(self.engine.tunnel)
        self.assertEqual(self.log, [])

    def test_paths_and_options_are_not_names(self):
        for name in ("../elsewhere", "/etc/passwd", "office.conf", "--help", "a/b", ""):
            with self.subTest(name=name), self.assertRaises(vpn.VpnError):
                self.files.read(name)

    def test_symlink_files_are_neither_listed_nor_followed(self):
        (self.source / "linked.conf").symlink_to(self.source / "office.conf")
        self.assertNotIn("linked", self.files.names())
        with self.assertRaises(vpn.VpnError):
            self.files.read("linked")

    def test_the_directory_itself_cannot_be_a_symlink(self):
        link = self.root / "linked"
        link.symlink_to(self.source, target_is_directory=True)
        files = vpn.SystemTunnelFiles(link)
        with self.assertRaises(vpn.VpnError):
            files.read("office")
        with self.assertRaises(vpn.VpnError):
            files.names()

    def test_fifos_are_refused_without_waiting_for_a_writer(self):
        os.mkfifo(self.source / "pipe.conf")
        self.assertNotIn("pipe", self.files.names())
        with self.assertRaises(vpn.VpnError):
            self.files.read("pipe")

    def test_large_files_and_non_text_files_are_refused(self):
        (self.source / "huge.conf").write_bytes(b"x" * (vpn.MAX_SIZE + 1))
        (self.source / "binary.conf").write_bytes(b"\xff")
        self.assertNotIn("huge", self.files.names())
        for name in ("huge", "binary"):
            with self.subTest(name=name), self.assertRaises(vpn.VpnError):
                self.files.read(name)

    def test_a_missing_directory_is_an_empty_inventory(self):
        self.assertEqual(vpn.SystemTunnelFiles(self.root / "missing").names(), [])

    def test_the_methods_use_the_existing_vpn_privilege_boundary(self):
        self.assertEqual(authz.action_for("ListSystemTunnels", (), "none"), "read-details")
        self.assertEqual(authz.action_for("ImportSystemTunnel", ("office",), "none"), "manage-vpn")
