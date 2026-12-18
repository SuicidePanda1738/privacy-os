"""What an image made from a system would carry, and cleaning a staging tree.

All of it runs on scratch directory trees. The sanitiser is also checked for
the one thing it must never do: touch the running system.
"""

import os
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from tests import ROOT  # noqa: F401
from privacyos import iso

SECRET = "psk=correct-horse-battery-staple"


class Tree(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="pos-iso-")
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.root = Path(self.tmp) / "root"
        self.root.mkdir()

    def put(self, relative: str, text: str = "x\n") -> Path:
        path = self.root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
        return path

    def dirty(self) -> None:
        self.put("etc/machine-id", "0123456789abcdef0123456789abcdef\n")
        self.put("etc/ssh/ssh_host_ed25519_key", "-----BEGIN OPENSSH PRIVATE KEY-----\n")
        self.put("etc/ssh/ssh_host_ed25519_key.pub")
        self.put("etc/ssh/sshd_config", "PermitRootLogin no\n")
        self.put("etc/NetworkManager/system-connections/Home.nmconnection", f"[wifi-security]\n{SECRET}\n")
        # Ubuntu keeps connections made in the desktop as netplan files, passwords included.
        self.put("etc/netplan/90-NM-11111111-1111-4111-8111-111111111111.yaml", f"password: {SECRET}\n")
        self.put("etc/netplan/01-network-manager-all.yaml", "network:\n  renderer: NetworkManager\n")
        self.put("var/lib/NetworkManager/secret_key", "host identity\n")
        self.put("var/lib/NetworkManager/internal-1.lease")
        self.put("etc/wireguard/wg0.conf", "[Interface]\nPrivateKey = AAAA\n")
        self.put("var/lib/privacy-os/vpn/home.conf", "[Interface]\nPrivateKey = BBBB\n")
        self.put("var/lib/privacy-os/activity.db")
        self.put("var/lib/privacy-os/permissions.json", '{"version": 1}\n')
        self.put("var/lib/privacy-os/permissions.json.unreadable", "not json\n")
        self.put("var/lib/privacy-os/audit/baseline.json", "{}\n")
        self.put("var/lib/tailscale/tailscaled.state", "{}\n")
        self.put("var/lib/bluetooth/AA:BB:CC:DD:EE:FF/11:22:33:44:55:66/info", "[LinkKey]\nKey=00\n")
        self.put("var/crash/_usr_bin_thing.1000.crash")
        self.put("var/log/syslog", "boot\n")
        self.put("var/log/journal/abc/system.journal")
        self.put("home/alice/.bash_history", "ssh prod\n")
        self.put("home/alice/.ssh/id_ed25519", "key\n")
        self.put("home/alice/.mozilla/firefox/abc.default/places.sqlite")
        self.put("home/alice/.config/dconf/user")
        self.put("root/.bash_history", "x\n")

    def findings(self) -> dict[str, "iso.Finding"]:
        return {finding.key: finding for finding in iso.audit(self.root)}


class Audit(Tree):
    def test_a_freshly_prepared_tree_is_ready(self):
        self.put("etc/machine-id", "")
        self.put("etc/ssh/sshd_config", "PermitRootLogin no\n")
        self.put("etc/skel/.config/gtk-4.0/gtk.css")
        self.assertEqual([f.key for f in iso.audit(self.root) if f.severity != "pass"], [])
        self.assertTrue(iso.ready(iso.audit(self.root)))

    def test_every_kind_of_residue_is_found(self):
        self.dirty()
        found = self.findings()
        for key in ("machine-id", "ssh-host-keys", "saved-networks", "network-identity", "vpn-keys",
                    "privacy-os-state", "tailscale", "bluetooth-pairings", "crash-reports", "logs",
                    "home-directories"):
            self.assertIn(found[key].severity, ("fail", "warning"), key)
        self.assertFalse(iso.ready(iso.audit(self.root)))

    def test_what_must_never_be_cloned_is_a_failure_not_a_warning(self):
        self.dirty()
        found = self.findings()
        for key in ("machine-id", "ssh-host-keys", "saved-networks", "network-identity", "vpn-keys",
                    "kept-permissions", "home-directories"):
            self.assertEqual(found[key].severity, "fail", key)

    def test_kept_permissions_must_never_be_cloned(self):
        """Not a record like the others: where keeping is on, every installation from the
        image would start with these permissions in force."""
        for name in ("permissions.json", "permissions.json.new", "permissions.json.unreadable"):
            with self.subTest(name):
                self.put("etc/machine-id", "")
                path = self.put(f"var/lib/privacy-os/{name}", '{"version": 1}\n')
                finding = self.findings()["kept-permissions"]
                self.assertEqual(finding.severity, "fail")
                self.assertFalse(iso.ready(iso.audit(self.root)))
                path.unlink()
        self.assertEqual(self.findings()["kept-permissions"].severity, "pass")

    def test_the_identity_key_of_networkmanager_is_explained(self):
        # Every copy of the image would derive the same "stable" hardware addresses from it.
        self.dirty()
        self.assertIn("same", self.findings()["network-identity"].detail)

    def test_findings_name_places_and_counts_never_contents(self):
        self.dirty()
        text = " ".join(f"{f.title} {f.detail}" for f in iso.audit(self.root))
        for secret in (SECRET, "correct-horse", "PrivateKey", "AAAA", "ssh prod", "Home.nmconnection"):
            self.assertNotIn(secret, text)
        self.assertIn("2 saved connections", text)
        self.assertNotIn("11111111-1111", text)

    def test_counts_read_as_language(self):
        self.dirty()
        text = " ".join(f.detail for f in iso.audit(self.root))
        self.assertNotIn("directorys", text)
        self.assertNotIn("entrys", text)

    def test_home_directories_are_reported_per_account_by_kind(self):
        self.dirty()
        detail = self.findings()["home-directories"].detail
        self.assertIn("alice", detail)
        for kind in ("history", "SSH key", "browser profile"):
            self.assertIn(kind, detail)

    def test_an_empty_machine_id_or_the_first_boot_marker_is_fine(self):
        for content in ("", "uninitialized\n"):
            self.put("etc/machine-id", content)
            self.assertEqual(self.findings()["machine-id"].severity, "pass", repr(content))

    def test_what_cannot_be_read_is_not_called_clean(self):
        directory = self.put("etc/NetworkManager/system-connections/x.nmconnection").parent
        os.chmod(directory, 0)
        self.addCleanup(os.chmod, directory, 0o700)
        if os.access(directory, os.R_OK):
            self.skipTest("running with privileges that ignore permissions")
        self.assertEqual(self.findings()["saved-networks"].severity, "not-tested")
        self.assertFalse(iso.ready(iso.audit(self.root)))

    def test_a_tree_that_does_not_exist_is_an_error(self):
        with self.assertRaises(iso.IsoError):
            iso.audit(self.root / "nowhere")


class Sanitise(Tree):
    def test_it_refuses_the_running_system(self):
        # Asked only to *list* (apply=False), and with removal replaced by an alarm:
        # even a broken guard could not make this test touch the real system.
        from unittest import mock

        def alarm(*_args, **_kwargs):
            raise AssertionError("the sanitiser went on to act on the running system")

        with mock.patch.object(iso, "_remove", alarm), mock.patch.object(iso, "_contents", alarm):
            for live in ("/", Path("/"), "/usr/..", "//"):
                with self.assertRaises(iso.IsoError, msg=repr(live)):
                    iso.sanitise(live, apply=False)

    def test_the_guard_recognises_the_running_system_however_it_is_spelled(self):
        for live in ("/", "//", "/usr/..", "/etc/../"):
            self.assertTrue(iso._is_running_system(Path(live)), live)
        self.assertFalse(iso._is_running_system(self.root))

    def test_without_apply_it_only_says_what_it_would_do(self):
        self.dirty()
        before = sorted(str(p) for p in self.root.rglob("*"))
        plan = iso.sanitise(self.root, apply=False)
        self.assertTrue(plan)
        self.assertEqual(sorted(str(p) for p in self.root.rglob("*")), before)

    def test_a_cleaned_tree_keeps_its_configuration_and_loses_its_identity(self):
        self.dirty()
        iso.sanitise(self.root, apply=True)
        self.assertEqual((self.root / "etc/machine-id").read_text(), "")
        self.assertFalse(list((self.root / "etc/ssh").glob("ssh_host_*")))
        self.assertTrue((self.root / "etc/ssh/sshd_config").exists())          # configuration stays
        self.assertFalse(list((self.root / "etc/NetworkManager/system-connections").iterdir()))
        self.assertFalse(list((self.root / "etc/netplan").glob("90-NM-*")))
        self.assertTrue((self.root / "etc/netplan/01-network-manager-all.yaml").exists())   # not a connection
        self.assertFalse((self.root / "var/lib/NetworkManager/secret_key").exists())
        self.assertFalse((self.root / "etc/wireguard/wg0.conf").exists())
        self.assertFalse((self.root / "var/lib/privacy-os/vpn/home.conf").exists())
        self.assertFalse((self.root / "var/lib/privacy-os/permissions.json").exists())
        self.assertFalse((self.root / "var/lib/privacy-os/permissions.json.unreadable").exists())
        self.assertFalse((self.root / "var/lib/tailscale/tailscaled.state").exists())
        self.assertFalse((self.root / "var/crash/_usr_bin_thing.1000.crash").exists())

    def test_home_directories_are_reported_but_left_for_a_human_to_decide(self):
        self.dirty()
        iso.sanitise(self.root, apply=True)
        self.assertTrue((self.root / "home/alice/.ssh/id_ed25519").exists())
        self.assertEqual(self.findings()["home-directories"].severity, "fail")

    def test_after_cleaning_only_the_home_directories_are_still_open(self):
        self.dirty()
        iso.sanitise(self.root, apply=True)
        self.assertEqual(sorted(f.key for f in iso.audit(self.root) if f.severity == "fail"),
                         ["home-directories"])

    def test_a_link_pointing_out_of_the_tree_is_removed_not_followed(self):
        outside = Path(self.tmp) / "outside"
        outside.mkdir()
        (outside / "keep.txt").write_text("must survive\n")
        (self.root / "etc/wireguard").parent.mkdir(parents=True, exist_ok=True)
        (self.root / "etc/wireguard").symlink_to(outside)
        (self.root / "var/log").mkdir(parents=True)
        (self.root / "var/log/journal").symlink_to(outside)
        iso.sanitise(self.root, apply=True)
        self.assertEqual((outside / "keep.txt").read_text(), "must survive\n")

    def test_cleaning_twice_is_harmless(self):
        self.dirty()
        iso.sanitise(self.root, apply=True)
        iso.sanitise(self.root, apply=True)
        self.assertEqual((self.root / "etc/machine-id").read_text(), "")


class LeadingOutOfTheTree(Tree):
    """A staging tree can contain a directory that is really somewhere else: a link in the
    middle of a path, or the running system's own directory mounted into it."""

    def elsewhere(self) -> Path:
        """Stands for the running system: a directory outside the tree, with things worth keeping."""
        outside = Path(self.tmp) / "the-real-system"
        for relative, text in {"etc/ssh/ssh_host_ed25519_key": "REAL HOST KEY", "etc/machine-id": "0123456789abcdef\n",
                               "var/lib/NetworkManager/secret_key": "REAL", "var/log/syslog": "real log\n"}.items():
            path = outside / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text)
        return outside

    def untouched(self, outside: Path) -> None:
        self.assertEqual((outside / "etc/ssh/ssh_host_ed25519_key").read_text(), "REAL HOST KEY")
        self.assertEqual((outside / "etc/machine-id").read_text(), "0123456789abcdef\n")
        self.assertEqual((outside / "var/lib/NetworkManager/secret_key").read_text(), "REAL")
        self.assertEqual((outside / "var/log/syslog").read_text(), "real log\n")

    def refused_when_linked(self, linked: str) -> None:
        outside = self.elsewhere()
        self.dirty()
        target = self.root / linked
        shutil.rmtree(target)
        target.symlink_to(outside / linked)
        with self.assertRaises(iso.IsoError) as caught:
            iso.sanitise(self.root, apply=True)
        self.assertIn(linked, str(caught.exception))
        self.untouched(outside)

    def test_etc_linked_elsewhere_is_refused_and_nothing_there_is_touched(self):
        self.refused_when_linked("etc")

    def test_var_linked_elsewhere_is_refused_and_nothing_there_is_touched(self):
        self.refused_when_linked("var")

    def test_a_link_deeper_in_the_path_is_refused_too(self):
        self.refused_when_linked("var/lib")

    def test_the_log_directory_linked_elsewhere_is_refused(self):
        self.refused_when_linked("var/log")

    def test_a_directory_that_is_the_running_systems_own_is_refused(self):
        self.dirty()
        real = os.path.samefile

        def same(first, second):                # as if /var/lib/NetworkManager were mounted into the tree
            if str(second) == "/var/lib/NetworkManager" and str(first).endswith("var/lib/NetworkManager"):
                return True
            return real(first, second)
        with mock.patch("os.path.samefile", side_effect=same):
            with self.assertRaises(iso.IsoError) as caught:
                iso.sanitise(self.root, apply=True)
        self.assertIn("var/lib/NetworkManager", str(caught.exception))
        self.assertTrue((self.root / "etc/ssh/ssh_host_ed25519_key").exists(), "something was removed before the refusal")

    def test_a_single_file_that_is_the_running_systems_own_is_refused(self):
        self.dirty()
        real = os.path.samefile

        def same(first, second):                # as if /etc/machine-id were bind-mounted into the tree
            if str(second) == "/etc/machine-id" and str(first).endswith("etc/machine-id"):
                return True
            return real(first, second)
        before = (self.root / "etc/machine-id").read_text()
        with mock.patch("os.path.samefile", side_effect=same):
            with self.assertRaises(iso.IsoError) as caught:
                iso.sanitise(self.root, apply=True)
        self.assertIn("machine-id", str(caught.exception))
        self.assertEqual((self.root / "etc/machine-id").read_text(), before)

    def test_an_ordinary_tree_is_still_cleaned(self):
        self.dirty()
        iso.sanitise(self.root, apply=True)
        self.assertFalse((self.root / "etc/ssh/ssh_host_ed25519_key").exists())


if __name__ == "__main__":
    unittest.main()
