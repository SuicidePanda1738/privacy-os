"""What the installer does about the MAC policy file the service writes.

The service may write one place outside its own directories (the unit says so; see
tests/test_backend_install.py). A rollback has to take away what was put there from the
application, after the hardening's own record has taken back what the hardening did — and
must leave alone a file that is not as we write it.

Nothing here touches the system: the file is in a scratch directory, and the commands
that would talk to NetworkManager are stand-ins that write down what they were asked.
"""

import os
import subprocess
import tempfile
import unittest
from pathlib import Path

from tests import ROOT
from privacyos import macpolicy

PRELUDE = '''
POS_ROOT="$1"; POS_DRY_RUN="${DRY:-0}"; POS_ASSUME_YES=1
. "$POS_ROOT/modules/lib.sh"; . "$POS_ROOT/modules/network.sh"
pos_trap
POS_MAC_POLICY="$2"; LOG="$3"
systemctl() { echo "systemctl $*" >> "$LOG"; [ "${NM_RUNNING:-yes}" = yes ]; }
nmcli() { echo "nmcli $*" >> "$LOG"; return "${NMCLI_FAILS:-0}"; }
'''
POLICY = {"wifi": "per-connection", "ethernet": "random", "scan": True}


class RemovingThePolicy(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.directory = Path(scratch.name) / "conf.d"
        self.directory.mkdir()
        self.path = self.directory / "99-privacy-os-mac.conf"
        self.log = Path(scratch.name) / "calls.log"

    def remove(self, **env) -> subprocess.CompletedProcess:
        return subprocess.run(["bash", "-c", PRELUDE + "network_remove_mac_policy", "mac", str(ROOT),
                               str(self.path), str(self.log)], capture_output=True, text=True,
                              env=dict(os.environ, **env))

    def calls(self) -> list[str]:
        return self.log.read_text().splitlines() if self.log.exists() else []

    def test_a_policy_the_service_wrote_goes_and_networkmanager_is_told(self):
        self.path.write_text(macpolicy.render(POLICY, ["driver:wl"], {"wlan0": ("wifi", "00000000000000a1")}))
        done = self.remove()
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertFalse(self.path.exists())
        self.assertIn("nmcli general reload conf", self.calls())
        self.assertIn("its own address again the next time it connects", done.stdout)

    def test_no_file_nothing_done_nothing_said(self):
        done = self.remove()
        self.assertEqual((done.returncode, done.stdout, self.calls()), (0, "", []))

    def test_a_networkmanager_that_is_not_running_is_not_asked(self):
        self.path.write_text(macpolicy.render(POLICY, []))
        done = self.remove(NM_RUNNING="no")
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertFalse(self.path.exists())
        self.assertEqual([call for call in self.calls() if call.startswith("nmcli")], [])

    def test_a_networkmanager_that_does_not_listen_does_not_stop_the_rollback(self):
        self.path.write_text(macpolicy.render(POLICY, []))
        done = self.remove(NMCLI_FAILS="1")
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertFalse(self.path.exists())
        self.assertIn("next start", done.stdout + done.stderr)

    def test_a_file_that_cannot_be_removed_is_a_failure_and_is_not_called_removed(self):
        """Found by an independent read: rm failed, and it said "removed" and returned success
        — called in the way that keeps the shell from stopping at a failing command."""
        if os.geteuid() == 0:
            self.skipTest("root removes it regardless")
        self.path.write_text(macpolicy.render(POLICY, []))
        self.directory.chmod(0o555)
        self.addCleanup(self.directory.chmod, 0o755)
        done = subprocess.run(["bash", "-c", PRELUDE + "( network_remove_mac_policy ) || echo REPORTED-AS-FAILED",
                               "mac", str(ROOT), str(self.path), str(self.log)], capture_output=True, text=True)
        self.assertTrue(self.path.exists())
        self.assertIn("REPORTED-AS-FAILED", done.stdout)
        self.assertNotIn("policy removed", done.stdout + done.stderr)
        self.assertIn("could not be removed", done.stdout + done.stderr)
        self.assertEqual([call for call in self.calls() if call.startswith("nmcli")], [])

    def test_a_file_changed_by_hand_stays_and_that_is_said(self):
        edited = macpolicy.render(POLICY, []) + "\n[connection-mine]\nipv6.ip6-privacy=2\n"
        self.path.write_text(edited)
        done = self.remove()
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(self.path.read_text(), edited)
        self.assertIn("it stays", done.stdout + done.stderr)
        self.assertEqual(self.calls(), [])

    def test_a_link_of_that_name_stays(self):
        target = self.directory / "elsewhere"
        target.write_text(macpolicy.render(POLICY, []))
        os.symlink(target, self.path)
        done = self.remove()
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertTrue(self.path.is_symlink() and target.exists())

    def test_a_dry_run_only_says_what_it_would_do(self):
        text = macpolicy.render(POLICY, [])
        self.path.write_text(text)
        done = self.remove(DRY="1")
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual((self.path.read_text(), self.calls()), (text, []))
        self.assertIn("[dry-run]", done.stdout)

    def test_the_path_is_the_one_the_service_writes(self):
        done = subprocess.run(["bash", "-c", '. "$1/modules/lib.sh"; . "$1/modules/network.sh"; printf %s "$POS_MAC_POLICY"',
                               "mac", str(ROOT)], capture_output=True, text=True,
                              env=dict(os.environ, POS_MAC_POLICY="/tmp/from-the-environment"))
        self.assertEqual(done.stdout, macpolicy.DROPIN)       # and never one handed in from outside


class TheRollbackCallsIt(unittest.TestCase):
    def test_after_the_hardening_has_taken_back_its_own(self):
        """The hardening's record puts back what was there before it — which may be a policy
        set from the application. Removing that comes last."""
        text = (ROOT / "modules/rollback.sh").read_text()
        body = text[text.index("rollback_system() {"):]
        self.assertIn("network_remove_mac_policy", body)
        self.assertLess(body.index("privacy_revert"), body.index("network_remove_mac_policy"))


if __name__ == "__main__":
    unittest.main()
