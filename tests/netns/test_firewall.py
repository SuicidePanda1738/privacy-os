"""The firewall driver against a real kernel: loading, verifying, falling back, removing."""

import time
import unittest

from tests import ROOT  # noqa: F401
from tests.netns import lab as L
from privacyos.policy.firewall import Firewall, FirewallError
from privacyos.policy.model import Grant, Policy, PolicyError

LOCAL = ("10.77.0.0/24", "fd77::/64")


def tables() -> str:
    return L.sh("nft", "list", "tables").stdout


@unittest.skipUnless(L.inside(), "runs inside the namespace: tests/netns/run.sh")
class Driver(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.lab = L.shared()
        cls.browser = cls.lab.cgroup("fw-browser")
        cls.other = cls.lab.cgroup("fw-other")

    def setUp(self):
        self.firewall = Firewall()
        self.addCleanup(L.sh, "nft", "-f", "-", input=self.firewall.removal_script(), check=False)

    def policy(self, mode="controlled", **settings) -> Policy:
        settings.setdefault("grants", (Grant(L.nft_path(self.browser), "internet"),))
        settings.setdefault("local_subnets", LOCAL)
        return Policy(mode=mode, **settings)


class Loading(Driver):
    def test_apply_puts_the_policy_in_force(self):
        applied = self.firewall.apply(self.policy())
        self.assertEqual(applied.degraded, "")
        self.assertTrue(self.lab.reaches(self.browser, "tcp", L.NET4))
        self.assertFalse(self.lab.reaches(self.other, "tcp", L.NET4, timeout=0.4))
        self.assertEqual(self.firewall.state()["mode"], "controlled")
        self.assertEqual(self.firewall.verify(), (True, ""))

    def test_an_invalid_policy_changes_nothing(self):
        self.firewall.apply(self.policy())
        before = L.sh("nft", "list", "ruleset").stdout
        with self.assertRaises(PolicyError):
            self.firewall.apply(self.policy(mode="wide-open"))
        self.assertEqual(L.sh("nft", "list", "ruleset").stdout, before)
        self.assertEqual(self.firewall.verify(), (True, ""))

    def test_a_grant_for_a_vanished_cgroup_is_left_out_and_reported(self):
        gone = self.lab.base / "fw-gone"
        policy = self.policy(grants=(Grant(L.nft_path(self.browser), "internet"),
                                     Grant(L.nft_path(gone), "internet")))
        applied = self.firewall.apply(policy)
        self.assertEqual(applied.skipped, (L.nft_path(gone),))
        self.assertEqual(applied.degraded, "")
        self.assertTrue(self.lab.reaches(self.browser, "tcp", L.NET4))
        self.assertEqual(self.firewall.verify(), (True, ""))

    def test_if_the_full_ruleset_cannot_load_the_mode_is_enforced_without_permissions(self):
        # The cgroup "exists" for the driver but not for the kernel: the load must fail.
        firewall = Firewall(cgroup_exists=lambda path: True)
        policy = self.policy(grants=(Grant(L.nft_path(self.browser), "internet"),
                                     Grant(L.nft_path(self.lab.base / "fw-phantom"), "internet")))
        applied = firewall.apply(policy)
        self.assertIn("without application permissions", applied.degraded)
        self.assertEqual(applied.effective.grants, ())
        self.assertEqual(applied.effective.mode, "controlled")
        self.assertFalse(self.lab.reaches(self.browser, "tcp", L.NET4, timeout=0.4))
        self.assertEqual(firewall.verify(), (True, ""))

    def test_a_device_that_does_not_exist_does_not_weaken_radio_silence(self):
        applied = self.firewall.apply(self.policy(mode="silent", devices=("lan0", "nosuchdev0")))
        self.assertEqual(applied.effective.mode, "silent")
        self.assertFalse(self.lab.reaches(self.browser, "tcp", L.LAN4, timeout=0.4))
        self.assertEqual(self.firewall.state()["mode"], "silent")

    def test_when_nothing_can_be_loaded_the_caller_is_told(self):
        with self.assertRaises(FirewallError):
            Firewall(nft="/bin/false").apply(self.policy())

    def test_panic_blocks_everything_without_needing_a_policy(self):
        self.firewall.panic()
        self.assertEqual(self.firewall.state()["mode"], "silent")
        self.assertFalse(self.lab.reaches(self.browser, "tcp", L.NET4, timeout=0.4))
        self.assertFalse(self.lab.reaches(self.browser, "udp", L.LAN6, timeout=0.4))
        self.assertEqual(self.firewall.verify(), (True, ""))

    def test_panic_works_next_to_an_interface_whose_name_cannot_be_written_in_a_rule(self):
        L.sh("ip", "link", "add", "we!rd0", "type", "dummy")
        self.addCleanup(L.sh, "ip", "link", "del", "we!rd0", check=False)
        applied = self.firewall.panic()
        self.assertEqual(applied.effective.mode, "silent")
        self.assertIn("lan0", applied.effective.devices)
        self.assertNotIn("we!rd0", applied.effective.devices)
        self.assertFalse(self.lab.reaches(self.browser, "tcp", L.NET4, timeout=0.4))

    def test_the_boot_ruleset_blocks_everything_and_is_seen_as_such(self):
        from privacyos.policy import ruleset
        self.lab.nft(ruleset.render_boot())
        self.assertEqual(self.firewall.state()["mode"], "boot")
        self.assertFalse(self.lab.reaches(self.browser, "tcp", L.NET4, timeout=0.4))
        self.assertFalse(self.lab.reaches(self.browser, "udp", L.LAN6, timeout=0.4))

    def test_the_service_replaces_the_boot_ruleset_with_the_real_mode(self):
        from privacyos.policy import ruleset
        self.lab.nft(ruleset.render_boot())
        self.firewall.apply(self.policy())
        self.assertEqual(self.firewall.state()["mode"], "controlled")
        self.assertTrue(self.lab.reaches(self.browser, "tcp", L.NET4))

    def test_dropped_packets_are_counted(self):
        self.firewall.apply(self.policy())
        before = self.firewall.state()["dropped"]["out"]
        self.lab.reaches(self.other, "udp", L.NET4, timeout=0.3)
        self.assertGreater(self.firewall.state()["dropped"]["out"], before)


@unittest.skipUnless(L.inside(), "runs inside the namespace: tests/netns/run.sh")
class Isolation(unittest.TestCase):
    """The namespace must not be a way to act on the host by accident."""

    def test_the_hosts_system_bus_is_out_of_reach(self):
        # resolvectl, nmcli, systemctl and friends use it; from in here they must fail, not
        # reach the host's services (an exploratory resolvectl call once raised a password
        # dialog on the developer's desktop).
        import os
        import subprocess
        self.assertIn("/nonexistent/", os.environ.get("DBUS_SYSTEM_BUS_ADDRESS", ""))
        for argv in (["resolvectl", "status"], ["busctl", "--system", "list"],
                     ["nmcli", "general", "status"]):
            done = subprocess.run(argv, capture_output=True, text=True, timeout=20)
            self.assertNotEqual(done.returncode, 0, " ".join(argv))

    def test_the_hosts_radio_switches_are_out_of_reach(self):
        # rfkill is not per namespace, and the desktop user may write /dev/rfkill: a test that
        # starts the real service on a machine whose profile switches radios off at start would
        # switch off the machine's own radios.
        import os
        if not os.path.exists("/dev/rfkill"):
            self.skipTest("no rfkill device")
        self.assertEqual(os.stat("/dev/rfkill").st_rdev, os.stat("/dev/null").st_rdev)

    def test_the_hosts_own_privacy_os_files_are_not_seen_or_written(self):
        # The real launcher reads /etc/privacy-os/profile and keeps its record and tunnels in
        # /var/lib/privacy-os. In here those are empty and private, whatever the host has.
        import os
        for directory in ("/etc/privacy-os", "/var/lib/privacy-os", "/run/privacy-os"):
            if os.path.isdir(directory):
                self.assertEqual(os.listdir(directory), [], directory)
                probe = os.path.join(directory, "written-by-a-test")
                open(probe, "w").close()                    # lands in the namespace's own copy
                os.unlink(probe)

    def test_the_hosts_interfaces_are_not_visible(self):
        names = {name for _, name in __import__("socket").if_nameindex()}
        self.assertLessEqual(names, {"lo", "lan0", L.TUNNEL, "we!rd0"} | {n for n in names if n.startswith("wg")})


class Verification(Driver):
    def test_nothing_applied_is_not_verified(self):
        ok, reason = self.firewall.verify()
        self.assertFalse(ok)
        self.assertIn("no policy", reason)

    def test_a_deleted_table_is_noticed(self):
        self.firewall.apply(self.policy())
        L.sh("nft", "delete", "table", "inet", "privacyos")
        ok, reason = self.firewall.verify()
        self.assertFalse(ok)
        self.assertIn("missing", reason)

    def test_a_flushed_ruleset_is_noticed(self):
        self.firewall.apply(self.policy())
        L.sh("nft", "flush", "ruleset")
        self.assertFalse(self.firewall.verify()[0])

    def test_an_added_rule_is_noticed(self):
        self.firewall.apply(self.policy())
        L.sh("nft", "insert", "rule", "inet", "privacyos", "output", "accept")
        ok, reason = self.firewall.verify()
        self.assertFalse(ok)
        self.assertIn("output", reason)

    def test_a_removed_rule_is_noticed(self):
        self.firewall.apply(self.policy())
        L.sh("nft", "flush", "chain", "inet", "privacyos", "input")
        self.assertFalse(self.firewall.verify()[0])

    def test_a_changed_chain_policy_is_noticed(self):
        self.firewall.apply(self.policy())
        L.sh("nft", "add", "chain", "inet", "privacyos", "output",
             "{ type filter hook output priority filter; policy accept; }")
        self.assertFalse(self.firewall.verify()[0])

    def test_a_smuggled_permission_is_noticed(self):
        self.firewall.apply(self.policy())
        L.sh("nft", "add", "element", "inet", "privacyos", "cg%d_internet" % L.level(self.browser),
             '{ "%s" }' % L.nft_path(self.other))
        ok, reason = self.firewall.verify()
        self.assertFalse(ok)
        self.assertIn("fw-other", reason)

    def test_a_widened_local_network_is_noticed(self):
        self.firewall.apply(self.policy())
        L.sh("nft", "add", "element", "inet", "privacyos", "local4", "{ 0.0.0.0/1 }")
        self.assertFalse(self.firewall.verify()[0])

    def test_a_removed_permission_is_noticed(self):
        self.firewall.apply(self.policy())
        L.sh("nft", "flush", "set", "inet", "privacyos", "cg%d_internet" % L.level(self.browser))
        ok, reason = self.firewall.verify()
        self.assertFalse(ok)
        self.assertIn("fw-browser", reason)

    def test_an_expired_temporary_permission_is_still_a_verified_state(self):
        self.firewall.apply(self.policy(grants=(Grant(L.nft_path(self.browser), "internet", timeout=1),)))
        self.assertEqual(self.firewall.verify(), (True, ""))
        time.sleep(1.6)
        self.assertEqual(self.firewall.verify(), (True, ""))
        self.assertFalse(self.lab.reaches(self.browser, "tcp", L.NET4, timeout=0.4))

    def test_a_temporary_permission_that_ends_early_is_noticed(self):
        self.firewall.apply(self.policy(grants=(Grant(L.nft_path(self.browser), "internet", timeout=600),)))
        L.sh("nft", "flush", "set", "inet", "privacyos", "cg%d_internet" % L.level(self.browser))
        self.assertFalse(self.firewall.verify()[0])

    def test_an_application_that_exited_leaves_a_verified_state(self):
        short = self.lab.cgroup("fw-shortlived")
        self.firewall.apply(self.policy(grants=(Grant(L.nft_path(short), "internet"),)))
        short.rmdir()
        self.assertEqual(self.firewall.verify(), (True, ""))

    def test_radio_silence_without_its_link_layer_table_is_noticed(self):
        self.firewall.apply(self.policy(mode="silent", devices=("lan0",)))
        self.assertEqual(self.firewall.verify(), (True, ""))
        L.sh("nft", "delete", "table", "netdev", "privacyos")
        self.assertFalse(self.firewall.verify()[0])


class Removal(Driver):
    def test_remove_deletes_our_tables_and_only_ours(self):
        self.lab.nft("table inet neighbour {\n\tchain c {\n\t\ttype filter hook output priority 10; "
                     "policy accept;\n\t}\n}\n")
        self.addCleanup(L.sh, "nft", "delete", "table", "inet", "neighbour", check=False)
        self.firewall.apply(self.policy(mode="silent", devices=("lan0",)))
        self.firewall.remove()
        self.assertNotIn("privacyos", tables())
        self.assertIn("table inet neighbour", tables())
        self.assertFalse(self.firewall.state()["present"])
        self.assertTrue(self.lab.reaches(self.other, "tcp", L.NET4))

    def test_remove_can_be_repeated(self):
        self.firewall.remove()
        self.firewall.remove()
        self.assertNotIn("privacyos", tables())

    def test_after_removal_nothing_is_reported_as_enforced(self):
        self.firewall.apply(self.policy())
        self.firewall.remove()
        self.assertFalse(self.firewall.verify()[0])


if __name__ == "__main__":
    unittest.main()
