"""`sudo ./install.sh --enforce-from-boot`: one command for what its owner asked for.

"On restart everything should be blocked until explicitly given permission." The
development profile starts with nothing enforced. The command makes it start in Controlled
Internet — the mode in which a permission keeps something online — and does the steps
around that in the one order that does not cut off the terminal it is started from:
the permission first, then the setting, then the single restart that enforces it. That
change has no trial.

An independent review of the first version found that it could end enforced with the
terminal offline while saying the opposite (a stricter start mode; a setting already
written and nothing in force), that a failed step did not stop it, and that it rewrote the
administrator's own file. What it does now is tested here against those.

Nothing here touches the system. /etc/privacy-os is a scratch directory (the real look-up
of what a profile starts in runs against it), and the steps that install, restart or ask
the service are stand-ins that write down what they were asked.
"""

import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from tests import ROOT

PRELUDE = '''
POS_ROOT="$1"; POS_DRY_RUN="${DRY:-0}"; POS_ASSUME_YES="${YES:-1}"
. "$POS_ROOT/modules/lib.sh"; . "$POS_ROOT/modules/network.sh"
pos_trap                                    # as the installer has it: a step that fails ends it
ETC="$2"; LOG="$3"
POS_NETWORK_INSTALLER_CONFIG="$ETC/installer.yaml"
POS_SYSTEM_LIST="$ETC/system-files.list"
POS_OFFLINE_OK="${OFFLINE_OK:-0}"           # what --even-if-offline sets
POS_KEEP_OPEN_TABS="${KEEP_TABS:-0}"        # what --keep-open-tabs sets
'''

# Stand-ins for every step that would install, restart or ask: each writes its name down.
# What a profile starts in is NOT a stand-in: the real look-up reads the scratch /etc.
STANDINS = '''
# Like the real one, it fails in the middle and would go on to its end if nothing stopped it.
network_stage_files() { echo "stage $2" >> "$LOG"; [ "${STAGE_INTERRUPTS:-0}" = 0 ] || kill -INT $$; [ "${STAGE_FAILS:-0}" = 0 ] || false; echo "stage-finished" >> "$LOG"; }
network_activate()    { echo "activate $1 boot=$(network_boot_mode "$1")" >> "$LOG"; [ "${ACTIVATE_FAILS:-0}" = 0 ]; }
network_invoking_unit() { printf '%s' "${UNIT-vte-spawn-0a0b.scope}"; }
network_unit_findable() { [ "${FINDABLE:-yes}" = yes ]; }
network_grant()       { echo "grant $1 $2" >> "$LOG"; return "${GRANT_FAILS:-0}"; }
network_permission_on_record() { [ "${ON_RECORD:-yes}" = yes ]; }
network_unit_in_rules() {       # IN_RULES=after-regrant: only once it was given a second time
    case "${IN_RULES:-yes}" in
        yes) return 0 ;;
        after-regrant) [ "$(grep -c "^grant unit:$1 " "$LOG")" -ge 2 ] ;;
        *) return 1 ;;
    esac
}
network_change_on_trial() { case "${ON_TRIAL:-no}" in yes) return 0 ;; no) return 1 ;; *) return 2 ;; esac; }
network_other_tabs() { local tab; for tab in ${OTHER_TABS:-}; do printf '%s\n' "$tab"; done; }
network_rules_loaded() { case "${RULES:-no}" in yes) return 0 ;; no) return 1 ;; *) return 2 ;; esac; }
network_running_state() {       # BEFORE until the service was restarted, AFTER from then on
    if grep -q "^activate" "$LOG" 2>/dev/null; then echo "${AFTER-controlled yes}"; else echo "${BEFORE-none no}"; fi
}
systemctl() { echo "systemctl $*" >> "$LOG"; }
# In a file of its own: the order of the other steps is compared as a whole elsewhere.
network_mac_policy_at_setup() { echo "mac-policy $1 after-activate=$(grep -c "^activate" "$LOG" 2>/dev/null)" >> "$LOG.mac"; }
'''


class Scratch(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.etc = Path(scratch.name) / "etc"
        self.etc.mkdir()
        self.log = Path(scratch.name) / "calls.log"
        self.ours = self.etc / "installer.yaml"
        self.theirs = self.etc / "local.yaml"
        (self.etc / "system-files.list").write_text("/usr/lib/privacy-os/x\n")      # an installation is on record

    def run_it(self, call: str, standins: bool = True, **env) -> subprocess.CompletedProcess:
        script = PRELUDE + (STANDINS if standins else "") + call
        return subprocess.run(["bash", "-c", script, "enforce", str(ROOT), str(self.etc), str(self.log)],
                              capture_output=True, text=True,
                              env=dict(os.environ, PRIVACY_OS_TEST_ETC=str(self.etc), **env))

    def calls(self) -> list[str]:
        return self.log.read_text().splitlines() if self.log.exists() else []

    def said(self, done) -> str:
        return done.stdout + done.stderr


class TheSettingIsAFileOfItsOwn(Scratch):
    """Not a line edited into the administrator's local.yaml: a file only these two commands
    write and remove. Theirs is read after it and wins."""

    def test_it_makes_the_development_profile_start_in_controlled_internet(self):
        done = self.run_it("network_write_start_mode controlled development; network_boot_mode development", standins=False)
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(done.stdout.strip().splitlines()[-1], "controlled")
        self.assertEqual(self.ours.stat().st_mode & 0o777, 0o644)

    def test_the_administrators_own_file_is_never_touched(self):
        original = "# mine, with a comment\nnetwork:\n  rollback:\n    confirm_timeout_seconds: 30\n"
        self.theirs.write_text(original)
        self.theirs.chmod(0o600)
        self.run_it("network_write_start_mode controlled development", standins=False)
        self.assertEqual(self.theirs.read_text(), original)
        self.assertEqual(self.theirs.stat().st_mode & 0o777, 0o600)
        self.assertEqual(sorted(p.name for p in self.etc.iterdir()), ["installer.yaml", "local.yaml", "system-files.list"])

    def test_where_their_own_file_says_otherwise_nothing_is_written_and_that_is_said(self):
        """It is read after ours and wins: the computer would not start the way this command says."""
        for theirs in ("network:\n  boot_mode: local\n", "network:\n  strict_boot: true\n",
                       "network:\n  boot_mode: none\n"):
            self.theirs.write_text(theirs)
            done = self.run_it("network_write_start_mode controlled development", standins=False)
            self.assertNotEqual(done.returncode, 0, theirs)
            self.assertFalse(self.ours.exists(), theirs)
            self.assertIn("local.yaml", self.said(done))

    def test_nor_where_their_file_is_not_a_valid_configuration(self):
        self.theirs.write_text("network:\n  approved_local_subnets: nonsense\n")
        done = self.run_it("network_write_start_mode controlled development", standins=False)
        self.assertNotEqual(done.returncode, 0)
        self.assertFalse(self.ours.exists())

    def test_a_setting_of_ours_that_was_there_before_is_put_back_when_the_new_one_is_refused(self):
        self.run_it("network_write_start_mode controlled development", standins=False)
        before = self.ours.read_text()
        self.theirs.write_text("network:\n  strict_boot: true\n")
        self.assertNotEqual(self.run_it("network_write_start_mode controlled development", standins=False).returncode, 0)
        self.assertEqual(self.ours.read_text(), before)

    def test_a_link_in_its_place_is_not_written_through(self):
        elsewhere = self.etc / "elsewhere.yaml"
        elsewhere.write_text("x: 1\n")
        self.ours.symlink_to(elsewhere)
        done = self.run_it("network_write_start_mode controlled development", standins=False)
        self.assertNotEqual(done.returncode, 0)
        self.assertEqual(elsewhere.read_text(), "x: 1\n")

    def test_on_a_machine_where_nothing_was_ever_installed_the_directory_is_made(self):
        """Found by the second review: it failed with a bare "No such file or directory"."""
        for path in self.etc.iterdir():
            path.unlink()
        self.etc.rmdir()
        done = self.run_it("network_write_start_mode controlled development", standins=False)
        self.assertEqual(done.returncode, 0, self.said(done))
        self.assertIn("boot_mode: controlled", self.ours.read_text())

    def test_removing_it_makes_the_profile_start_as_shipped_again(self):
        done = self.run_it("network_write_start_mode controlled development; network_remove_start_mode; "
                           "network_boot_mode development", standins=False)
        self.assertEqual(done.stdout.strip().splitlines()[-1], "none")
        self.assertFalse(self.ours.exists())

    def test_a_dry_run_says_it_and_writes_nothing(self):
        done = self.run_it("network_write_start_mode controlled development", standins=False, DRY="1")
        self.assertEqual(done.returncode, 0)
        self.assertIn("dry-run", done.stdout)
        self.assertFalse(self.ours.exists())

    def test_the_service_reads_it_and_the_administrators_file_after_it(self):
        from privacyos import config, paths
        self.assertEqual(paths.SYSTEM_INSTALLER_CONFIG.name, "installer.yaml")
        self.assertEqual(paths.SYSTEM_INSTALLER_CONFIG.parent, paths.SYSTEM_ETC)
        scratch = paths.SYSTEM_ETC                       # the tests' own scratch /etc (tests/__init__.py)
        scratch.mkdir(parents=True, exist_ok=True)
        ours, theirs = scratch / "installer.yaml", scratch / "local.yaml"
        try:
            ours.write_text("network:\n  boot_mode: controlled\n")
            self.assertEqual(config.load_config("development")["network"]["boot_mode"], "controlled")
            theirs.write_text("network:\n  boot_mode: local\n")
            self.assertEqual(config.load_config("development")["network"]["boot_mode"], "local")
        finally:
            ours.unlink(missing_ok=True)
            theirs.unlink(missing_ok=True)


class TheOrder(Scratch):
    ENFORCE = "network_enforce_from_boot development"

    def test_the_permission_first_then_the_setting_then_the_one_restart(self):
        done = self.run_it(self.ENFORCE)
        self.assertEqual(done.returncode, 0, self.said(done))
        self.assertEqual(self.calls(), ["grant unit:vte-spawn-0a0b.scope internet", "stage development", "stage-finished",
                                        "activate development boot=controlled"])
        self.assertIn("boot_mode: controlled", self.ours.read_text())

    def test_it_says_what_will_happen_before_and_what_is_so_after(self):
        done = self.run_it(self.ENFORCE)
        self.assertIn("every start", done.stdout)
        self.assertIn("no trial", done.stdout)
        self.assertIn("mode controlled, enforced: yes", done.stdout)
        self.assertIn("stays online", done.stdout)
        self.assertIn("--start-open", done.stdout)                     # the way back, said at the end

    def test_run_again_under_the_mode_it_set_up_it_is_the_same(self):
        """After a restart of the computer: Controlled Internet is in force and the new tab
        has no permission. The permission comes first here too."""
        self.run_it("network_write_start_mode controlled development", standins=False)
        done = self.run_it(self.ENFORCE, BEFORE="controlled yes")
        self.assertEqual(done.returncode, 0, self.said(done))
        self.assertEqual(self.calls()[0], "grant unit:vte-spawn-0a0b.scope internet")

    def test_with_the_setting_already_written_and_nothing_in_force_the_permission_still_comes_first(self):
        """Found by the review: a first restart enforced before anything was granted."""
        self.run_it("network_write_start_mode controlled development", standins=False)
        done = self.run_it(self.ENFORCE, BEFORE="none no")
        self.assertEqual(done.returncode, 0, self.said(done))
        self.assertEqual(self.calls(), ["grant unit:vte-spawn-0a0b.scope internet", "stage development", "stage-finished",
                                        "activate development boot=controlled"])

    def refused_before_anything(self, **env) -> str:
        done = self.run_it(self.ENFORCE, **env)
        self.assertNotEqual(done.returncode, 0, self.said(done))
        self.assertEqual(self.calls(), [])
        self.assertFalse(self.ours.exists())
        self.assertIn("Nothing was changed", self.said(done))
        return self.said(done)

    def test_another_mode_in_force_is_a_reason_to_stop_before_anything(self):
        """Found by the review: the service resumes the mode it had, the command reported
        failure — after it had written the setting."""
        for state in ("local yes", "silent yes", "vpn yes", "maintenance yes"):
            said = self.refused_before_anything(BEFORE=state)
            self.assertIn(state.split()[0], said)

    def test_so_is_a_change_that_is_still_on_trial(self):
        self.assertIn("on trial", self.refused_before_anything(BEFORE="controlled yes", ON_TRIAL="yes"))

    def test_a_permission_the_running_service_does_not_take_stops_it(self):
        self.run_it(self.ENFORCE, GRANT_FAILS="1")
        self.assertEqual(self.calls(), ["grant unit:vte-spawn-0a0b.scope internet"])
        self.assertFalse(self.ours.exists())

    def test_nor_does_it_go_on_if_the_permission_is_not_on_record_afterwards(self):
        done = self.run_it(self.ENFORCE, ON_RECORD="no")
        self.assertNotEqual(done.returncode, 0)
        self.assertEqual(self.calls(), ["grant unit:vte-spawn-0a0b.scope internet"])
        self.assertFalse(self.ours.exists())

    def test_what_cannot_be_kept_online_is_not_cut_off_on_the_strength_of_yes(self):
        """A text console, a remote login, something that is not a terminal at all: --yes is
        an answer to "install?", not to "go offline?"."""
        for env in ({"FINDABLE": "no"}, {"UNIT": ""}):
            said = self.refused_before_anything(**env)
            self.assertIn("--even-if-offline", said)

    def test_said_explicitly_it_goes_on_and_gives_no_permission(self):
        done = self.run_it(self.ENFORCE, FINDABLE="no", OFFLINE_OK="1")
        self.assertEqual(done.returncode, 0, self.said(done))
        self.assertEqual(self.calls(), ["stage development", "stage-finished", "activate development boot=controlled"])
        self.assertIn("will be offline", self.said(done))
        self.assertNotIn("stays online", done.stdout)

    def test_where_no_service_was_running_the_permission_follows_its_start(self):
        done = self.run_it(self.ENFORCE, BEFORE="")
        self.assertEqual(done.returncode, 0, self.said(done))
        self.assertEqual(self.calls(), ["stage development", "stage-finished", "activate development boot=controlled",
                                        "grant unit:vte-spawn-0a0b.scope internet"])
        self.assertIn("for a moment", done.stdout)                     # said beforehand

    def test_a_step_that_fails_in_the_middle_stops_everything(self):
        """Found by two reviews: called in a way that makes the shell ignore failing
        commands, a failed copy went unnoticed and the service was restarted on half an
        installation — new configuration code with the old look-up of terminal tabs."""
        done = self.run_it(self.ENFORCE, STAGE_FAILS="1")
        self.assertNotEqual(done.returncode, 0)
        self.assertNotIn("stage-finished", self.calls())
        self.assertFalse([call for call in self.calls() if call.startswith("activate")])
        said = self.said(done)
        self.assertIn("The setting is written", said)                  # what it left, and the way back from it
        self.assertIn("--start-open", said)
        self.assertNotIn("./install.sh --rollback", said)              # not the general advice: that removes everything

    def test_their_own_file_asking_otherwise_stops_it_before_the_permission_is_given(self):
        """Found by the second review: "Nothing was changed" was said after the permission
        had been put on record."""
        self.theirs.write_text("network:\n  boot_mode: local\n")
        said = self.refused_before_anything()
        self.assertIn("local.yaml", said)

    def test_a_refusal_ends_with_its_own_sentence_not_with_general_advice(self):
        """Found by the second review: every refusal was followed by "failed during: …" and
        the advice to roll everything back."""
        done = self.run_it(self.ENFORCE, BEFORE="local yes")
        self.assertNotIn("failed during", self.said(done))
        self.assertNotIn("--rollback", self.said(done))

    def test_a_permission_that_did_not_come_through_the_restart_is_given_again(self):
        done = self.run_it(self.ENFORCE, IN_RULES="after-regrant")
        self.assertEqual(done.returncode, 0, self.said(done))
        self.assertEqual([call for call in self.calls() if call.startswith("grant")],
                         ["grant unit:vte-spawn-0a0b.scope internet"] * 2)
        self.assertIn("stays online", done.stdout)

    def test_the_real_start_of_the_service_is_shown_in_a_dry_run_as_it_would_be(self):
        """With the setting it would have written by then: the early ruleset is enabled."""
        done = self.run_it("unset -f network_activate; . \"$POS_ROOT/modules/network.sh\"; "
                           "POS_NETWORK_INSTALLER_CONFIG=\"$ETC/installer.yaml\"; "
                           "network_stage_files() { :; }; network_running_state() { echo 'none no'; }; "
                           "network_invoking_unit() { printf vte-spawn-0a0b.scope; }; network_unit_findable() { :; }; "
                           "network_change_on_trial() { false; }; network_enforce_from_boot development", DRY="1")
        self.assertEqual(done.returncode, 0, self.said(done))
        self.assertIn("systemctl enable privacy-os-firewall.service", done.stdout)
        self.assertNotIn("systemctl disable privacy-os-firewall.service", done.stdout)

    def test_a_service_that_does_not_start_is_said_with_what_is_written_and_the_way_back(self):
        done = self.run_it(self.ENFORCE, ACTIVATE_FAILS="1")
        self.assertNotEqual(done.returncode, 0)
        said = self.said(done)
        self.assertIn("The setting is written", said)
        self.assertIn("--start-open", said)
        self.assertNotIn("Nothing was changed", said)

    def test_a_service_that_does_not_enforce_afterwards_is_a_failure_with_the_way_back(self):
        for after in ("none no", "controlled no", ""):
            self.log.unlink(missing_ok=True)
            done = self.run_it(self.ENFORCE, AFTER=after)
            self.assertNotEqual(done.returncode, 0, after)
            said = self.said(done)
            self.assertIn("--start-open", said, after)
            self.assertIn("may be offline", said, after)               # it may hold stricter rules than asked for
            self.assertIn("sudo privacy-os-netctl off", said, after)
            self.assertNotIn("stays online", done.stdout, after)

    def test_enforced_but_this_terminal_not_in_the_rules_is_said_plainly(self):
        done = self.run_it(self.ENFORCE, IN_RULES="no")
        self.assertEqual(done.returncode, 0)
        self.assertIn("is NOT in the rules", self.said(done))
        self.assertNotIn("stays online", done.stdout)
        self.assertEqual(len([call for call in self.calls() if call.startswith("grant")]), 2)   # it was tried again

    def test_a_dry_run_changes_nothing_and_asks_nothing_of_the_service(self):
        done = self.run_it(self.ENFORCE, DRY="1")
        self.assertEqual(done.returncode, 0, self.said(done))
        self.assertFalse(self.ours.exists())
        self.assertFalse([call for call in self.calls() if call.startswith("grant")])
        self.assertIn("dry-run", done.stdout)

    def test_the_production_profile_is_left_as_it_is(self):
        done = self.run_it("network_enforce_from_boot production")
        self.assertNotEqual(done.returncode, 0)
        self.assertEqual(self.calls(), [])
        self.assertIn("already", self.said(done))

    def test_what_it_says_about_permissions_after_a_restart_is_what_the_configuration_says(self):
        """Found by the review: "no permission survives a restart" — unless keeping them is on."""
        self.assertIn("no permission is on record", self.run_it(self.ENFORCE).stdout)
        self.log.unlink()
        self.theirs.write_text("network:\n  permissions_persist_across_reboot: true\n")
        said = self.run_it(self.ENFORCE).stdout
        self.assertNotIn("no permission is on record", said)
        self.assertIn("permissions_persist_across_reboot", said)


class RadiosAndAddresses(Scratch):
    """Its owner, after the first restart with everything blocked: "wifi automaticlly on
    reboot it should have all radios off when rebooted" and "it should never connect to a
    network with its true mac". Both belong to what this command sets up."""

    ENFORCE = "network_enforce_from_boot development"

    def netctl(self, code: int = 0) -> str:
        """A stand-in for the command-line tool: writes down what it was asked."""
        tool = self.etc.parent / "netctl"
        tool.write_text(f'#!/bin/sh\necho "netctl $*" >> "{self.log}.netctl"\nexit {code}\n')
        tool.chmod(0o755)
        return f'POS_NETCTL="{tool}"; POS_MAC_POLICY="{self.etc}/99-privacy-os-mac.conf"; '

    def asked(self) -> list[str]:
        log = Path(f"{self.log}.netctl")
        return log.read_text().splitlines() if log.exists() else []

    def test_the_setting_has_every_radio_off_at_the_start_of_the_computer(self):
        done = self.run_it("network_write_start_mode controlled development; "
                           "pos_python -c 'from privacyos import config; from privacyos_netpolicyd import settings; "
                           "print(settings.boot_radios(config.load_config(\"development\")))'", standins=False)
        self.assertEqual(done.returncode, 0, self.said(done))
        self.assertIn(done.stdout.strip().splitlines()[-1], ("{'all': False}", "{'all': 'off'}"))

    def test_without_the_setting_the_development_profile_touches_no_radio(self):
        done = self.run_it("pos_python -c 'from privacyos import config; from privacyos_netpolicyd import settings; "
                           "print(settings.boot_radios(config.load_config(\"development\")))'", standins=False)
        self.assertEqual(done.stdout.strip(), "{}")

    def test_it_is_gone_with_the_way_back(self):
        self.run_it("network_write_start_mode controlled development", standins=False)
        self.run_it("network_remove_start_mode", standins=False)
        self.assertFalse(self.ours.exists())

    def test_it_says_so_before_and_after(self):
        done = self.run_it(self.ENFORCE)
        self.assertEqual(done.returncode, 0, self.said(done))
        self.assertRegex(done.stdout, r"(?s)What this does.*every radio is switched off.*Not now")
        self.assertRegex(done.stdout, r"(?s)What this does.*randomised MAC\s+address")
        self.assertRegex(done.stdout, r"(?s)From now on.*radios: +all are off after a restart")

    def test_the_address_policy_is_set_after_the_service_enforces(self):
        self.run_it(self.ENFORCE)
        self.assertEqual(Path(f"{self.log}.mac").read_text().splitlines(), ["mac-policy development after-activate=1"])

    def test_it_is_asked_of_the_service_as_the_configuration_has_it(self):
        done = self.run_it(self.netctl() + "network_mac_policy_at_setup development", standins=False)
        self.assertEqual(done.returncode, 0, self.said(done))
        self.assertEqual(self.asked(), ["netctl mac set --wifi per-connection --ethernet per-boot --scan on"])
        self.assertIn("until it is next connected", done.stdout)

    def test_a_policy_somebody_set_stays_as_it_is(self):
        (self.etc / "99-privacy-os-mac.conf").write_text("# theirs\n")
        done = self.run_it(self.netctl() + "network_mac_policy_at_setup development", standins=False)
        self.assertEqual(done.returncode, 0, self.said(done))
        self.assertEqual([line for line in self.asked() if "mac set" in line], [])
        self.assertIn("stays as it is", done.stdout)

    def test_a_policy_that_leaves_a_kind_off_is_said_to_and_how_to_change_it(self):
        """Found by an independent read: the set-up ended with "MAC addresses: randomised"
        over a policy it had left alone that randomised nothing."""
        ours = ("import sys; sys.path.insert(0, sys.argv[1] + '/lib'); from privacyos import macpolicy; "
                "print(macpolicy.render({'wifi': 'off', 'ethernet': 'per-boot', 'scan': True}, []), end='')")
        text = subprocess.run([sys.executable, "-c", ours, str(ROOT)], capture_output=True, text=True).stdout
        (self.etc / "99-privacy-os-mac.conf").write_text(text)
        done = self.run_it(self.netctl() + "network_mac_policy_at_setup development", standins=False)
        said = self.said(done)
        self.assertEqual([line for line in self.asked() if "mac set" in line], [])
        self.assertIn("stays as it is", said)
        self.assertRegex(said, r"Wi-Fi is NOT randomised")
        self.assertIn("privacy-os-netctl mac set --wifi per-connection", said)
        self.assertNotRegex(said, r"Ethernet is NOT randomised")

    def test_nothing_at_the_end_claims_addresses_are_randomised(self):
        done = self.run_it(self.ENFORCE)
        self.assertNotRegex(done.stdout, r"MAC addresses: +randomised")
        self.assertRegex(done.stdout, r"MAC addresses: +what the policy is")
        self.assertRegex(done.stdout, r"(?s)What this does.*unless a MAC address policy is set already")

    def test_a_link_in_its_place_is_somebodys_too(self):
        (self.etc / "99-privacy-os-mac.conf").symlink_to(self.etc / "not-there")      # also one that leads nowhere
        self.run_it(self.netctl() + "network_mac_policy_at_setup development", standins=False)
        self.assertEqual([line for line in self.asked() if "mac set" in line], [])

    def test_a_service_that_refuses_does_not_undo_the_set_up_and_the_command_is_given(self):
        done = self.run_it(self.netctl(code=1) + "network_mac_policy_at_setup development; echo went-on", standins=False)
        self.assertIn("went-on", done.stdout)
        self.assertIn("privacy-os-netctl mac set --wifi per-connection --ethernet per-boot --scan on", self.said(done))

    def test_a_configuration_that_wants_no_randomising_asks_for_none(self):
        self.theirs.write_text("mac_randomization:\n  wifi: 'off'\n  ethernet: 'off'\n")
        done = self.run_it(self.netctl() + "network_mac_policy_at_setup development", standins=False)
        self.assertEqual(self.asked(), [])
        self.assertIn("local.yaml", done.stdout)

    def test_a_dry_run_asks_nothing_and_says_what_would_be_asked(self):
        done = self.run_it(self.netctl() + "network_mac_policy_at_setup development", standins=False, DRY="1")
        self.assertEqual(self.asked(), [])
        self.assertIn("[dry-run]", done.stdout)
        self.assertIn("--wifi per-connection --ethernet per-boot --scan on", done.stdout)


class OtherTerminalTabs(Scratch):
    """Found by an independent read before the first real run: only the tab the command is
    typed in was kept online — and whoever works in one tab types `sudo` in another."""
    ENFORCE = "network_enforce_from_boot development"
    OTHERS = "vte-spawn-1111.scope ptyxis-spawn-2222.scope"

    def test_they_are_named_beforehand_as_what_will_be_offline(self):
        done = self.run_it(self.ENFORCE, OTHER_TABS=self.OTHERS)
        self.assertEqual(done.returncode, 0, self.said(done))
        said = self.said(done)
        self.assertIn("vte-spawn-1111.scope", said)
        self.assertIn("ptyxis-spawn-2222.scope", said)
        self.assertIn("--keep-open-tabs", said)
        self.assertLess(said.index("--keep-open-tabs"), said.index("Starting in Controlled Internet"))
        self.assertEqual([call for call in self.calls() if call.startswith("grant")],
                         ["grant unit:vte-spawn-0a0b.scope internet"])

    def test_asked_for_they_get_their_permission_before_anything_else_changes(self):
        done = self.run_it(self.ENFORCE, OTHER_TABS=self.OTHERS, KEEP_TABS="1")
        self.assertEqual(done.returncode, 0, self.said(done))
        self.assertEqual(self.calls(), ["grant unit:vte-spawn-0a0b.scope internet",
                                        "grant unit:vte-spawn-1111.scope internet",
                                        "grant unit:ptyxis-spawn-2222.scope internet",
                                        "stage development", "stage-finished", "activate development boot=controlled"])
        self.assertIn("3 terminal tabs are in the rules the kernel holds", done.stdout)

    def test_with_none_open_nothing_is_said_about_them(self):
        done = self.run_it(self.ENFORCE)
        self.assertNotIn("--keep-open-tabs", self.said(done))
        self.assertIn("This terminal is in the rules the kernel holds", done.stdout)

    def test_one_that_does_not_come_through_the_restart_is_given_again_and_then_named(self):
        done = self.run_it(self.ENFORCE, OTHER_TABS="vte-spawn-1111.scope", KEEP_TABS="1", IN_RULES="after-regrant")
        self.assertEqual(done.returncode, 0, self.said(done))
        self.assertGreaterEqual(len([call for call in self.calls() if call == "grant unit:vte-spawn-1111.scope internet"]), 2)
        done = self.run_it(self.ENFORCE, OTHER_TABS="vte-spawn-1111.scope", KEEP_TABS="1", IN_RULES="no")
        self.assertIn("NOT in the rules", self.said(done))
        self.assertIn("vte-spawn-1111.scope", self.said(done))

    def test_from_a_text_console_the_open_tabs_can_still_be_kept(self):
        done = self.run_it(self.ENFORCE, FINDABLE="no", OFFLINE_OK="1", OTHER_TABS="vte-spawn-1111.scope", KEEP_TABS="1")
        self.assertEqual(done.returncode, 0, self.said(done))
        self.assertEqual(self.calls()[0], "grant unit:vte-spawn-1111.scope internet")

    def test_where_no_service_was_running_they_follow_its_start_like_the_terminal(self):
        done = self.run_it(self.ENFORCE, BEFORE="", OTHER_TABS="vte-spawn-1111.scope", KEEP_TABS="1")
        self.assertEqual(done.returncode, 0, self.said(done))
        self.assertEqual(self.calls()[-2:], ["grant unit:vte-spawn-0a0b.scope internet",
                                             "grant unit:vte-spawn-1111.scope internet"])

    def test_a_dry_run_names_them_and_gives_nothing(self):
        done = self.run_it(self.ENFORCE, DRY="1", OTHER_TABS=self.OTHERS, KEEP_TABS="1")
        self.assertEqual(done.returncode, 0, self.said(done))
        self.assertEqual([call for call in self.calls() if call.startswith("grant")], [])
        self.assertIn("[dry-run] give unit:ptyxis-spawn-2222.scope internet access", done.stdout)

    def test_the_installer_has_the_option_and_does_not_take_it_from_the_environment(self):
        help_text = subprocess.run([str(ROOT / "install.sh"), "--help"], capture_output=True, text=True).stdout
        self.assertIn("--keep-open-tabs", help_text)
        done = subprocess.run(["bash", "-c", '. "$1/modules/lib.sh"; . "$1/modules/network.sh"; printf %s "$POS_KEEP_OPEN_TABS"',
                               "x", str(ROOT)], capture_output=True, text=True,
                              env=dict(os.environ, POS_KEEP_OPEN_TABS="1"))
        self.assertEqual(done.stdout, "0")


class WhatElseTheReadFound(Scratch):
    ENFORCE = "network_enforce_from_boot development"

    def test_rules_in_the_kernel_with_no_mode_in_force_are_a_reason_to_stop_before_anything(self):
        """Left by an earlier run: the new service would take them over and start in the
        stricter of the two — not what this command says it sets up."""
        for before in ("none no", ""):
            done = self.run_it(self.ENFORCE, BEFORE=before, RULES="yes")
            self.assertNotEqual(done.returncode, 0, before)
            self.assertEqual(self.calls(), [])
            self.assertFalse(self.ours.exists())
            self.assertIn("privacy-os-rollback", self.said(done))
            self.assertIn("Nothing was changed", self.said(done))

    def test_rules_that_belong_to_the_mode_in_force_are_as_they_should_be(self):
        done = self.run_it(self.ENFORCE, BEFORE="controlled yes", RULES="yes")
        self.assertEqual(done.returncode, 0, self.said(done))

    def test_a_trial_that_cannot_be_asked_about_is_not_taken_for_no_trial(self):
        done = self.run_it(self.ENFORCE, BEFORE="controlled yes", ON_TRIAL="unknown")
        self.assertNotEqual(done.returncode, 0)
        self.assertEqual(self.calls(), [])
        self.assertIn("Nothing was changed", self.said(done))

    def test_the_setting_that_cannot_be_written_is_not_called_nothing_changed_after_the_permission(self):
        self.ours.mkdir()                                  # something of that name that is not a file
        done = self.run_it(self.ENFORCE)
        self.assertNotEqual(done.returncode, 0)
        self.assertEqual(self.calls(), ["grant unit:vte-spawn-0a0b.scope internet"])
        said = self.said(done)
        self.assertNotIn("Nothing was changed", said)
        self.assertIn("has internet access on record", said)   # what did change, said by then
        self.assertIn("writing the start mode", said)          # and under this step's own name

    def test_interrupted_after_the_setting_is_written_it_says_what_is_so_not_general_advice(self):
        done = self.run_it(self.ENFORCE.replace("network_enforce_from_boot", 'trap pos_interrupted INT TERM; network_enforce_from_boot'),
                           STAGE_INTERRUPTS="1")
        self.assertEqual(done.returncode, 130, self.said(done))
        said = self.said(done)
        self.assertIn("--start-open", said)
        self.assertIn("The setting is written", said)
        self.assertNotIn("can be undone with: ./install.sh --rollback", said)

    def test_what_it_says_after_a_failure_names_the_early_ruleset_too(self):
        done = self.run_it(self.ENFORCE, ACTIVATE_FAILS="1")
        self.assertNotEqual(done.returncode, 0)
        said = self.said(done)
        self.assertIn("--start-open", said)
        self.assertIn("before the network", said)


class TheWayBack(Scratch):
    def test_the_early_ruleset_is_switched_off_before_the_setting_goes(self):
        """The other way round, a disable that fails leaves a computer that loads the early
        ruleset with no start mode configured: the service then starts in Radio Silence."""
        self.run_it("network_write_start_mode controlled development", standins=False)
        done = self.run_it("systemctl() { echo \"systemctl $*\" >> \"$LOG\"; return 1; }; network_start_open development")
        self.assertNotEqual(done.returncode, 0)
        self.assertTrue(self.ours.exists())                # still as it was: enforcing from boot
        self.assertIn("boot_mode: controlled", self.ours.read_text())

    def test_with_a_configuration_that_is_not_valid_it_still_opens_the_start(self):
        """The service does not start on such a configuration, so nothing would lift the
        early ruleset: a computer without network at every start, and no way back."""
        self.run_it("network_write_start_mode controlled development", standins=False)
        self.theirs.write_text("network:\n  approved_local_subnets: nonsense\n")
        done = self.run_it("network_start_open development")
        self.assertEqual(done.returncode, 0, self.said(done))
        self.assertFalse(self.ours.exists())
        self.assertEqual(self.calls(), ["systemctl disable privacy-os-firewall.service"])
        self.assertIn("not a valid configuration", self.said(done))

    def test_what_it_announces_is_what_this_computer_will_do(self):
        self.theirs.write_text("network:\n  boot_mode: local\n")
        done = self.run_it("network_start_open development")
        before_question = self.said(done).split("Removing", 1)[0]
        self.assertNotIn("nothing is enforced", before_question)
        self.assertIn("keeps starting in 'local'", self.said(done))

    def test_it_removes_the_setting_and_the_early_ruleset_and_leaves_the_service_alone(self):
        self.run_it("network_write_start_mode controlled development", standins=False)
        done = self.run_it("network_start_open development", BEFORE="controlled yes")
        self.assertEqual(done.returncode, 0, self.said(done))
        self.assertFalse(self.ours.exists())
        self.assertEqual(self.calls(), ["systemctl disable privacy-os-firewall.service"])
        self.assertIn("privacy-os-netctl off", done.stdout)             # the mode in force stays until then

    def test_where_the_administrators_own_file_asks_for_a_mode_at_start_that_stays_and_is_said(self):
        self.theirs.write_text("network:\n  boot_mode: local\n")
        done = self.run_it("network_start_open development")
        self.assertEqual(done.returncode, 0, self.said(done))
        self.assertEqual(self.calls(), [])                              # the early ruleset stays enabled
        self.assertIn("local.yaml", self.said(done))
        self.assertIn("local", self.said(done))

    def test_where_what_it_would_start_in_cannot_be_told_that_is_what_is_said(self):
        """Found by the second review: it blamed a file for asking for a mode — a file that
        may not even exist."""
        self.theirs.write_text("network:\n  approved_local_subnets: nonsense\n")
        done = self.run_it("network_start_open development")
        self.assertIn("not a valid configuration", self.said(done))
        self.assertNotIn("asks for", self.said(done))

    def test_a_dry_run_shows_the_early_ruleset_disabled_only_where_a_real_run_would_disable_it(self):
        self.assertIn("systemctl disable privacy-os-firewall.service",
                      self.run_it("network_start_open development", DRY="1").stdout)
        self.theirs.write_text("network:\n  boot_mode: local\n")
        self.assertNotIn("systemctl disable", self.run_it("network_start_open development", DRY="1").stdout)

    def test_nothing_installed_nothing_to_do(self):
        (self.etc / "system-files.list").unlink()
        done = self.run_it("network_start_open development")
        self.assertNotEqual(done.returncode, 0)
        self.assertEqual(self.calls(), [])

    def test_the_production_profile_is_left_as_it_is(self):
        done = self.run_it("network_start_open production")
        self.assertNotEqual(done.returncode, 0)
        self.assertEqual(self.calls(), [])

    def test_a_dry_run_changes_nothing(self):
        self.run_it("network_write_start_mode controlled development", standins=False)
        done = self.run_it("network_start_open development", DRY="1")
        self.assertEqual(done.returncode, 0)
        self.assertTrue(self.ours.exists())
        self.assertEqual(self.calls(), [])


class WhatTheStandInsStandFor(Scratch):
    """The pieces that ask the service or the system, against what those really print."""

    def netctl_printing(self, entries: list[dict], status: str = "") -> Path:
        """A stand-in for the installed client that prints what the real one would."""
        from privacyos import netctl
        lines = "\n".join(netctl.format_app(entry) for entry in entries)
        script = self.etc / "netctl"
        script.write_text(f"#!/bin/sh\ncase \"$1\" in apps) cat <<'EOF'\n{lines}\nEOF\n;; status) cat <<'EOF'\n{status}\nEOF\n;; esac\n")
        script.chmod(0o755)
        return script

    def asks(self, function: str, unit: str, entries: list[dict]) -> bool:
        client = self.netctl_printing(entries)
        done = self.run_it(f'POS_NETCTL="{client}"; {function} "{unit}" internet', standins=False)
        return done.returncode == 0

    TAB = "vte-spawn-319dc455-6c79-4321-9a68-42a4e1b70ca5.scope"

    def entry(self, **more) -> dict:
        return dict({"app_id": f"unit:{self.TAB}", "level": "internet", "running": True}, **more)

    def test_a_permission_on_record_is_seen_whether_or_not_a_mode_is_enforced_or_the_unit_found(self):
        for entry in (self.entry(enforcement="inactive"), self.entry(enforcement="enforced"),
                      self.entry(running=False, enforcement="inactive")):       # an older service: not found, on record
            self.assertTrue(self.asks("network_permission_on_record", self.TAB, [entry]), entry)

    def test_one_that_is_not_there_or_is_another_level_or_another_unit_is_not(self):
        other = "vte-spawn-00000000-6c79-4321-9a68-42a4e1b70ca5.scope"
        for entries in ([], [self.entry(level="local")], [self.entry(level="blocked")],
                        [dict(self.entry(), app_id=f"unit:{other}")],
                        [dict(self.entry(), app_id=f"unit:{self.TAB}.extra")]):
            self.assertFalse(self.asks("network_permission_on_record", self.TAB, entries), entries)

    def test_a_dot_in_a_unit_name_is_a_dot(self):
        self.assertFalse(self.asks("network_permission_on_record", "a.b.scope",
                                   [{"app_id": "unit:aXb.scope", "level": "internet", "running": True}]))

    def test_a_change_on_trial_is_what_the_status_calls_unconfirmed(self):
        for status, expected in (("  UNCONFIRMED CHANGE         undone in 41 s unless you run: privacy-os-netctl confirm", True),
                                 ("  mode                      controlled", False)):
            client = self.netctl_printing([], status)
            done = self.run_it(f'POS_NETCTL="{client}"; network_change_on_trial', standins=False)
            self.assertEqual(done.returncode == 0, expected, status)

    def test_a_service_that_cannot_be_asked_is_neither_a_trial_nor_none(self):
        """Found by the read: a failed question counted as "no trial"."""
        failing = self.etc / "netctl-failing"
        failing.write_text("#!/bin/sh\nexit 3\n")
        failing.chmod(0o755)
        silent = self.etc / "netctl-silent"
        silent.write_text("#!/bin/sh\nexit 0\n")
        silent.chmod(0o755)
        for client in (failing, silent, self.etc / "no-such-client"):
            done = self.run_it(f'POS_NETCTL="{client}"; if network_change_on_trial; then echo answer=0; else echo "answer=$?"; fi', standins=False)
            self.assertIn("answer=2", done.stdout, client)
        for status, answer in (("  UNCONFIRMED CHANGE         undone in 41 s", 0), ("  mode                      none", 1)):
            client = self.netctl_printing([], status)
            done = self.run_it(f'POS_NETCTL="{client}"; if network_change_on_trial; then echo answer=0; else echo "answer=$?"; fi', standins=False)
            self.assertIn(f"answer={answer}", done.stdout, status)

    def test_the_other_open_tabs_are_tabs_and_never_the_one_it_was_given(self):
        own = Path("/proc/self/cgroup").read_text().strip().rsplit("/", 1)[-1]
        done = self.run_it(f'network_other_tabs "{own}"', standins=False)
        self.assertEqual(done.returncode, 0, done.stderr)
        for line in done.stdout.split():
            self.assertTrue(line.endswith(".scope"), line)
            self.assertNotEqual(line, own)
        everything = self.run_it('network_other_tabs ""', standins=False).stdout.split()
        if "-spawn-" in own:                                  # these tests were started from a tab
            self.assertIn(own, everything)

    def test_the_unit_it_runs_in_is_read_from_its_own_control_group(self):
        cgroup = self.etc / "cgroup"
        for line, expected in (
                ("0::/user.slice/user-1000.slice/user@1000.service/app.slice/app-org.gnome.Terminal.slice/" + self.TAB, self.TAB),
                ("0::/user.slice/user-1000.slice/user@1000.service/app.slice/ptyxis-spawn-5b98.scope", "ptyxis-spawn-5b98.scope"),
                ("0::/system.slice/pos-rehearsal-prepare.service", "pos-rehearsal-prepare.service"),
                ("0::/user.slice/user-1000.slice/session-3.scope", "session-3.scope"),
                ("0::/user.slice", ""), ("0::/", "")):
            cgroup.write_text(line + "\n")
            done = self.run_it(f'POS_SELF_CGROUP="{cgroup}"; network_invoking_unit', standins=False)
            self.assertEqual(done.stdout, expected, line)

    def test_whether_a_unit_can_be_found_is_asked_of_this_versions_own_lookup(self):
        """Not of the running service, which may be an older one that cannot find the tab
        of a GNOME Terminal."""
        done = self.run_it('network_unit_findable "no-such-unit-anywhere.scope"', standins=False)
        self.assertNotEqual(done.returncode, 0)
        own = Path("/proc/self/cgroup").read_text().strip().rsplit("/", 1)[-1]
        if own.endswith(".scope") and "/app.slice/" in Path("/proc/self/cgroup").read_text():
            self.assertEqual(self.run_it(f'network_unit_findable "{own}"', standins=False).returncode, 0)


class TheInstallersOption(unittest.TestCase):
    def test_the_help_names_both_and_says_what_they_do(self):
        done = subprocess.run([str(ROOT / "install.sh"), "--help"], capture_output=True, text=True)
        self.assertIn("--enforce-from-boot", done.stdout)
        self.assertIn("--start-open", done.stdout)
        self.assertIn("--even-if-offline", done.stdout)

    def test_there_is_no_choice_of_a_stricter_start(self):
        """Found by the review: in Local Network Only and Radio Silence no permission keeps a
        terminal online, and the command said that it would."""
        done = subprocess.run([str(ROOT / "install.sh"), "--enforce-from-boot", "--boot-mode", "local", "--dry-run"],
                              capture_output=True, text=True)
        self.assertNotEqual(done.returncode, 0)
        self.assertIn("unknown option", done.stdout + done.stderr)

    def test_without_root_it_refuses_unless_it_is_a_dry_run(self):
        if os.geteuid() == 0:
            self.skipTest("running as root")
        for mode in ("--enforce-from-boot", "--start-open"):
            done = subprocess.run([str(ROOT / "install.sh"), mode, "--yes"], capture_output=True, text=True)
            self.assertNotEqual(done.returncode, 0, mode)
            self.assertIn("root", (done.stdout + done.stderr).lower(), mode)

    def dry_run_from(self, unit_path: str, *options: str) -> subprocess.CompletedProcess:
        """The real installer, in a dry run, told that it runs in a unit of our choosing."""
        with tempfile.TemporaryDirectory() as scratch:
            cgroup = Path(scratch) / "cgroup"
            cgroup.write_text(f"0::{unit_path}\n")
            return subprocess.run([str(ROOT / "install.sh"), "--enforce-from-boot", "--dry-run", "--yes", *options],
                                  capture_output=True, text=True, env=dict(os.environ, POS_SELF_CGROUP=str(cgroup)))

    def test_from_a_text_console_yes_is_not_enough_and_the_option_for_it_is(self):
        console = "/user.slice/user-1000.slice/session-3.scope"
        refused = self.dry_run_from(console)
        self.assertNotEqual(refused.returncode, 0)
        self.assertIn("--even-if-offline", refused.stdout + refused.stderr)
        accepted = self.dry_run_from(console, "--even-if-offline")
        self.assertEqual(accepted.returncode, 0, accepted.stdout + accepted.stderr)
        self.assertIn("will be offline", accepted.stdout + accepted.stderr)
        self.assertIn("Dry run complete", accepted.stdout)

    def test_the_way_back_does_not_wait_for_a_machine_in_good_order(self):
        """Found by the read: with a configuration that is not valid — the very state in
        which the early ruleset is never lifted — the way back ended at the preflight."""
        with tempfile.TemporaryDirectory() as scratch:
            etc = Path(scratch)
            (etc / "local.yaml").write_text("network:\n  approved_local_subnets: nonsense\n")
            (etc / "system-files.list").write_text("/usr/lib/privacy-os/x\n")
            done = subprocess.run([str(ROOT / "install.sh"), "--start-open", "--dry-run"], capture_output=True,
                                  text=True, env=dict(os.environ, PRIVACY_OS_TEST_ETC=str(etc)))
        said = done.stdout + done.stderr
        self.assertEqual(done.returncode, 0, said)
        self.assertNotIn("preflight failed", said)
        self.assertNotIn("Checking dependencies", said)

    def test_after_the_desktop_part_the_last_word_is_about_the_whole(self):
        """Found by the read: the command ended with the desktop part's own closing line —
        "No firewall rule ... was changed" — right after enforcement had begun."""
        text = (ROOT / "install.sh").read_text()
        branch = text[text.index("enforce-from-boot|start-open)"):]
        branch = branch[:branch.index(";;")]
        self.assertLess(branch.index("update.sh"), branch.index("enforce_from_boot_closing"))
        closing = subprocess.run(["bash", "-c", '. "$1/modules/lib.sh"; . "$1/modules/network.sh"; SUDO_USER=tester network_enforce_from_boot_closing',
                                  "x", str(ROOT)], capture_output=True, text=True)
        self.assertIn("Controlled Internet is enforced", closing.stdout)
        self.assertIn("desktop part", closing.stdout)

    def test_that_option_cannot_be_slipped_in_through_the_environment(self):
        with tempfile.TemporaryDirectory() as scratch:
            cgroup = Path(scratch) / "cgroup"
            cgroup.write_text("0::/user.slice/user-1000.slice/session-3.scope\n")
            done = subprocess.run([str(ROOT / "install.sh"), "--enforce-from-boot", "--dry-run", "--yes"],
                                  capture_output=True, text=True,
                                  env=dict(os.environ, POS_SELF_CGROUP=str(cgroup), POS_OFFLINE_OK="1",
                                           POS_BOOT_MODE_WILL_BE="none"))
        self.assertNotEqual(done.returncode, 0)

    def test_the_installer_calls_them_so_that_a_failed_step_stops_it(self):
        """Not as `f || exit`: inside such a call the shell ignores a failing command."""
        text = (ROOT / "install.sh").read_text()
        for function in ("network_enforce_from_boot", "network_start_open"):
            lines = [line.strip() for line in text.splitlines() if function in line and not line.strip().startswith("#")]
            self.assertTrue(lines, function)
            for line in lines:
                self.assertNotIn("||", line, line)
                self.assertNotIn("&&", line, line)
                self.assertFalse(line.startswith(("if ", "while ", "!")), line)


if __name__ == "__main__":
    unittest.main()
