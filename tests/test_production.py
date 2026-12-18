"""The production profile: what it switches on, in which order, and what it refuses.

Nothing here installs anything. The installer's steps are replaced by
recorders, and the dry run is the real one.
"""

import os
import subprocess
import unittest
from pathlib import Path

from tests import ROOT
from privacyos import config, production
from privacyos_netpolicyd import settings as settingslib


class WhatGetsHardened(unittest.TestCase):
    def setUp(self):
        self.cfg = config.load_config("production")
        self.catalog = config.load_services()

    def chosen(self, **network) -> list[str]:
        cfg = dict(self.cfg, network=dict(self.cfg["network"], **network))
        return production.hardening_components(cfg, self.catalog)

    def test_the_configured_level_is_the_base(self):
        chosen = self.chosen()
        for component in ("ubuntu-insights", "crash-reporting", "motd-news", "firefox-policy"):
            self.assertIn(component, chosen)

    def test_no_automatic_updates_means_the_update_machinery_is_restricted(self):
        chosen = self.chosen(automatic_updates=False)
        for component in ("apt-periodic", "unattended-upgrades", "snapd"):
            self.assertIn(component, chosen)
        kept = self.chosen(automatic_updates=True)
        for component in ("apt-periodic", "unattended-upgrades", "snapd"):
            self.assertNotIn(component, kept)

    def test_saved_networks_and_tunnels_do_not_connect_on_their_own(self):
        self.assertIn("wifi-autoconnect", self.chosen(autoconnect_wifi=False))
        self.assertNotIn("wifi-autoconnect", self.chosen(autoconnect_wifi=True))
        self.assertIn("vpn-autoconnect", self.chosen(autoconnect_vpn=False))

    def test_mac_randomisation_follows_its_own_settings(self):
        self.assertIn("mac-randomization", self.chosen())
        cfg = dict(self.cfg, mac_randomization={"wifi": "off", "ethernet": "off", "scan": False, "strict": False})
        self.assertNotIn("mac-randomization", production.hardening_components(cfg, self.catalog))

    def test_the_users_own_tools_are_never_part_of_it(self):
        chosen = self.chosen()
        for own in ("docker", "tailscale", "xrdp", "bluetooth", "penguins-eggs", "flatpak"):
            self.assertNotIn(own, chosen)

    def test_each_component_once_in_catalogue_order(self):
        chosen = self.chosen()
        order = [c["id"] for c in self.catalog["components"]]
        self.assertEqual(chosen, sorted(set(chosen), key=order.index))


class AtStart(unittest.TestCase):
    def test_production_starts_in_local_network_only(self):
        self.assertEqual(settingslib.boot_mode(config.load_config("production")), "local")

    def test_strict_boot_means_radio_silence(self):
        cfg = config.load_config("production")
        cfg["network"]["strict_boot"] = True
        self.assertEqual(settingslib.boot_mode(cfg), "silent")

    def test_strict_boot_never_turns_a_profile_that_enforces_nothing_into_silence(self):
        cfg = config.load_config("development")
        cfg["network"]["strict_boot"] = True
        self.assertEqual(settingslib.boot_mode(cfg), "none")

    def test_radios_are_switched_off_at_start_where_the_profile_says_so(self):
        calls = []

        class Radios:
            def kinds(self):
                return ["bluetooth", "wifi"]            # no cellular modem here

            def set_enabled(self, kind, enabled):
                calls.append((kind, enabled))

        done = settingslib.apply_boot_radios(config.load_config("production"), Radios())
        self.assertEqual(sorted(calls), [("bluetooth", False), ("wifi", False)])
        self.assertEqual(sorted(done), ["bluetooth", "wifi"])

    def test_the_development_profile_touches_no_radio_at_start(self):
        class Radios:
            def kinds(self):
                return ["wifi"]

            def set_enabled(self, kind, enabled):
                raise AssertionError("a radio was touched")

        self.assertEqual(settingslib.apply_boot_radios(config.load_config("development"), Radios()), [])

    def test_a_radio_that_stays_on_at_start_is_written_to_the_log(self):
        import contextlib
        import io

        class Radios:
            def kinds(self):
                return ["bluetooth", "wifi"]

            def set_enabled(self, kind, enabled):
                if kind == "wifi":
                    raise RuntimeError("rfkill failed")
        said = io.StringIO()
        with contextlib.redirect_stderr(said):
            done = settingslib.apply_boot_radios({"network": {"radios_at_boot": {"wifi": "off", "bluetooth": "off"}}},
                                              Radios())
        self.assertEqual(done, ["bluetooth"])
        self.assertIn("wifi", said.getvalue())
        self.assertIn("rfkill failed", said.getvalue())

    def test_a_radio_that_cannot_be_switched_does_not_stop_the_others(self):
        calls = []

        class Radios:
            def kinds(self):
                return ["bluetooth", "wifi"]

            def set_enabled(self, kind, enabled):
                if kind == "bluetooth":
                    raise RuntimeError("rfkill failed")
                calls.append(kind)

        self.assertEqual(settingslib.apply_boot_radios(config.load_config("production"), Radios()), ["wifi"])
        self.assertEqual(calls, ["wifi"])


def shell(script: str, *arguments: str, stdin: str = "") -> subprocess.CompletedProcess:
    return subprocess.run(["bash", "-c", script, "test", str(ROOT), *arguments], input=stdin,
                          capture_output=True, text=True)


class TypedConfirmation(unittest.TestCase):
    SCRIPT = ('POS_ROOT="$1"; . "$POS_ROOT/modules/lib.sh"; POS_DRY_RUN=${3:-0}; POS_ASSUME_YES=${4:-0}; '
              'confirm_typed "$2" "Type $2 to go on" && echo CONFIRMED')

    def test_the_exact_word_confirms(self):
        self.assertIn("CONFIRMED", shell(self.SCRIPT, "PRODUCTION", stdin="PRODUCTION\n").stdout)

    def test_anything_else_does_not(self):
        for answer in ("yes\n", "y\n", "production\n", "\n", "PRODUCTION please\n"):
            self.assertNotIn("CONFIRMED", shell(self.SCRIPT, "PRODUCTION", stdin=answer).stdout, repr(answer))

    def test_yes_to_everything_is_not_an_answer_to_this_question(self):
        self.assertNotIn("CONFIRMED", shell(self.SCRIPT, "PRODUCTION", "0", "1", stdin="").stdout)

    def test_a_dry_run_asks_nothing(self):
        self.assertIn("CONFIRMED", shell(self.SCRIPT, "PRODUCTION", "1", stdin="").stdout)


class Installer(unittest.TestCase):
    def install(self, *arguments: str, stdin: str = "") -> subprocess.CompletedProcess:
        return subprocess.run([str(ROOT / "install.sh"), "--production", *arguments], input=stdin,
                              capture_output=True, text=True)

    def test_the_dry_run_shows_every_part_and_changes_nothing(self):
        done = self.install("--dry-run")
        self.assertEqual(done.returncode, 0, done.stderr)
        out = done.stdout
        for expected in ("Local Network Only", "before the network starts", "motd-news",
                         "mac-randomization", "Wi-Fi", "Dry run complete"):
            self.assertIn(expected, out)
        self.assertNotIn("/etc/privacy-os/profile (development)", out)
        self.assertIn("write /etc/privacy-os/profile (production)", out)

    def test_it_describes_what_exists_today(self):
        text = self.install("--dry-run").stdout
        self.assertIn("first-run assistant", text)                 # part of it since it was built
        self.assertNotIn("first-run wizard", text)                 # no longer "not part of it yet"
        self.assertIn("No installation image is built", text)      # what is really not part of it
        self.assertIn("docs/ISO.md", text)

    def test_the_help_announces_no_missing_mode_and_names_the_exception(self):
        text = subprocess.run([str(ROOT / "install.sh"), "--help"], capture_output=True, text=True).stdout
        self.assertNotIn("not implemented", text)
        self.assertNotIn("status 3", text)
        # "enforces nothing by itself" is true of every mode but one, and the help says which
        self.assertIn("--production is the exception", text)
        for script in ("install.sh", "modules/lib.sh"):
            self.assertNotIn("not_implemented", (ROOT / script).read_text(), script)
        self.assertNotIn("exits with status 3", (ROOT / "docs/TROUBLESHOOTING.md").read_text())

    def test_the_system_wide_desktop_has_a_dry_run_of_its_own(self):
        done = subprocess.run([str(ROOT / "install.sh"), "--desktop", "--system", "--dry-run"],
                              capture_output=True, text=True)
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn("/etc/dconf/db/privacy-os.d", done.stdout)
        self.assertIn("for every user", done.stdout)

    @unittest.skipIf(os.geteuid() == 0, "checks what an ordinary user may do")
    def test_the_system_wide_desktop_needs_root(self):
        done = subprocess.run([str(ROOT / "install.sh"), "--desktop", "--system"], capture_output=True, text=True)
        self.assertEqual(done.returncode, 5)

    @unittest.skipIf(os.geteuid() == 0, "checks what an ordinary user may do")
    def test_it_needs_root(self):
        self.assertEqual(self.install(stdin="PRODUCTION\n").returncode, 5)

    def test_the_steps_run_in_an_order_that_never_needs_the_network_after_it_is_closed(self):
        script = r'''
            POS_ROOT="$1"; . "$POS_ROOT/modules/lib.sh"
            for m in preflight dependencies backup rollback desktop network privacy production; do
                . "$POS_ROOT/modules/$m.sh"; done
            POS_DRY_RUN=0; POS_ASSUME_YES=0; MODE=production
            require_root() { :; }; pos_lock() { :; }; pos_start_log() { :; }
            preflight() { echo "STEP preflight"; }
            check_dependencies() { echo "STEP dependencies:$1"; }
            production_harden() { echo "STEP harden"; }
            network_stage_files() { echo "STEP stage:$2"; }
            network_activate() { echo "STEP activate"; }
            production_desktop() { echo "STEP desktop"; }
            desktop_system_install() { echo "STEP system-desktop"; }
            install_production
        '''
        done = shell(script, stdin="PRODUCTION\n")
        steps = [line[5:] for line in done.stdout.splitlines() if line.startswith("STEP ")]
        self.assertEqual(steps, ["preflight", "dependencies:network", "harden", "stage:production",
                                 "activate", "desktop", "system-desktop"], done.stdout + done.stderr)

    def test_without_the_typed_word_nothing_runs(self):
        script = r'''
            POS_ROOT="$1"; . "$POS_ROOT/modules/lib.sh"
            for m in preflight dependencies backup rollback desktop network privacy production; do
                . "$POS_ROOT/modules/$m.sh"; done
            POS_DRY_RUN=0; POS_ASSUME_YES=1; MODE=production
            require_root() { :; }; pos_lock() { :; }; pos_start_log() { :; }
            preflight() { :; }; check_dependencies() { :; }
            production_harden() { echo "STEP harden"; }
            network_stage_files() { echo "STEP stage"; }
            network_activate() { echo "STEP activate"; }
            production_desktop() { echo "STEP desktop"; }
            desktop_system_install() { echo "STEP system-desktop"; }
            install_production
        '''
        done = shell(script, stdin="yes\n")
        self.assertNotIn("STEP", done.stdout)
        self.assertIn("nothing was changed", (done.stdout + done.stderr).lower())


if __name__ == "__main__":
    unittest.main()
