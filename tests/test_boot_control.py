"""Startup transactions use scratch configuration and a recorded systemd runner."""
import contextlib
import fcntl
import io
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest import mock

import yaml

from tests import ROOT
from privacyos import boot, config
from privacyos_netpolicyd import settings


class StartupPreference(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        for name in ('/etc/privacy-os', '/run', '/usr/lib/systemd/system', '/usr/lib/privacy-os/firewall'):
            self.path(name).mkdir(parents=True)
        self.path('/etc/privacy-os/profile').write_text('development\n')
        for name in (boot.SERVICE, boot.FIREWALL):
            self.path('/usr/lib/systemd/system/' + name).write_text('test unit')
        self.path('/usr/lib/privacy-os/firewall/boot.nft').write_text('test boot rules')
        self.units = {boot.SERVICE: 'enabled', boot.FIREWALL: 'disabled'}
        self.calls = []
        self.failure = None
        self.tool = boot.Configurator(self.root, self.run_command)

    def path(self, name):
        return self.root / name.lstrip('/')

    def run_command(self, argv):
        self.calls.append(argv)
        _, action, unit = argv
        self.assertIn(action, ('is-enabled', 'enable', 'disable'))
        if action == 'is-enabled':
            value = self.units[unit]
            return subprocess.CompletedProcess(argv, 0 if value == 'enabled' else 1, value, '')
        self.units[unit] = 'enabled' if action == 'enable' else 'disabled'
        # Partial changes are possible even when systemctl reports failure.
        if self.failure == (action, unit):
            self.failure = None
            return subprocess.CompletedProcess(argv, 1, '', 'simulated systemd failure')
        return subprocess.CompletedProcess(argv, 0, '', '')

    def overlay(self):
        return yaml.safe_load(self.path(boot.OVERLAY).read_text())

    def test_enable_controls_both_boot_rules_and_the_daemon_without_changing_live_policy(self):
        self.units[boot.SERVICE] = 'disabled'
        message = self.tool.change(True)
        self.assertTrue(self.tool.state().enabled)
        self.assertEqual(settings.boot_mode(self.tool.configuration(self.tool.read(boot.OVERLAY))), 'controlled')
        self.assertEqual(set(self.units.values()), {'enabled'})
        self.assertIn('current protection mode is unchanged', message)
        self.assertFalse(any('--now' in c or 'restart' in c or 'start' in c or 'stop' in c for c in self.calls))
        self.assertEqual(self.path(boot.OVERLAY).stat().st_mode & 0o777, 0o644)

    def test_disabling_keeps_daemon_enabled_and_is_preserved_by_later_setup(self):
        self.tool.change(True)
        self.tool.change(False)
        before = self.path(boot.OVERLAY).read_bytes()
        self.assertFalse(self.tool.state().enabled)
        self.assertEqual(self.units, {boot.SERVICE: 'enabled', boot.FIREWALL: 'disabled'})
        self.assertIn('preserved', self.tool.change(True, only_if_unset=True))
        self.assertEqual(self.path(boot.OVERLAY).read_bytes(), before)

    def test_default_enables_new_and_existing_1_0_installs_without_a_saved_preference(self):
        self.tool.change(True, only_if_unset=True)
        self.assertTrue(self.tool.state().enabled)
        before = self.path(boot.OVERLAY).read_bytes()
        self.tool.change(True, only_if_unset=True)
        self.assertEqual(self.path(boot.OVERLAY).read_bytes(), before)

    def test_other_network_settings_and_stricter_mode_survive_off_on(self):
        self.path(boot.OVERLAY).write_text('network:\n  boot_mode: local\n  radios_at_boot: {all: off}\n  permissions_persist_across_reboot: true\n')
        self.units[boot.FIREWALL] = 'enabled'
        self.tool.change(False)
        self.tool.change(True)
        network = self.overlay()['network']
        self.assertEqual(network['boot_mode'], 'local')
        self.assertEqual(network['radios_at_boot'], {'all': False})
        self.assertTrue(network['permissions_persist_across_reboot'])

    def test_production_can_be_disabled_and_its_local_mode_restored(self):
        self.path('/etc/privacy-os/profile').write_text('production')
        self.units[boot.FIREWALL] = 'enabled'
        self.tool.change(False)
        self.assertFalse(self.tool.state().enabled)
        self.tool.change(True)
        self.assertEqual(self.tool.state().mode, 'local')

    def test_admin_override_cannot_be_silently_overridden(self):
        for contents, enabled in [('network: {boot_mode: none}\n', True),
                                  ('network: {boot_mode: controlled}\n', False)]:
            with self.subTest(contents=contents):
                self.path(boot.LOCAL).write_text(contents)
                with self.assertRaisesRegex(boot.BootError, 'overridden'):
                    self.tool.change(enabled)
                self.assertFalse(self.path(boot.OVERLAY).exists())
                self.assertEqual(self.path(boot.LOCAL).read_text(), contents)

    def test_admin_preference_survives_setup(self):
        self.path(boot.LOCAL).write_text('network: {boot_mode: none}\n')
        self.assertIn('preserved', self.tool.change(True, only_if_unset=True))
        self.assertFalse(self.path(boot.OVERLAY).exists())

    def test_personal_overrides_do_not_decide_system_boot_status(self):
        with mock.patch.object(config.paths, 'user_config_dir', side_effect=AssertionError('personal config used')):
            self.tool.change(True)
            self.assertTrue(self.tool.state().enabled)

    def test_service_failure_rolls_back_partial_enable(self):
        self.units[boot.SERVICE] = 'disabled'
        for unit in (boot.SERVICE, boot.FIREWALL):
            with self.subTest(unit=unit):
                self.failure = ('enable', unit)
                with self.assertRaisesRegex(boot.BootError, 'Previous startup settings restored'):
                    self.tool.change(True)
                self.assertFalse(self.path(boot.OVERLAY).exists())
                self.assertEqual(set(self.units.values()), {'disabled'})

    def test_disable_failure_restores_exact_config_and_both_units(self):
        self.tool.change(True)
        before = self.path(boot.OVERLAY).read_bytes()
        self.failure = ('disable', boot.FIREWALL)
        with self.assertRaises(boot.BootError):
            self.tool.change(False)
        self.assertEqual(self.path(boot.OVERLAY).read_bytes(), before)
        self.assertTrue(self.tool.state().enabled)

    def test_write_and_post_replace_fsync_failures_restore_previous_state(self):
        original = boot.AtomicFiles._atomic
        for replaced in (False, True):
            def fail(path, data):
                if replaced:
                    original(path, data)
                raise OSError('disk failure')
            with mock.patch.object(boot.AtomicFiles, '_atomic', side_effect=fail):
                with self.assertRaisesRegex(boot.BootError, 'disk failure'):
                    self.tool.change(True)
            self.assertFalse(self.path(boot.OVERLAY).exists())
            self.assertFalse(self.tool.state().enabled)

    def test_missing_or_masked_units_are_reported_and_not_unmasked(self):
        self.units[boot.FIREWALL] = 'masked'
        self.assertIsNone(self.tool.state().enabled)
        with self.assertRaisesRegex(boot.BootError, 'masked'):
            self.tool.change(True)
        self.assertFalse(self.path(boot.OVERLAY).exists())
        self.path('/usr/lib/systemd/system/' + boot.FIREWALL).unlink()
        self.assertIn('system update', self.tool.state().problem)

    def test_unit_config_mismatch_is_not_claimed_as_protected(self):
        self.path(boot.OVERLAY).write_text('network: {boot_mode: controlled}\n')
        self.assertIsNone(self.tool.state().enabled)
        with self.assertRaisesRegex(boot.BootError, 'disagree'):
            self.tool.change(True, only_if_unset=True)
        self.tool.change(True)
        self.assertTrue(self.tool.state().enabled)

    def test_symlink_and_nonregular_config_are_refused(self):
        target = self.path('/elsewhere')
        target.write_text('untouched')
        self.path(boot.OVERLAY).symlink_to(target)
        with self.assertRaises(boot.BootError):
            self.tool.change(True)
        self.assertEqual(target.read_text(), 'untouched')
        self.path(boot.OVERLAY).unlink()
        os.mkfifo(self.path(boot.OVERLAY))
        self.assertIsNone(self.tool.state().enabled)

    def test_other_installer_and_concurrent_config_edit_are_respected(self):
        with self.path(boot.LOCK).open('w') as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            with self.assertRaisesRegex(boot.BootError, 'Another'):
                self.tool.change(True)
        original = self.tool.run
        def edit(argv):
            result = original(argv)
            if argv[1] == 'enable':
                self.path(boot.LOCAL).write_text('network: {boot_mode: none}\n')
            return result
        self.tool.run = edit
        with self.assertRaisesRegex(boot.BootError, 'changed during'):
            self.tool.change(True)
        self.assertFalse(self.path(boot.OVERLAY).exists())

    def test_cli_rejects_extra_paths_unknown_actions_and_unprivileged_writes(self):
        tool = mock.Mock()
        with contextlib.redirect_stderr(io.StringIO()):
            for argv in ([], ['status'], ['enable', '/tmp/config'], ['--root=/tmp', 'enable']):
                self.assertEqual(boot.helper_main(argv, euid=lambda: 0, tool=tool), 2)
            self.assertEqual(boot.helper_main(['enable'], euid=lambda: 1000, tool=tool), 5)
        tool.change.assert_not_called()

    def test_authentication_cancellation_does_not_claim_success(self):
        controller = boot.Controller()
        with mock.patch.object(controller, 'unavailable', return_value=''), mock.patch.object(
                boot.subprocess, 'run', return_value=subprocess.CompletedProcess([], 126, '', '')) as run:
            outcome = controller.change(True)
        self.assertFalse(outcome.ok)
        self.assertIn('cancelled', outcome.message)
        self.assertEqual(run.call_args.args[0], ['/usr/bin/pkexec', boot.HELPER, 'enable'])

