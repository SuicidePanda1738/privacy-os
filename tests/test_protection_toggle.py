"""Turning enforcement off remembers the actual mode without widening permissions."""
from unittest import mock
from tests.test_engine import Case, Firewall
from privacyos.policy.engine import Engine, EngineError
from privacyos.policy.firewall import FirewallError
from privacyos.policy.model import Tunnel


class ProtectionToggle(Case):
    def restored(self, state):
        engine = Engine(firewall=Firewall(self.log), links=self.links, radios=self.radios,
                        apps=self.apps, settings=self.settings, clock=self.clock)
        engine.import_state(state)
        return engine

    def test_first_enable_defaults_to_controlled(self):
        self.assertEqual(self.engine.status()['resume_mode'], 'controlled')

    def test_off_and_on_preserve_the_selected_mode_and_app_permissions(self):
        self.engine.set_app_permission('firefox', 'internet', {})
        self.engine.set_mode('local')
        self.engine.deactivate()
        self.assertEqual(self.engine.status()['mode'], 'none')
        self.engine.set_mode(self.engine.status()['resume_mode'])
        self.assertEqual(self.engine.status()['mode'], 'local')
        self.assertEqual(self.engine.status()['authorized_apps'], 1)

    def test_deactivating_twice_does_not_forget_the_previous_mode(self):
        self.engine.set_mode('silent')
        self.engine.deactivate()
        self.engine.deactivate()
        self.assertEqual(self.engine.status()['resume_mode'], 'silent')

    def test_maintenance_remembers_the_base_mode_and_ends_the_window(self):
        self.engine.set_mode('local')
        self.engine.start_maintenance(10)
        self.engine.deactivate()
        self.assertEqual(self.engine.status()['resume_mode'], 'local')
        self.engine.set_mode(self.engine.status()['resume_mode'])
        self.assertEqual(self.engine.status()['maintenance_remaining'], 0)

    def test_failed_deactivation_does_not_change_resume_mode_or_current_policy(self):
        self.engine.set_mode('local')
        with mock.patch.object(self.firewall, 'remove', side_effect=FirewallError('refused')):
            with self.assertRaises(EngineError):
                self.engine.deactivate()
        self.assertEqual(self.engine.mode, 'local')
        self.assertEqual(self.engine.resume_mode, 'controlled')

    def test_resume_mode_survives_saved_state_round_trip(self):
        self.engine.set_mode('local')
        self.engine.deactivate()
        engine = self.restored(self.engine.export_state())
        self.assertEqual(engine.status()['mode'], 'none')
        self.assertEqual(engine.status()['resume_mode'], 'local')

    def test_old_state_without_resume_mode_can_still_be_loaded(self):
        state = self.engine.export_state()
        del state['resume_mode']
        self.assertEqual(self.restored(state).resume_mode, 'controlled')

    def test_invalid_resume_mode_is_rejected_before_state_is_changed(self):
        self.engine.set_app_permission('firefox', 'internet', {})
        state = self.engine.export_state()
        for invalid in ['none', 'maintenance', 'unknown', None, []]:
            with self.subTest(invalid=invalid), self.assertRaises(EngineError):
                self.restored(dict(state, resume_mode=invalid))

    def test_vpn_resume_does_not_fall_back_to_direct_internet_when_tunnel_is_gone(self):
        self.engine.tunnel = Tunnel('wg0', (('203.0.113.7', 51820),))
        self.engine.set_mode('vpn')
        self.engine.deactivate()
        self.assertEqual(self.engine.status()['resume_mode'], 'vpn')
        self.engine.tunnel = None
        with self.assertRaises(EngineError):
            self.engine.set_mode(self.engine.status()['resume_mode'])
        self.assertEqual(self.engine.mode, 'none')
