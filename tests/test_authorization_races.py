"""A delayed polkit result cannot authorize a different transition than it checked."""

from types import SimpleNamespace

from tests.test_engine import Case
from privacyos_netpolicyd.service import Service, ERROR_REFUSED
from gi.repository import GLib


class AModeChangedWhilePolkitWasAnswering(Case):
    def setUp(self):
        super().setUp()
        self.pending, self.answers = [], []
        self.service = Service.__new__(Service)
        self.service.engine = self.engine
        self.service.authorizer = SimpleNamespace(check=lambda sender, action, done:
                                                   self.pending.append((action, done)))
        self.service._handlers = {"SetMode": self.engine.set_mode}
        self.invocation = SimpleNamespace(
            return_dbus_error=lambda name, message: self.answers.append((name, message)),
            return_value=lambda result: self.answers.append(("ok", result)))

    def ask(self, mode):
        self.service._on_call(None, ":1.2", "", "", "SetMode",
                              GLib.Variant("(s)", (mode,)), self.invocation)

    def test_an_old_restriction_does_not_relax_radio_silence(self):
        self.engine.set_mode("controlled")
        self.ask("local")
        self.assertEqual(self.pending[0][0], "restrict")
        self.engine.set_mode("silent")
        self.pending[0][1](True)
        self.assertEqual(self.engine.mode, "silent")
        self.assertEqual(self.answers[0][0], ERROR_REFUSED)

    def test_a_still_valid_restriction_is_applied(self):
        self.engine.set_mode("controlled")
        self.ask("local")
        self.pending[0][1](True)
        self.assertEqual(self.engine.mode, "local")
        self.assertEqual(self.answers[0][0], "ok")

    def test_denial_never_applies_a_change(self):
        self.engine.set_mode("silent")
        self.ask("local")
        self.pending[0][1](False)
        self.assertEqual(self.engine.mode, "silent")
