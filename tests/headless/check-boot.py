#!/usr/bin/env python3
"""Exercise the real Settings switch without changing the host's startup policy."""
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
for entry in ('lib', 'frontend'):
    sys.path.insert(0, str(ROOT / entry))

import gi
gi.require_version('Gtk', '4.0')
gi.require_version('Adw', '1')
from gi.repository import Adw, GLib, Gtk
from privacyos import boot
from privacyos_control.bootcontrol import BootControl
from privacyos_control.context import Context


class Controller:
    def __init__(self):
        self.value = boot.State(False)
        self.problem = ''
        self.refuse = False
        self.calls = []

    def state(self): return self.value
    def unavailable(self): return self.problem
    def change(self, enabled):
        self.calls.append(enabled)
        if self.refuse:
            return boot.Outcome(False, 'Administrator authentication was cancelled. No setting was changed.')
        self.value = boot.State(enabled, 'controlled' if enabled else 'none')
        return boot.Outcome(True, 'Restart to apply the startup choice. Current protection is unchanged.')


def settled():
    end = time.monotonic() + 5
    while time.monotonic() < end:
        while GLib.MainContext.default().iteration(False): pass
        if not control._reading and not control._busy:
            return True
        time.sleep(.02)
    return False


failures = []
def check(name, result):
    print(('PASS' if result else 'FAIL') + '  ' + name)
    if not result: failures.append(name)


Adw.init()
controller = Controller()
control = BootControl(Context(), controller=controller)
window = Gtk.Window(title='Startup protection', default_width=760, child=control)
window.present()
control.refresh()
check('reads off state without requesting authentication', settled() and not control.switch.get_active() and not controller.calls)
control.switch.set_active(True)
check('enable authenticates once and reflects confirmed next-boot state',
      settled() and controller.calls == [True] and control.switch.get_active()
      and 'Controlled Internet' in control.status.get_text() and 'Restart' in control.message.get_text())
control.switch.set_active(False)
check('disable reflects next-boot state without disabling current protection',
      settled() and not control.switch.get_active() and 'Current protection is unchanged' in control.message.get_text())
controller.refuse = True
control.switch.set_active(True)
check('cancelled authentication restores the switch and explains refusal',
      settled() and not control.switch.get_active() and 'cancelled' in control.message.get_text())
controller.value = boot.State(None, 'controlled', 'Startup configuration and service enablement disagree.')
control.refresh()
check('inconsistent startup state is shown as unverified',
      settled() and not control.switch.get_active() and 'disagree' in control.status.get_text())
controller.problem = 'Install the system update for this option: sudo ./update.sh'
control.refresh()
check('older installed backend disables switch with update instructions',
      settled() and not control.switch.get_sensitive() and 'system update' in control.message.get_text())
window.destroy()
print(f'{len(failures)} checks failed' if failures else 'all checks passed')
sys.exit(bool(failures))
