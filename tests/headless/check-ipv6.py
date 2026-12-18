#!/usr/bin/env python3
"""Real GTK control, scratch boot files: pending state, authentication failure and undo."""
import sys
import time
import subprocess
import os
from pathlib import Path

ROOT=Path(__file__).resolve().parents[2]
for entry in ('lib','frontend'):
    sys.path.insert(0,str(ROOT/entry))
import gi
gi.require_version('Gtk','4.0')
gi.require_version('Adw','1')
from gi.repository import Adw,GLib,Gtk
from privacyos import ipv6
from privacyos_control.context import Context
from privacyos_control.app import Application
from privacyos_control.window import Window

failures=0
def check(name,ok):
    global failures
    failures+=not ok
    print(f"{'PASS' if ok else 'FAIL'}  {name}")
def spin(condition):
    end=time.monotonic()+5
    while time.monotonic()<end:
        while GLib.MainContext.default().iteration(False): pass
        if condition(): return True
        time.sleep(.03)
    return False
class Controller:
    def __init__(self):
        self.value=ipv6.State(False,False)
        self.problem=''
        self.refuse=False
        self.calls=[]
    def state(self): return self.value
    def unavailable(self): return self.problem
    def change(self,disabled):
        self.calls.append(disabled)
        if self.refuse:
            return ipv6.Outcome(False,'Authentication was cancelled. No setting was changed.')
        self.value=ipv6.State(disabled,self.value.disabled)
        return ipv6.Outcome(True,'Restart the computer to apply the change.')

Adw.init()
app=Application(Context())
app.register(None)
controller=Controller()
window=Window(app,app.ctx)
window.show_page('interfaces')
control=window._pages['interfaces']._ipv6
control.controller=controller
control.refresh()
window.present()
check('IPv6 starts enabled with its startup restriction off',not control.switch.get_active() and 'enabled' in control.status.get_text())
control.switch.set_active(True)
check('turning it on changes the requested setting and says restart, not already disabled',
      spin(lambda:not control._busy) and control.switch.get_active() and not controller.value.disabled
      and 'Restart' in control.status.get_text())
if len(sys.argv)>1:
    ready=time.monotonic()+.8
    spin(lambda:time.monotonic()>ready)
    shot=Path(os.environ['POS_TEST_DIR'])/'shots/ipv6-pending.png'
    subprocess.run(['gdbus','call','--session','--dest','org.privacyos.TestHelper',
                    '--object-path','/org/privacyos/TestHelper','--method','org.privacyos.TestHelper.Screenshot',
                    str(shot)],check=True,capture_output=True)
    Path(sys.argv[1]).mkdir(parents=True,exist_ok=True)
    (Path(sys.argv[1])/shot.name).write_bytes(shot.read_bytes())
controller.value=ipv6.State(True,True)
control.refresh()
check('after the next boot the control reports the kernel disabled state','disabled in the running kernel' in control.status.get_text())
control.switch.set_active(False)
check('restoring IPv6 removes the requested restriction without claiming the kernel changed',
      spin(lambda:not control._busy) and not control.switch.get_active() and controller.value.disabled)
controller.refuse=True
control.switch.set_active(True)
check('cancelled authentication leaves the setting off and displays the reason',
      spin(lambda:not control._busy) and not control.switch.get_active() and 'cancelled' in control.message.get_text())
controller.problem='Install the system update for this option: sudo ./update.sh'
control.refresh()
check('a missing helper disables the switch and explains how to install it',not control.switch.get_sensitive() and 'system update' in control.message.get_text())
window.destroy()
print(f'{failures} checks failed' if failures else 'all checks passed')
sys.exit(bool(failures))
