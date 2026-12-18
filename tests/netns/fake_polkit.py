#!/usr/bin/env python3
"""TEST DOUBLE of polkit for the private bus in the test namespace.

Answers every CheckAuthorization with "authorised" and writes the action id to
a log, so a test can see which action the service asked about. Never installed.

    fake_polkit.py LOG
"""

import sys

import gi
gi.require_version("Gio", "2.0")
from gi.repository import Gio, GLib  # noqa: E402

XML = """
<node>
  <interface name="org.freedesktop.PolicyKit1.Authority">
    <method name="CheckAuthorization">
      <arg type="(sa{sv})" direction="in"/>
      <arg type="s" direction="in"/>
      <arg type="a{ss}" direction="in"/>
      <arg type="u" direction="in"/>
      <arg type="s" direction="in"/>
      <arg type="(bba{ss})" direction="out"/>
    </method>
  </interface>
</node>
"""


def on_call(_connection, _sender, _path, _interface, _method, parameters, invocation):
    with open(sys.argv[1], "a", encoding="utf-8") as log:
        log.write(parameters.unpack()[1] + "\n")
    invocation.return_value(GLib.Variant("((bba{ss}))", ((True, False, {}),)))


connection = Gio.bus_get_sync(Gio.BusType.SYSTEM, None)
connection.register_object("/org/freedesktop/PolicyKit1/Authority",
                           Gio.DBusNodeInfo.new_for_xml(XML).interfaces[0], on_call, None, None)
loop = GLib.MainLoop()
Gio.bus_own_name_on_connection(connection, "org.freedesktop.PolicyKit1", Gio.BusNameOwnerFlags.NONE,
                               lambda *_: print("ready", flush=True), lambda *_: loop.quit())
loop.run()
