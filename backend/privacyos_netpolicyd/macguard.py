"""Strict mode: a connection that comes up with the adapter's own address does not stay.

A policy alone does not make "never". NetworkManager 1.54 goes on with the address the
adapter has when the randomised one a policy for every connection asks for cannot be set
(nm-device.c, nm_device_hw_addr_set_cloned: "ignore error changing the MAC address to
globally configured value" — and returns success); a saved network can ask for the
adapter's own address itself; and the distribution's exceptions for drivers that cannot
change theirs are kept in our file.

So, where the policy has a kind of adapter randomised, the service looks at what
NetworkManager brings up on such an adapter and disconnects what is on the adapter's own
address (Device.Disconnect: NetworkManager then does not connect that adapter again by
itself). This is the one thing the service does about addresses without being asked, and
these are its limits:

* Judged from what is so at that moment. The address is read from the kernel, the
  adapter's own from NetworkManager (PermHwAddress — empty for an adapter that has none,
  which is then not judged), and the adapter is looked at once more immediately before
  it is disconnected: another connection by then, another state, another address, and
  nothing happens.
* Only a connection that is past setting its address ("config" to "activated"), on an
  adapter NetworkManager manages, that NetworkManager brought up itself. An adapter in
  monitor mode, or run by another program, is not touched.
* Only where a policy is set and has that kind randomised. No policy, "off", or a file
  that is not ours: nothing is disconnected.
* A start of the service that is not the start of the computer (an update, the set-up
  command) leaves alone what is up at that moment — it is what somebody is working on;
  the next connection on that adapter is judged. When the computer has just started,
  nothing is from before.
* It comes after the fact. When it disconnects, the network has seen the address: on
  Wi-Fi in the frames that join it, before anything here can know. What it prevents is
  staying connected with it, and connecting again without anybody noticing.

NetworkManager is asked without waiting for it (it may be slow or gone; the service must
not stand still for that), and never started for it.
"""

from __future__ import annotations

import re
import sys
import time
from pathlib import Path

FIRST_STATE, LAST_STATE = 50, 100        # NM_DEVICE_STATE_CONFIG … NM_DEVICE_STATE_ACTIVATED
KINDS = {1: "ethernet", 2: "wifi"}       # NM_DEVICE_TYPE_ETHERNET, NM_DEVICE_TYPE_WIFI
_ADDRESS = re.compile(r"^[0-9A-Fa-f]{2}(:[0-9A-Fa-f]{2}){5}\Z")
_INTERFACE = re.compile(r"^[A-Za-z0-9_.@-]{1,15}\Z")


def _say(line: str) -> None:
    print(line, file=sys.stderr)


def sysfs_address(interface: str, sysfs: str | Path = "/sys/class/net") -> str | None:
    """The address the kernel has for this interface now, or None."""
    if not isinstance(interface, str) or not _INTERFACE.match(interface) or interface in (".", ".."):
        return None
    try:
        text = (Path(sysfs) / interface / "address").read_text(encoding="ascii").strip()
    except (OSError, UnicodeDecodeError):
        return None
    return text if _ADDRESS.match(text) else None


class MacGuard:
    KEPT = 5                 # notices kept, newest first
    SHOWN_SECONDS = 600      # how long the latest is part of the status line
    SWEEP_SECONDS = 15       # every adapter is looked at this often, whatever was heard meanwhile

    def __init__(self, port, policy, address, judge_all: bool, say=_say, clock=time.monotonic,
                 enabled=lambda: True) -> None:
        self.port, self.policy, self.say, self.clock = port, policy, say, clock
        # False while nothing is to be enforced at all: the recovery tool has given the
        # computer its network back, and that has to hold for a network on the adapter's
        # own address as well.
        self._enabled = enabled
        self._read_address = address
        self._judge_all = bool(judge_all)
        # Connections left alone because they were up when the service started in a running
        # session. None: not known yet — and until it is, nothing is judged.
        self._exempt: set | None = set() if judge_all else None
        self._busy: set = set()
        self._again: set = set()
        self.notices: list[str] = []
        self._latest_at = 0.0

    # ── when to look ──────────────────────────────────────────────────────
    def start(self) -> None:
        self.port.on_state_changed(self._state_changed)
        self.port.on_restart(self._restarted)
        self.sweep()

    def _state_changed(self, path: str, state: int) -> None:
        if FIRST_STATE <= state <= LAST_STATE:
            self.judge(path)

    def _restarted(self) -> None:
        if not self._judge_all:
            self._exempt = None            # its numbering begins again: what is up then is left as well

    def sweep(self) -> None:
        if self._exempt is None:
            self._learn_what_is_up()
            return

        def listed(paths) -> None:
            for path in paths or []:
                self.judge(path)
        self.port.devices(listed)

    def _learn_what_is_up(self) -> None:
        def listed(paths) -> None:
            if paths is None:
                return                     # not answered: tried again at the next sweep
            waiting, up, failed = set(paths), set(), []

            def one(path: str, device) -> None:
                waiting.discard(path)
                if device is None:
                    failed.append(path)
                elif device.get("active") not in (None, "", "/"):
                    up.add(device["active"])
                if not waiting and not failed and self._exempt is None:
                    self._exempt = up
            if not waiting:
                self._exempt = up
            for path in list(paths):
                self.port.device(path, lambda device, path=path: one(path, device))
        self.port.devices(listed)

    # ── one adapter ───────────────────────────────────────────────────────
    def judge(self, path: str) -> None:
        if self._exempt is None:
            return
        if path in self._busy:
            self._again.add(path)          # one look at a time; one more when this one is over
            return
        self._busy.add(path)
        self._look(path)

    def _over(self, path: str) -> None:
        self._busy.discard(path)
        if path in self._again:
            self._again.discard(path)
            self.judge(path)

    def _address(self, interface: str) -> str | None:
        try:
            address = self._read_address(interface)
        except Exception:
            return None
        return address.lower() if isinstance(address, str) and _ADDRESS.match(address) else None

    def _candidate(self, device) -> tuple | None:
        """(kind, interface, connection) if this is a connection to judge, else None."""
        if not isinstance(device, dict) or device.get("managed") is not True:
            return None
        try:
            if not self._enabled():
                return None
        except Exception:
            return None
        state, active = device.get("state"), device.get("active")
        if not isinstance(state, int) or not FIRST_STATE <= state <= LAST_STATE:
            return None
        if active in (None, "", "/") or self._exempt is None or active in self._exempt:
            return None
        kind = KINDS.get(device.get("type"))
        if kind is None:
            return None
        try:
            policy = self.policy()
        except Exception:
            return None                    # not ours, or not readable: no policy to hold anything to
        if not isinstance(policy, dict) or policy.get(kind) in (None, "off"):
            return None
        return kind, device.get("interface"), active

    def _step(self, path: str, function):
        """One answer in a look. Whatever goes wrong in it, the look is over and the adapter
        can be looked at again: nothing may leave it marked as being looked at for good."""
        def step(*answer) -> None:
            try:
                function(*answer)
            except Exception as exc:
                try:
                    self.say(f"strict mode: looking at {path} failed: {exc}")
                except Exception:
                    pass
                self._over(path)
        return step

    def _look(self, path: str) -> None:
        def first(device) -> None:
            found = self._candidate(device)
            if found is None:
                return self._over(path)
            kind, interface, active = found
            current = self._address(interface)
            if current is None:
                return self._over(path)

            def permanent(own) -> None:
                if not isinstance(own, str) or not _ADDRESS.match(own) or own.lower() != current:
                    return self._over(path)

                def external(flag) -> None:
                    if flag is not False:      # brought up by something else, or it cannot be told
                        return self._over(path)

                    def second(device) -> None:
                        # As it is now, not as it was three questions ago.
                        if self._candidate(device) != found or self._address(interface) != current:
                            return self._over(path)

                        def disconnected(error) -> None:
                            if error is not None:      # None: it was gone when NetworkManager got to it
                                self._note(interface, error)
                            self._over(path)
                        self.port.disconnect(path, self._step(path, disconnected))
                    self.port.device(path, self._step(path, second))
                self.port.external(active, self._step(path, external))
            self.port.permanent(path, kind, self._step(path, permanent))
        self.port.device(path, self._step(path, first))

    # ── what is said ──────────────────────────────────────────────────────
    def _note(self, interface: str, error: str) -> None:
        at = time.strftime("%H:%M")
        if error:
            notice = (f"{interface} came up with the adapter's own address at {at} although the policy has it "
                      f"randomised, and could not be disconnected ({error}): disconnect it yourself.")
        else:
            notice = (f"{interface} was disconnected at {at}: it came up with the adapter's own address although "
                      "the policy has it randomised (strict mode). The adapter refused another address, or the "
                      "saved network asks for the adapter's own: the MAC Randomization page shows which.")
        self.say(notice)
        self.notices = ([notice] + self.notices)[:self.KEPT]
        self._latest_at = self.clock()

    def latest(self) -> str:
        """The newest notice while it is news, for the status line."""
        if self.notices and self.clock() - self._latest_at <= self.SHOWN_SECONDS:
            return self.notices[0]
        return ""


class NmPort:
    """NetworkManager for the guard: asked without waiting, never started for it."""

    NAME = "org.freedesktop.NetworkManager"
    PATH = "/org/freedesktop/NetworkManager"
    DEVICE = "org.freedesktop.NetworkManager.Device"
    BY_KIND = {"wifi": "org.freedesktop.NetworkManager.Device.Wireless",
               "ethernet": "org.freedesktop.NetworkManager.Device.Wired"}
    ACTIVE = "org.freedesktop.NetworkManager.Connection.Active"
    PROPERTIES = "org.freedesktop.DBus.Properties"
    EXTERNAL = 0x80                       # NM_ACTIVATION_STATE_FLAG_EXTERNAL
    TIMEOUT_MS = 3000

    def __init__(self, connection) -> None:
        self._connection = connection
        self._subscriptions = []

    def _call(self, path, interface, method, parameters, reply, done) -> None:
        from gi.repository import Gio, GLib

        def finished(source, result) -> None:
            try:
                value = source.call_finish(result)
            except GLib.Error as exc:
                done(None, exc.message)
                return
            done(value.unpack() if value is not None else (), "")
        self._connection.call(self.NAME, path, interface, method, parameters,
                              GLib.VariantType.new(reply) if reply else None,
                              Gio.DBusCallFlags.NO_AUTO_START, self.TIMEOUT_MS, None, finished)

    def _get(self, path, interface, name, done) -> None:
        from gi.repository import GLib
        self._call(path, self.PROPERTIES, "Get", GLib.Variant("(ss)", (interface, name)), "(v)",
                   lambda value, _error: done(value[0] if value else None))

    def devices(self, done) -> None:
        self._call(self.PATH, self.NAME, "GetDevices", None, "(ao)",
                   lambda value, _error: done(list(value[0]) if value else None))

    def device(self, path, done) -> None:
        from gi.repository import GLib

        def got(value, _error) -> None:
            if not value:
                done(None)
                return
            found = value[0]
            done({"interface": found.get("Interface"), "type": found.get("DeviceType"),
                  "state": found.get("State"), "managed": found.get("Managed"),
                  "active": found.get("ActiveConnection")})
        self._call(path, self.PROPERTIES, "GetAll", GLib.Variant("(s)", (self.DEVICE,)), "(a{sv})", got)

    def permanent(self, path, kind, done) -> None:
        self._get(path, self.BY_KIND[kind], "PermHwAddress", done)

    def external(self, active, done) -> None:
        self._get(active, self.ACTIVE, "StateFlags",
                  lambda flags: done(bool(flags & self.EXTERNAL) if isinstance(flags, int) else None))

    def disconnect(self, path, done) -> None:
        """done(""): disconnected; done(None): nothing was connected there any more;
        done(text): it could not be done, and why."""
        def answered(value, error) -> None:
            if value is not None:
                done("")
            elif "NotActive" in error or "not active" in error.lower() or "inactive" in error.lower():
                done(None)
            else:
                done(error or "no answer")
        self._call(path, self.DEVICE, "Disconnect", None, None, answered)

    def on_state_changed(self, handler) -> None:
        from gi.repository import Gio

        def heard(_connection, _sender, path, _interface, _signal, parameters) -> None:
            new = parameters.unpack()[0]
            handler(path, int(new))
        self._subscriptions.append(self._connection.signal_subscribe(
            self.NAME, self.DEVICE, "StateChanged", None, None, Gio.DBusSignalFlags.NONE, heard))

    def on_restart(self, handler) -> None:
        from gi.repository import Gio

        def heard(_connection, _sender, _path, _interface, _signal, parameters) -> None:
            if parameters.unpack()[2]:           # it has an owner again
                handler()
        self._subscriptions.append(self._connection.signal_subscribe(
            "org.freedesktop.DBus", "org.freedesktop.DBus", "NameOwnerChanged", "/org/freedesktop/DBus",
            self.NAME, Gio.DBusSignalFlags.NONE, heard))
