"""Radios off when the computer starts — and still off a moment later.

What is wanted off comes from the configuration (network.radios_at_boot): single
kinds, or "all" — every radio the kernel has a kill switch for — with kinds left
out by naming them "on". Nothing here ever switches a radio on.

Switching off once is not enough. Two parts of the system put radios back as the
computer starts, at about the time this service does:

* NetworkManager sets the kernel's switch for Wi-Fi and mobile broadband to what
  it has saved, as it starts (nm-manager.c: "Force kernel Wi-Fi/WWAN rfkill state
  to follow NM saved Wi-Fi/WWAN state") — before it can be told anything;
* systemd-rfkill gives every kill switch the state it had before the restart, as
  its adapter appears.

So:

* the moment NetworkManager is there to be told — if it was not when the service
  started — every radio wanted off is switched off once more (network_appeared);
* for a short while a radio found on again is switched off again. "On" is any
  one adapter of the kind: a second one put back next to one that stays blocked
  counts. The hold is over when nothing has come back for QUIET seconds, and
  after LONGEST seconds whatever happens.

A radio switched on through the service ends all of it at once. After the hold
radios are left alone: what is switched on stays on. A radio switched on by hand
in those first seconds — the system menu, a key — is switched off again, like one
the system put back: the two cannot be told apart. The status says so while it
lasts.

Not claimed: that nothing is sent before the first switch-off. The service
starts next to NetworkManager, not before it.

A soft reboot (systemctl soft-reboot) is not a start of the computer in this
sense: the kernel and the rules it holds go on, and no radio is touched.
"""

from __future__ import annotations

import sys
import time

_OFF = (False, "off")
_ON = (True, "on")
_HOLDING = ("For the first seconds after the start a radio that comes on is switched off again — "
            "also one switched on by hand.")


def _say(line: str) -> None:
    print(line, file=sys.stderr)


class BootRadios:
    QUIET = 5.0          # seconds without a radio coming back: the system has stopped putting them back
    LONGEST = 20.0       # the hold never lasts longer

    def __init__(self, radios, wanted: dict, clock=time.monotonic, say=_say) -> None:
        self.radios, self.clock, self.say = radios, clock, say
        wanted = {kind: value for kind, value in (wanted if isinstance(wanted, dict) else {}).items()
                  if isinstance(kind, str)}
        self._all = wanted.get("all") in _OFF
        self._named = sorted(kind for kind, value in wanted.items() if kind != "all" and value in _OFF)
        self._spared = {kind for kind, value in wanted.items() if kind != "all" and value in _ON}
        self.active = False
        self.notice = ""
        self._began = self._quiet = 0.0
        self._off: list[str] = []          # switched off at start: what the notice may name
        self._failed: dict[str, str] = {}  # could not be switched off: the reason, said once
        self._await_network = False        # NetworkManager was not there yet to be told
        self._released = False

    # ── what there is ─────────────────────────────────────────────────────
    def _wanted(self) -> list[str]:
        """The radios that are there now and are wanted off."""
        present = list(getattr(self.radios, "all_kinds", self.radios.kinds)())
        if self._all:
            return sorted(kind for kind in present if kind not in self._spared)
        return [kind for kind in self._named if kind in present]

    def _on(self, kinds: list[str]) -> list[str]:
        """Those with at least one adapter that is not switched off."""
        is_on = getattr(self.radios, "any_on", None) or getattr(self.radios, "enabled", None)
        if is_on is None:
            return []                      # nothing to ask: not known to be on
        found = []
        for kind in kinds:
            try:
                if is_on(kind):
                    found.append(kind)
            except Exception:              # cannot be read: not known to be on
                continue
        return found

    def _switch_off(self, kinds: list[str]) -> list[str]:
        done = []
        for kind in kinds:
            try:
                self.radios.set_enabled(kind, False)
                done.append(kind)
                self._failed.pop(kind, None)
            except Exception as exc:       # the others still go off; this one is in the log, once
                if self._failed.get(kind) != str(exc):
                    self.say(f"could not switch off {kind} at start: {exc}")
                self._failed[kind] = str(exc)
        return done

    def _tell(self) -> None:
        """The notice for the status: what was switched off and is still off, what could not
        be — and, while it lasts, that a radio switched on now goes off again."""
        on = self._on(self._wanted())
        parts = []
        if self._off and (self.active or not [kind for kind in self._off if kind in on]):
            parts.append(f"Radios were switched off when the computer started ({', '.join(self._off)}): "
                         "each stays off until it is switched on.")
            if self.active:
                parts.append(_HOLDING)
        else:
            self._off = []                 # one of them is on: switched on by somebody; no more to say
        for kind in [kind for kind in on if kind in self._failed]:
            parts.append(f"{kind} could not be switched off when the computer started ({self._failed[kind]}): "
                         "it is on. Switch it off in the system menu.")
        self._failed = {kind: reason for kind, reason in self._failed.items() if kind in on}
        self.notice = " ".join(parts)

    # ── the start, and the moment after ───────────────────────────────────
    def begin(self) -> list[str]:
        """Switch off what is wanted off and start the hold. Returns what was switched off."""
        if not self._all and not self._named:
            return []
        present = getattr(self.radios, "network_present", None)
        try:
            self._await_network = present is not None and not present()
        except Exception:
            self._await_network = True
        done = self._switch_off(self._wanted())
        self._began = self._quiet = self.clock()
        self.active = True
        self._off = list(done)
        self._tell()
        return done

    def network_appeared(self) -> None:
        """NetworkManager is there now, and was not when the service started: it has just set
        the kernel's switches to what it had saved, and can be told only now. Once."""
        if not self._await_network or self._released:
            return
        self._await_network = False
        wanted = self._wanted()
        back = self._on(wanted)
        done = self._switch_off(wanted)
        self._off = sorted(set(self._off) | set(done))
        if back:
            self._quiet = self.clock()
        came = f" ({', '.join(back)} had come on with it)" if back else ""
        if done:
            self.say(f"NetworkManager has started: switched off once more: {', '.join(done)}{came}")
        elif wanted:
            self.say(f"NetworkManager has started: radios could not be switched off{came}")
        self._tell()

    def release(self) -> None:
        """A radio was switched on through the service: nothing is held any more."""
        if self.active:
            self.say("a radio was switched on through the service: radios are left alone from here on")
        self.active = False
        self._released = True
        self._off = []
        self._failed.clear()
        self.notice = ""

    def tick(self) -> None:
        if self.active:
            now = self.clock()
            back = self._on(self._wanted())
            again = self._switch_off(back)
            if back:
                self._quiet = now
            if again:
                self.say(f"on again at start: {', '.join(again)} — switched off again (the system puts radios "
                         "back as it starts; a radio switched on by hand in these first seconds goes the same way)")
                self._off = sorted(set(self._off) | set(again))
            if now - self._quiet >= self.QUIET or now - self._began >= self.LONGEST:
                self.active = False
                still = [kind for kind in self._on(self._wanted()) if kind in self._failed]
                if still:
                    self.say(f"still on at the end of the hold, could not be switched off: {', '.join(still)}")
                self.say("radios are left alone from here on: what is switched on stays on")
            self._tell()
        elif self._off or self._failed:
            self._tell()                   # until one is on again, or the one that failed is off
