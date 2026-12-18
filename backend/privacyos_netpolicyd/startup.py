"""What the service enforces when it starts.

Decisions of an earlier run of the service come first (statefile.resume), then
kept permissions (kept.start); both happen before this. What is left to
decide here: with no mode resumed, the mode configured for start-up is
enforced — unless the recovery tool left word that nothing is to be.

That word is a file in the service's own directory under /run, written by
privacy-os-rollback when it gives the computer its network back. Without it
the tool would be worth nothing on a computer that enforces a mode at every
start: the service, started again, would put that mode straight back, and
without a single permission. The word is gone with the next start of the
computer (/run is emptied), so start-up is then as configured again; and it
is removed when a mode is chosen.

It counts only as long as the kernel holds no rules of ours. Rules that are
there are taken over as at any other start: nothing here may report "nothing
is enforced" over rules that are loaded.

Radios the configuration wants off at start are switched off here too — when
the computer has just started, and only then (privacyos_netpolicyd.bootradios).
"""

from __future__ import annotations

import os
import stat
import sys
from pathlib import Path

from privacyos.policy.engine import EngineError

from . import settings as settingslib
from .bootradios import BootRadios

HOLD_NAME = "recovered"            # privacy-os-rollback: HOLD_FILE


def held(runtime: str | Path) -> bool:
    """Did the recovery tool leave word? Only an ordinary file of the service's own user
    (root) counts; the directory is root's."""
    try:
        info = os.lstat(Path(runtime) / HOLD_NAME)
    except OSError:
        return False
    return stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid()


def _say(line: str) -> None:
    print(line, file=sys.stderr)


def begin(engine, cfg: dict, firewall, radios, runtime: str | Path, say=_say) -> None:
    """Enforce what this start calls for; `say` gets one line for the journal per decision."""
    if engine.mode != "none":
        if engine.error:                    # the status carries it; every tick tries again
            say(f"{engine.mode} is resumed but not verified as enforced: {engine.error}")
        else:
            say(f"enforcing: {engine.mode}")
        return
    configured = settingslib.boot_mode(cfg)
    kernel = firewall.state()
    if held(runtime) and not kernel.get("present"):
        hold = Path(runtime) / HOLD_NAME

        def release() -> None:              # a mode was chosen: start-up is as configured again
            if engine.mode != "none":
                engine.held_notice = ""
                try:
                    hold.unlink()
                except OSError:
                    pass
        engine.on_change(release, first=True)        # before anybody reports the status
        if configured != "none":
            engine.held_notice = (
                "Nothing is enforced: the recovery tool ran (by hand, or for a change that was not "
                f"confirmed). When the computer restarts it starts as configured again ({configured}); "
                "a mode can be chosen before that.")
        say("the recovery tool left word: nothing is enforced at this start"
            + (f" (configured for start-up: {configured})" if configured != "none" else ""))
        return
    if kernel.get("mode") == "boot":
        # The rules loaded before the network started are still there: the computer has
        # just started. Nothing else tells that from a restart of the service in a
        # running session (an update, the set-up command) — where switching radios off
        # would take away the network somebody is working on.
        try:
            hold = BootRadios(radios, settingslib.boot_radios(cfg), clock=engine.clock, say=say)
            switched_off = hold.begin()
            if hold.active:
                engine.boot_radios = hold      # kept off for the moment after: Engine.tick
            if switched_off:
                say(f"radios switched off at start: {', '.join(switched_off)}")
        except Exception as exc:               # radios are not what decides whether a mode is enforced
            say(f"radios could not be switched off at start: {exc}")
    mode = settingslib.startup_mode(configured, kernel)
    if mode == "none":
        say("no mode is enforced (boot_mode: none)")
        return
    try:
        engine.set_mode(mode)
        engine.confirm_change()            # nobody is there to confirm at start-up
        say(f"enforcing: {mode}")
    except EngineError as exc:
        # status() carries the error; the front ends show POLICY ERROR.
        say(f"could not enforce {mode}: {exc}")
