"""The "Restrict this component" switch of the Privacy Services page: what it shows and
what it does. No interface code here.

A component of the catalogue is restricted in two parts (privacyos.harden):

* the system part — masking units, settings files — is root's. The page runs as the
  user, so that part is done by one program, run through pkexec under a polkit action
  of its own (an administrator's password, every single time):
      /usr/lib/privacy-os/privacy-os-harden apply|revert NAME[,NAME…]
  It is not the network policy service's job: that service is confined to what the
  firewall needs and can neither mask a unit nor write below /etc.
* the per-user part — desktop settings, entries started at login, recorded consent — is
  done here, in the page's own process, as the user.

The privileged step always comes first. If the password dialog is dismissed, nothing at
all is changed, the user part included.

What the switch shows is what is on record: the system part in root's record of changes,
which everyone may read and only root may write; the user part in the user's own. The
plan of what could still be done is made from the same record, so it is the plan root
would make. A component that is closed by other means (somebody masked the unit by hand)
is not "restricted by us", and restoring it does nothing.
"""

from __future__ import annotations

import os
import shutil
import subprocess
from dataclasses import dataclass, field

from . import harden

HELPER = "/usr/lib/privacy-os/privacy-os-harden"
ACTION_FILE = "/usr/share/polkit-1/actions/org.privacyos.harden.policy"
_NOT_DONE = ("manual", "user", "kept")      # plan entries that are not changes of that part
_DISMISSED, _NOT_AUTHORISED = 126, 127      # pkexec's own exit statuses


@dataclass
class State:
    system: bool = False            # the system part is on record as restricted
    user: bool = False              # … the per-user part, for this user
    left_system: int = 0            # changes the system part could still make
    left_user: int = 0              # … the per-user part
    notes: list[str] = field(default_factory=list)   # what is kept, and what is not done here

    @property
    def restricted(self) -> bool:
        return self.system or self.user

    @property
    def left(self) -> int:
        return self.left_system + self.left_user


@dataclass
class Outcome:
    ok: bool
    lines: list[str]
    cancelled: bool = False         # the password dialog was dismissed: nothing was changed
    # What is on record as restricted once it is over: what the page shows is this, not
    # the exit status of a program.
    restricted: list[str] = field(default_factory=list)

    def not_done(self) -> list[str]:
        """What the tools said they did not do, in their words."""
        return [line.strip() for line in self.lines
                if "not done —" in line or "FAILED" in line or "could not" in line]


def message(what: str, restrict_them: bool, components: list[str], outcome) -> tuple[str, str | None]:
    """(sentence, severity) for the page once a change is over. Worded from what is on
    record afterwards: "restricted" is said of what is restricted, not of a program that
    ended without an error."""
    if isinstance(outcome, Exception):
        return f"{what}: not changed — {outcome}", "error"
    if outcome.cancelled:
        return f"{what}: {outcome.lines[0]}", "warning"
    if not outcome.ok:
        return f"{what}: not completely — " + " · ".join(line.strip() for line in outcome.lines[-6:]), "error"
    on_record = [component for component in components if component in outcome.restricted]
    if not restrict_them:
        if on_record:
            return f"{what}: not completely put back — still restricted: {', '.join(on_record)}.", "error"
        return f"{what}: put back as it was.", None
    left_out = outcome.not_done()
    also = (" Not done: " + " · ".join(left_out[:3]) + ("…" if len(left_out) > 3 else "")) if left_out else ""
    if not on_record:
        return (f"{what}: nothing was changed — there was nothing of it to switch off from here." + also,
                "warning")
    if len(on_record) < len(components):
        return (f"{what}: {len(on_record)} of {len(components)} restricted; for the others there was "
                "nothing to switch off from here." + also, "warning")
    return f"{what}: restricted." + also, None


class Restrictor:
    def __init__(self, catalog: dict, *, helper: str = HELPER, action_file: str = ACTION_FILE,
                 pkexec: str | None = None, run=None, system=None, user=None) -> None:
        self.catalog = catalog
        self.ids = [component["id"] for component in catalog.get("components", [])]
        self.helper, self.action_file = helper, action_file
        self.pkexec = shutil.which("pkexec") or "" if pkexec is None else pkexec
        self._run = run or self._run_command
        self._system = system or (lambda: harden.Hardener(catalog))
        self._user = user or (lambda: harden.Hardener(catalog, user=True))

    # ── what can be done from here ────────────────────────────────────────
    def unavailable(self) -> str:
        """Why the system part cannot be done from this page; "" if it can."""
        if not os.path.isfile(self.helper) or not os.path.isfile(self.action_file):
            return ("Not installed: the helper for this switch comes with the network policy "
                    "service. Bring the system part up to date: sudo ./update.sh")
        if not self.pkexec:
            return "pkexec is not installed (package pkexec): the password cannot be asked for."
        return self.record_problem()

    def record_problem(self) -> str:
        """Why what is restricted system-wide is not known here; "" if it is."""
        try:
            return self._system().record_problem()
        except Exception as exc:
            return f"What is restricted system-wide could not be read: {exc}"

    @staticmethod
    def _run_command(argv: list[str]) -> subprocess.CompletedProcess:
        # No time limit: pkexec waits for a password dialog, and the helper for units to stop.
        try:
            return subprocess.run(argv, capture_output=True, text=True, check=False,
                                  stdin=subprocess.DEVNULL)
        except OSError as exc:
            return subprocess.CompletedProcess(argv, _NOT_AUTHORISED, "", str(exc))

    # ── what is restricted now ────────────────────────────────────────────
    def _on_record(self, system=None) -> tuple[set[str], set[str]]:
        try:
            on_system = set((system or self._system()).applied())
        except Exception:
            on_system = set()
        try:
            on_user = set(self._user().applied())
        except Exception:
            on_user = set()
        return on_system, on_user

    @staticmethod
    def _left(tool, component: str, notes: list[str]) -> int:
        try:
            plan = tool.plan(component)
        except Exception as exc:               # reported with the component, never dropped
            notes.append(f"could not be planned: {exc}")
            return 0
        notes.extend(action["text"] for action in plan if action["kind"] in ("manual", "kept"))
        return sum(1 for action in plan if action["kind"] not in _NOT_DONE)

    def _state(self, component: str, system, user, on_record) -> State:
        state = State(system=component in on_record[0], user=component in on_record[1])
        state.left_system = self._left(system, component, state.notes)
        state.left_user = self._left(user, component, state.notes) if user is not None else 0
        return state

    def _tools(self):
        system = self._system()
        try:
            user = self._user()
        except Exception:                      # no per-user part here (run as root)
            user = None
        return system, user

    def state(self, component: str) -> State:
        system, user = self._tools()
        return self._state(component, system, user, self._on_record(system))

    def states(self) -> dict[str, State]:
        """Every component of the catalogue. Reads only; takes a moment (run it off the
        main loop)."""
        system, user = self._tools()
        on_record = self._on_record(system)
        return {component: self._state(component, system, user, on_record) for component in self.ids}

    def restricted(self) -> list[str]:
        """The components with anything on record, in catalogue order."""
        system, user = self._on_record()
        return [component for component in self.ids if component in system or component in user]

    def level(self, level: str) -> list[str]:
        """The components a set covers ("standard", "strict")."""
        return self._system().components_for(level)

    # ── changing it ───────────────────────────────────────────────────────
    def _unknown(self, components) -> list[str]:
        return [str(component) for component in components if component not in self.ids]

    def _privileged(self, operation: str, components: list[str], lines: list[str]) -> Outcome | None:
        """The system part of these. None: done, go on. Otherwise: stop, with this outcome."""
        if not components:
            return None
        reason = self.unavailable()
        if reason:
            return Outcome(False, [reason], restricted=self.restricted())
        done = self._run([self.pkexec, self.helper, operation, ",".join(components)])
        if done.returncode in (_DISMISSED, _NOT_AUTHORISED):
            return Outcome(False, ["Not authorised: nothing was changed."], cancelled=True,
                           restricted=self.restricted())
        lines.extend(line for line in (done.stdout or "").splitlines() if line.strip())
        lines.extend(line for line in (done.stderr or "").splitlines() if line.strip())
        if done.returncode != 0:
            return Outcome(False, lines, restricted=self.restricted())
        return None

    def restrict(self, components) -> Outcome:
        components = list(components)
        unknown = self._unknown(components)
        if unknown:
            return Outcome(False, ["Not a component of the catalogue: " + ", ".join(unknown)],
                           restricted=self.restricted())
        system, user = self._tools()
        lines: list[str] = []
        for_root = [c for c in components if self._left(system, c, []) > 0]
        stopped = self._privileged("apply", for_root, lines)
        if stopped is not None:
            return stopped
        ok = True
        for component in components if user is not None else []:
            if self._left(user, component, []) == 0:
                continue
            try:
                lines.extend(f"{component}: {line}" for line in user.apply(component))
            except Exception as exc:
                ok = False
                lines.append(f"{component}: FAILED for this user — {exc}")
        return Outcome(ok, lines or ["Nothing was left to restrict."], restricted=self.restricted())

    def restore(self, components) -> Outcome:
        components = list(components)
        unknown = self._unknown(components)
        if unknown:
            return Outcome(False, ["Not a component of the catalogue: " + ", ".join(unknown)],
                           restricted=self.restricted())
        on_system, on_user = self._on_record()
        _system, user = self._tools()
        lines: list[str] = []
        stopped = self._privileged("revert", [c for c in components if c in on_system], lines)
        if stopped is not None:
            return stopped
        ok = True
        for component in components if user is not None else []:
            if component not in on_user:
                continue
            try:
                lines.extend(f"{component}: {line}" for line in user.revert(component))
                if component in user.applied():
                    ok = False
                    lines.append(f"{component}: not everything could be put back for this user")
            except Exception as exc:
                ok = False
                lines.append(f"{component}: FAILED for this user — {exc}")
        return Outcome(ok, lines or ["Nothing was restricted by Privacy OS: nothing to put back."],
                       restricted=self.restricted())
