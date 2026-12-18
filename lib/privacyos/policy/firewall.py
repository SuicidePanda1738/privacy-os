"""Loading, verifying and removing the Privacy OS firewall tables.

The driver talks to the kernel only through `nft` and only about tables named
"privacyos". Three guarantees, each exercised in tests/netns/test_firewall.py:

* A change is all or nothing. Every script is first run in check mode and then
  loaded as one transaction; a rejected script leaves the running rules as
  they were.
* A failed load never ends in a more permissive state than asked for. If the
  full ruleset is refused (for example because an application's cgroup
  vanished at that instant), the same mode is loaded without any application
  permission; if that is refused too, everything is blocked. Only when even
  that fails is the caller told that nothing could be enforced.
* "Enforced" is a statement about the kernel, not about what was sent to it.
  verify() reads the tables back and compares them with what the applied
  policy produced, so a ruleset flushed or edited by other software is seen.
"""

from __future__ import annotations

import json
import os
import socket
import subprocess
import time
from dataclasses import dataclass, replace

from . import ruleset
from .model import Policy, PolicyError, check_interface

FAMILIES = ("inet", "arp", "netdev")
_COMMENT = "Privacy OS network policy: "
_EXPIRY_SLACK = 1.0        # seconds a timed element may disappear early (clock granularity)


class FirewallError(RuntimeError):
    """No ruleset could be loaded. The kernel still holds whatever it held before."""


@dataclass(frozen=True)
class Applied:
    policy: Policy                 # what was asked for
    effective: Policy              # what the kernel now enforces
    skipped: tuple[str, ...]       # grants left out because their cgroup no longer exists
    degraded: str                  # empty, or why `effective` is stricter than `policy`
    at: float                      # time.monotonic() when the load completed
    structure: dict                # the tables as the kernel reported them right after loading


def _cgroup_exists(path: str) -> bool:
    return os.path.isdir(os.path.join("/sys/fs/cgroup", path))


def _devices() -> set[str]:
    return {name for _, name in socket.if_nameindex()}


def _canonical(value) -> str:
    return json.dumps(value, sort_keys=True)


def _element_value(element):
    if isinstance(element, dict) and "elem" in element:
        return element["elem"].get("val")
    return element


def _is_stale(value) -> bool:
    """A cgroup that no longer exists is listed by its number. It can match nothing."""
    return isinstance(value, int) or (isinstance(value, str) and value.isdigit())


class Firewall:
    def __init__(self, nft: str = "nft", cgroup_exists=_cgroup_exists) -> None:
        self.nft = nft
        self._exists = cgroup_exists
        self._applied: Applied | None = None

    # ── kernel access ─────────────────────────────────────────────────────
    def _run(self, *args: str, script: str | None = None) -> subprocess.CompletedProcess:
        try:
            return subprocess.run([self.nft, *args], input=script, capture_output=True, text=True,
                                  timeout=30, check=False)
        except (OSError, subprocess.TimeoutExpired) as exc:
            return subprocess.CompletedProcess([self.nft, *args], 127, "", str(exc))

    def _load(self, script: str) -> str | None:
        """Check, then load, one script. Returns None on success or the error text."""
        for mode in (("-c", "-f", "-"), ("-f", "-")):
            done = self._run(*mode, script=script)
            if done.returncode != 0:
                return (done.stderr or done.stdout or f"nft exited with {done.returncode}").strip()
        return None

    def _list(self, family: str) -> list | None:
        done = self._run("-j", "list", "table", family, ruleset.TABLE)
        if done.returncode != 0:
            return None
        try:
            return json.loads(done.stdout)["nftables"]
        except (ValueError, KeyError, TypeError):
            return None

    def _snapshot(self) -> tuple[dict, dict]:
        """(structure, members): everything but cgroup-set contents, and those contents."""
        structure: dict = {}
        members: dict = {}
        for family in FAMILIES:
            objects = self._list(family)
            if objects is None:
                structure[family] = None
                continue
            table: dict = {"comment": "", "chains": {}, "rules": {}, "sets": {}, "objects": []}
            for obj in objects:
                if "metainfo" in obj:
                    continue
                if "table" in obj:
                    table["comment"] = obj["table"].get("comment", "")
                elif "chain" in obj:
                    chain = obj["chain"]
                    table["chains"][chain["name"]] = [chain.get(key) for key in
                                                      ("type", "hook", "prio", "policy", "dev")]
                    table["rules"].setdefault(chain["name"], [])
                elif "rule" in obj:
                    rule = obj["rule"]
                    table["rules"].setdefault(rule["chain"], []).append(_canonical(rule.get("expr")))
                elif "set" in obj:
                    entry = obj["set"]
                    elements = entry.get("elem", [])
                    if entry.get("type") == "cgroupsv2":
                        members[entry["name"]] = [_element_value(e) for e in elements]
                        elements = None
                    table["sets"][entry["name"]] = [entry.get("type"), sorted(entry.get("flags", [])),
                                                    sorted(_canonical(e) for e in elements or [])]
                elif "counter" in obj:
                    table["objects"].append("counter " + obj["counter"]["name"])
                else:                          # maps, flowtables, …: never ours, must be noticed
                    table["objects"].append(_canonical(obj))
            structure[family] = table
        return structure, members

    # ── changes ───────────────────────────────────────────────────────────
    def apply(self, policy: Policy) -> Applied:
        """Put the policy in force. Raises PolicyError before touching anything if it is invalid."""
        policy.validate()
        live = tuple(g for g in policy.grants if self._exists(g.cgroup))
        skipped = tuple(g.cgroup for g in policy.grants if g not in live)
        present = _devices()
        wanted = replace(policy, grants=live,
                         devices=tuple(d for d in policy.devices if d in present))
        ladder = [
            (wanted, ""),
            (replace(wanted, grants=(), devices=()),
             "the full ruleset was refused; the mode is enforced without application permissions"),
            (Policy(mode="silent"),
             "the mode's ruleset was refused; everything is blocked"),
        ]
        errors: list[str] = []
        tried: list[Policy] = []
        for effective, note in ladder:
            if effective in tried:
                continue
            tried.append(effective)
            error = self._load(ruleset.render(effective))
            if error is None:
                structure, _ = self._snapshot()
                degraded = f"{note} ({errors[-1]})" if note else ""
                self._applied = Applied(policy, effective, skipped, degraded,
                                        time.monotonic(), structure)
                return self._applied
            errors.append(error.splitlines()[0] if error else "unknown error")
        raise FirewallError("no ruleset could be loaded: " + " | ".join(errors))

    def panic(self) -> Applied:
        """Block everything now. Needs no policy and no application information."""
        devices = []
        for name in sorted(_devices() - {"lo"}):
            try:
                devices.append(check_interface(name))
            except PolicyError:
                continue                      # cannot be written in a rule; inet and arp drops still apply
        return self.apply(Policy(mode="silent", devices=tuple(devices)))

    def removal_script(self) -> str:
        return ruleset.render_removal()

    def remove(self) -> None:
        """Delete the Privacy OS tables. Tables of other software are not involved."""
        error = self._load(self.removal_script())
        if error is not None:
            raise FirewallError(f"the tables could not be removed: {error}")
        self._applied = None

    # ── observation ───────────────────────────────────────────────────────
    @property
    def applied(self) -> Applied | None:
        return self._applied

    def state(self) -> dict:
        """What the kernel currently holds under our name, without judging it."""
        objects = self._list("inet")
        if objects is None:
            return {"present": False, "mode": None, "dropped": {}}
        mode, dropped = None, {}
        for obj in objects:
            if "table" in obj:
                comment = obj["table"].get("comment", "")
                if comment.startswith(_COMMENT):
                    mode = comment[len(_COMMENT):]
            elif "counter" in obj and obj["counter"]["name"].startswith("dropped_"):
                dropped[obj["counter"]["name"][len("dropped_"):]] = obj["counter"].get("packets", 0)
        return {"present": True, "mode": mode, "dropped": dropped}

    def verify(self) -> tuple[bool, str]:
        """(True, "") only if the kernel holds exactly what the last apply() loaded."""
        applied = self._applied
        if applied is None:
            return False, "no policy has been applied by this service"
        structure, members = self._snapshot()
        for family in FAMILIES:
            want, have = applied.structure.get(family), structure.get(family)
            if want is None and have is None:
                continue
            if have is None:
                return False, f"table {family} {ruleset.TABLE} is missing"
            if want is None:
                return False, f"unexpected table {family} {ruleset.TABLE}"
            if want["comment"] != have["comment"]:
                return False, f"table {family} {ruleset.TABLE} was replaced"
            for chain in sorted(set(want["chains"]) | set(have["chains"])):
                if want["chains"].get(chain) != have["chains"].get(chain) \
                        or want["rules"].get(chain) != have["rules"].get(chain):
                    return False, f"{family} chain {chain} differs from the applied policy"
            for name in sorted(set(want["sets"]) | set(have["sets"])):
                if want["sets"].get(name) != have["sets"].get(name):
                    return False, f"{family} set {name} differs from the applied policy"
            if want["objects"] != have["objects"]:
                return False, f"table {family} {ruleset.TABLE} holds unexpected objects"

        if applied.effective.mode == "silent":
            return True, ""                   # no permission sets exist in Radio Silence
        elapsed = time.monotonic() - applied.at
        expected: dict[str, dict[str, int | None]] = {}
        for grant in applied.effective.grants:
            expected.setdefault(ruleset.set_name(grant.level, grant.kind), {})[grant.cgroup] = grant.timeout
        for name in sorted(set(expected) | set(members)):
            wanted, listed = expected.get(name, {}), members.get(name, [])
            for value in listed:
                if not _is_stale(value) and value not in wanted:
                    return False, f"{value} holds a permission that was not granted ({name})"
            for cgroup, timeout in wanted.items():
                if cgroup in listed:
                    if timeout is not None and elapsed > timeout + _EXPIRY_SLACK:
                        return False, f"the temporary permission of {cgroup} did not expire"
                    continue
                expired = timeout is not None and elapsed >= timeout - _EXPIRY_SLACK
                if not expired and self._exists(cgroup):
                    return False, f"the permission of {cgroup} is missing ({name})"
        return True, ""
