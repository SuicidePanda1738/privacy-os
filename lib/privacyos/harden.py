"""Privacy hardening: closing the activation paths the audit lists, reversibly.

For one component of config/services.yaml the hardener derives a plan from the
same facts the audit reads — units, bus names, configuration checks — and the
smallest change that closes each path:

    units (system and per-user)      mask (covers service, timer, socket, path
                                     and bus activation through that unit)
    a key in a settings file         that one line, the rest untouched
    package-manager settings         one drop-in file of our own
    marker files, NetworkManager     a file of our own
    and resolver settings

Some paths belong to one user's session rather than to the system: desktop
settings, autostart entries, recorded consent. A Hardener created with
user=True handles those, as that user and never as root; the system part
names them in its plan ("user" entries) and leaves them alone.

What cannot be done at all yet is part of the plan as a "manual" entry, so
nothing is skipped in silence; the audit keeps reporting that path as open.

Every change is recorded in a manifest together with what was there before.
revert() undoes exactly what apply() did: a unit the administrator had masked
stays masked, a file that existed is restored byte for byte.

A Hardener works on a root directory. With "/" it also stops the units it
masks and reloads what read the changed files; with any other directory (the
tests, an image being built) only files change, through `systemctl --root`.
Nothing here is applied unless a caller asks for a component by name or level.
"""

from __future__ import annotations

import argparse
import configparser
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path

from .util import invoking_user, session_argv

LEVELS = ("standard", "strict", "manual")
MANIFEST_VERSION = 1
# The only places a settings change may land in.
ALLOWED_DIRS = ("/etc/default/", "/etc/apt/apt.conf.d/", "/etc/update-manager/", "/etc/cloud/",
                "/etc/NetworkManager/conf.d/", "/etc/systemd/resolved.conf.d/", "/etc/firefox/policies/")
FIREFOX_POLICIES = "/etc/firefox/policies/policies.json"
# ... and, for the per-user part, below the home directory.
USER_DIRS = (".config/autostart/", ".config/ubuntu-insights/")
_CONSENT = re.compile(r"^([ \t]*consent_state[ \t]*=[ \t]*)true[ \t]*$", re.M)
APT_DROPIN = "/etc/apt/apt.conf.d/99privacy-os"
NM_CONNECTIVITY = "/etc/NetworkManager/conf.d/99-privacy-os-connectivity.conf"
_UNIT_DIRS = {
    "system": ("etc/systemd/system", "run/systemd/system", "run/systemd/generator.early",
               "run/systemd/generator", "usr/local/lib/systemd/system", "usr/lib/systemd/system",
               "lib/systemd/system", "run/systemd/generator.late"),
    "user": ("etc/systemd/user", "run/systemd/user", "usr/local/lib/systemd/user",
             "usr/lib/systemd/user", "usr/share/systemd/user"),
}
_DBUS_DIRS = {
    "system": ("usr/local/share/dbus-1/system-services", "usr/share/dbus-1/system-services"),
    "user": ("usr/local/share/dbus-1/services", "usr/share/dbus-1/services"),
}
_UUID = re.compile(r"^[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}\Z")
_UNIT_NAME = re.compile(r"^[A-Za-z0-9:_.@\\-]+\.(service|timer|socket|path)\Z")
MAC_POLICY_FILE = "/etc/NetworkManager/conf.d/99-privacy-os-mac.conf"      # macpolicy.DROPIN
_HEADER = "# Written by Privacy OS (privacy hardening). Removed again by: sudo ./install.sh --privacy --revert\n"


_COMPONENT_ID = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}\Z")


class HardenError(Exception):
    """The change was refused or could not be made. The message is for the user."""


def _manual(text: str) -> dict:
    return {"kind": "manual", "text": text}


def firefox_policies() -> dict:
    """The Firefox policies this product sets (config/firefox.yaml)."""
    from . import config, paths
    return dict(config.read_yaml(paths.CONFIG_DIR / "firefox.yaml").get("standard", {}))


def policy_differences(wanted: dict, have: dict, prefix: str = "") -> list[str]:
    """Names of the wanted settings that `have` lacks or sets differently."""
    different: list[str] = []
    for key, value in wanted.items():
        name = f"{prefix}{key}"
        if isinstance(value, dict):
            inner = have.get(key) if isinstance(have, dict) else None
            if isinstance(inner, dict):
                different += policy_differences(value, inner, f"{name} > ")
            else:
                different.append(name)
        elif not isinstance(have, dict) or key not in have or type(have[key]) is not type(value) \
                or have[key] != value:
            different.append(name)
    return different


def _merged(base: dict, overlay: dict) -> dict:
    result = dict(base)
    for key, value in overlay.items():
        result[key] = _merged(result[key], value) if isinstance(value, dict) \
            and isinstance(result.get(key), dict) else value
    return result


def _per_user(text: str) -> dict:
    return {"kind": "user", "text": f"per user: {text}"}


class Hardener:
    def __init__(self, catalog: dict, root: str = "/", state_dir: str | Path | None = None,
                 live=None, running_system: bool | None = None, user: bool = False,
                 home: str | Path | None = None, config: dict | None = None,
                 query=None, command=None) -> None:
        if user and os.geteuid() == 0:
            raise HardenError("the per-user part changes one user's settings and must run as "
                              "that user, not as root")
        self.components = {c["id"]: c for c in catalog.get("components", [])}
        self._config = config               # product configuration; loaded when first needed
        self.root = Path(root)
        self.user = user
        self.home = Path(home) if home else Path.home()
        self.offline = self.root != Path("/")
        self.running = (not self.offline and not user) if running_system is None else running_system
        if state_dir:
            self.state = Path(state_dir)
        elif user:
            from . import paths
            self.state = paths.user_state_dir() / "privacy"
        else:
            self.state = Path("/var/lib/privacy-os/privacy")
        self._live = live or self._run_live
        # Reading from, and changing, things that only a running system has
        # (snapd, NetworkManager's saved connections). Replaceable for tests.
        self._query = query or self._run_query
        self._command = command or self._run_command

    # ── helpers ───────────────────────────────────────────────────────────
    def _path(self, absolute: str) -> Path:
        path = self.root / absolute.lstrip("/")
        if self.offline:
            # --root names a tree to work in; a link in it must not take the work elsewhere.
            top, real = self.root.resolve(), path.parent.resolve()
            if real != top and top not in real.parents:
                raise HardenError(f"{absolute} leads out of {self.root} (a link in its path); "
                                  "refusing to follow it")
        return path

    @staticmethod
    def _check_path(absolute: str) -> str:
        normal = os.path.normpath(absolute)
        if normal != absolute or not any(absolute.startswith(prefix) for prefix in ALLOWED_DIRS):
            raise HardenError(f"refusing to change {absolute}: not a configuration file "
                              "this tool is allowed to edit")
        return absolute

    def _systemctl(self, scope: str, *arguments: str) -> subprocess.CompletedProcess:
        argv = ["systemctl"]
        if self.offline:
            argv.append(f"--root={self.root}")
        if scope == "user":
            argv.append("--global")
        return subprocess.run(argv + list(arguments), capture_output=True, text=True, check=False)

    @staticmethod
    def _run_live(argv: list[str]) -> None:
        """Best effort on the running system: a command that hangs or is missing stops nothing."""
        try:
            subprocess.run(argv, capture_output=True, text=True, check=False, timeout=90)
        except (OSError, subprocess.TimeoutExpired) as exc:
            print(f"{' '.join(argv[:3])}: {exc}", file=sys.stderr)

    @staticmethod
    def _run_query(argv: list[str]) -> tuple[int, str]:
        try:
            done = subprocess.run(argv, capture_output=True, text=True, check=False, timeout=30)
        except (OSError, subprocess.TimeoutExpired):
            return 1, ""
        return done.returncode, done.stdout

    @staticmethod
    def _run_command(argv: list[str]) -> bool:
        try:
            return subprocess.run(argv, capture_output=True, text=True, check=False,
                                  timeout=90).returncode == 0
        except (OSError, subprocess.TimeoutExpired):
            return False

    def _autoconnecting(self, connection_type: str) -> list[str] | None:
        """UUIDs of saved connections of a type that connect on their own; None if unknown."""
        status, out = self._query(["nmcli", "-t", "-f", "UUID,TYPE,AUTOCONNECT", "connection", "show"])
        if status != 0:
            return None
        found = []
        for line in out.splitlines():
            fields = line.split(":")
            if len(fields) == 3 and fields[1] == connection_type and fields[2] == "yes" \
                    and _UUID.match(fields[0]):
                found.append(fields[0])
        return found

    def _unit_exists(self, unit: str, scope: str) -> bool:
        if not _UNIT_NAME.match(unit):
            return False
        for directory in _UNIT_DIRS[scope]:
            candidate = self.root / directory / unit
            if candidate.is_file() and not self._is_mask(candidate):
                return True
        return False

    @staticmethod
    def _is_mask(path: Path) -> bool:
        return path.is_symlink() and os.readlink(path) == "/dev/null"

    def _masked(self, unit: str, scope: str) -> bool:
        return self._is_mask(self.root / _UNIT_DIRS[scope][0] / unit)

    def _bus_unit(self, name: str, scope: str) -> tuple[str | None, bool]:
        """(unit that the bus name activates, whether the name is activatable at all)."""
        for directory in _DBUS_DIRS[scope]:
            path = self.root / directory / f"{name}.service"
            parser = configparser.ConfigParser(strict=False, interpolation=None)
            parser.optionxform = str
            try:
                if not parser.read(path, encoding="utf-8"):
                    continue
                section = parser["D-BUS Service"]
            except (configparser.Error, KeyError, OSError):
                continue
            unit = section.get("SystemdService", "").strip()
            if unit.startswith("dbus-"):           # an alias: follow it to the real unit
                alias = self.root / _UNIT_DIRS[scope][0] / unit
                unit = os.path.basename(os.readlink(alias)) if alias.is_symlink() else ""
            return (unit or None), True
        return None, False

    @staticmethod
    def _key_value(text: str, key: str) -> str | None:
        found = None
        for line in text.splitlines():
            match = re.match(rf"^\s*{re.escape(key)}\s*=\s*(.*?)\s*$", line)
            if match:
                found = match.group(1).strip("\"'")
        return found

    # ── manifest ──────────────────────────────────────────────────────────
    def _load(self) -> dict:
        try:
            data = json.loads((self.state / "manifest.json").read_text(encoding="utf-8"))
            if isinstance(data, dict) and data.get("version") == MANIFEST_VERSION:
                return data
        except (OSError, ValueError):
            pass
        return {"version": MANIFEST_VERSION, "components": {}}

    def _modes(self) -> tuple[int, int]:
        """(directory, record). What was changed system-wide is no secret, and whoever plans
        as an ordinary user (the Privacy Services page) has to see it: for everyone to
        read, for root alone to write. A user's own record is that user's."""
        return (0o700, 0o600) if self.user else (0o755, 0o644)

    def _check_state(self) -> None:
        """Before anything is changed: the place of the record is what this tool makes there,
        or nothing yet. A link in place of the directory, of the record or of the copies is
        not followed — where it leads, root would write, change modes, and later do what
        it reads. (Until 0.4.0-alpha.10 this place lay within the policy service's reach.)
        The system's record only: in a user's own directories a link is that user's
        arrangement."""
        if self.user:
            return
        for path, what in ((self.state, "the directory of the record"),
                           (self.state / "manifest.json", "the record"),
                           (self.state / "backups", "the directory of the copies")):
            if path.is_symlink():
                raise HardenError(f"{path} is a link where {what} of the privacy hardening belongs: "
                                  "not followed, and nothing was changed. Look at where it leads, "
                                  "remove it, and try again")

    def _save(self, manifest: dict) -> None:
        directory, record = self._modes()
        self.state.mkdir(parents=True, exist_ok=True)
        os.chmod(self.state, directory)
        temporary = self.state / "manifest.json.tmp"
        # Whatever was left under that name — a file of an interrupted run, a link — goes;
        # the file is then made anew (never through a link, never one that is there
        # already), and never looser than meant, not even for a moment.
        try:
            os.unlink(temporary)
        except FileNotFoundError:
            pass
        descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, record)
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            os.fchmod(handle.fileno(), record)
            handle.write(json.dumps(manifest, indent=2) + "\n")
        os.replace(temporary, self.state / "manifest.json")

    def record_problem(self) -> str:
        """Why the record of changes cannot be read from here; "" if it can be, or if
        there is none. (One written by a version before 0.4.0-alpha.10 was for root only.)"""
        path = self.state / "manifest.json"
        try:
            with open(path, encoding="utf-8") as handle:
                handle.read(1)
        except FileNotFoundError:
            return ""
        except OSError as exc:
            return (f"The record of what is restricted system-wide ({path}) cannot be read "
                    f"({exc.strerror}): it was written by an older version. Bring the system "
                    "part up to date: sudo ./update.sh")
        return ""

    def applied(self) -> dict:
        """component id -> records of what was changed for it."""
        return {cid: entry["actions"] for cid, entry in self._load()["components"].items()
                if entry.get("actions")}

    def components_for(self, level: str) -> list[str]:
        """Components a level covers. "manual" ones are never part of a level."""
        if level not in ("standard", "strict"):
            raise HardenError(f"unknown level: {level}")
        wanted = ("standard",) if level == "standard" else ("standard", "strict")
        return [cid for cid, spec in self.components.items() if spec.get("level") in wanted]

    # ── planning ──────────────────────────────────────────────────────────
    def _spec(self, component: str) -> dict:
        if component not in self.components:
            raise HardenError(f"unknown component: {component}")
        return self.components[component]

    def plan(self, component: str) -> list[dict]:
        """What applying would do, in order. Reads only; changes nothing."""
        spec = self._spec(component)
        if self.user:
            return self._plan_user(spec)
        actions: list[dict] = []
        planned: set[tuple[str, str]] = set()

        # Units are listed so the audit sees every activation path. Where masking
        # all of them would stop the thing itself, the catalogue names the ones
        # hardening may mask ("harden_units"); the rest are kept and said so.
        only = spec.get("harden_units")
        note = spec.get("harden_note", "not restricted by hardening")
        kept: list[str] = []

        def mask(unit: str, scope: str) -> None:
            if (scope, unit) in planned or not self._unit_exists(unit, scope) or self._masked(unit, scope):
                return
            if only is not None and unit not in only:
                if unit not in kept:
                    kept.append(unit)
                return
            planned.add((scope, unit))
            # systemd masks by putting a link into /etc/systemd; it refuses where the unit
            # file itself is a regular file there (snapd writes its units that way).
            directory = f"/etc/systemd/{'user' if scope == 'user' else 'system'}"
            in_etc = self._path(f"{directory}/{unit}")
            # (A link to /dev/null — a unit that is masked already — never gets here: see above.)
            if in_etc.is_symlink() or in_etc.is_file():
                actions.append(_manual(f"{unit} cannot be masked: {directory} already holds a unit of "
                                       "that name (a file, as snapd writes them, or a link). Remove "
                                       "what installed it, or disable it by hand"))
                return
            where = "for every user" if scope == "user" else "system"
            actions.append({"kind": "mask", "scope": scope, "unit": unit,
                            "text": f"mask {unit} ({where})"})

        for scope, key in (("system", "units"), ("user", "user_units")):
            for unit in spec.get(key, []):
                mask(unit, scope)
        for scope, key in (("system", "dbus_system"), ("user", "dbus_session")):
            for name in spec.get(key, []):
                unit, activatable = self._bus_unit(name, scope)
                if unit:
                    mask(unit, scope)
                elif activatable:
                    actions.append(_manual(f"bus name {name} can still start the component "
                                           "(it is not started through a unit that could be masked)"))
        if kept:
            actions.append({"kind": "kept", "text": f"kept: {', '.join(kept)} ({note})"})
        for check in spec.get("checks", []):
            actions.extend(self._plan_check(component, check))
        for name in spec.get("autostart", []):
            if self._path(f"/etc/xdg/autostart/{name}").is_file():
                actions.append(_per_user(f"hide {name} at login"))
        for uuid in spec.get("extensions", []):
            actions.append(_manual(f"per user: shell extension {uuid} is not switched off (not automated yet)"))
        return actions

    def _plan_check(self, component: str, check: dict) -> list[dict]:
        kind = check.get("type")
        if kind == "keyfile":
            path, key, want = check["path"], check["key"], str(check["want"])
            try:
                current = self._key_value(self._path(path).read_text(encoding="utf-8"), key)
            except OSError:
                return [] if check.get("missing_ok") else [_manual(f"{path} does not exist")]
            if current == want:
                return []
            return [{"kind": "keyfile", "path": path, "key": key, "value": want,
                     "text": f"set {key}={want} in {path}"}]
        if kind == "apt_config":
            key, want = check["key"], str(check["want"])
            ours = self._apt_entries(self._load())
            if ours.get(key) == want:
                return []
            return [{"kind": "apt", "key": key, "value": want,
                     "text": f'set {key} "{want}" in {APT_DROPIN}'}]
        if kind == "file_exists":
            if self._path(check["path"]).exists():
                return []
            return [{"kind": "file", "path": check["path"], "content": "",
                     "text": f"create {check['path']}"}]
        if kind == "nm_connectivity_disabled":
            content = _HEADER + "[connectivity]\nenabled=false\n"
            return self._plan_file(NM_CONNECTIVITY, content, "nm",
                                   "switch NetworkManager's connectivity check off")
        if kind in ("resolved_property", "resolved_no_fallback"):
            return self._plan_resolved(component)
        if kind == "snap_refresh_held":
            if not self.running:
                return [_manual("snap refreshes can only be held on a running system")]
            status, out = self._query(["snap", "refresh", "--time"])
            if status != 0:
                return [_manual("snapd does not answer; the refresh hold was not looked at")]
            if any(line.startswith("hold:") for line in out.splitlines()):
                return []
            return [{"kind": "snap-hold",
                     "text": "hold snap refreshes (snap refresh --hold); refresh by hand, "
                             "or release the hold for a maintenance window"}]
        if kind == "nm_no_autoconnect":
            label = {"802-11-wireless": "Wi-Fi", "wireguard": "WireGuard", "vpn": "VPN"}.get(
                check["connection_type"], check["connection_type"])
            if not self.running:
                return [_manual(f"saved {label} connections can only be changed on a running system")]
            uuids = self._autoconnecting(check["connection_type"])
            if uuids is None:
                return [_manual(f"NetworkManager does not answer; saved {label} connections were not looked at")]
            if not uuids:
                return []
            return [{"kind": "autoconnect", "uuids": uuids,
                     "text": f"{len(uuids)} saved {label} connection(s): no longer connect on their own "
                             "(they stay saved and can be connected by hand)"}]
        if kind == "firefox_policies":
            wanted = firefox_policies()
            target = self._path(FIREFOX_POLICIES)
            current: dict = {}
            if target.exists():
                try:
                    current = json.loads(target.read_text(encoding="utf-8"))
                    if not isinstance(current, dict) or not isinstance(current.get("policies", {}), dict):
                        raise ValueError
                except (OSError, ValueError):
                    return [_manual(f"{FIREFOX_POLICIES} exists but is not valid; it is left untouched")]
            if not policy_differences(wanted, current.get("policies", {})):
                return []
            return [{"kind": "json", "path": FIREFOX_POLICIES,
                     "text": f"Firefox policy: {len(wanted)} policies against telemetry, studies, "
                             "sponsored content and speculative connections; existing policies are kept"}]
        if kind == "nm_mac_randomized":
            from . import config as configlib, macpolicy
            if self._config is None:
                self._config = configlib.load_config()
            wanted = self._config.get("mac_randomization", {})
            if self._mac_set_since(component):
                # What was chosen since — in the window, or with privacy-os-netctl mac set —
                # is not put back to the configured policy by applying the component again
                # (an update does that for every component that is applied).
                return [_manual("MAC randomisation: the policy was changed since this component "
                                "wrote it (through the policy service, or by hand); it is left as it is")]
            # The policy service writes this file too, at somebody's request. The addresses
            # it gave single interfaces on request stay; a file that is not as we write it
            # holds none that can be taken over (its copy is kept, see apply()).
            generations = {}
            try:
                generations = macpolicy.parse(
                    self._path(macpolicy.DROPIN).read_text(encoding="utf-8"))["generations"]
            except (OSError, UnicodeDecodeError, macpolicy.MacPolicyError):
                pass
            try:
                content = macpolicy.render(wanted, macpolicy.driver_exceptions(self.root), generations)
            except macpolicy.MacPolicyError as exc:
                raise HardenError(str(exc)) from exc
            return self._plan_file(
                macpolicy.DROPIN, content, "nm",
                f"MAC randomisation: Wi-Fi {wanted.get('wifi')}, Ethernet {wanted.get('ethernet')}, "
                f"scanning {'randomised' if wanted.get('scan') else 'not randomised'} "
                "(takes effect at the next connection)")
        if kind == "gsettings":
            return [_per_user(f"set {check['schema']} {check['key']} to {check['want']}")]
        if kind == "gsettings_not" and "set" in check:
            return [_per_user(f"{check['schema']} {check['key']}: {check['set']} instead of {check['value']}")]
        if kind == "insights_consent":
            return [_per_user("withdraw the consent recorded for Ubuntu Insights")]
        notes = {
            "gsettings_not": lambda: f"per user: {check['schema']} {check['key']} must not be "
                                     f"{check['value']} (not automated yet)",
            "rfkill_blocked": lambda: f"the {check['radio']} radio is switched by the network policy service",
            "firefox_policy": lambda: f"Firefox policy {check['key']} (not automated yet)",
            "file_absent_or_empty": lambda: f"{check['path']} holds your own data and is not removed",
            "no_enabled_instances": lambda: f"enabled instances of {check['template']} (not automated yet)",
        }
        return [_manual(notes[kind]())] if kind in notes else [_manual(f"check {kind!r} is not automated")]

    def _plan_file(self, path: str, content: str, reload: str, text: str) -> list[dict]:
        target = self._path(path)
        if target.is_symlink():
            # A link of that name is how such a file is switched off (to /dev/null). Written
            # through, its target would be given our content and our permissions.
            return [_manual(f"{path} is a link — the way a file of that name is switched off — "
                            "and is left as it is")]
        try:
            if target.read_text(encoding="utf-8") == content:
                return []
        except OSError:
            pass
        return [{"kind": "file", "path": path, "content": content, "reload": reload, "text": text}]

    # ── the MAC policy file is also written by the policy service ──────────
    # At a request from the window or the command line: a policy set anew, or a token for
    # one interface that was given a new address. The first makes the file somebody
    # else's choice, which this component neither overwrites nor takes away. The second
    # does not: the policy in it is still the one this component wrote.
    @staticmethod
    def _mac_settings(policy: dict) -> dict:
        return {key: policy.get(key) for key in ("wifi", "ethernet", "scan")}

    def _mac_file(self):
        """What the policy file says (macpolicy.parse), None if there is none, False if it
        is not as we write it."""
        from . import macpolicy
        target = self._path(macpolicy.DROPIN)
        if target.is_symlink() or not target.is_file():
            return None
        try:
            return macpolicy.parse(target.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, macpolicy.MacPolicyError):
            return False

    def _mac_set_since(self, component: str) -> bool:
        """Was the policy set anew — by the service, or by hand — since this component wrote
        the file? Records of versions that did not note what they wrote are judged by the
        configured policy, which is what they wrote."""
        from . import config as configlib, macpolicy
        records = [record for record in self._load()["components"].get(component, {}).get("actions", [])
                   if record.get("path") == macpolicy.DROPIN]
        if not records:
            return False
        current = self._mac_file()
        if current is None:
            return False
        if current is False:
            return True
        written = records[-1].get("policy")
        if not isinstance(written, dict):
            # A released version's record. What it wrote carries that version's first line
            # for as long as nobody wrote the file again: then it is as the component left
            # it. Otherwise the best that can be known: was it the configured policy?
            try:
                text = self._path(macpolicy.DROPIN).read_text(encoding="utf-8")
            except (OSError, UnicodeDecodeError):
                return True
            if macpolicy.released(text):
                return False
            if self._config is None:
                self._config = configlib.load_config()
            written = self._mac_settings(self._config.get("mac_randomization", {}))
        return self._mac_settings(current) != written

    def _plan_resolved(self, component: str) -> list[dict]:
        lines = []
        for check in self._spec(component).get("checks", []):
            if check.get("type") == "resolved_property":
                lines.append(f"{check['property']}={check['want']}")
            elif check.get("type") == "resolved_no_fallback":
                lines.append("FallbackDNS=")
        path = f"/etc/systemd/resolved.conf.d/99-privacy-os-{component}.conf"
        planned = self._plan_file(path, _HEADER + "[Resolve]\n" + "\n".join(lines) + "\n", "resolved",
                                  "resolver: " + ", ".join(lines))
        return planned

    # ── the per-user part ─────────────────────────────────────────────────
    @staticmethod
    def _settings(schema: str, key: str):
        """Gio.Settings for a schema key that is installed, else None."""
        import gi
        gi.require_version("Gio", "2.0")
        from gi.repository import Gio
        source = Gio.SettingsSchemaSource.get_default()
        found = source.lookup(schema, True) if source else None
        if found is None or not found.has_key(key):
            return None
        return Gio.Settings.new(schema)

    def _user_file(self, relative: str) -> Path:
        normal = os.path.normpath(relative)
        if normal != relative.rstrip("/") or not any(relative.startswith(d) for d in USER_DIRS):
            raise HardenError(f"refusing to change ~/{relative}")
        return self.home / relative

    def _plan_user(self, spec: dict) -> list[dict]:
        actions: list[dict] = []
        for check in spec.get("checks", []):
            kind = check.get("type")
            if kind in ("gsettings", "gsettings_not"):
                if kind == "gsettings_not" and "set" not in check:
                    continue
                settings = self._settings(check["schema"], check["key"])
                if settings is None:
                    actions.append(_manual(f"{check['schema']} {check['key']}: schema not installed"))
                    continue
                current = settings.get_value(check["key"]).unpack()
                if kind == "gsettings":
                    wanted, due = check["want"], current != check["want"]
                else:
                    wanted, due = check["set"], current == check["value"]
                if due:
                    actions.append({"kind": "gsetting", "schema": check["schema"], "key": check["key"],
                                    "value": wanted,
                                    "text": f"set {check['schema']} {check['key']} to {wanted}"})
            elif kind == "insights_consent":
                directory = self.home / ".config/ubuntu-insights"
                files = sorted(directory.glob("*consent.toml")) if directory.is_dir() else []
                if not files:
                    actions.append(_manual("no consent is recorded for this user yet; to record a "
                                           "refusal run `ubuntu-insights consent --state=false`"))
                for path in files:
                    try:
                        granted = bool(_CONSENT.search(path.read_text(encoding="utf-8")))
                    except OSError:
                        continue
                    if granted:
                        relative = f".config/ubuntu-insights/{path.name}"
                        actions.append({"kind": "consent", "path": relative,
                                        "text": f"withdraw consent in ~/{relative}"})
        for name in spec.get("autostart", []):
            system = self._path(f"/etc/xdg/autostart/{name}")
            if not system.is_file() or self._hidden(system):
                continue
            if not self._hidden(self.home / ".config/autostart" / name):
                actions.append({"kind": "autostart", "name": name,
                                "text": f"hide {name} at login (~/.config/autostart/{name})"})
        return actions

    @staticmethod
    def _hidden(path: Path) -> bool:
        try:
            text = path.read_text(encoding="utf-8")
        except OSError:
            return False
        return bool(re.search(r"^(Hidden\s*=\s*true|X-GNOME-Autostart-enabled\s*=\s*false)\s*$",
                              text, re.M | re.I))

    def _backup_user(self, component: str, relative: str) -> str | None:
        source = self.home / relative
        if not source.exists():
            return None
        directory = self.state / "backups" / component
        directory.mkdir(parents=True, exist_ok=True)
        copy = directory / relative.strip("/").replace("/", "__")
        if not copy.exists():
            shutil.copy2(source, copy)
        return str(copy)

    def _apply_user(self, component: str, action: dict) -> dict:
        from gi.repository import Gio, GLib
        kind = action["kind"]
        if kind == "gsetting":
            settings = self._settings(action["schema"], action["key"])
            if settings is None:
                raise HardenError(f"{action['schema']} {action['key']} is not installed")
            previous = settings.get_user_value(action["key"])
            signature = settings.get_value(action["key"]).get_type_string()
            settings.set_value(action["key"], GLib.Variant(signature, action["value"]))
            Gio.Settings.sync()
            return {"kind": "gsetting", "schema": action["schema"], "key": action["key"],
                    "had_user_value": previous is not None,
                    "previous": previous.print_(True) if previous is not None else ""}
        if kind == "consent":
            target = self._user_file(action["path"])
            backup = self._backup_user(component, action["path"])
            target.write_text(_CONSENT.sub(r"\g<1>false", target.read_text(encoding="utf-8")),
                              encoding="utf-8")
            return {"kind": "userfile", "path": action["path"], "backup": backup}
        if kind == "autostart":
            relative = f".config/autostart/{action['name']}"
            target = self._user_file(relative)
            backup = self._backup_user(component, relative)
            if target.exists():
                kept = [line for line in target.read_text(encoding="utf-8").splitlines()
                        if not re.match(r"^\s*Hidden\s*=", line)]
                text = "\n".join(kept) + "\nHidden=true\n"
            else:
                text = f"[Desktop Entry]\nType=Application\nName={action['name']}\nHidden=true\n"
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(text, encoding="utf-8")
            # What was written is on record: a file that did not exist before is deleted on
            # revert only while it is still this one.
            return {"kind": "userfile", "path": relative, "backup": backup,
                    "written": hashlib.sha256(text.encode("utf-8")).hexdigest()}
        raise HardenError(f"unknown per-user action: {kind}")

    def _revert_user(self, record: dict) -> str:
        from gi.repository import Gio, GLib
        if record["kind"] == "gsetting":
            settings = self._settings(record["schema"], record["key"])
            if settings is None:
                return f"{record['schema']} {record['key']}: schema no longer installed"
            if record.get("had_user_value"):
                settings.set_value(record["key"], GLib.Variant.parse(None, record["previous"], None, None))
            else:
                settings.reset(record["key"])
            Gio.Settings.sync()
            return f"restore {record['schema']} {record['key']}"
        target = self._user_file(record["path"])
        backup = Path(record["backup"]) if record.get("backup") else None
        if backup is None:                    # the file did not exist before: it is ours, and goes —
            written = record.get("written")   # unless someone has put another in its place since
            try:
                changed = bool(written) and hashlib.sha256(target.read_bytes()).hexdigest() != written
            except OSError:
                changed = False                # not there (any more): nothing to protect
            if changed:
                return (f"~/{record['path']} was changed or replaced since it was written here; "
                        "left as it is (delete it yourself to undo what it does)")
            target.unlink(missing_ok=True)
            return f"remove ~/{record['path']}"
        # The file was the user's. It is restored from its backup, and never deleted: with the
        # backup gone (another record for the same file has already used it) it stays as it is.
        if backup.is_file():
            target.write_bytes(backup.read_bytes())
            backup.unlink()
            return f"restore ~/{record['path']}"
        return f"~/{record['path']}: already restored, or its backup is gone; left as it is"

    # ── applying ──────────────────────────────────────────────────────────
    @staticmethod
    def _apt_entries(manifest: dict) -> dict[str, str]:
        entries: dict[str, str] = {}
        for entry in manifest["components"].values():
            for record in entry.get("actions", []):
                if record.get("kind") == "apt":
                    entries[record["key"]] = record["value"]
        return entries

    def _write_apt(self, manifest: dict) -> None:
        target = self._path(APT_DROPIN)
        entries = self._apt_entries(manifest)
        if not entries:
            target.unlink(missing_ok=True)
            return
        target.parent.mkdir(parents=True, exist_ok=True)
        body = "".join(f'{key} "{value}";\n' for key, value in sorted(entries.items()))
        target.write_text(_HEADER.replace("# ", "// ", 1) + body, encoding="utf-8")
        os.chmod(target, 0o644)

    def _backup(self, component: str, path: str) -> str:
        directory = self.state / "backups" / component
        directory.mkdir(parents=True, exist_ok=True)
        os.chmod(self.state, self._modes()[0])
        os.chmod(self.state / "backups", 0o700)        # the copies of what was there stay root's
        copy = directory / path.strip("/").replace("/", "__")
        if not copy.exists():                  # the first copy is the original; never overwrite it
            shutil.copy2(self._path(path), copy)
        return str(copy)

    def _session(self, argv: list[str]) -> list[str] | None:
        target = invoking_user()
        return session_argv(target[0], target[1], argv) if target else None

    def _check_root(self) -> None:
        """For a tree given with --root: the places written to, by this tool and by
        `systemctl --root`, have to be inside it. Checked before anything is changed."""
        if not self.offline:
            return
        top = self.root.resolve()
        for relative in ("etc", "etc/systemd", "etc/systemd/system", "etc/systemd/user",
                         "etc/default", "etc/apt", "etc/NetworkManager", "etc/firefox", "var", "var/lib",
                         "var/lib/privacy-os"):
            real = (self.root / relative).resolve()
            if real != top and top not in real.parents:
                raise HardenError(f"/{relative} leads out of {self.root} (to {real}); "
                                  "refusing to work in a tree that is partly somewhere else")

    def apply(self, component: str) -> list[str]:
        """Carry out the plan for one component. Returns what was done, for the log."""
        self._check_root()
        self._check_state()
        actions = self.plan(component)
        for action in actions:                 # refuse as a whole before changing anything
            if action["kind"] in ("keyfile", "file", "json"):
                self._check_path(action["path"])
                # In a tree, a file that is a link is not written through: an absolute link
                # there means a place in the tree, but writing would follow it on this system.
                # A file of our own is never written through a link, on a running system
                # either: its target would get our content and our permissions.
                if action["kind"] == "file" and self._path(action["path"]).is_symlink():
                    raise HardenError(f"{action['path']} is a link; a file of this tool's own is "
                                      "never written through one")
                if self.offline and self._path(action["path"]).is_symlink():
                    raise HardenError(f"{action['path']} is a link and leads out of what this tool "
                                      f"may edit in {self.root}; refusing to write through it")
        manifest = self._load()
        entry = manifest["components"].setdefault(component, {"applied_at": int(time.time()), "actions": []})
        log, stop, user_stop, reloads, masked_any = [], [], [], set(), False
        try:
            for action in actions:
                kind = action["kind"]
                if kind == "manual":
                    log.append(f"not done — {action['text']}")
                    continue
                if kind == "user":
                    log.append(f"left to the user part — {action['text']}")
                    continue
                if kind == "kept":
                    log.append(action["text"])
                    continue
                if kind in ("gsetting", "consent", "autostart"):
                    entry["actions"].append(self._apply_user(component, action))
                    log.append(action["text"])
                    continue
                if kind == "mask":
                    scope, unit = action["scope"], action["unit"]
                    active = self.running and scope == "system" and subprocess.run(
                        ["systemctl", "is-active", "--quiet", unit], check=False).returncode == 0
                    # A user unit runs per session. The one session reached from here is that
                    # of the user behind sudo: whether it runs there is recorded with that
                    # user's id, so that taking the mask away can start it again — there only.
                    session_uid = self._user_unit_active(unit) if scope == "user" else None
                    done = self._systemctl(scope, "mask", unit)
                    if done.returncode != 0:
                        raise HardenError(f"could not mask {unit}: {done.stderr.strip()}")
                    record = {"kind": "mask", "scope": scope, "unit": unit, "was_active": bool(active)}
                    if session_uid is not None:
                        record["active_in_session_of"] = session_uid
                    entry["actions"].append(record)
                    (stop if scope == "system" else user_stop).append(unit)
                    masked_any = True
                elif kind == "keyfile":
                    target = self._path(action["path"])
                    backup = self._backup(component, action["path"])
                    text = target.read_text(encoding="utf-8")
                    pattern = re.compile(rf"^(\s*){re.escape(action['key'])}\s*=.*$", re.M)
                    line = f"{action['key']}={action['value']}"
                    new = pattern.sub(lambda m: m.group(1) + line, text) if pattern.search(text) \
                        else text + ("" if text.endswith("\n") or not text else "\n") + line + "\n"
                    mode = target.stat().st_mode & 0o7777
                    target.write_text(new, encoding="utf-8")
                    os.chmod(target, mode)
                    entry["actions"].append({"kind": "keyfile", "path": action["path"], "backup": backup})
                elif kind == "json":
                    target = self._path(action["path"])
                    current, mode = {}, 0o644
                    if target.exists():
                        backup = self._backup(component, action["path"])
                        current = json.loads(target.read_text(encoding="utf-8"))
                        mode = target.stat().st_mode & 0o7777
                        record = {"kind": "keyfile", "path": action["path"], "backup": backup}
                    else:
                        record = {"kind": "file", "path": action["path"], "reload": "", "rmdir": True}
                    target.parent.mkdir(parents=True, exist_ok=True)
                    merged = _merged(current, {"policies": firefox_policies()})
                    target.write_text(json.dumps(merged, indent=2) + "\n", encoding="utf-8")
                    os.chmod(target, mode)
                    entry["actions"].append(record)
                elif kind == "snap-hold":
                    if not self._command(["snap", "refresh", "--hold"]):
                        raise HardenError("snapd refused to hold refreshes")
                    entry["actions"].append({"kind": "snap-hold"})
                elif kind == "autoconnect":
                    changed = []
                    entry["actions"].append({"kind": "autoconnect", "uuids": changed})
                    for uuid in action["uuids"]:
                        if not self._command(["nmcli", "connection", "modify", uuid,
                                              "connection.autoconnect", "no"]):
                            raise HardenError("NetworkManager refused to change a saved connection")
                        changed.append(uuid)
                elif kind == "apt":
                    entry["actions"].append({"kind": "apt", "key": action["key"], "value": action["value"]})
                    self._write_apt(manifest)
                elif kind == "file":
                    target = self._path(action["path"])
                    ours = any(record.get("path") == action["path"] for record in entry["actions"])
                    if target.is_file() and not ours:
                        # There before this component touched it — for the MAC policy, what was
                        # set through the service: a copy is kept and put back on revert.
                        record = {"kind": "keyfile", "path": action["path"], "own": True,
                                  "backup": self._backup(component, action["path"]),
                                  "reload": action.get("reload", "")}
                    else:
                        record = {"kind": "file", "path": action["path"],
                                  "reload": action.get("reload", "")}
                    target.parent.mkdir(parents=True, exist_ok=True)
                    target.write_text(action["content"], encoding="utf-8")
                    os.chmod(target, 0o644)
                    if action["path"] == MAC_POLICY_FILE:        # to tell later whether it is still ours
                        record["policy"] = self._mac_settings(self._mac_file() or {})
                    entry["actions"].append(record)
                    reloads.add(action.get("reload", ""))
                log.append(action["text"])
        finally:
            if not entry["actions"]:
                manifest["components"].pop(component, None)
            if entry["actions"] or (self.state / "manifest.json").exists():
                self._save(manifest)
            # Also when a later step failed: what was changed and recorded up to there
            # has to take effect, or masked units keep running until the next boot.
            self._after(masked_any, stop, user_stop, reloads, start=[], user_units_changed=bool(user_stop))
        return log

    def _user_unit_active(self, unit: str) -> int | None:
        """The id of the user behind this run if `unit` is active in that user's session."""
        if not self.running:
            return None
        target = invoking_user()
        if not target:
            return None
        status, _ = self._query(session_argv(target[0], target[1],
                                             ["systemctl", "--user", "is-active", "--quiet", unit]))
        return target[1] if status == 0 else None

    def _after(self, units_changed: bool, stop: list[str], user_stop: list[str], reloads: set,
               start: list[str], user_units_changed: bool = False,
               user_start: list[str] | None = None) -> None:
        """Make the running system follow the files. Does nothing for a scratch root."""
        if not self.running:
            return
        if units_changed:
            self._live(["systemctl", "daemon-reload"])
        if stop:
            self._live(["systemctl", "stop", *stop])
        if start:
            self._live(["systemctl", "start", *start])
        if user_units_changed:
            # The session of the user behind sudo follows at once; other users at their next login.
            reload = self._session(["systemctl", "--user", "daemon-reload"])
            if reload:
                self._live(reload)
                if user_stop:
                    self._live(self._session(["systemctl", "--user", "stop", *user_stop]))
                if user_start:
                    self._live(self._session(["systemctl", "--user", "start", *user_start]))
        if "nm" in reloads:
            self._live(["nmcli", "general", "reload", "conf"])
        if "resolved" in reloads:
            self._live(["systemctl", "reload-or-restart", "systemd-resolved.service"])

    # ── reverting ─────────────────────────────────────────────────────────
    def _revert_mac(self, component: str, records: list[dict], log: list[str], reloads: set) -> None:
        """Take back what this component did to the MAC policy file — all its records about
        that file at once, by what the file is now, not one after the other.

        Left as it is, and said: a link in its place (somebody switched it off), a file that
        is no longer there, a policy set anew since. The copies of what was there before are
        then discarded: they are not to come back at some later revert. Otherwise the policy
        is still the component's: what was there before it is put back — with the tokens
        interfaces were given since, which are not the component's to take back — or, if
        nothing was, the file goes.
        """
        from . import macpolicy
        self._check_path(MAC_POLICY_FILE)
        target = self._path(MAC_POLICY_FILE)
        copies = [Path(record["backup"]) for record in records if record.get("backup")]
        reason = ("is a link now — somebody switched the file off —" if target.is_symlink()
                  else "is no longer there" if not target.exists()
                  else "was changed since this component wrote it (a policy set through the policy "
                       "service, or by hand)" if self._mac_set_since(component) else "")
        if reason:
            for copy in copies:
                copy.unlink(missing_ok=True)
            log.append(f"{MAC_POLICY_FILE} {reason}: left as it is")
            return
        before = next((copy for copy in copies if copy.is_file()), None)
        if before is None:
            target.unlink()
            log.append(f"remove {MAC_POLICY_FILE}")
        else:
            content, mode = before.read_bytes(), before.stat().st_mode & 0o7777
            now = self._mac_file()
            try:
                earlier = macpolicy.parse(content.decode("utf-8"))
                if now:
                    content = macpolicy.render(
                        self._mac_settings(earlier), macpolicy.driver_exceptions(self.root),
                        dict(earlier["generations"], **now["generations"])).encode("utf-8")
            except (UnicodeDecodeError, macpolicy.MacPolicyError):
                pass                           # not a file of ours: back as it was, byte for byte
            target.write_bytes(content)        # an ordinary file: checked above
            os.chmod(target, mode)
            log.append(f"restore {MAC_POLICY_FILE}")
        for copy in copies:
            copy.unlink(missing_ok=True)
        reloads.add("nm")

    def _revert(self, component: str, progress: dict) -> list[str]:
        self._check_root()
        self._check_state()
        manifest = self._load()
        entry = manifest["components"].get(component)
        if not entry:
            return []
        log, start, reloads, units_changed, user_units_changed = [], progress["start"], progress["reloads"], False, False
        about_mac = [record for record in entry.get("actions", []) if record.get("path") == MAC_POLICY_FILE]
        if about_mac:
            self._revert_mac(component, about_mac, log, reloads)
        user_start, behind = progress["user_start"], invoking_user()
        left = []                              # what could not be undone stays on record
        for record in reversed(entry.get("actions", [])):
            kind = record.get("kind")
            if kind in ("gsetting", "userfile"):
                log.append(self._revert_user(record))
            elif kind == "snap-hold":
                self._command(["snap", "refresh", "--unhold"])
                log.append("release the hold on snap refreshes")
            elif kind == "autoconnect":
                for uuid in reversed(record.get("uuids", [])):
                    if _UUID.match(str(uuid)):      # a connection deleted meanwhile is simply skipped
                        self._command(["nmcli", "connection", "modify", uuid, "connection.autoconnect", "yes"])
                log.append(f"{len(record.get('uuids', []))} saved connection(s) connect on their own again")
            elif kind == "mask":
                done = self._systemctl(record["scope"], "unmask", record["unit"])
                if done.returncode != 0:
                    log.append(f"could not unmask {record['unit']}: {done.stderr.strip()} "
                               "(still recorded; revert again to retry)")
                    left.insert(0, record)
                    continue
                units_changed = True
                user_units_changed = user_units_changed or record["scope"] == "user"
                progress["units"], progress["user_units"] = True, user_units_changed
                if record.get("was_active") and record["scope"] == "system":
                    start.append(record["unit"])
                if record["scope"] == "user" and behind and record.get("active_in_session_of") == behind[1]:
                    user_start.append(record["unit"])
                log.append(f"unmask {record['unit']}")
            elif record.get("path") == MAC_POLICY_FILE:
                pass                           # done above, all of them at once
            elif kind in ("keyfile", "file") and (kind == "file" or record.get("own") or self.offline) \
                    and self._path(record["path"]).is_symlink():
                # A link where a file of this tool's own was — the way such a file is switched
                # off — or, in a directory tree, any link (it may lead out of the tree): never
                # written through, and not removed. A copy of what was at a file of our own
                # before us is of no more use; one of somebody's configuration file stays.
                if record.get("own") and record.get("backup"):
                    Path(record["backup"]).unlink(missing_ok=True)
                kept = (f"; the copy of what was there stays at {record['backup']}"
                        if record.get("backup") and not record.get("own") else "")
                log.append(f"{record['path']} is a link now: left as it is{kept}")
            elif kind == "keyfile":
                backup = Path(record["backup"])
                if backup.is_file():
                    self._check_path(record["path"])
                    target = self._path(record["path"])
                    mode = backup.stat().st_mode & 0o7777
                    target.write_bytes(backup.read_bytes())
                    os.chmod(target, mode)
                    backup.unlink()
                    reloads.add(record.get("reload", ""))      # what reads it reads it again
                    log.append(f"restore {record['path']}")
                else:
                    log.append(f"{record['path']} was not restored: its backup {backup} is gone")
            elif kind == "file":
                self._check_path(record["path"])
                target = self._path(record["path"])
                target.unlink(missing_ok=True)
                if record.get("rmdir"):        # directories that held nothing but our file
                    for directory in (target.parent, target.parent.parent):
                        try:
                            directory.rmdir()
                        except OSError:
                            break
                reloads.add(record.get("reload", ""))
                log.append(f"remove {record['path']}")
        had_apt = any(r.get("kind") == "apt" for r in entry.get("actions", []))
        if left:
            entry["actions"] = left
        else:
            del manifest["components"][component]
        if had_apt:
            self._write_apt(manifest)
            log.append(f"update {APT_DROPIN}")
        self._save(manifest)
        self._after(units_changed, [], [], reloads, start=list(reversed(start)),
                    user_units_changed=user_units_changed, user_start=list(reversed(user_start)))
        if self.running and (start or user_start):
            # Not silently: what ran before runs again, and that can mean right now.
            for unit in reversed(start):
                log.append(f"{unit} was running before: systemd was asked to start it again")
            for unit in reversed(user_start):
                log.append(f"{unit} was running in your session before: systemd was asked to start it again there")
            if any(unit.endswith(".timer") for unit in (*start, *user_start)):
                log.append("note: a timer that is started again runs at once if the delay it counts from "
                           "start-up has already passed (as it would at your next login)")
        return log

    def revert(self, component: str) -> list[str]:
        """Undo exactly what apply() recorded for this component.

        If a record raises midway, what was undone before it still takes effect
        on the running system (reload, start), as after apply().
        """
        progress = {"units": False, "user_units": False, "start": [], "user_start": [], "reloads": set()}
        try:
            return self._revert(component, progress)
        except BaseException:
            try:
                self._after(progress["units"], [], [], progress["reloads"],
                            start=list(reversed(progress["start"])), user_units_changed=progress["user_units"],
                            user_start=list(reversed(progress["user_start"])))
            except Exception:
                pass
            raise

    def revert_all(self) -> list[str]:
        log = []
        for component in reversed(list(self._load()["components"])):
            log.extend(self.revert(component))
        return log


# ── command line ──────────────────────────────────────────────────────────

def _selected(hardener: Hardener, args) -> list[str]:
    if args.only:
        chosen = [item.strip() for item in args.only.split(",") if item.strip()]
        unknown = [cid for cid in chosen if cid not in hardener.components]
        if unknown:
            raise HardenError("unknown component: " + ", ".join(unknown))
        return chosen
    if args.level:
        return hardener.components_for(args.level)
    return []


def _print_plan(hardener: Hardener, component: str) -> int:
    spec = hardener.components[component]
    plan = hardener.plan(component)
    print(f"{component} — {spec.get('name', component)}  [{spec.get('level', '?')}]")
    if spec.get("affects"):
        print(f"    effect: {spec['affects']}")
    if not plan:
        print("    nothing to do")
    marks = {"manual": "~", "user": ">", "kept": "="}
    for action in plan:
        print(f"    {marks.get(action['kind'], '+')} {action['text']}")
    return sum(1 for action in plan if action["kind"] not in marks)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="privacyos.harden",
        description="Privacy hardening of single components, with an exact way back. "
                    "'+' lines are changes, '=' lines are deliberately left as they are, "
                    "'>' lines are done by the per-user part (--user), "
                    "'~' lines are things this tool does not do yet.")
    parser.add_argument("--user", action="store_true",
                        help="the per-user part, for the current user (never as root)")
    parser.add_argument("--home", help="with --user: act on this home directory")
    parser.add_argument("--root", default="/", help="work on this directory tree instead of the running system")
    parser.add_argument("--state", help="where the record of changes is kept")
    parser.add_argument("--catalog", help="component catalogue to use instead of config/services.yaml")
    parser.add_argument("command", choices=("list", "plan", "apply", "revert"))
    parser.add_argument("--only", help="comma-separated component ids")
    parser.add_argument("--level", choices=("standard", "strict"))
    parser.add_argument("--all", action="store_true", help="with revert: every applied component")
    args = parser.parse_args(argv)

    from . import config
    catalog = config.read_yaml(Path(args.catalog)) if args.catalog else config.load_services()
    state = args.state or (None if args.root == "/" or args.user
                           else str(Path(args.root) / "var/lib/privacy-os/privacy"))
    needs_root = args.root == "/" and not args.user
    if os.geteuid() == 0:
        # Never looser than this, whatever the caller's mask (sudo sees to it; su does not).
        os.umask(os.umask(0o022) | 0o022)
    try:
        hardener = Hardener(catalog, root=args.root, state_dir=state, user=args.user, home=args.home)
        chosen = _selected(hardener, args)
        if args.command == "list":
            applied = hardener.applied()
            for component, spec in hardener.components.items():
                changes = sum(1 for a in hardener.plan(component)
                              if a["kind"] not in ("manual", "user", "kept"))
                state_text = "applied" if component in applied else "-"
                print(f"{component:<24}{spec.get('level', '?'):<10}{state_text:<9}"
                      f"{changes} change(s) possible")
            if not applied:
                print("nothing is applied")
            return 0
        if args.command == "plan":
            if not chosen:
                print("say which components: --only a,b or --level standard|strict", file=sys.stderr)
                return 2
            total = sum(_print_plan(hardener, component) for component in chosen)
            print(f"{total} change(s) in {len(chosen)} component(s). Nothing was changed.")
            return 0
        if args.command == "apply":
            if not chosen:
                print("refusing to apply everything: say which components with --only a,b "
                      "or --level standard|strict", file=sys.stderr)
                return 2
            if needs_root and os.geteuid() != 0:
                print("changing the running system needs root", file=sys.stderr)
                return 5
            failed = []
            for component in chosen:                 # one that fails does not stop the ones after it
                print(f"{component}:")
                try:
                    for line in hardener.apply(component) or ["nothing to do"]:
                        print(f"    {line}")
                except (HardenError, OSError, ValueError) as exc:
                    failed.append(component)
                    print(f"    FAILED — {exc}")
            if failed:
                print(f"not applied completely: {', '.join(failed)}", file=sys.stderr)
                return 1
            return 0
        # revert
        if not chosen and not args.all:
            print("say which components: --only a,b or --all", file=sys.stderr)
            return 2
        if needs_root and os.geteuid() != 0:
            print("changing the running system needs root", file=sys.stderr)
            return 5
        failed = []
        for component in (chosen or list(reversed(list(hardener.applied())))):
            try:
                for line in hardener.revert(component) or [f"{component}: nothing was applied"]:
                    print(f"    {line}")
            except (HardenError, OSError, ValueError) as exc:
                failed.append(component)
                print(f"    {component}: FAILED — {exc}")
                continue
            if component in hardener.applied():      # something could not be undone and stays recorded
                failed.append(component)
        if failed:
            print(f"not reverted completely: {', '.join(failed)}", file=sys.stderr)
            return 1
        return 0
    except HardenError as exc:
        print(str(exc), file=sys.stderr)
        return 2


# ── the helper behind the Privacy Services page ────────────────────────────

def _own_limits() -> None:
    """No limit on file sizes taken over from the caller: as high as this process may set it."""
    import resource
    _soft, hard = resource.getrlimit(resource.RLIMIT_FSIZE)
    for wanted in ((resource.RLIM_INFINITY, resource.RLIM_INFINITY), (hard, hard)):
        try:
            resource.setrlimit(resource.RLIMIT_FSIZE, wanted)
            return
        except (ValueError, OSError):
            continue


def helper_main(argv: list[str], *, catalog: dict | None = None, hardener=None, euid=os.geteuid) -> int:
    """`privacy-os-harden apply|revert ID[,ID…]`, run as root through pkexec.

    Two operations on named components of the installed catalogue, and nothing else: no
    option, no other directory tree, no other catalogue, no "everything". Every name is
    checked before anything is changed. (catalog, hardener, euid: for the tests.)
    """
    usage = "usage: privacy-os-harden apply|revert COMPONENT[,COMPONENT…]"
    if len(argv) != 2 or argv[0] not in ("apply", "revert"):
        print(usage, file=sys.stderr)
        return 2
    names = argv[1].split(",")
    if len(names) > 256 or len(set(names)) != len(names) \
            or not all(_COMPONENT_ID.match(name) for name in names):
        print(usage, file=sys.stderr)
        return 2
    if euid() != 0:
        print("privacy-os-harden changes the system and has to run as root (through pkexec)",
              file=sys.stderr)
        return 5
    # pkexec hands over the file-creation mask and the resource limits of whoever started
    # it, and nothing resets them for root. What root creates below /etc must not be
    # writable by others because a program in the user's session set a mask of 0 first;
    # and a limit on file sizes must not stop this between a change and its record.
    os.umask(0o022)
    _own_limits()
    try:
        if catalog is None:
            from . import config
            catalog = config.load_services()
        tool = hardener(catalog) if hardener else Hardener(catalog)
    except Exception as exc:                   # an unreadable catalogue: nothing was changed
        print(f"privacy-os-harden: {exc}", file=sys.stderr)
        return 2
    unknown = [name for name in names if name not in tool.components]
    if unknown:
        print("unknown component: " + ", ".join(unknown), file=sys.stderr)
        return 2
    failed = []
    for name in names:                         # one that fails does not stop the ones after it
        print(f"{name}:")
        try:
            if argv[0] == "apply":
                lines = tool.apply(name) or ["nothing to do"]
            else:
                lines = tool.revert(name) or ["nothing was applied"]
                if name in tool.applied():     # something could not be undone and stays recorded
                    failed.append(name)
        except (HardenError, OSError, ValueError) as exc:
            failed.append(name)
            lines = [f"FAILED — {exc}"]
        for line in lines:
            print(f"    {line}")
    if failed:
        what = "applied" if argv[0] == "apply" else "reverted"
        print(f"not {what} completely: {', '.join(failed)}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
