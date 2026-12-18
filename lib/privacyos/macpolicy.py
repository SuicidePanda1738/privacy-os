"""MAC address randomisation, expressed as NetworkManager configuration.

NetworkManager does the randomising; this module only writes down what is
wanted, in one file of our own that is read last, and reads back what is in
effect. Syntax and precedence follow NetworkManager.conf(5) as installed with
NetworkManager 1.54:

* /etc/NetworkManager/conf.d is read after the distribution's files and after
  NetworkManager.conf; later files win.
* Within a file, [device-*] and [connection-*] sections are searched top to
  bottom until one that matches the device sets the value.

    per-connection   one stable address per saved network     cloned-mac-address=stable
    per-boot         as above, new after every start          … plus stable-id=${CONNECTION}/${BOOT}
    random           a new address at every activation        cloned-mac-address=random
    off              no address is set for that kind of device

The setting takes effect the next time a connection is activated. It does not
make a device anonymous: the address is only one of the things a network sees.

Where addresses are stable, one interface can be given a new one on request
("regenerate"): a section ahead of the policy's that matches this interface
only and adds a token, drawn at random each time, to what its addresses are
derived from. That is NetworkManager's stable-id, from which it also derives
the interface's stable IPv6 address; both change together. A token and not a
count: a count can be set back — the file restored from a copy, or removed
and written anew — and then gives an address that was used before.
Drivers the distribution marks as unable to change their address keep that
exception. Adapters in monitor mode are not activated by NetworkManager and
are therefore not affected.
"""

from __future__ import annotations

import configparser
import re
import secrets
from pathlib import Path

DROPIN = "/etc/NetworkManager/conf.d/99-privacy-os-mac.conf"
MODES = ("per-connection", "per-boot", "random", "off")
_CLONED = {"per-connection": "stable", "per-boot": "stable", "random": "random"}
_ACCEPTED = {"per-connection": ("stable", "stable-ssid"), "per-boot": ("stable", "stable-ssid"),
             "random": ("random",)}
# What each configured policy means, in words (one entry per mode the configuration accepts).
POLICY_TEXT = {"per-connection": "one address per saved network",
               "per-boot": "one address per saved network, new after every start",
               "random": "a new address every time it connects",
               "off": "off, the adapter's own address"}

STABLE = ("per-connection", "per-boot")          # modes in which an address is derived, not drawn
KINDS = ("wifi", "ethernet")
MAX_REGENERATED = 64       # interfaces with a token of their own: far more than a machine has

# A match-device list as it can be repeated: "?", "~" and "/" are in it too (a pattern for
# an interface name, driver:NAME/VERSION); nothing that could end the line or the value.
_MATCH = re.compile(r"^[A-Za-z0-9:_.,*?~/=\[\]-]+\Z")
_INTERFACE = re.compile(r"^[A-Za-z0-9_.@-]{1,15}\Z")      # as privacyos.policy.model accepts them
_PER_BOOT_ID = "${CONNECTION}/${BOOT}"


def _stable_id(mode: str) -> str:
    """What addresses are derived from under this policy (NetworkManager's own default
    is the connection alone)."""
    return _PER_BOOT_ID if mode == "per-boot" else "${CONNECTION}"
_CONFIG_DIRS = ("usr/lib/NetworkManager/conf.d", "run/NetworkManager/conf.d", "etc/NetworkManager/conf.d")
_HEADER = ("# Written by Privacy OS (MAC address randomisation). Not for editing: it is written\n"
           "# anew whenever the policy changes. Settings of your own belong in another file here.\n")
# What versions up to 0.4.0-alpha.6 wrote above the same content.
_RELEASED_HEADER = ("# Written by Privacy OS (MAC address randomisation).\n"
                    "# Removed again by: sudo ./install.sh --privacy --revert --only mac-randomization\n")


class MacPolicyError(ValueError):
    """The MAC policy cannot be written down."""


def _parser(strict: bool = False) -> configparser.ConfigParser:
    # "=" only, as NetworkManager's own reader has it; a section named DEFAULT is a section
    # like any other there, not a set of defaults.
    parser = configparser.ConfigParser(strict=strict, interpolation=None, delimiters=("=",),
                                       comment_prefixes=("#",), default_section="\x00no-defaults")
    parser.optionxform = str
    return parser


_TOKEN = re.compile(r"^[0-9a-f]{16}\Z")
_SECTION = re.compile(r"^\[([^\[\]]+)\]\Z")


def _keyfile(text: str, strict: bool = False) -> list[tuple[str, dict]]:
    """The sections of a key file, in order, as NetworkManager's reader (GLib's) takes them:
    a line is a comment, a section header or key=value, whatever space it begins with —
    never the continuation of the line before, which is what Python's configparser makes of
    an indented line. strict: anything else is an error (MacPolicyError); otherwise skipped.
    """
    sections: list[tuple[str, dict]] = []
    for raw in text.split("\n"):
        line = raw.strip(" \t\r")
        if not line or line.startswith("#"):
            continue
        header = _SECTION.match(line)
        if header:
            sections.append((header.group(1), {}))
        elif "=" in line and sections and not line.startswith("="):
            key, _, value = line.partition("=")
            sections[-1][1][key.strip(" \t")] = value.strip(" \t")
        elif strict:
            raise MacPolicyError(f"not a line of NetworkManager configuration: {raw[:40]!r}")
    return sections


def new_token() -> str:
    """What is added to an interface's stable-id when it is given a new address: 64 bits
    drawn at random, so that no earlier one comes back by any sequence of events."""
    return secrets.token_hex(8)


def _check_generations(generations) -> list[tuple[str, str, str]]:
    """[(interface, kind, token)] in the order they are written, or MacPolicyError."""
    checked = []
    if len(generations or {}) > MAX_REGENERATED:
        raise MacPolicyError(f"too many interfaces with an address of their own (more than {MAX_REGENERATED})")
    for name in sorted(generations or {}):
        entry = generations[name]
        if not isinstance(entry, (tuple, list)) or len(entry) != 2:
            raise MacPolicyError(f"not a regenerated interface: {name!r}")
        kind, token = entry
        if not isinstance(name, str) or not _INTERFACE.match(name) or name in (".", ".."):
            raise MacPolicyError(f"not an interface name: {name!r}")
        if kind not in KINDS:
            raise MacPolicyError(f"{name}: not a kind of interface whose address is randomised: {kind!r}")
        if not isinstance(token, str) or not _TOKEN.match(token):
            raise MacPolicyError(f"{name}: not a token for a new address: {token!r}")
        checked.append((name, kind, token))
    return checked


def render(settings: dict, exceptions: list[str], generations: dict | None = None,
           _header: str = _HEADER) -> str:
    """The content of our NetworkManager drop-in for these settings.

    exceptions: match-device specifications the distribution exempts from
    address changes; they are repeated ahead of our defaults so they still win.
    generations: {interface: (kind, token)} for interfaces that were given a new
    address on request (new_token()). They are written under every policy, also
    one that draws addresses or leaves them alone: dropped there, the interface
    would be back at its first address when the policy returns.
    """
    for kind in KINDS:
        if settings.get(kind) not in MODES:
            raise MacPolicyError(f"mac_randomization.{kind} must be one of {', '.join(MODES)}")
    if not isinstance(settings.get("scan"), bool):
        raise MacPolicyError("mac_randomization.scan must be true or false")
    for spec in exceptions:
        if not isinstance(spec, str) or not _MATCH.match(spec):
            raise MacPolicyError(f"not a device match specification: {spec!r}")
    regenerated = _check_generations(generations)

    lines = [_header]
    for number, spec in enumerate(exceptions, 1):
        lines += [f"[device-privacy-os-exception-{number}]", f"match-device={spec}",
                  "wifi.scan-rand-mac-address=no", ""]
    lines += ["[device-privacy-os-scan]",
              f"wifi.scan-rand-mac-address={'yes' if settings['scan'] else 'no'}", ""]
    for number, spec in enumerate(exceptions, 1):
        lines += [f"[connection-privacy-os-exception-{number}]", f"match-device={spec}",
                  "wifi.cloned-mac-address=preserve", "ethernet.cloned-mac-address=preserve", ""]
    numbers = dict.fromkeys(KINDS, 0)
    for name, kind, token in regenerated:
        numbers[kind] += 1
        lines += [f"[connection-privacy-os-regenerated-{kind}-{numbers[kind]}]",
                  f"match-device=interface-name:={name}",
                  f"connection.stable-id={_stable_id(settings[kind])}/{token}", ""]
    for kind in KINDS:
        mode = settings[kind]
        if mode == "off":
            continue
        lines += [f"[connection-privacy-os-{kind}]", f"match-device=type:{kind}",
                  f"{kind}.cloned-mac-address={_CLONED[mode]}"]
        if mode == "per-boot":
            lines.append("connection.stable-id=${CONNECTION}/${BOOT}")
        lines.append("")
    return "\n".join(lines)


_REGENERATED = re.compile(r"^connection-privacy-os-regenerated-(wifi|ethernet)-[1-9][0-9]*\Z")
_EXCEPTION = re.compile(r"^(device|connection)-privacy-os-exception-[1-9][0-9]*\Z")
_EXCEPTION_KEYS = {"device": {"wifi.scan-rand-mac-address": "no"},
                   "connection": {"wifi.cloned-mac-address": "preserve",
                                  "ethernet.cloned-mac-address": "preserve"}}


def parse(text: str) -> dict:
    """What a file written by render() says: {"wifi", "ethernet", "scan", "generations"}.

    Ours means exactly what render() writes — for these settings, these tokens and whatever
    exceptions the file repeats (those are taken anew from NetworkManager's other files at
    every write). Anything else — another section, another line, a comment, other spacing —
    makes it "not ours" (MacPolicyError): whoever is about to replace the file must not
    drop silently what somebody put there by hand.
    """
    if not isinstance(text, str) or not text.isascii():
        raise MacPolicyError("not a file written by Privacy OS")
    found = {"wifi": "off", "ethernet": "off", "scan": None, "generations": {}}
    pending, seen = [], set()
    specs: dict[str, dict[int, str]] = {"device": {}, "connection": {}}
    for name, values in _keyfile(text, strict=True):
        if name in seen:
            raise MacPolicyError(f"[{name}] is there twice")
        seen.add(name)
        values = dict(values)
        if name == "device-privacy-os-scan":
            value = values.get("wifi.scan-rand-mac-address")
            if set(values) != {"wifi.scan-rand-mac-address"} or value not in ("yes", "no"):
                raise MacPolicyError(f"[{name}] is not as Privacy OS writes it")
            found["scan"] = value == "yes"
        elif name in ("connection-privacy-os-wifi", "connection-privacy-os-ethernet"):
            kind = name.rsplit("-", 1)[1]
            cloned = values.pop(f"{kind}.cloned-mac-address", None)
            stable_id = values.pop("connection.stable-id", None)
            mode = {("stable", None): "per-connection", ("stable", _PER_BOOT_ID): "per-boot",
                    ("random", None): "random"}.get((cloned, stable_id))
            if mode is None or values != {"match-device": f"type:{kind}"}:
                raise MacPolicyError(f"[{name}] is not as Privacy OS writes it")
            found[kind] = mode
        elif _REGENERATED.match(name):
            pending.append((name, values))
        elif _EXCEPTION.match(name):
            where = _EXCEPTION.match(name).group(1)
            spec = values.pop("match-device", "")
            if not _MATCH.match(spec) or values != _EXCEPTION_KEYS[where]:
                raise MacPolicyError(f"[{name}] is not as Privacy OS writes it")
            specs[where][int(name.rsplit("-", 1)[1])] = spec
        else:
            raise MacPolicyError(f"[{name}] was not written by Privacy OS")
    if found["scan"] is None:
        raise MacPolicyError("not a file written by Privacy OS: it says nothing about scanning")
    for name, values in pending:
        kind = _REGENERATED.match(name).group(1)
        match = values.get("match-device", "")
        interface = match[len("interface-name:="):] if match.startswith("interface-name:=") else ""
        stable_id = values.get("connection.stable-id", "")
        token = stable_id.rsplit("/", 1)[-1]
        if (set(values) != {"match-device", "connection.stable-id"}
                or not _INTERFACE.match(interface) or interface in (".", "..")
                or not _TOKEN.match(token) or stable_id != f"{_stable_id(found[kind])}/{token}"
                or interface in found["generations"]):
            raise MacPolicyError(f"[{name}] is not as Privacy OS writes it")
        found["generations"][interface] = (kind, token)
    # And exactly so: written again from what was understood, it has to be the same text.
    exceptions = [specs["device"][number] for number in sorted(specs["device"])]
    settings = {key: found[key] for key in ("wifi", "ethernet", "scan")}
    for header in (_HEADER, _RELEASED_HEADER):
        try:
            if render(settings, exceptions, found["generations"], _header=header) == text:
                return found
        except MacPolicyError:
            break
    raise MacPolicyError("not exactly as Privacy OS writes it (a line added, removed or changed by hand)")


def released(text: str) -> bool:
    """Is this the file as a version up to 0.4.0-alpha.6 wrote it (and nobody wrote since)?"""
    return isinstance(text, str) and text.startswith(_RELEASED_HEADER)


def evaluate(text: str) -> dict:
    """What a merged NetworkManager configuration (as `--print-config` prints it)
    sets for devices in general: {"scan", "wifi", "ethernet"}.

    Sections bound to particular drivers are exceptions and are left out;
    sections bound to a device type count for that type. Later text wins.
    """
    parser = _parser()
    parser.read_string(text)
    result = {"scan": "yes", "wifi": "preserve", "ethernet": "preserve"}
    for name in parser.sections():
        values = parser[name]
        match = values.get("match-device", "").strip()
        if name == "device" or name.startswith("device-"):
            if not match and "wifi.scan-rand-mac-address" in values:
                value = values["wifi.scan-rand-mac-address"].strip().lower()
                result["scan"] = "yes" if value in ("yes", "true", "1", "on") else "no"
        elif name == "connection" or name.startswith("connection-"):
            for kind in ("wifi", "ethernet"):
                key = f"{kind}.cloned-mac-address"
                if match in ("", f"type:{kind}") and key in values:
                    result[kind] = values[key].strip()
    return result


STRICT_MEANS = ("a connection that comes up with the adapter's own address, where the policy has "
                "that kind of adapter randomised, is disconnected")


def strict_text(wanted: bool, enforced: bool | None = None) -> str:
    """What to say about strict mode. wanted: mac_randomization.strict in the configuration
    files as this user reads them. enforced: what the running service says (None: no service
    to say). It is the service that enforces it — so "on" is what the service says."""
    if enforced:
        return f"on: {STRICT_MEANS}"
    if not wanted:
        return "off"
    if enforced is None:
        return "on in the configuration — not enforced now: the policy service does not answer"
    return ("on in the configuration — not enforced by the running service (it reads the "
            "configuration when it starts, and needs NetworkManager)")


def satisfied(effective: dict, settings: dict) -> bool:
    """Whether the configuration in effect gives at least what the policy asks for."""
    if settings.get("scan") and effective.get("scan") != "yes":
        return False
    for kind in ("wifi", "ethernet"):
        accepted = _ACCEPTED.get(settings.get(kind, "off"))
        if accepted and effective.get(kind) not in accepted:
            return False
    return True


def _other_files(root: Path) -> list[Path]:
    """NetworkManager's configuration files other than ours, in the order it reads them
    (NetworkManager.conf(5)): conf.d of /usr/lib first, then of /run, then
    NetworkManager.conf, then conf.d of /etc — later files win. A file in /run or /etc
    replaces one of the same name in a directory read before it, and an empty one or a link
    to /dev/null thereby switches it off."""
    usr, run, etc = (root / directory for directory in _CONFIG_DIRS)

    def listed(directory: Path, later: tuple[Path, ...]) -> list[Path]:
        try:
            names = sorted(entry.name for entry in directory.iterdir() if entry.name.endswith(".conf"))
        except OSError:
            return []
        return [directory / name for name in names
                if name != Path(DROPIN).name
                and not any((other / name).exists() or (other / name).is_symlink() for other in later)]
    return (listed(usr, (run, etc)) + listed(run, (etc,))
            + [root / "etc/NetworkManager/NetworkManager.conf"] + listed(etc, ()))


def _merged(root: Path) -> list[tuple[str, dict]]:
    """The other files as one configuration, in the order NetworkManager weighs their
    sections — held against what the installed one prints, tree by tree, in the tests.

    Sections of one name are one section: a later file's line replaces an earlier one's,
    and the section stays where it first appeared. Among the sections, those of the file
    read last come first; within a file, top to bottom.
    """
    merged: dict[str, list] = {}               # name -> [file it first appeared in, place there, lines]
    for index, path in enumerate(_other_files(root)):
        try:
            if not path.is_file():                 # a link to /dev/null is no file
                continue
            sections = _keyfile(path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError):
            continue
        for place, (name, values) in enumerate(sections):
            merged.setdefault(name, [index, place, {}])[2].update(values)
    ordered = sorted(merged.items(), key=lambda item: (-item[1][0], item[1][1]))
    return [(name, entry[2]) for name, entry in ordered]


def _normalised(spec: str) -> str | None:
    """A match-device list with "," between its parts and nothing else between them
    (NetworkManager takes ";" too, and spaces). None: a part we cannot repeat safely."""
    parts = [part.strip() for part in re.split(r"[;,]", spec) if part.strip()]
    if not parts or not all(_MATCH.match(part) for part in parts):
        return None
    return ",".join(parts)


def _no(value: str) -> bool:
    return value.strip().lower() in ("no", "false", "0", "off")


def driver_exceptions(root: str | Path = "/") -> list[str]:
    """match-device specifications for which other configuration switches address
    changes off (for example drivers that cannot change it).

    MacPolicyError where such an exception cannot be repeated in our file: without it
    our policy would decide the address of the very adapter that was exempted.
    """
    found: list[str] = []
    for name, values in _merged(Path(root)):
        match = values.get("match-device", "").strip()
        if not (name.startswith("device") and match and match != "*"
                and _no(values.get("wifi.scan-rand-mac-address", ""))):
            continue
        spec = _normalised(match)
        if spec is None:
            raise MacPolicyError(
                f"[{name}] in NetworkManager's configuration exempts devices from address changes "
                f"in a way that cannot be repeated ahead of the policy (match-device={match}); "
                "the policy is not written")
        if spec not in found:
            found.append(spec)
    return found


def _scan(sections: list[tuple[str, dict]]) -> bool:
    """Whether the address used while scanning is randomised for devices in general, as
    NetworkManager weighs device sections (NetworkManager.conf(5), "Sections"): in order of
    appearance, the plain [device] last of all; the first that is for every device and says
    so decides; one with stop-match ends the search. Its own default is yes."""
    devices = [(name, values) for name, values in sections if name == "device" or name.startswith("device-")]
    for name, values in sorted(devices, key=lambda section: section[0] == "device"):
        if values.get("match-device", "").strip() not in ("", "*", "type:wifi"):
            continue                               # for some devices only: an exception, not the rule
        if "wifi.scan-rand-mac-address" in values:
            return not _no(values["wifi.scan-rand-mac-address"])
        if values.get("stop-match", "").strip().lower() in ("yes", "true", "1", "on"):
            break
    return True


def scan_in(printed: str) -> bool:
    """The same, from what `NetworkManager --print-config` prints: its own merging of its
    files, which is the last word on what they come to."""
    return _scan(_keyfile(printed))


def scan_default(root: str | Path = "/") -> bool:
    """The same, worked out from the files other than ours: what holds for scanning while
    we have no file. (Worked out here rather than asked of NetworkManager: the policy
    service needs it for every status it gives, and does not run programs for that.)"""
    return _scan(_merged(Path(root)))
