"""What an image made from a system would carry that it must not.

An installation image is a copy. Whatever identifies or unlocks the machine
it was made from — its machine id, its SSH host keys, saved Wi-Fi passwords,
VPN keys, the key NetworkManager derives "stable" addresses from, shell
histories, credentials — would be on every computer installed from it.

audit(root)     reads a directory tree and reports such residue. It reports
                places and counts, never the content of a file. What it cannot
                read is reported as not tested, never as clean.
sanitise(root)  removes the system-level residue from a *staging* tree. It
                refuses the running system outright, and it never follows a
                link out of the tree. Home directories are reported, not
                emptied: what is in them is for a person to decide.

Nothing here builds an image; that is the image tool's job.
"""

from __future__ import annotations

import os
import shutil
from dataclasses import dataclass
from pathlib import Path

PASS, WARNING, FAIL, NOT_TESTED = "pass", "warning", "fail", "not-tested"

_HOME_KINDS = (
    ("history", (".bash_history", ".zsh_history", ".python_history", ".lesshst", ".viminfo",
                 ".local/share/recently-used.xbel")),
    ("SSH key", (".ssh",)),
    ("credential store", (".gnupg", ".local/share/keyrings", ".config/gh", ".aws", ".docker/config.json",
                          ".netrc", ".git-credentials", ".config/rclone")),
    ("browser profile", (".mozilla", "snap/firefox/common/.mozilla", ".config/chromium",
                         ".config/google-chrome", ".config/BraveSoftware", "snap/chromium/common/chromium")),
    ("desktop settings", (".config/dconf/user",)),
)


class IsoError(Exception):
    """The request was refused or the tree cannot be examined."""


@dataclass(frozen=True)
class Finding:
    key: str
    title: str
    severity: str        # pass | warning | fail | not-tested
    detail: str


def _count(number: int, noun: str, plural: str | None = None) -> str:
    return f"{number} {noun if number == 1 else (plural or noun + 's')}"


def _saved_networks(root: Path) -> Finding:
    """Connections NetworkManager keeps: its own key files, and on Ubuntu the netplan
    files it writes for connections made in the desktop. Both hold passwords."""
    title = "Saved network connections"
    places = (("etc/NetworkManager/system-connections", "*"), ("etc/netplan", "90-NM-*"))
    found, unreadable = 0, []
    for relative, pattern in places:
        if not _readable(root / relative):
            unreadable.append("/" + relative)
            continue
        found += len(_entries(root / relative, pattern) or [])
    if found:
        return Finding("saved-networks", title, FAIL,
                       f"{_count(found, 'saved connection')}: network names and passwords would be "
                       "on every installation")
    if unreadable:
        return Finding("saved-networks", title, NOT_TESTED, f"{', '.join(unreadable)} cannot be read without root")
    return Finding("saved-networks", title, PASS, "none")


def _entries(directory: Path, pattern: str = "*") -> list[Path] | None:
    """Entries of a directory, [] if it does not exist, None if it cannot be read."""
    if not directory.exists() and not directory.is_symlink():
        return []
    try:
        return sorted(directory.glob(pattern))
    except OSError:
        return None
    finally:
        pass


def _readable(directory: Path) -> bool:
    return not directory.exists() or os.access(directory, os.R_OK | os.X_OK)


def _listing(root: Path, key: str, title: str, relative: str, pattern: str, noun: str,
             severity: str, consequence: str) -> Finding:
    directory = root / relative
    if not _readable(directory):
        return Finding(key, title, NOT_TESTED, f"/{relative} cannot be read without root")
    found = [p for p in (_entries(directory, pattern) or []) if p.is_file() or p.is_symlink() or p.is_dir()]
    if not found:
        return Finding(key, title, PASS, "none")
    return Finding(key, title, severity, f"{_count(len(found), noun)} in /{relative}: {consequence}")


def _machine_id(root: Path) -> Finding:
    title = "Machine id"
    path = root / "etc/machine-id"
    try:
        content = path.read_text(encoding="utf-8", errors="replace").strip()
    except FileNotFoundError:
        return Finding("machine-id", title, PASS, "absent; systemd creates one at first boot")
    except OSError:
        return Finding("machine-id", title, NOT_TESTED, "/etc/machine-id cannot be read")
    if content in ("", "uninitialized"):
        return Finding("machine-id", title, PASS, "empty; systemd creates one at first boot")
    return Finding("machine-id", title, FAIL,
                   "/etc/machine-id is set: every installation from the image would share it")


def _homes(root: Path) -> Finding:
    title = "Home directories"
    accounts: dict[str, list[str]] = {}
    unreadable = []
    candidates = [root / "root"]
    try:
        candidates += sorted(p for p in (root / "home").iterdir() if p.is_dir() and not p.is_symlink())
    except FileNotFoundError:
        pass
    except OSError:
        unreadable.append("/home")
    for home in candidates:
        if not home.is_dir():
            continue
        if not os.access(home, os.R_OK | os.X_OK):
            unreadable.append("/" + str(home.relative_to(root)))
            continue
        kinds = [kind for kind, places in _HOME_KINDS
                 if any((home / place).exists() or (home / place).is_symlink() for place in places)]
        if kinds:
            accounts[home.name] = kinds
    if unreadable and not accounts:
        return Finding("home-directories", title, NOT_TESTED, f"{', '.join(unreadable)} cannot be read")
    if not accounts:
        return Finding("home-directories", title, PASS, "no personal data found")
    detail = "; ".join(f"{name}: {', '.join(kinds)}" for name, kinds in sorted(accounts.items()))
    if unreadable:
        detail += f" (not readable: {', '.join(unreadable)})"
    return Finding("home-directories", title, FAIL,
                   f"{detail}. An image must not include these; build it without user data.")


def audit(root: str | Path = "/") -> list[Finding]:
    """Residue an image of this tree would carry. Reads only."""
    root = Path(root)
    if not root.is_dir():
        raise IsoError(f"{root} is not a directory tree")
    findings = [
        _machine_id(root),
        _listing(root, "ssh-host-keys", "SSH host keys", "etc/ssh", "ssh_host_*", "host key file", FAIL,
                 "every installation would answer with the same host identity"),
        _saved_networks(root),
    ]
    identity = root / "var/lib/NetworkManager/secret_key"
    leases = _entries(root / "var/lib/NetworkManager", "*.lease")
    if not _readable(root / "var/lib/NetworkManager"):
        findings.append(Finding("network-identity", "NetworkManager identity", NOT_TESTED,
                                "/var/lib/NetworkManager cannot be read without root"))
    elif identity.exists():
        findings.append(Finding(
            "network-identity", "NetworkManager identity", FAIL,
            "/var/lib/NetworkManager/secret_key is present: every installation would derive the "
            "same \"stable\" hardware addresses and client ids from it"))
    else:
        findings.append(Finding("network-identity", "NetworkManager identity",
                                WARNING if leases else PASS,
                                f"{_count(len(leases), 'DHCP lease file')} left" if leases else "none"))
    vpn = []
    vpn_unreadable = False
    for relative in ("etc/wireguard", "var/lib/privacy-os/vpn"):
        if not _readable(root / relative):
            vpn_unreadable = True
            continue
        vpn += _entries(root / relative, "*.conf") or []
    if vpn:
        findings.append(Finding("vpn-keys", "VPN keys", FAIL,
                                f"{_count(len(vpn), 'tunnel configuration')} with private keys"))
    else:
        findings.append(Finding("vpn-keys", "VPN keys", NOT_TESTED if vpn_unreadable else PASS,
                                "a tunnel directory cannot be read without root" if vpn_unreadable else "none"))
    # What the service and the audit wrote about this machine: the record of blocked
    # attempts and the audit reports.
    record = [name for name in ("activity.db", "audit") if (root / "var/lib/privacy-os" / name).exists()]
    findings.append(Finding(
        "privacy-os-state", "Privacy OS records of this machine", WARNING if record else PASS,
        f"{', '.join(record)} in /var/lib/privacy-os describe this machine" if record else "none"))
    # Not a record like those: where keeping permissions across a restart is switched on,
    # every installation from the image would start with these in force.
    kept = sorted(path.name for path in (root / "var/lib/privacy-os").glob("permissions.json*"))
    findings.append(Finding(
        "kept-permissions", "Kept permissions", FAIL if kept else PASS,
        f"{', '.join(kept)} in /var/lib/privacy-os: every installation that keeps permissions "
        "would start with these in force" if kept else "none"))
    findings += [
        _listing(root, "tailscale", "Tailscale node state", "var/lib/tailscale", "*", "state file", FAIL,
                 "the node key would be shared"),
        _listing(root, "bluetooth-pairings", "Bluetooth pairings", "var/lib/bluetooth", "*/*", "paired device",
                 FAIL, "link keys would be shared"),
        _listing(root, "crash-reports", "Crash reports", "var/crash", "*", "report", FAIL,
                 "they contain memory of programs that ran here"),
    ]
    logs = [p for p in (_entries(root / "var/log", "*") or []) if p.name not in ("README",)
            and (p.is_dir() or (p.is_file() and p.stat().st_size > 0))]
    findings.append(Finding("logs", "Logs", WARNING if logs else PASS,
                            f"{_count(len(logs), 'entry', 'entries')} in /var/log describe this "
                            "machine's past" if logs else "none"))
    findings.append(_homes(root))
    return findings


def ready(findings: list[Finding]) -> bool:
    """True only if nothing failed and nothing was left unexamined."""
    return all(finding.severity in (PASS, WARNING) for finding in findings)


# ── cleaning a staging tree ───────────────────────────────────────────────

def _is_running_system(root: Path) -> bool:
    try:
        return os.path.samefile(root, "/")
    except OSError:
        return False


def _remove(path: Path, apply: bool, log: list[str], root: Path) -> None:
    """Delete one entry without ever following a link."""
    if not (path.exists() or path.is_symlink()):
        return
    log.append(f"remove /{path.relative_to(root)}")
    if not apply:
        return
    if path.is_symlink() or not path.is_dir():
        path.unlink()
    else:
        shutil.rmtree(path)


# Where the cleaning acts: (directory, what in it).
_CLEANED = (
    ("etc/ssh", "ssh_host_*"),
    ("etc/NetworkManager/system-connections", "*"),
    ("etc/netplan", "90-NM-*"),
    ("var/lib/NetworkManager", "secret_key"),
    ("var/lib/NetworkManager", "*.lease"),
    ("var/lib/NetworkManager", "timestamps"),
    ("var/lib/NetworkManager", "seen-bssids"),
    ("etc/wireguard", "*.conf"),
    ("var/lib/privacy-os/vpn", "*"),
    ("var/lib/privacy-os", "activity.db*"),
    ("var/lib/privacy-os", "permissions.json*"),
    ("var/lib/privacy-os/audit", "*"),
    ("var/lib/tailscale", "*"),
    ("var/lib/bluetooth", "*"),
    ("var/crash", "*"),
    ("var/log/journal", "*"),
    ("var/lib/systemd", "random-seed"),
)


def _leads_out(root: Path, relative: str, entered: bool) -> str:
    """Why acting at `relative` would leave the tree; "" if it would not.

    Two ways out: a link in the path (only looking at the last component
    misses `etc -> /etc`), and the running system's own directory mounted into
    the tree, which no path shows. entered=False: the directory itself may be
    a link — it is then removed as a link, never gone into — so only the path
    leading to it is examined.
    """
    path = root / relative
    top = root.resolve()
    real = path.resolve() if entered else path.parent.resolve()
    if real != top and top not in real.parents:
        return f"/{relative} leads out of the tree (to {real})"
    try:
        if not path.is_symlink() and path.exists() and os.path.samefile(path, Path("/") / relative):
            return f"/{relative} is the running system's own directory (mounted into the tree?)"
    except OSError:
        pass
    return ""


def _contents(directory: Path, pattern: str = "*") -> list[Path]:
    if directory.is_symlink() or not directory.is_dir():
        return [directory] if directory.is_symlink() else []
    return sorted(directory.glob(pattern))


def sanitise(root: str | Path, apply: bool = False) -> list[str]:
    """Remove system-level residue from a staging tree. Returns what was (or would be) done."""
    root = Path(root)
    if _is_running_system(root):
        raise IsoError("refusing to clean the running system: this only works on a staging tree "
                       "(a mounted copy), never on \"/\"")
    if not root.is_dir():
        raise IsoError(f"{root} is not a directory tree")
    # Before anything is changed: every place this acts in has to be inside the tree.
    places = [("etc", True), ("var/log", True)] + sorted({(directory, False) for directory, _ in _CLEANED})
    outside = [reason for reason in (_leads_out(root, place, entered) for place, entered in places) if reason]
    try:                                  # a single file mounted into the tree shows in no path
        if os.path.samefile(root / "etc/machine-id", "/etc/machine-id"):
            outside.append("/etc/machine-id is the running system's own file (mounted into the tree?)")
    except OSError:
        pass
    if outside:
        raise IsoError("refusing to clean this tree, nothing was changed: " + "; ".join(outside))
    log: list[str] = []
    machine_id = root / "etc/machine-id"
    if machine_id.is_symlink():
        _remove(machine_id, apply, log, root)
    elif machine_id.is_file() and machine_id.read_text(errors="replace").strip() not in ("", "uninitialized"):
        log.append("empty /etc/machine-id")
        if apply:
            machine_id.write_text("")
    for directory, pattern in _CLEANED:
        for entry in _contents(root / directory, pattern):
            _remove(entry, apply, log, root)
    log_directory = root / "var/log"
    if log_directory.is_dir() and not log_directory.is_symlink():
        for entry in sorted(log_directory.iterdir()):
            if entry.is_file() and not entry.is_symlink() and entry.stat().st_size > 0:
                log.append(f"empty /{entry.relative_to(root)}")
                if apply:
                    entry.write_text("")
    return log


def main(argv: list[str] | None = None) -> int:
    import argparse
    import sys
    parser = argparse.ArgumentParser(
        prog="privacyos.iso",
        description="Audit a system or staging tree for what an image must not carry; "
                    "clean a staging tree (never the running system).")
    parser.add_argument("command", choices=("audit", "sanitise"))
    parser.add_argument("--root", default="/", help="directory tree to examine (default: the running system)")
    parser.add_argument("--apply", action="store_true", help="with sanitise: really remove (default: only list)")
    args = parser.parse_args(argv)
    try:
        if args.command == "audit":
            findings = audit(args.root)
            for finding in findings:
                print(f"{finding.severity.upper():<11}{finding.title}: {finding.detail}")
            print("READY for an image" if ready(findings) else "NOT READY for an image")
            return 0 if ready(findings) else 1
        lines = sanitise(args.root, apply=args.apply)
        for line in lines or ["nothing to clean"]:
            print(("" if args.apply else "would ") + line)
        if not args.apply and lines:
            print("Nothing was changed. Add --apply to do it.")
        return 0
    except IsoError as exc:
        print(str(exc), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
