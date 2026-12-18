"""Software versions and session information."""

from __future__ import annotations

import os
import platform
import re

from ..util import read_text, run

SUPPORTED_RELEASE = "26.04"
SUPPORTED_SHELL_MAJOR = 50


def os_release() -> dict[str, str]:
    values = {}
    for line in (read_text("/etc/os-release", "") or "").splitlines():
        key, sep, value = line.partition("=")
        if sep:
            values[key] = value.strip().strip('"')
    return values


def _first_version(argv: list[str]) -> str | None:
    status, out = run(argv)
    if status != 0:
        return None
    match = re.search(r"\d+(?:\.\d+)+", out)
    return match.group(0) if match else None


def _package_version(*packages: str) -> str | None:
    for package in packages:
        status, out = run(["dpkg-query", "-W", "-f=${Status}\t${Version}", package])
        if status == 0 and out.startswith("install ok installed"):
            return out.split("\t", 1)[1].strip() or None
    return None


def package_installed(package: str) -> bool:
    return _package_version(package) is not None


def versions() -> dict[str, str | None]:
    release = os_release()
    return {
        "ubuntu": release.get("VERSION_ID"),
        "ubuntu_pretty": release.get("PRETTY_NAME"),
        "codename": release.get("VERSION_CODENAME"),
        "architecture": platform.machine(),
        "kernel": platform.release(),
        "gnome_shell": _first_version(["gnome-shell", "--version"]),
        "gtk4": _package_version("libgtk-4-1"),
        "libadwaita": _package_version("libadwaita-1-0"),
        "systemd": _first_version(["systemctl", "--version"]),
        "networkmanager": _first_version(["nmcli", "--version"]),
        "nftables": _first_version(["nft", "--version"]),
        "python": platform.python_version(),
        "snapd": _package_version("snapd"),
        "penguins_eggs": _package_version("penguins-eggs", "eggs"),
    }


def session() -> dict[str, str]:
    return {
        "type": os.environ.get("XDG_SESSION_TYPE", "unknown"),
        "desktop": os.environ.get("XDG_CURRENT_DESKTOP", "unknown"),
        "name": os.environ.get("DESKTOP_SESSION", "unknown"),
    }


def is_supported_release(found: dict[str, str | None] | None = None) -> bool:
    found = found or versions()
    return found.get("ubuntu") == SUPPORTED_RELEASE and platform.machine() == "x86_64"


def shell_major(found: dict[str, str | None] | None = None) -> int | None:
    version = (found or versions()).get("gnome_shell")
    try:
        return int(str(version).split(".")[0])
    except (TypeError, ValueError):
        return None
