"""Filesystem locations.

The source tree and an installed copy share one layout (lib/, frontend/,
config/, themes/, icons/, tools/), so ROOT is always two levels above this
file regardless of where the tree lives.
"""

from __future__ import annotations

import os
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]

CONFIG_DIR = ROOT / "config"
THEMES_DIR = ROOT / "themes"
ICONS_DIR = ROOT / "icons"
BUILD_DIR = ROOT / "build"

SYSTEM_ETC = Path("/etc/privacy-os")
# For the test suites only, and never for root: the service and the installers read the
# real place whatever the environment says. Programs the tests start as an ordinary user
# must not be decided by what the machine's owner wrote into /etc/privacy-os.
if os.geteuid() != 0 and os.environ.get("PRIVACY_OS_TEST_ETC"):
    SYSTEM_ETC = Path(os.environ["PRIVACY_OS_TEST_ETC"])
SYSTEM_PROFILE_FILE = SYSTEM_ETC / "profile"
# Written and removed only by ./install.sh --enforce-from-boot / --start-open. Read before
# the administrator's own file, which wins — and which nothing of ours ever writes.
SYSTEM_INSTALLER_CONFIG = SYSTEM_ETC / "installer.yaml"
SYSTEM_LOCAL_CONFIG = SYSTEM_ETC / "local.yaml"

PROFILES = ("preview", "development", "production")


def _xdg(var: str, default: str) -> Path:
    value = os.environ.get(var)
    return Path(value) if value else Path.home() / default


def user_config_dir() -> Path:
    return _xdg("XDG_CONFIG_HOME", ".config") / "privacy-os"


def user_state_dir() -> Path:
    return _xdg("XDG_STATE_HOME", ".local/state") / "privacy-os"


def user_data_dir() -> Path:
    return _xdg("XDG_DATA_HOME", ".local/share")


def user_profile_file() -> Path:
    return user_config_dir() / "profile"


def user_desktop_installed() -> bool:
    """Whether THIS user has the desktop installed: their own record of changes, or their marker.

    A system profile on the machine (the network backend) says nothing about
    one user's desktop; current_profile() must not be used to answer this.
    """
    return (user_state_dir() / "desktop" / "manifest.json").is_file() or user_profile_file().is_file()


def user_files_installed() -> bool:
    """Whether the application and extension files are installed for this user. They stay
    after a rollback of the desktop settings, until the uninstaller removes them."""
    return (user_state_dir() / "installed-files.list").is_file()


def current_profile() -> str | None:
    """Installed profile, or None when nothing is installed.

    A system-wide marker (development/production) wins over the per-user
    preview marker.
    """
    for marker in (SYSTEM_PROFILE_FILE, user_profile_file()):
        try:
            value = marker.read_text(encoding="utf-8").strip()
        except OSError:
            continue
        if value in PROFILES:
            return value
    return None
