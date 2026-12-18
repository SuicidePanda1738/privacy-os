"""Small helpers shared by the probes. Read-only by construction."""

from __future__ import annotations

import os
import pwd
import shutil
import subprocess
from pathlib import Path

# Probes run external commands in the C locale so output can be parsed
# regardless of the user's language.
_ENV = dict(os.environ, LC_ALL="C", LANG="C")


def read_text(path: str | Path, default: str | None = None) -> str | None:
    try:
        return Path(path).read_text(encoding="utf-8", errors="replace").strip()
    except OSError:
        return default


def read_int(path: str | Path, default: int | None = None) -> int | None:
    text = read_text(path)
    if text is None:
        return default
    try:
        return int(text, 0)
    except ValueError:
        return default


def have(command: str) -> bool:
    return shutil.which(command) is not None


def run(argv: list[str], timeout: float = 5.0) -> tuple[int, str]:
    """Run a command and return (exit status, stdout).

    Never raises: a missing binary gives (127, ""), a timeout (124, "").
    stderr is discarded; probes only interpret documented stdout formats.
    """
    try:
        result = subprocess.run(
            argv, env=_ENV, timeout=timeout, check=False,
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            stdin=subprocess.DEVNULL, text=True, errors="replace",
        )
    except FileNotFoundError:
        return 127, ""
    except subprocess.TimeoutExpired:
        return 124, ""
    except OSError:
        return 126, ""
    return result.returncode, result.stdout


def human_bytes(count: float) -> str:
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if abs(count) < 1024 or unit == "TiB":
            return f"{count:.0f} {unit}" if unit == "B" else f"{count:.1f} {unit}"
        count /= 1024
    return f"{count:.1f} TiB"


def human_rate(bytes_per_second: float) -> str:
    return human_bytes(bytes_per_second) + "/s"


def invoking_user(env: dict | None = None) -> tuple[str, int] | None:
    """The desktop user behind a sudo or pkexec invocation, as (name, uid); else None.

    Root has no desktop session of its own. Anything that describes a session
    (user units, session bus, dconf, files under the home directory) has to be
    asked of this user, never of root.
    """
    env = os.environ if env is None else env
    user, uid = env.get("SUDO_USER"), env.get("SUDO_UID")
    if user and uid and uid.isdigit() and int(uid) != 0:
        return user, int(uid)
    if user or uid:
        return None                            # sudo said something, and it names no desktop user
    # pkexec (the helper behind the Privacy Services page) names its caller by number only.
    uid = env.get("PKEXEC_UID", "")
    if not uid.isdigit() or int(uid) == 0:
        return None
    try:
        return pwd.getpwuid(int(uid)).pw_name, int(uid)
    except (KeyError, OverflowError):
        return None


def session_argv(user: str, uid: int, argv: list[str],
                 extra_env: dict[str, str] | None = None) -> list[str]:
    """Command line that runs argv as `user`, attached to that user's session."""
    runtime = f"/run/user/{uid}"
    env = {"XDG_RUNTIME_DIR": runtime,
           "DBUS_SESSION_BUS_ADDRESS": f"unix:path={runtime}/bus",
           "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
           "LC_ALL": "C"}
    try:
        env["HOME"] = pwd.getpwuid(uid).pw_dir
    except KeyError:
        pass
    env.update(extra_env or {})
    return ["runuser", "-u", user, "--", "env", *[f"{k}={v}" for k, v in env.items()], *argv]
