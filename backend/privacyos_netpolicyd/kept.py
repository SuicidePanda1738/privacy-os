"""Lasting permissions on disk, for after a restart of the computer.

Off unless network.permissions_persist_across_reboot is switched on: by default
every permission ends with the restart and nothing about permissions is
written to disk. Switched on, the permissions given without an end to an
application or a system service (Engine.lasting_permissions) are written to a
file in the service's state directory at every change, and taken up again at
the next start — before a mode is enforced, so that the first ruleset already
holds them.

The file can only ever grant. Two things follow.

Whatever is wrong with it — not root's, writable by others, a link, damaged,
one entry the engine would not have written — the answer is the default: no
permission. The engine checks every entry like a request from outside.

And it must never hold more than is in force. When a change cannot be saved,
the older file is removed, so that a permission taken back cannot come back
from it; if it cannot even be removed, the owner is told what would return.
What is called "kept" is what is known to be on disk, not what ought to be.

The service's own state (statefile.py, under /run) is something else: it holds
everything, temporary permissions included, lives in memory and is gone after
a restart of the computer. Where it was resumed it is newer than this file
and wins.
"""

from __future__ import annotations

import errno
import json
import os
import stat
from pathlib import Path

VERSION = 1
MAX_SIZE = 256 * 1024          # thousands of entries; anything larger is not ours


class KeptError(Exception):
    """The file is there and cannot be used. The message says why."""


class OtherProfile(KeptError):
    """Written under another profile: not damage, and not carried over."""


class KeptPermissions:
    def __init__(self, path: str | Path, profile: str, owner: int | None = None) -> None:
        self.path, self.profile = Path(path), profile
        self.owner = os.geteuid() if owner is None else owner      # root, in the service
        self._unfinished = self.path.with_name(self.path.name + ".new")
        self._aside = self.path.with_name(self.path.name + ".unreadable")

    # ── reading ───────────────────────────────────────────────────────────
    def load(self) -> dict | None:
        """The saved permissions as {name: level}; None if there is no file.

        Only the file's shape is checked here. What the names and levels are worth is for
        the engine to say (Engine.adopt_permissions).
        """
        try:
            descriptor = os.open(self.path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
        except FileNotFoundError:
            return None
        except OSError as exc:
            raise KeptError(f"it cannot be opened ({exc.strerror or exc})") from None
        try:
            info = os.fstat(descriptor)
            if not stat.S_ISREG(info.st_mode):
                raise KeptError("it is not an ordinary file")
            if info.st_uid != self.owner:
                raise KeptError("it does not belong to the service")
            if info.st_mode & 0o022:
                raise KeptError("it can be written by others")
            if info.st_size > MAX_SIZE:
                raise KeptError("it is too large to be what the service wrote")
            data = os.read(descriptor, MAX_SIZE + 1)
        except OSError as exc:
            raise KeptError(f"it cannot be read ({exc.strerror or exc})") from None
        finally:
            os.close(descriptor)
        try:
            saved = json.loads(data.decode("utf-8"))
        except (ValueError, RecursionError):
            raise KeptError("it is not what the service wrote") from None
        if not isinstance(saved, dict) or isinstance(saved.get("version"), bool) \
                or saved.get("version") != VERSION:
            raise KeptError("its layout is not known")
        profile = saved.get("profile")
        if not isinstance(profile, str):
            raise KeptError("it does not say which profile wrote it")
        if profile != self.profile:
            raise OtherProfile(f"written under the {profile!r} profile, this is {self.profile!r}")
        permissions = saved.get("permissions")
        if not isinstance(permissions, dict) or not all(
                isinstance(name, str) and isinstance(level, str) for name, level in permissions.items()):
            raise KeptError("its permissions are not a list of names and levels")
        return permissions

    # ── writing ───────────────────────────────────────────────────────────
    def _settle(self) -> None:
        """Force the directory to disk: a new name, or a name that is gone, has to survive
        a power cut like the file's content does."""
        descriptor = os.open(self.path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        try:
            os.fsync(descriptor)
        finally:
            os.close(descriptor)

    def save(self, permissions: dict[str, str]) -> None:
        """Replace the file in one step; with nothing to keep, there is no file. Raises OSError."""
        if not permissions:
            self.discard()
            return
        data = (json.dumps({"version": VERSION, "profile": self.profile,
                            "permissions": dict(sorted(permissions.items()))}, indent=1) + "\n").encode("utf-8")
        if len(data) > MAX_SIZE:
            # Written all the same it would be refused as too large at the next start.
            raise OSError(errno.EFBIG, "there are more permissions than can be kept")
        try:
            os.unlink(self._unfinished)                # left by a crash, or put there: never written into
        except OSError:
            pass                                       # not there; or creating it below fails and says why
        try:
            # O_EXCL: a new file of ours or nothing — never a link, never somebody's file.
            descriptor = os.open(self._unfinished,
                                 os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
            try:
                written = 0
                while written < len(data):
                    written += os.write(descriptor, data[written:])
                os.fsync(descriptor)
            finally:
                os.close(descriptor)
            os.replace(self._unfinished, self.path)
        except OSError:
            try:
                os.unlink(self._unfinished)
            except OSError:
                pass
            raise
        self._settle()

    def _settled(self) -> None:
        """_settle() after a removal: the name is gone whether or not that could be forced."""
        try:
            self._settle()
        except OSError:
            pass

    def discard(self) -> bool:
        """Remove the file, for good. True if there was one. Raises OSError if it cannot be removed."""
        try:
            os.unlink(self.path)
        except FileNotFoundError:
            return False
        self._settled()
        return True

    def discard_all(self) -> bool:
        """Remove the file and what may lie next to it (an unfinished one, one put aside).
        True if there was anything. Each is tried; raises the first OSError afterwards."""
        found, failure = False, None
        for path in (self.path, self._unfinished, self._aside):
            try:
                os.unlink(path)
                found = True
            except FileNotFoundError:
                pass
            except OSError as exc:
                failure = failure or exc
        if found:
            self._settled()
        if failure is not None:
            raise failure
        return found

    def set_aside(self) -> str:
        """Take a file that could not be used out of the way. Returns what was done with it.

        An ordinary file is kept next to it for whoever wants to look, readable by its owner
        only; anything else (a link, for one) is removed.
        """
        try:
            ordinary = stat.S_ISREG(os.lstat(self.path).st_mode)
        except OSError:
            return "it is no longer there"
        try:
            if ordinary:
                os.replace(self.path, self._aside)
            else:
                os.unlink(self.path)
        except OSError as exc:
            try:
                os.unlink(self.path)
            except OSError:
                return f"it could not be moved out of the way ({exc.strerror or exc}) and is still there"
            ordinary = False
        if ordinary:
            try:                                   # moved: whatever follows, that is what happened
                descriptor = os.open(self._aside, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
                try:
                    os.fchmod(descriptor, 0o600)
                finally:
                    os.close(descriptor)
            except OSError:
                pass
        self._settled()
        return f"it was put aside as {self._aside.name}" if ordinary else "it was removed"


def _count(number: int) -> str:
    return f"{number} permission" + ("" if number == 1 else "s")


def start(engine, kept: KeptPermissions, *, keep: bool, resumed: bool) -> str:
    """Once at start, after the state of an earlier run of the service was (or was not)
    resumed and before a mode is enforced. Returns a line for the log, or "".

    keep     network.permissions_persist_across_reboot
    resumed  the service's own state was taken over: it is newer than the file
    """
    from privacyos.policy.engine import EngineError

    engine.keeps_permissions, engine.kept_on_disk, engine.keeping_notice = False, {}, ""
    if not keep:
        try:
            # Left from a time when keeping was on. It must not lie in wait for the day
            # the setting is switched on again.
            if kept.discard_all():
                return ("permissions are not kept across a restart "
                        "(permissions_persist_across_reboot is off): what was saved earlier was removed")
        except Exception as exc:
            reason = getattr(exc, "strerror", None) or str(exc) or type(exc).__name__
            engine.keeping_notice = (
                f"Permissions saved at an earlier time could not be removed ({reason}). They are not "
                "used while keeping is off, and would be taken up if it were switched on.")
            return engine.keeping_notice
        return ""

    message, problem = "", ""
    on_disk: dict | None = None            # what the file holds, as far as this run knows; None: not known
    if not resumed:
        on_disk = {}
        try:
            saved = kept.load()
            if saved:
                taken = engine.adopt_permissions(saved)
                on_disk = dict(saved)
                message = (f"{_count(taken)} kept from before the restart: on record again" if taken else
                           f"{_count(len(saved))} kept from before the restart: already on record")
        except OtherProfile as exc:
            # Refused under this profile at every start, removed or not: nothing of it can
            # come back here.
            try:
                kept.discard()
                message = f"permissions kept from before the restart are not carried over ({exc}): removed"
            except Exception as failure:
                reason = getattr(failure, "strerror", None) or str(failure)
                message = (f"permissions kept from before the restart are not carried over ({exc}); the file "
                           f"could not be removed ({reason}) and is refused at every start under this profile")
        except Exception as exc:               # KeptError, EngineError — or something nobody foresaw
            problem = ("The permissions kept from before the restart could not be used, and none "
                       f"of them is in force: {exc}.")
            done = kept.set_aside()
            message = f"{problem} As for the file: {done}"
            if os.path.lexists(kept.path):
                on_disk = None                     # still there: refused today, perhaps not next time
    state = {"on_disk": on_disk, "failed": "", "problem": problem, "first": True}

    def sync() -> None:
        lasting = engine.lasting_permissions()
        known = state["on_disk"]
        if known is not None and lasting == known and not state["failed"]:
            return
        if not state["first"] and known is not None and lasting != known:
            state["problem"] = ""              # a permission was given or taken back since: it was read
        try:
            kept.save(lasting)
            state.update(on_disk=lasting, failed="")
        except Exception as exc:               # whatever it is: the change itself has been made
            reason = getattr(exc, "strerror", None) or str(exc) or type(exc).__name__
            try:
                # The older file would grant what has been taken back since. Removing it
                # needs no room on the disk.
                kept.discard()
                state.update(on_disk={}, failed=(
                    f"Permissions could not be saved for after a restart: {reason}. "
                    "None is kept now: as it stands every permission would end with it."))
            except Exception:
                if known is None:
                    state["failed"] = (
                        f"Permissions could not be saved for after a restart: {reason}. What is on disk "
                        "could not be removed either: if it can be read at the next start, it would be "
                        "on record again — including anything taken back since.")
                else:
                    stale = sorted(set(known) - set(lasting))
                    state["failed"] = (
                        f"Permissions could not be saved for after a restart: {reason}. What was saved "
                        "before could not be removed either: after a restart that older set would be "
                        "on record again"
                        + (f", including what has been taken back since ({', '.join(stale)})." if stale else "."))
        engine.keeps_permissions = not state["failed"]
        engine.kept_on_disk = dict(state["on_disk"] or {})
        engine.keeping_notice = " ".join(note for note in (state["problem"], state["failed"]) if note)

    # Before the listeners already there: the service announces every change to the panel
    # and the application, and what it announces has to include how the save went.
    engine.on_change(sync, first=True)
    engine.keeps_permissions, engine.kept_on_disk = True, dict(on_disk or {})
    engine.keeping_notice = problem
    sync()
    state["first"] = False
    return message
