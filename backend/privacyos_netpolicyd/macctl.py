"""The MAC policy file and NetworkManager, for the engine.

NetworkManager randomises addresses; privacyos.macpolicy says how the policy is
written down. This part puts that file in place and makes three requests of
NetworkManager over the system bus: read your configuration again; what is
this interface; connect again what is connected on it. Each is a fixed call
whose only variable part is an interface name the engine has checked against
the interfaces that exist.

The file is replaced as a whole and never through a link. A link of that name
is how an administrator switches a file of NetworkManager's off
(NetworkManager.conf(5)); it is left alone and reported.

NetworkManager is never started by asking it: where it does not run, the file
is simply there for when it starts.

The service has one thread, and these requests wait on it. Each is given a
short time, and all the requests of one operation together not much more: a
NetworkManager that does not answer must not keep the status from the panel
or an emergency disconnect from being carried out.
"""

from __future__ import annotations

import contextlib
import copy
import errno
import os
import re
import stat
import time
from pathlib import Path

import gi
gi.require_version("Gio", "2.0")
from gi.repository import Gio, GLib  # noqa: E402

from privacyos import macpolicy  # noqa: E402

NM = "org.freedesktop.NetworkManager"
NM_PATH = "/org/freedesktop/NetworkManager"
PROPERTIES = "org.freedesktop.DBus.Properties"
RELOAD_CONFIGURATION = 1                 # NM_MANAGER_RELOAD_FLAG_CONF: the files, nothing else
TIMEOUT_MS = 1500                        # one request
BUDGET_SECONDS = 4.0                     # all the requests of one operation
MAX_SIZE = 64 * 1024
EXTERNAL = 0x80                          # NM_ACTIVATION_STATE_FLAG_EXTERNAL: configured by something else
AGENT_OWNED, NOT_SAVED = 0x1, 0x2        # secret flags: kept by the user's agent; asked for every time
# The secrets a connection on a Wi-Fi or Ethernet device can need, by the name of their
# flags (nm-settings-dbus(5)). Not every key that ends in "-flags" is about a secret.
_SECRET_FLAGS = {
    "802-11-wireless-security": ("leap-password-flags", "psk-flags", "wep-key-flags"),
    "802-1x": ("ca-cert-password-flags", "client-cert-password-flags", "password-flags",
               "password-raw-flags", "phase2-ca-cert-password-flags",
               "phase2-client-cert-password-flags", "phase2-private-key-password-flags",
               "pin-flags", "private-key-password-flags"),
    "pppoe": ("password-flags",),
    "macsec": ("mka-cak-flags",),
}
_HWADDR = re.compile(r"^[0-9A-Fa-f]{2}(:[0-9A-Fa-f]{2}){5,}\Z")
# NetworkManager's device types. A virtual Ethernet pair (20) is listed because
# "match-device=type:ethernet" in our file matches it too (tried with 1.54.3): its
# address follows the Ethernet policy whenever NetworkManager manages it.
_KINDS = {1: "ethernet", 2: "wifi", 20: "ethernet"}
_ABSENT = ("org.freedesktop.DBus.Error.ServiceUnknown", "org.freedesktop.DBus.Error.NameHasNoOwner")


def _words(error: GLib.Error) -> str:
    """The message of a bus error without "GDBus.Error:name: " in front of it."""
    name = Gio.DBusError.get_remote_error(error) if Gio.DBusError.is_remote_error(error) else None
    prefix = f"GDBus.Error:{name}: " if name else ""
    message = error.message or "no answer"
    return message[len(prefix):] if prefix and message.startswith(prefix) else message


class _NotRunning(Exception):
    """NetworkManager has no name on the bus."""


class MacControl:
    def __init__(self, connection, root: str | Path = "/", dropin: str = macpolicy.DROPIN,
                 clock=time.monotonic) -> None:
        self._connection = connection          # Gio.DBusConnection to the system bus, or None
        self._root = Path(root)
        self.path = self._root / dropin.lstrip("/")
        self._seen: tuple | None = None        # (what the file looked like, what it said)
        self._clock = clock
        self._until = 0.0                      # when the operation in progress has to be done
        self._within = 0                       # how deep inside operation()

    def usable(self) -> bool:
        """Is the directory NetworkManager reads additional configuration from there?"""
        return self.path.parent.is_dir()

    def scan_default(self) -> bool:
        """Whether scanning is randomised while there is no file of ours: what NetworkManager's
        other files come to. Read from the files — this is asked for every status the
        service gives, and no program is run for it."""
        return macpolicy.scan_default(self._root)

    def exempt(self, interface: str, kind: str, driver: str) -> bool | None:
        """Does NetworkManager's other configuration take this adapter out of address
        changes? (We repeat such exceptions ahead of our policy, so that they hold.)
        None: it cannot be told here — a way of matching that is not worked out, or an
        exception with an exception of its own."""
        try:
            specs = macpolicy.driver_exceptions(self._root)
        except macpolicy.MacPolicyError:
            return None
        verdicts = [_exempted(spec.split(","), interface, kind, driver) for spec in specs]
        if True in verdicts:
            return True
        return None if None in verdicts else False

    # ── the file ──────────────────────────────────────────────────────────
    def _ordinary(self) -> os.stat_result | None:
        """The file's lstat; None: there is none; MacPolicyError: something else is there."""
        try:
            info = os.lstat(self.path)
        except FileNotFoundError:
            return None
        if not stat.S_ISREG(info.st_mode):
            raise macpolicy.MacPolicyError(
                f"{self.path} is not an ordinary file (a link of that name switches the file off): "
                "it is left alone")
        return info

    def _read(self) -> dict:
        try:
            descriptor = os.open(self.path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise macpolicy.MacPolicyError(f"{self.path} is not an ordinary file") from None
            raise
        try:
            info = os.fstat(descriptor)
            if not stat.S_ISREG(info.st_mode):
                raise macpolicy.MacPolicyError(f"{self.path} is not an ordinary file")
            if info.st_size > MAX_SIZE:
                raise macpolicy.MacPolicyError(f"{self.path} is too large to be a file of ours")
            data = os.read(descriptor, MAX_SIZE + 1)
        finally:
            os.close(descriptor)
        try:
            return macpolicy.parse(data.decode("utf-8"))
        except UnicodeDecodeError:
            raise macpolicy.MacPolicyError(f"{self.path} is not a text file") from None

    def policy(self) -> dict | None:
        """What our file says ({"wifi", "ethernet", "scan", "generations"}); None: no file.
        MacPolicyError: the file is not as we write it. Read again only when it changed."""
        info = self._ordinary()
        if info is None:
            self._seen = None
            return None
        looks = (info.st_ino, info.st_mtime_ns, info.st_size, info.st_ctime_ns)
        if self._seen is None or self._seen[0] != looks:
            try:
                outcome: dict | Exception = self._read()
            except macpolicy.MacPolicyError as exc:
                outcome = exc
            self._seen = (looks, outcome)
        outcome = self._seen[1]
        if isinstance(outcome, Exception):
            raise macpolicy.MacPolicyError(str(outcome))
        return copy.deepcopy(outcome)

    def write(self, settings: dict, generations: dict) -> None:
        """Put the policy in place: complete, or not at all."""
        content = macpolicy.render(settings, macpolicy.driver_exceptions(self._root), generations)
        if len(content.encode("utf-8")) > MAX_SIZE:
            raise macpolicy.MacPolicyError("the policy would be larger than a file of ours is read back")
        self._ordinary()                       # a link or a directory of that name stays
        # Not "*.conf": NetworkManager must never read the file while it is being written.
        temporary = self.path.with_name(f".{self.path.name}.new")
        try:
            os.unlink(temporary)               # what an interrupted write left behind
        except FileNotFoundError:
            pass
        descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                             0o644)
        try:
            try:
                os.fchmod(descriptor, 0o644)   # whatever the umask
                data = content.encode("utf-8")
                while data:
                    data = data[os.write(descriptor, data):]
                os.fsync(descriptor)
            finally:
                os.close(descriptor)
            os.replace(temporary, self.path)
        except BaseException:
            try:
                os.unlink(temporary)
            except OSError:
                pass
            raise
        self._seen = None
        try:                                   # the new name has to outlast a power cut too
            directory = os.open(self.path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
        except OSError:
            pass

    # ── NetworkManager ────────────────────────────────────────────────────
    def _begin(self) -> None:
        if not self._within:                   # inside operation(): the limit is already running
            self._until = self._clock() + BUDGET_SECONDS

    @contextlib.contextmanager
    def operation(self):
        """Everything asked of NetworkManager inside shares one time limit: an operation of
        the service is several questions, and the service has one thread."""
        if not self._within:
            self._until = self._clock() + BUDGET_SECONDS
        self._within += 1
        try:
            yield
        finally:
            self._within -= 1

    def _call(self, path: str, interface: str, method: str, parameters: GLib.Variant | None,
              reply: str):
        if self._connection is None:
            raise _NotRunning()
        left = int((self._until - self._clock()) * 1000)
        if left <= 0:
            # Not "did not answer": this was never asked, and will not be done later.
            raise RuntimeError("NetworkManager was not asked: the time for this operation was "
                               "used up by its earlier answers")
        try:
            answer = self._connection.call_sync(
                NM, path, interface, method, parameters, GLib.VariantType(reply),
                Gio.DBusCallFlags.NO_AUTO_START, min(TIMEOUT_MS, left), None)
        except GLib.Error as exc:
            if Gio.DBusError.is_remote_error(exc) and Gio.DBusError.get_remote_error(exc) in _ABSENT:
                raise _NotRunning() from None
            if exc.matches(Gio.io_error_quark(), Gio.IOErrorEnum.TIMED_OUT):
                raise RuntimeError("NetworkManager did not answer in time") from None
            raise RuntimeError(_words(exc)) from None
        return answer.unpack()

    def reload(self) -> bool:
        """Have NetworkManager read its configuration files again. False: it is not running.
        Nothing is disconnected by this; an interface uses what changed when it next connects."""
        self._begin()
        try:
            self._call(NM_PATH, NM, "Reload", GLib.Variant("(u)", (RELOAD_CONFIGURATION,)), "()")
        except _NotRunning:
            return False
        return True

    def device(self, name: str) -> dict | None:
        """What NetworkManager says about an interface, or None where it does not know it
        (or does not run):

            kind           wifi | ethernet | other
            managed        NetworkManager looks after it
            connected      a saved connection is active on it
            external       that connection was not made by NetworkManager: something else
                           configured the interface, and NetworkManager only lists it
            connection     that connection's name, "" if none
            own_address    what that connection sets as its address itself, "" if nothing —
                           then the policy, a default, does not decide it
            own_stable_id  that connection sets itself what addresses are derived from
            user_only      why only its user can make that connection, "" if anybody
                           NetworkManager lets can: this service is root, and is neither
                           asked for a password kept in a user's session nor bound, as
                           that user's own connection is, to the user being logged in
            driver         the kernel driver, "" if not known

        and, for reactivate(), which device and which saved connection this was about.
        """
        self._begin()
        try:
            (path,) = self._call(NM_PATH, NM, "GetDeviceByIpIface", GLib.Variant("(s)", (name,)), "(o)")
        except _NotRunning:
            return None
        except RuntimeError as exc:
            if "No device found" in str(exc):
                return None
            raise
        try:
            (properties,) = self._call(path, PROPERTIES, "GetAll", GLib.Variant("(s)", (NM + ".Device",)),
                                       "(a{sv})")
            kind = _KINDS.get(int(properties["DeviceType"]), "other")
            managed, active = properties["Managed"], properties["ActiveConnection"]
            if not isinstance(managed, bool) or not isinstance(active, str):
                raise KeyError("Managed")
            answer = {"kind": kind, "managed": managed, "connected": active not in ("", "/"),
                      "external": False, "connection": "", "own_address": "", "own_stable_id": False,
                      "user_only": "",
                      "driver": str(properties.get("Driver") or ""),
                      "_device": path, "_saved": ""}
            if answer["connected"]:
                (state,) = self._call(active, PROPERTIES, "GetAll",
                                      GLib.Variant("(s)", (NM + ".Connection.Active",)), "(a{sv})")
                saved = state["Connection"]
                if not isinstance(saved, str) or saved in ("", "/"):
                    raise KeyError("Connection")
                answer["_saved"] = saved
                answer["external"] = bool(int(state.get("StateFlags", 0)) & EXTERNAL)
                (settings,) = self._call(saved, NM + ".Settings.Connection", "GetSettings", None,
                                         "(a{sa{sv}})")
                general = settings.get("connection", {})
                answer["connection"] = str(general.get("id", ""))
                answer["own_stable_id"] = bool(general.get("stable-id"))
                answer["own_address"] = _own_address(settings)
                answer["user_only"] = _user_only(settings)
        except _NotRunning:
            raise RuntimeError("NetworkManager is not running") from None
        except (KeyError, TypeError, ValueError):
            raise RuntimeError(f"NetworkManager's answer about {name} is not understood") from None
        return answer

    def reactivate(self, device: dict) -> None:
        """Connect again what device() found connected: that saved connection, on that
        device, in one request. Nothing that is down, unmanaged or configured by something
        other than NetworkManager is connected by this."""
        if not isinstance(device, dict) or not device.get("_device"):
            raise RuntimeError("not something NetworkManager was asked about")
        if not device.get("managed"):
            raise RuntimeError("the interface is not managed by NetworkManager")
        if not device.get("connected") or not device.get("_saved"):
            raise RuntimeError("the interface is not connected")
        if device.get("external"):
            raise RuntimeError("the interface was configured by something other than NetworkManager")
        if device.get("user_only"):
            raise RuntimeError(f"only its user can make that connection ({device['user_only']})")
        self._begin()
        try:
            self._call(NM_PATH, NM, "ActivateConnection",
                       GLib.Variant("(ooo)", (device["_saved"], device["_device"], "/")), "(o)")
        except _NotRunning:
            raise RuntimeError("NetworkManager is not running") from None


def _own_address(settings: dict) -> str:
    """What a saved connection sets as its hardware address itself; "" if nothing."""
    for section in ("802-11-wireless", "802-3-ethernet"):
        values = settings.get(section, {})
        if values.get("assigned-mac-address"):
            return str(values["assigned-mac-address"])
        if values.get("cloned-mac-address"):
            return "an address of its own"
    # The older switch for Wi-Fi: 0 leaves it to the defaults, 1 never, 2 always.
    older = settings.get("802-11-wireless", {}).get("mac-address-randomization", 0)
    return {1: "never randomised", 2: "always random"}.get(older, "")


def _user_only(settings: dict) -> str:
    """Why only its user can make a saved connection; "" if NetworkManager can by itself."""
    if settings.get("connection", {}).get("permissions"):
        return "it is a connection of one user's alone"
    found = 0
    for section, keys in _SECRET_FLAGS.items():
        values = settings.get(section, {})
        for key in keys:
            if isinstance(values.get(key), int):
                found |= values[key]
    if found & AGENT_OWNED:
        return "its password is kept by your session, not by NetworkManager"
    if found & NOT_SAVED:
        return "its password is not saved: it is asked for every time"
    return ""


def _pattern(text: str) -> re.Pattern:
    """A name with * and ? in it, as NetworkManager matches interface names: "simple
    globbing", no ranges, no escaping."""
    return re.compile("".join(".*" if char == "*" else "." if char == "?" else re.escape(char)
                              for char in text) + r"\Z")


def _matches(part: str, interface: str, kind: str, driver: str) -> bool | None:
    """Does one part of a match-device list name this adapter? None: not worked out here.
    NetworkManager.conf(5), "Device List Format"."""
    if part == "*":
        return True
    if _HWADDR.match(part):
        return None                            # the permanent hardware address
    form, colon, value = part.partition(":")
    if not colon:
        return interface == part               # a bare name: that interface, no globbing
    if form == "interface-name" and value:
        if value.startswith("="):
            return interface == value[1:]      # taken literally
        return bool(_pattern(value[1:] if value.startswith("~") else value).match(interface))
    if form == "driver" and value and "/" not in value:
        return bool(driver) and driver == value            # exactly; with a version: not worked out
    if form == "type" and value in ("wifi", "ethernet"):
        return kind == value
    return None                                # mac:, s390-subchannels:, dhcp-plugin:, driver:N/V, …


def _exempted(parts: list[str], interface: str, kind: str, driver: str) -> bool | None:
    """Does a whole match-device list name this adapter? An "except:" part that matches
    wins over everything; a list of nothing but such parts names every other adapter."""
    negative = [_matches(part[len("except:"):], interface, kind, driver)
                for part in parts if part.startswith("except:")]
    positive = [_matches(part, interface, kind, driver) for part in parts if not part.startswith("except:")]
    if True in negative:
        return False
    named = True if not positive else True if True in positive else None if None in positive else False
    if named is False:
        return False
    return None if None in negative else named
