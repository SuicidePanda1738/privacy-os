"""The policy engine: turns user decisions into a firewall policy and keeps it in force.

The engine owns the decisions (mode, application permissions, maintenance
window) and nothing else. It reaches the outside world through four ports it
is given:

    firewall   policy.firewall.Firewall         kernel ruleset
    links      set_enabled(name, bool), names(), bridges()
    radios     set_enabled(kind, bool), kinds()
    apps       cgroups(app_id), known(), exists(cgroup)
    watchdog   arm(seconds, restore), disarm()   (optional; see "timed rollback")

so the same engine runs against the real system, inside the test namespace,
and against recorders in unit tests.

Rules it keeps:

* Order of operations is always "block, then switch off": a restrictive
  ruleset is loaded before interfaces or radios are touched.
* A mode change that cannot be loaded does not happen; the previous mode
  stays in force and the caller gets the error.
* `enforced` in status() is true only if the kernel still holds exactly the
  ruleset of the current decisions (firewall.verify()), never because a load
  was merely attempted.
* Time-limited things (temporary permissions, maintenance) are given to the
  kernel as timeouts, so they end even if this process is gone; tick() then
  only brings the bookkeeping in line.
* Timed rollback (settings["rollback"]["confirm_timeout_seconds"], used on
  development machines): a change that can cut the connection — a mode change
  or an emergency disconnect — is on trial. Unless confirm_change() arrives in
  time, the engine returns to the last confirmed mode and switches back on
  what it switched off. Before the change is made the watchdog is armed with
  the same restore point; it is an independent timer outside this process
  that fires a little later, in case this process can no longer act.
"""

from __future__ import annotations

import contextlib
import copy
import math
import re
import time
import sys

from .. import __version__, macpolicy
from ..probe import apps as appprobe
from .firewall import FirewallError
from .model import (MAX_TIMEOUT, MODES, Grant, Policy, PolicyError, Tunnel, check_address,
                    check_cgroup, check_interface, check_stub, check_subnet)

LEVELS = ("blocked", "local", "internet", "vpn")
RADIO_KINDS = ("wifi", "bluetooth", "cellular")
CAPABILITIES = ("set-mode", "maintenance", "emergency", "interfaces", "radios",
                "app-permissions", "confirm", "deactivate", "reach")
MAX_REACH = 1024           # cgroups one reach() question may name
_WIDEST_FIRST = ("internet", "vpn", "local", "dns")
WATCHDOG_MARGIN = 20       # seconds the independent timer waits beyond our own deadline
STATE_VERSION = 1          # layout of export_state()
_APP_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._@+-]{0,199}\Z")
_INTERNET = {"none": "open", "silent": "blocked", "local": "blocked",
             "controlled": "controlled", "vpn": "vpn"}


def _expressible(interface: str) -> bool:
    """Whether an interface name can be written into a rule. Odd names are still switched off."""
    try:
        check_interface(interface)
        return True
    except PolicyError:
        return False


def _writable(cgroup: str) -> bool:
    """Whether a cgroup path can be written into a rule.

    The paths come from the running system, where any user can create a
    directory below their own app.slice. One that cannot be written gets no
    permission (it stays denied); it must not make the whole policy invalid.
    """
    try:
        check_cgroup(cgroup)
        return True
    except PolicyError:
        return False


class EngineError(Exception):
    """A request was refused or could not be carried out. The message is for the user."""


class _Permission:
    def __init__(self, level: str, expires: float | None, until_exit: bool,
                 until_reboot: bool = False) -> None:
        self.level, self.expires, self.until_exit = level, expires, until_exit
        self.until_reboot = until_reboot      # asked for "until the computer restarts": never kept
        self.seen_running = False

    @property
    def lasting(self) -> bool:
        """Given without an end of any kind."""
        return self.expires is None and not self.until_exit and not self.until_reboot


# Services whose names are made up when they start: what `systemd-run` calls a command
# (run-u1234.service, run-p<pid>-i<n>.service, run-r<hex>.service) and what an application
# started over D-Bus is called (dbus-:1.42-org.example.App@0.service).
_MADE_UP_SERVICE = re.compile(r"^(run-.*|dbus-:.*)\.service\Z", re.DOTALL)


def outlasts_a_restart(app_id: str) -> bool:
    """Does this name mean the same thing after the computer restarted?

    An application's id and a service's unit name do. A scope's name — a terminal tab, a
    command started by hand — is made up when it starts: later it names nothing, or
    whatever happens to be given the same one. So are the names of some services, and
    other kinds of unit (a slice, a socket) are not what a permission is kept for.
    """
    if not app_id.startswith("unit:"):
        return True
    unit = app_id[5:]
    return unit.endswith(".service") and not _MADE_UP_SERVICE.match(unit)


class Engine:
    def __init__(self, *, firewall, links, radios, apps, settings: dict,
                 clock=time.time, profile: str = "development", watchdog=None,
                 tunnels=None, mac=None) -> None:
        self.firewall, self.links, self.radios, self.apps = firewall, links, radios, apps
        # Own copy: decisions made at run time (approved subnets) must not leak into the caller's.
        self.settings = {key: value if callable(value) else copy.deepcopy(value)
                         for key, value in settings.items()}
        self.clock, self.profile, self.watchdog = clock, profile, watchdog
        self._trial_deadline = 0.0
        self._restore: dict | None = None
        # What this engine can do; parts attached to it (the activity log) add their own.
        self.capabilities = list(CAPABILITIES)
        # Tunnel control (privacyos_netpolicyd.tunnel.TunnelControl), if tunnels are managed here.
        self.tunnels = tunnels
        if tunnels is not None:
            self.capabilities.append("vpn")
            if getattr(tunnels, "system_files", None) is not None:
                self.capabilities.append("vpn-system-import")
        # The MAC policy file and NetworkManager (privacyos_netpolicyd.macctl.MacControl),
        # where this service looks after address randomisation.
        self.mac = mac
        if mac is not None:
            self.capabilities.append("mac")
        self.mac_token = macpolicy.new_token   # what a new address is derived from, drawn each time
        self.mode = "none"
        self.resume_mode = "controlled"      # mode to restore after an explicit deactivation
        self.tunnel: Tunnel | None = None
        self.error = ""
        self._silence_gap = ""                # what Radio Silence could not switch off, if anything
        self.notice = ""                      # worth knowing, without bearing on what is enforced
        # Set by whatever keeps lasting permissions for after a restart of the computer
        # (privacyos_netpolicyd.kept), if anything does: is it working, what is on disk as
        # far as it knows, and what went wrong.
        self.keeps_permissions = False
        self.kept_on_disk: dict[str, str] = {}
        self.keeping_notice = ""
        # Set by privacyos_netpolicyd.startup when the service starts without enforcing what
        # is configured, because the recovery tool was used. It is about "no mode" only.
        self.held_notice = ""
        # Radios switched off when the computer started and held off for the moment after
        # (privacyos_netpolicyd.bootradios); None at every other start.
        self.boot_radios = None
        # Strict mode for MAC addresses (privacyos_netpolicyd.macguard); None where it is
        # off in the configuration or MAC randomisation is not offered.
        self.mac_guard = None
        self._maintenance_until = 0.0
        self._permissions: dict[str, _Permission] = {}
        self._signature = None
        self._followed: frozenset = frozenset()   # where the permission holders ran at the last load
        self._listeners: list = []

    # ── notifications ─────────────────────────────────────────────────────
    def on_change(self, callback, first: bool = False) -> None:
        """Call `callback` after every change. first: before the listeners already there —
        for one that updates what the others then report."""
        if first:
            self._listeners.insert(0, callback)
        else:
            self._listeners.append(callback)

    def _changed(self) -> None:
        # While a change is on trial, the independent timer's record follows every decision:
        # what it would resume has to be what this engine's own undo would give right now.
        if self._restore is not None and self.watchdog is not None:
            update = getattr(self.watchdog, "update", None)
            if update is not None:
                try:
                    update(self._timer_record())
                except Exception as exc:
                    self.notice = f"The rollback timer's record could not be brought up to date: {exc}"
        for callback in list(self._listeners):
            callback()

    def _hardware(self) -> list[str]:
        """The links Radio Silence switches off: those with hardware behind them.

        A tunnel, a bridge or another virtual interface sends nothing without
        hardware, and taking one down destroys its routes, which nobody puts
        back: after an undo, traffic meant for a tunnel would go direct.
        Where the port cannot tell hardware from the rest, every link counts.
        """
        names = self.links.names()
        physical = getattr(self.links, "physical", None)
        return names if physical is None else [name for name in names if physical(name)]

    def _timer_record(self) -> dict:
        """What the independent timer is handed: the hardware to give back, and the decisions
        this engine would be left with after its own undo at this moment."""
        state = self.export_state()
        state.update(mode=self._restore["mode"], maintenance_until=0, trial=None)
        return {"mode": self._restore["mode"], "links": list(self._restore["links"]),
                "radios": list(self._restore["radios"]), "state": state}

    # ── policy construction ───────────────────────────────────────────────
    def _maintenance_left(self) -> int:
        return max(0, math.ceil(self._maintenance_until - self.clock()))

    def _active_permissions(self) -> dict[str, _Permission]:
        now = self.clock()
        return {app: p for app, p in self._permissions.items()
                if p.level != "blocked" and (p.expires is None or p.expires > now)}

    def _build(self, mode: str) -> tuple[Policy, tuple]:
        """The policy for `mode` under the current decisions, and its identity.

        The identity uses absolute expiry times, so it stays the same while
        only the remaining seconds of a temporary permission shrink.
        """
        now = self.clock()
        maintenance = self._maintenance_left() if mode != "silent" else 0
        effective = "controlled" if maintenance and mode == "local" else mode
        timed: list[tuple[str, str, float | None]] = []       # (cgroup, kind, absolute expiry)
        if mode != "silent":
            for app_id, permission in sorted(self._active_permissions().items()):
                kind = permission.level
                if maintenance and mode == "local" and kind == "internet":
                    kind = "local"            # the window is for package services, not for applications
                for cgroup in self.apps.cgroups(app_id):
                    if _writable(cgroup):
                        timed.append((cgroup, kind, permission.expires))
            if maintenance:
                for cgroup in self.settings.get("maintenance", {}).get("cgroups", []):
                    if self.apps.exists(cgroup):
                        timed.append((cgroup, "internet", self._maintenance_until))
            if timed:
                # The resolver may ask upstream exactly as long as someone is allowed out.
                expiries = [expiry for _, _, expiry in timed]
                longest = None if None in expiries else max(expiries)
                for cgroup in self.settings.get("resolver_cgroups", []):
                    if self.apps.exists(cgroup):
                        timed.append((cgroup, "dns", longest))
        seen: set[str] = set()
        grants = []
        for cgroup, kind, expiry in timed:
            if cgroup in seen:
                continue
            seen.add(cgroup)
            timeout = None if expiry is None else min(MAX_TIMEOUT, max(1, math.ceil(expiry - now)))
            grants.append(Grant(cgroup, kind, timeout))
        names = tuple(n for n in self.links.names() if _expressible(n))
        policy = Policy(
            mode=effective,
            local_subnets=tuple(self.settings.get("approved_local_subnets", [])),
            dns_servers=tuple(self._dns_servers()),
            grants=tuple(grants),
            tunnel=self.tunnel,
            devices=names if mode == "silent" else (),
            bridges=(tuple(b for b in self.links.bridges() if _expressible(b))
                     if self.settings.get("containers_internal") else ()),
            log_group=self.settings.get("log_group"),
            resolver_stubs=tuple(self._resolver_stubs()),
        )
        signature = (policy.mode, policy.local_subnets, policy.dns_servers, policy.tunnel,
                     policy.devices, policy.bridges, policy.log_group, policy.resolver_stubs,
                     tuple(sorted((c, k, e or 0.0) for c, k, e in timed if c in seen)))
        return policy, signature

    def _dns_servers(self) -> list[str]:
        """Configured upstream resolvers: a list, or a function returning the current one."""
        source = self.settings.get("dns_servers", [])
        servers = source() if callable(source) else source
        valid = []
        for server in servers:
            try:
                valid.append(str(check_address(server)))
            except PolicyError:
                continue                      # e.g. a link-local address with a zone
        return sorted(set(valid))

    def _resolver_stubs(self) -> list[str]:
        """Where the resolver answers on this computer. What is not such an address is
        left out: a slip in the configuration must not keep a mode from being enforced."""
        valid = []
        for stub in self.settings.get("resolver_stubs", []):
            try:
                valid.append(str(check_stub(stub)))
            except PolicyError:
                continue
        return sorted(set(valid))

    def _apply(self, mode: str, force: bool = False) -> None:
        """Load the policy for `mode`. Raises EngineError and changes nothing if it cannot load."""
        try:
            where = self._where()
            policy, signature = self._build(mode)
            if not force and signature == self._signature:
                self._followed = where
                return
            applied = self.firewall.apply(policy)
        except PolicyError as exc:
            raise EngineError(f"The policy is not valid: {exc}") from exc
        except FirewallError as exc:
            self.error = str(exc)
            raise EngineError(f"The firewall could not be loaded: {exc}") from exc
        self._signature = signature
        self._followed = where
        self.error = applied.degraded

    def _where(self) -> frozenset:
        """Which cgroups the holders of a permission run in at this moment. (Taken before
        the policy is built: a scope that appears in between is then seen as new by
        follow(), not taken for one the rules already know.)"""
        return frozenset((app_id, cgroup) for app_id in self._active_permissions()
                         for cgroup in self.apps.cgroups(app_id))

    # ── timed rollback ────────────────────────────────────────────────────
    def _trial_seconds(self) -> int:
        return int(self.settings.get("rollback", {}).get("confirm_timeout_seconds", 0) or 0)

    def _begin_trial(self) -> bool:
        """Put the coming change on trial. Returns True if this call started the trial."""
        seconds = self._trial_seconds()
        if seconds <= 0:
            return False
        started = self._restore is None
        if started:
            self._restore = {
                "mode": self.mode,
                "links": [n for n in self._hardware() if self.links.enabled(n)],
                "radios": [k for k in self.radios.kinds() if self.radios.enabled(k)],
            }
        self._trial_deadline = self.clock() + seconds
        if self.watchdog is not None:
            try:
                self.watchdog.arm(seconds + WATCHDOG_MARGIN, self._timer_record())
            except Exception as exc:
                if started:
                    self._restore, self._trial_deadline = None, 0.0
                raise EngineError("The rollback timer could not be armed, so the change "
                                  f"was not made: {exc}") from exc
        return started

    def _disarm(self) -> str:
        """Stop the independent timer. Returns what went wrong, if anything."""
        if self.watchdog is None:
            return ""
        try:
            self.watchdog.disarm()
        except Exception as exc:
            return (f"The rollback timer could not be stopped ({exc}); it may still undo "
                    "the last change.")
        return ""

    def _end_trial(self) -> None:
        self._restore, self._trial_deadline = None, 0.0
        self.notice = self._disarm()

    def confirm_change(self) -> None:
        """Keep the change that is on trial."""
        if self._restore is None:
            return
        self._end_trial()
        self._changed()

    def revert_change(self) -> None:
        """Return to the state before the change on trial. Firewall first, then hardware."""
        restore = self._restore
        if restore is None:
            return
        self._restore, self._trial_deadline = None, 0.0
        self._maintenance_until = 0.0
        problem = ""
        try:
            if restore["mode"] == "none":
                self.firewall.remove()
                self.mode, self._signature, self.error = "none", None, ""
            else:
                self.mode = restore["mode"]
                self._apply(self.mode, force=True)
        except (FirewallError, EngineError) as exc:
            problem = str(exc)
        # Radios before links: a Wi-Fi link cannot be brought up while its radio is blocked.
        # Whatever does not come back is noted and the rest still does; nothing may leave
        # this half done with the independent timer still running.
        stuck = []
        # Back into Radio Silence nothing is switched on: what was on when the trial began, or
        # what the hold switched off meanwhile, stays off.
        give_back = () if restore["mode"] == "silent" else (
            (self.radios, restore["radios"]), (self.links, restore["links"]))
        for port, items in give_back:
            for item in items:
                try:
                    known = port.kinds() if port is self.radios else port.names()
                    if item in known and not port.enabled(item):
                        port.set_enabled(item, True)
                except Exception as exc:
                    stuck.append(f"{item}: {exc}")
        notes = [self._disarm()]
        if stuck:
            notes.insert(0, "Not switched back on: " + "; ".join(stuck) + ".")
        self.error = problem
        self.notice = " ".join(note for note in notes if note)
        self._changed()

    def _rollback_left(self) -> int:
        if self._restore is None:
            return 0
        return max(1, math.ceil(self._trial_deadline - self.clock()))   # 0 only when nothing is on trial

    # ── modes ─────────────────────────────────────────────────────────────
    def set_mode(self, mode: str) -> None:
        if mode not in MODES:
            raise EngineError(f"Unknown mode: {mode!r}")
        if mode == "vpn" and self.tunnel is None:
            raise EngineError("VPN Only needs a configured tunnel; none is configured.")
        previous_until = self._maintenance_until
        self._maintenance_until = 0.0
        started = self._begin_trial()
        try:
            self._apply(mode, force=True)
        except EngineError:
            self._maintenance_until = previous_until
            if started:
                self._end_trial()
            raise
        self.mode = mode
        self._silence_gap = ""
        self.notice = ""
        if mode == "silent":
            problems = self._switch_everything_off()
            if problems:                      # known at once; the hold retries on every pass
                self._silence_gap = "Not switched off: " + "; ".join(problems)
        self._changed()

    def deactivate(self) -> None:
        """Remove our tables and remember the mode for the desktop's on/off control."""
        try:
            self.firewall.remove()
        except FirewallError as exc:
            self.error = str(exc)
            raise EngineError(str(exc)) from exc
        if self.mode in MODES:
            self.resume_mode = self.mode
        self.mode, self._signature, self._maintenance_until, self.error = "none", None, 0.0, ""
        if self._restore is not None:
            self._end_trial()
        self._changed()

    def _switch_everything_off(self) -> list[str]:
        problems = []
        for name in self._hardware():
            try:
                self.links.set_enabled(name, False)
            except Exception as exc:          # keep going: every other device still has to go down
                problems.append(f"{name}: {exc}")
        for kind in self.radios.kinds():
            try:
                self.radios.set_enabled(kind, False)
            except Exception as exc:
                problems.append(f"{kind}: {exc}")
        return problems

    def _hold_silence(self) -> bool:
        """Radio Silence is kept, not only entered: whatever came on since goes off again.

        An adapter plugged in later, a link brought up by another program, a
        radio switched on with the desktop's own control. What cannot be
        switched off is reported and the mode is not called enforced.
        Returns whether anything changed.
        """
        acted, problems = False, []
        for group, port in (("links", self.links), ("radios", self.radios)):
            try:
                items = self._hardware() if group == "links" else port.kinds()
            except Exception as exc:
                problems.append(f"{group}: {exc}")
                continue
            for item in items:
                try:
                    if port.enabled(item):
                        port.set_enabled(item, False)
                        acted = True
                        # A change on trial gives it back when it is reverted. The independent
                        # timer keeps the list it was armed with: it does not know this one.
                        if self._restore is not None and item not in self._restore[group]:
                            self._restore[group].append(item)
                except Exception as exc:
                    problems.append(f"{item}: {exc}")
        gap = "Not switched off: " + "; ".join(problems) if problems else ""
        different = gap != self._silence_gap
        self._silence_gap = gap
        return acted or different

    def emergency_disconnect(self) -> None:
        """Block all traffic, then disable every interface and radio, and stay in Radio Silence."""
        failure = ""
        try:
            self._begin_trial()
        except EngineError:
            pass                              # an emergency does not wait for its own undo
        try:
            self.firewall.panic()
        except Exception as exc:              # whatever it is, the hardware still goes off
            failure = f"The firewall could not be loaded: {exc}"
        problems = self._switch_everything_off()
        self.mode, self._maintenance_until, self._signature = "silent", 0.0, None
        for app_id in [a for a, p in self._permissions.items() if p.expires is not None or p.until_exit]:
            del self._permissions[app_id]
        if not failure:
            try:
                self._apply("silent", force=True)
            except EngineError as exc:
                failure = str(exc)
        self.error = failure                  # the firewall's part: cleared when a ruleset loads
        # The hardware's part is retried on every tick, and its report goes when it succeeds.
        self._silence_gap = "Not switched off: " + "; ".join(problems) if problems else ""
        failure = f"{failure} {self._silence_gap}".strip()
        self._changed()
        if failure:
            raise EngineError(failure)

    # ── tunnels ───────────────────────────────────────────────────────────
    def _need_tunnels(self):
        if self.tunnels is None:
            raise EngineError("Tunnels are not managed on this system.")
        return self.tunnels

    def import_tunnel(self, name: str, text: str) -> list[str]:
        """Store a WireGuard configuration. Returns the hook settings that were dropped."""
        from .. import vpn
        tunnels = self._need_tunnels()
        try:
            config = vpn.parse(text)
            tunnels.store.save(name, config)
        except vpn.VpnError as exc:
            raise EngineError(str(exc)) from exc
        self._changed()
        return list(config.ignored)

    def list_system_tunnels(self) -> list[str]:
        from ..vpn import VpnError
        control = self._need_tunnels()
        if getattr(control, "system_files", None) is None:
            raise EngineError("Importing system WireGuard configurations is unavailable.")
        try:
            return control.system_files.names()
        except VpnError as exc:
            raise EngineError(str(exc)) from exc

    def import_system_tunnel(self, name: str) -> list[str]:
        from ..vpn import VpnError
        control = self._need_tunnels()
        if getattr(control, "system_files", None) is None:
            raise EngineError("Importing system WireGuard configurations is unavailable.")
        try:
            text = control.system_files.read(name)
        except VpnError as exc:
            raise EngineError(str(exc)) from exc
        return self.import_tunnel(name, text)

    def list_tunnels(self) -> list[dict]:
        tunnels = self._need_tunnels()
        active = self.tunnel.interface if self.tunnel else None
        listed = []
        for entry in tunnels.store.list():
            connected = entry["name"] == active
            handshake = 0
            if connected:
                try:                          # when the other side last answered; 0: not yet
                    handshake = int(tunnels.handshake(entry["name"]))
                except Exception:
                    handshake = 0
            listed.append(dict(entry, active=connected, handshake=handshake))
        return listed

    def remove_tunnel(self, name: str) -> None:
        from .. import vpn
        tunnels = self._need_tunnels()
        if self.tunnel is not None and self.tunnel.interface == name:
            raise EngineError("Disconnect the tunnel before removing it.")
        try:
            tunnels.store.remove(name)
        except vpn.VpnError as exc:
            raise EngineError(str(exc)) from exc
        self._changed()

    def connect_tunnel(self, name: str) -> None:
        from .. import vpn
        tunnels = self._need_tunnels()
        if self.tunnel is not None:
            raise EngineError(f"The tunnel {self.tunnel.interface} is connected; disconnect it first.")
        try:
            config = tunnels.up(name)
        except vpn.VpnError as exc:
            raise EngineError(str(exc)) from exc
        self.tunnel = Tunnel(name, tuple(config.endpoints))
        if self.mode != "none":
            try:
                self._apply(self.mode, force=True)
            except EngineError:
                self.tunnel = None
                tunnels.down(name)
                raise
        self._changed()

    def disconnect_tunnel(self) -> None:
        tunnels = self._need_tunnels()
        if self.tunnel is None:
            return
        if self.mode == "vpn":
            raise EngineError("Leave VPN Only first: in that mode nothing may leave outside the tunnel.")
        name = self.tunnel.interface
        tunnels.down(name)
        self.tunnel = None
        if self.mode != "none":
            self._apply(self.mode, force=True)
        self._changed()

    # ── maintenance ───────────────────────────────────────────────────────
    def start_maintenance(self, minutes: int) -> None:
        if self.mode in ("none", "silent"):
            raise EngineError("Maintenance needs Local Network Only, Controlled Internet or VPN Only.")
        limit = int(self.settings.get("maintenance", {}).get("max_minutes", 240))
        if isinstance(minutes, bool) or not isinstance(minutes, int) or not 1 <= minutes <= limit:
            raise EngineError(f"Maintenance lasts between 1 and {limit} minutes.")
        previous = self._maintenance_until
        self._maintenance_until = self.clock() + minutes * 60
        try:
            self._apply(self.mode, force=True)
        except EngineError:
            self._maintenance_until = previous
            raise
        self._changed()

    def stop_maintenance(self) -> None:
        if not self._maintenance_left():
            return
        self._maintenance_until = 0.0
        self._apply(self.mode, force=True)
        self._changed()

    # ── application permissions ───────────────────────────────────────────
    @staticmethod
    def _check_app_id(app_id) -> None:
        """A desktop application id, or "unit:<scope name>" for one single scope."""
        if isinstance(app_id, str) and app_id.startswith("unit:"):
            try:
                if "/" in app_id[5:]:
                    raise PolicyError("not a unit name")
                check_cgroup(app_id[5:])
                return
            except PolicyError:
                pass
        elif isinstance(app_id, str) and _APP_ID.match(app_id):
            return
        raise EngineError(f"Not an application id: {app_id!r}")

    def set_local_subnets(self, subnets) -> None:
        """Replace the subnets that count as the local network."""
        try:
            checked = sorted({str(check_subnet(subnet)) for subnet in subnets})
        except (PolicyError, TypeError) as exc:
            raise EngineError(str(exc)) from exc
        before = self.settings.get("approved_local_subnets", [])
        self.settings["approved_local_subnets"] = checked
        if self.mode != "none":
            try:
                self._apply(self.mode)
            except EngineError:
                self.settings["approved_local_subnets"] = before
                raise
        self._changed()

    def set_app_permission(self, app_id: str, level: str, options: dict) -> None:
        self._check_app_id(app_id)
        if level not in LEVELS:
            raise EngineError(f"Unknown permission level: {level!r}")
        unknown = set(options) - {"duration_minutes", "until"}
        if unknown:
            raise EngineError(f"Unknown option: {sorted(unknown)[0]}")
        expires, until_exit, until_reboot = None, False, False
        if "duration_minutes" in options:
            minutes = options["duration_minutes"]
            if isinstance(minutes, bool) or not isinstance(minutes, int) \
                    or not 1 <= minutes <= MAX_TIMEOUT // 60:
                raise EngineError(f"A temporary permission lasts 1 to {MAX_TIMEOUT // 60} minutes.")
            expires = self.clock() + minutes * 60
        if "until" in options:
            if options["until"] not in ("exit", "reboot"):
                raise EngineError('"until" is "exit" or "reboot".')
            until_exit = options["until"] == "exit"
            until_reboot = options["until"] == "reboot"
        before = self._permissions.get(app_id)
        if level == "blocked":
            self._permissions.pop(app_id, None)
        else:
            self._permissions[app_id] = _Permission(level, expires, until_exit, until_reboot)
        if self.mode != "none":
            try:
                self._apply(self.mode)
            except EngineError:
                if before is None:
                    self._permissions.pop(app_id, None)
                else:
                    self._permissions[app_id] = before
                raise
        self._changed()

    def lasting_permissions(self) -> dict[str, str]:
        """What would be worth keeping for after a restart of the computer: the permissions
        given without an end, to something whose name still means the same then."""
        return {app_id: permission.level for app_id, permission in self._permissions.items()
                if permission.lasting and outlasts_a_restart(app_id)}

    def adopt_permissions(self, saved) -> int:
        """Take up what lasting_permissions() gave before the computer restarted.

        All or nothing, and checked like a request from outside: one entry that cannot be
        what this engine would have written, and none is taken. A permission this run
        already holds is not replaced. Returns how many were taken up.
        """
        if not isinstance(saved, dict):
            raise EngineError("they are not a list of names and levels")
        for app_id, level in saved.items():
            self._check_app_id(app_id)
            if not outlasts_a_restart(app_id):
                raise EngineError(f"{app_id!r} is not a name that outlasts a restart")
            if not isinstance(level, str) or level not in LEVELS[1:]:
                raise EngineError(f"{app_id!r} has a level that does not exist")
        new = {app_id: level for app_id, level in saved.items() if app_id not in self._permissions}
        if not new:
            return 0
        for app_id, level in new.items():
            self._permissions[app_id] = _Permission(level, None, False)
        if self.mode != "none":
            try:
                self._apply(self.mode)
            except Exception:                  # a refusal, or anything unforeseen: none of them stays
                for app_id in new:
                    self._permissions.pop(app_id, None)
                raise
        self._changed()
        return len(new)

    def list_app_permissions(self) -> list[dict]:
        known = dict(self.apps.known())
        active = self._active_permissions()
        entries = []
        for app_id in sorted(set(known) | set(active)):
            permission = active.get(app_id)
            entries.append({
                "app_id": app_id,
                "name": known.get(app_id, app_id),
                "level": permission.level if permission else "blocked",
                "temporary": bool(permission and (permission.expires is not None or permission.until_exit)),
                "expires": int(permission.expires) if permission and permission.expires else 0,
                # What is on disk, with this level, as far as whoever keeps them knows — not
                # what ought to be there: a save may have failed, or not have happened yet.
                "kept": bool(permission and self.kept_on_disk.get(app_id) == permission.level),
                "running": bool(self.apps.cgroups(app_id)),
                # "inactive": no mode is enforced, so neither is this entry.
                "enforcement": "inactive" if self.mode == "none" else "enforced",
            })
        return entries

    def reach(self, subjects) -> list[str]:
        """What the rules in force give each of these: a cgroup (a path below the cgroup
        root), or an application ("app:" and its id).

        "unenforced": no mode is in force, nothing is blocked. "unknown": the rules in the
        kernel are not what was loaded. "blocked": no permission covers it. Otherwise the
        kind of the permission that does — its own, or that of a cgroup above it.

        The answer is for those who show "blocked" in green, so it errs towards "not
        blocked". A cgroup is judged by what the kernel was given — and by what is decided
        for it and merely not in the kernel at this moment because the thing is not
        running: a permission on record for a unit whose name is part of the path (a
        service a timer starts), and the package services while the maintenance window is
        open. Each of those is let out within a tick of starting.

        An application is judged by the cgroups it runs in at this moment — so a permission
        given to one of its scopes by name counts, which the list of application
        permissions does not show — and by the permission on record for it: one that is not
        running, or started a moment ago, has nothing in the kernel yet, and is still not
        "blocked" in the sense a page shows in green.
        """
        if not isinstance(subjects, (list, tuple)) or len(subjects) > MAX_REACH:
            raise EngineError(f"A list of at most {MAX_REACH} cgroups or applications is expected.")
        wanted: list[tuple[str, str]] = []
        for subject in subjects:
            try:
                if not isinstance(subject, str):
                    raise PolicyError("not a name")
                if subject.startswith("app:"):
                    if not _APP_ID.match(subject[4:]):
                        raise PolicyError("not an application id")
                    wanted.append(("app", subject[4:]))
                else:
                    wanted.append(("cgroup", check_cgroup(subject.removeprefix("/"))))
            except PolicyError:
                raise EngineError(f"Neither a cgroup nor an application: {subject!r}") from None
        applied = getattr(self.firewall, "applied", None)
        if self.mode == "none" or applied is None:
            return ["unenforced"] * len(wanted)
        if self.error or not self.firewall.verify()[0]:
            return ["unknown"] * len(wanted)
        silent = applied.effective.mode == "silent"
        grants = () if silent else applied.effective.grants

        def covering(path: str) -> set[str]:
            return {grant.kind for grant in grants
                    if path == grant.cgroup or path.startswith(grant.cgroup + "/")}

        on_record = {} if silent else {app_id.lower(): permission.level
                                       for app_id, permission in self._active_permissions().items()}
        # What is decided and not in the kernel at this moment, because the thing is not
        # running: a unit that holds a permission by its name (a service a timer starts),
        # and the package services while the maintenance window is open. Each is let out
        # within a tick of starting: none of them is "blocked".
        units = {} if silent else {app_id[5:]: permission.level
                                   for app_id, permission in self._active_permissions().items()
                                   if app_id.startswith("unit:")}
        window = () if silent or not self._maintenance_left() \
            else tuple(self.settings.get("maintenance", {}).get("cgroups", []))
        answers = []
        for what, name in wanted:
            if what == "cgroup":
                kinds = covering(name)
                kinds.update(units[part] for part in name.split("/") if part in units)
                if any(name == cgroup or name.startswith(cgroup + "/") for cgroup in window):
                    kinds.add("internet")
                # A unit of a session that is an application (a snap's service): the
                # permission is held under the application id its name stands for.
                app_id = appprobe.parse_cgroup(name).app_id
                if app_id and app_id.lower() in on_record:
                    kinds.add(on_record[app_id.lower()])
            else:
                kinds = set()
                for path in self.apps.cgroups(name):
                    kinds |= covering(path)
                if name.lower() in on_record:      # also where the kernel does not have it yet
                    kinds.add(on_record[name.lower()])
            answers.append(next((kind for kind in _WIDEST_FIRST if kind in kinds), "blocked"))
        return answers

    # ── hardware ──────────────────────────────────────────────────────────
    def set_interface_enabled(self, name: str, enabled: bool) -> None:
        if name not in self.links.names():
            raise EngineError(f"No such network interface: {name!r}")
        if enabled and self.mode == "silent":
            raise EngineError("Leave Radio Silence before switching an interface on.")
        self.links.set_enabled(name, bool(enabled))
        self._changed()

    def set_radio_enabled(self, radio: str, enabled: bool) -> None:
        if radio not in RADIO_KINDS or radio not in self.radios.kinds():
            raise EngineError(f"No such radio: {radio!r}")
        if enabled and self.mode == "silent":
            raise EngineError("Leave Radio Silence before switching a radio on.")
        self.radios.set_enabled(radio, bool(enabled))
        if enabled and self.boot_radios is not None:
            self.boot_radios.release()        # switched on by somebody: nothing is held off any more
        self._changed()

    # ── MAC address randomisation ─────────────────────────────────────────
    # The service does here what it is asked, when it is asked — and nothing later by
    # itself: no look at what became of a request, no telling NetworkManager again on its
    # rounds. (Independent reads found what each of those did: 40 seconds after a request
    # an interface was reconnected that its user had meanwhile disconnected.) The address
    # an interface uses is what the kernel says; the pages show that, nothing here claims it.
    _MAC_KIND = {"wifi": "Wi-Fi", "ethernet": "Ethernet"}

    def _need_mac(self):
        if self.mac is None:
            raise EngineError("MAC address randomisation is not managed on this system.")
        return self.mac

    def _mac_operation(self):
        """One time limit for all the requests an operation makes of NetworkManager: the
        service has one thread, and the status and an emergency disconnect wait on it."""
        operation = getattr(self.mac, "operation", None)
        return operation() if operation is not None else contextlib.nullcontext()

    def _no_mac_policy(self) -> dict:
        """What holds while there is no file of ours: no address is set, and scanning is as
        NetworkManager's other files say — not "off", which a first change would then write
        over a "yes" somebody set elsewhere."""
        return {"wifi": "off", "ethernet": "off", "scan": bool(self.mac.scan_default()), "generations": {}}

    def _mac_policy_to_change(self) -> dict:
        """The policy in our file, to build the next one from. A file that is not as we
        write it is somebody's work: it is not replaced."""
        try:
            policy = self.mac.policy()
            return self._no_mac_policy() if policy is None else policy
        except macpolicy.MacPolicyError as exc:
            raise EngineError(
                f"{macpolicy.DROPIN} was changed by hand ({exc}). Move settings of your own to "
                "another file in that directory, remove this one, and try again.") from exc
        except Exception as exc:
            raise EngineError(f"{macpolicy.DROPIN} cannot be read: {exc}") from exc

    def _write_mac_policy(self, policy: dict, generations: dict) -> None:
        settings = {key: policy[key] for key in ("wifi", "ethernet", "scan")}
        try:
            self.mac.write(settings, generations)
        except Exception as exc:
            raise EngineError(f"The MAC policy could not be written: {exc}") from exc

    def _reload_mac_policy(self) -> str:
        """Tell NetworkManager to read its configuration. Returns what there is to say if it
        did not — in the answer to this request; it is not told again later."""
        try:
            if self.mac.reload():
                return ""
            return "NetworkManager is not running: it reads the policy when it starts."
        except Exception as exc:
            return (f"NetworkManager did not confirm that it has read the policy ({exc}). If it has "
                    "not, it reads it when it is next started, or told by the next change made here.")

    def set_mac_policy(self, wifi: str, ethernet: str, scan: bool) -> list[str]:
        """Write the policy NetworkManager randomises addresses by. Nothing is reconnected:
        an interface uses it the next time it connects. Returns notes for the user."""
        self._need_mac()
        for kind, mode in (("Wi-Fi", wifi), ("Ethernet", ethernet)):
            if not isinstance(mode, str) or mode not in macpolicy.MODES:
                raise EngineError(f"Not a MAC randomisation policy for {kind}: {mode!r}")
        if not isinstance(scan, bool):
            raise EngineError("Randomising the address used for scanning is either on or off.")
        with self._mac_operation():
            current = self._mac_policy_to_change()
            self._write_mac_policy({"wifi": wifi, "ethernet": ethernet, "scan": scan}, current["generations"])
            unheard = self._reload_mac_policy()
        self._changed()
        return [f"The policy is written. {unheard}" if unheard else
                "An interface uses the policy the next time it connects; nothing was reconnected."]

    def regenerate_mac(self, name: str) -> list[str]:
        """Ask for a new address for one interface, now if it is connected. Returns notes for
        the user: what was asked of NetworkManager — not what came of it, which is what the
        kernel says about the interface afterwards.

        Only an interface NetworkManager manages and has itself connected is reconnected,
        and only a connection NetworkManager can make without its user. Nothing is brought
        up, and an adapter managed or configured by something else is not touched. What is
        known beforehand to make it pointless is a refusal.
        """
        mac = self._need_mac()
        if not isinstance(name, str) or name not in self.links.names():
            raise EngineError(f"No such network interface: {name!r}")
        with self._mac_operation():
            return self._regenerate_mac(mac, name)

    def _regenerate_mac(self, mac, name: str) -> list[str]:
        try:
            device = mac.device(name)
        except Exception as exc:
            raise EngineError(f"NetworkManager could not be asked about {name}: {exc}") from exc
        if not device or not device.get("managed"):
            raise EngineError(f"{name} is not managed by NetworkManager (as an adapter in monitor "
                              "mode is not): it is left alone.")
        if device.get("external"):
            raise EngineError(f"{name} was configured by something other than NetworkManager, which "
                              "only lists it: it is left alone.")
        kind = device.get("kind")
        if kind not in macpolicy.KINDS:
            raise EngineError("Only Wi-Fi and Ethernet adapters have an address that is randomised.")
        policy = self._mac_policy_to_change()
        mode = policy[kind]
        if mode == "off":
            raise EngineError(f"MAC randomisation is off for {self._MAC_KIND[kind]}: "
                              "choose a policy for it first.")
        derived = mode in macpolicy.STABLE
        silent = self.mode == "silent"
        connected = bool(device.get("connected")) and not silent
        # The policy is a default. What the saved connection in use sets itself comes first:
        # reconnecting would interrupt it and leave the address as it is.
        saved = f"The saved connection {device.get('connection') or 'in use'} on {name}"
        if device.get("connected") and device.get("own_address"):
            raise EngineError(f"{saved} sets its own address ({device['own_address']}); the policy "
                              "does not decide it. That is changed in the connection's own settings.")
        if device.get("connected") and derived and device.get("own_stable_id"):
            raise EngineError(f"{saved} sets itself what its addresses are derived from "
                              "(its stable-id); a new one cannot be given from here.")
        # So does an exception in NetworkManager's other configuration, which we repeat
        # ahead of the policy on purpose: such an adapter keeps its address.
        try:
            exempt = mac.exempt(name, kind, str(device.get("driver") or ""))
        except Exception:
            exempt = None                      # not known: gone on with
        if exempt:
            raise EngineError(f"NetworkManager's configuration exempts {name} from address changes "
                              "(a driver that cannot change its address, or an exception somebody "
                              "made): the policy does not decide its address.")

        if derived:
            generations = dict(policy["generations"])
            if name not in generations and len(generations) >= macpolicy.MAX_REGENERATED:
                present = set(self.links.names())          # adapters long gone make room
                generations = {known: entry for known, entry in generations.items() if known in present}
                if len(generations) >= macpolicy.MAX_REGENERATED:
                    raise EngineError("Too many interfaces have been given an address of their own.")
            taken = {entry[1] for entry in generations.values()}
            token = self.mac_token()
            for _ in range(8):
                if token not in taken:
                    break
                token = self.mac_token()
            generations[name] = (kind, token)
            self._write_mac_policy(policy, generations)
        # Before anything is said about what the interface will do, and before it is
        # reconnected: NetworkManager has to have the policy — and whether it has is not
        # something this service knows of an earlier request or an earlier run of itself.
        unheard = self._reload_mac_policy()
        self._changed()
        if unheard:
            if derived:
                return [f"What {name}'s new address is derived from is written, and {name} was not "
                        f"reconnected. {unheard}"]
            return [f"{name} was not reconnected. {unheard}"]
        after = ("it gets its new address" if derived else "under this policy it draws a new address")
        # A connection only its user can make — its password is kept by that user's session,
        # or it is that user's alone — is not for this service (root) to connect.
        theirs = str(device.get("user_only") or "") if connected else ""
        yourself = "Disconnect and connect it yourself (the system menu)"
        if silent:
            return [f"Radio Silence keeps every interface down; {after} when {name} connects again."]
        if not connected:
            if derived:
                return [f"{name} is not connected: {after} the next time it connects (unless the saved "
                        "connection it then uses sets an address of its own)."]
            return [f"{name} is not connected, and {after} every time it connects: there is nothing "
                    "more to do."]
        if theirs:
            return [f"{saved} can only be connected by its user ({theirs}). {yourself}: {after} then."]
        try:
            mac.reactivate(device)
        except Exception as exc:
            if "was not asked" in str(exc):
                return [f"NetworkManager was not asked to reconnect {name}: it had taken too long over "
                        f"the questions before. {yourself}: {after} then."]
            if "did not answer in time" in str(exc):
                return [f"NetworkManager did not answer in time when asked to reconnect {name}; it may "
                        f"still do so. If it does not: {yourself.lower()}; {after} then."]
            raise EngineError(f"NetworkManager did not reconnect {name}: {exc}."
                              + (f" {name} gets its new address the next time it connects (unless the "
                                 "saved connection it then uses sets an address of its own)." if derived else "")
                              ) from exc
        return [f"{name} is being reconnected to take a new address; connections open over it are "
                f"interrupted. The address in use is shown on the MAC Randomization page (and by: "
                f"ip link show {name})."]

    def _mac_status(self) -> dict:
        """What our file says. "on" is about the policy, not about an address in use."""
        strict = {"mac_strict": self.mac_guard is not None,
                  "mac_guard": list(self.mac_guard.notices) if self.mac_guard is not None else []}
        unknown = {"mac_randomization": "unknown", "mac_wifi": "", "mac_ethernet": "", "mac_scan": False,
                   **strict}
        if self.mac is None:
            return unknown
        try:
            policy = self.mac.policy() or self._no_mac_policy()
        except Exception:
            return unknown                     # not ours, or not readable: never "on"
        randomised = [policy[kind] != "off" for kind in macpolicy.KINDS]
        return {"mac_randomization": "on" if all(randomised) else "partial" if any(randomised) else "off",
                "mac_wifi": policy["wifi"], "mac_ethernet": policy["ethernet"],
                "mac_scan": bool(policy["scan"]), **strict}

    # ── surviving a restart ───────────────────────────────────────────────
    def export_state(self) -> dict:
        """The decisions in force, as plain data (for a file under /run).

        Times are wall-clock, so a temporary permission keeps its original end.
        """
        return {
            "version": STATE_VERSION,
            "profile": self.profile,
            "mode": self.mode,
            "resume_mode": self.resume_mode,
            "permissions": {app_id: {"level": p.level, "expires": p.expires,
                                     "until_exit": p.until_exit, "until_reboot": p.until_reboot,
                                     "seen_running": p.seen_running}
                            for app_id, p in self._permissions.items()},
            "local_subnets": list(self.settings.get("approved_local_subnets", [])),
            "maintenance_until": self._maintenance_until,
            "tunnel": self.tunnel.interface if self.tunnel else None,
            "trial": None if self._restore is None else
            {"deadline": self._trial_deadline, "restore": dict(self._restore)},
        }

    def import_state(self, state) -> None:
        """Take over the decisions of an earlier run. All or nothing.

        Everything is checked like a request from outside before anything is
        changed; damaged state raises EngineError and leaves the engine as it
        was. The independent rollback timer of a change on trial keeps running
        on its own and is not re-armed.
        """
        def number(value, what):
            if isinstance(value, bool) or not isinstance(value, (int, float)) or value < 0:
                raise EngineError(f"saved state: {what} is not a time")
            return float(value)

        if not isinstance(state, dict) or state.get("version") != STATE_VERSION:
            raise EngineError("saved state: unknown layout")
        # Decisions made under one profile are not carried into another: a profile installed
        # over a different one starts the way that profile starts. State from a version that
        # did not record the profile is only taken where nothing is enforced at start anyway.
        written_under = state.get("profile", "development")
        if written_under != self.profile:
            raise EngineError(f"saved state: written under the {written_under!r} profile, "
                              f"this is {self.profile!r}")
        mode = state.get("mode")
        if mode != "none" and mode not in MODES:
            raise EngineError(f"saved state: unknown mode {mode!r}")
        resume_mode = state.get("resume_mode", "controlled")
        if resume_mode not in MODES:
            raise EngineError("saved state: unknown resume mode")
        tunnel = None
        name = state.get("tunnel")
        if name is not None and self.tunnels is not None and self.tunnels.active() == name:
            from .. import vpn                 # the interface survived the restart: take it over
            try:
                tunnel = Tunnel(name, tuple(self.tunnels.store.load(name).endpoints))
            except (vpn.VpnError, PolicyError):
                tunnel = None
        if mode == "vpn" and tunnel is None:
            raise EngineError("saved state: VPN Only without its tunnel")
        now = self.clock()
        saved = state.get("permissions")
        if not isinstance(saved, dict):
            raise EngineError("saved state: permissions are not a mapping")
        permissions: dict[str, _Permission] = {}
        for app_id, entry in saved.items():
            self._check_app_id(app_id)
            if not isinstance(entry, dict) or entry.get("level") not in LEVELS[1:]:
                raise EngineError(f"saved state: bad permission for {app_id!r}")
            expires = entry.get("expires")
            if expires is not None and number(expires, "an expiry") <= now:
                continue                      # ran out while the service was away
            permission = _Permission(entry["level"], None if expires is None else float(expires),
                                     entry.get("until_exit") is True, entry.get("until_reboot") is True)
            permission.seen_running = entry.get("seen_running") is True
            permissions[app_id] = permission
        try:
            subnets = sorted({str(check_subnet(subnet)) for subnet in state.get("local_subnets", [])})
        except (PolicyError, TypeError) as exc:
            raise EngineError(f"saved state: {exc}") from exc
        maintenance = number(state.get("maintenance_until", 0), "the maintenance end")
        trial = state.get("trial")
        restore, deadline = None, 0.0
        if trial is not None:
            if not isinstance(trial, dict) or not isinstance(trial.get("restore"), dict):
                raise EngineError("saved state: bad trial record")
            previous = trial["restore"].get("mode")
            if previous != "none" and previous not in MODES:
                raise EngineError("saved state: bad trial record")
            restore = {"mode": previous,
                       "links": [n for n in trial["restore"].get("links", []) if isinstance(n, str)],
                       "radios": [r for r in trial["restore"].get("radios", []) if r in RADIO_KINDS]}
            deadline = number(trial.get("deadline"), "the trial deadline")

        self._permissions = permissions
        self.resume_mode = resume_mode
        self.tunnel = tunnel
        self.settings["approved_local_subnets"] = subnets
        self._maintenance_until = maintenance if maintenance > now and mode not in ("none", "silent") else 0.0
        self._restore, self._trial_deadline = restore, deadline
        self.mode, self._signature = mode, None
        try:
            if mode != "none":
                self._apply(mode, force=True)
        except Exception as exc:
            # Taken over all the same: these are the decisions in force. That their rules
            # could not be loaded — refused, or something unforeseen — is an error for
            # status() to carry, and tick() tries again. (Raising here made the caller say
            # "not used" of a state that was in use.)
            self.error = self.error or str(exc) or type(exc).__name__
        finally:
            self._changed()

    # ── upkeep ────────────────────────────────────────────────────────────
    def follow(self) -> None:
        """Between two ticks: has something that holds a permission started somewhere new?

        Then the rules are loaded with it now, not at the next tick. Until they are, its
        packets are dropped like anybody's — and a name lookup, which a program without a
        permission is refused, fails for it for good instead of being repeated. Called
        several times a second: it only looks where the applications are, and loads
        nothing while nothing is new. Timers, the trial and the read-back of the kernel's
        tables are the tick's.
        """
        if self.mode in ("none", "silent") or not self._active_permissions():
            return
        # What failed, fell back or was found damaged is the tick's to try again, once a
        # second, with its read-back of the kernel — never this, four times a second.
        if self.error or self._signature is None:
            return
        if self._where() == self._followed:   # nothing started, nothing ended: nothing is asked
            return
        before = self._signature
        try:
            self._apply(self.mode)
        except EngineError as exc:
            self._signature = None            # the next tick tries again; until then the status says so
            self.error = self.error or str(exc)
            self._changed()
            return
        if self._signature != before:
            self._changed()

    def tick(self, verify: bool = True) -> None:
        """Bring bookkeeping and kernel in line. Cheap when nothing changed.

        verify=False skips reading the kernel tables back (three nft runs) and
        only follows applications and timers; the service does a full tick
        every few seconds and a cheap one in between.
        """
        now, changed = self.clock(), False
        if self.boot_radios is not None:
            said = self.boot_radios.notice
            try:
                self.boot_radios.tick()
            except Exception as exc:          # radios are not what a tick is for: the rest goes on
                print(f"radios at start: {exc}", file=sys.stderr)
            changed = self.boot_radios.notice != said
        if self._restore is not None and self._trial_deadline <= now:
            self.revert_change()
        for app_id, permission in list(self._permissions.items()):
            running = bool(self.apps.cgroups(app_id))
            permission.seen_running = permission.seen_running or running
            expired = permission.expires is not None and permission.expires <= now
            exited = permission.until_exit and permission.seen_running and not running
            if expired or exited:
                del self._permissions[app_id]
                changed = True
        if self._maintenance_until and self._maintenance_until <= now:
            self._maintenance_until = 0.0
            changed = True
        if self.mode == "none":
            if changed:
                self._changed()
            return
        before, said = self._signature, self.error
        try:
            intact = self.firewall.verify()[0] if verify else True
            # A load that fell back to less than the policy (the kernel refused the full
            # ruleset) is tried again at every full tick: what was in the way may be gone,
            # and nothing else would bring the permissions back while the policy is the same.
            applied = getattr(self.firewall, "applied", None)
            fell_back = bool(verify and applied is not None and applied.degraded)
            self._apply(self.mode, force=not intact or fell_back)
        except EngineError as exc:
            changed = True                    # try again next tick; until then the status says so
            self._signature = None
            self.error = self.error or str(exc)
        if self.mode == "silent":             # rules first, then the hardware
            changed = self._hold_silence() or changed
        if changed or self._signature != before or self.error != said:
            self._changed()

    # ── reporting ─────────────────────────────────────────────────────────
    def status(self) -> dict:
        active = self.mode != "none"
        intact, reason = self.firewall.verify() if active else (False, "")
        applied = getattr(self.firewall, "applied", None)
        degraded = applied.degraded if (active and applied is not None) else ""
        maintenance = self._maintenance_left() if active else 0
        error = self.error or degraded or (reason if active and not intact else "")
        gap = self._silence_gap if self.mode == "silent" else ""
        error = f"{error} {gap}".strip()
        dropped = self.firewall.state().get("dropped", {}) if active else {}
        return {
            "version": __version__,
            "profile": self.profile,
            "mode": "maintenance" if maintenance else self.mode,
            "previous_mode": self.mode if maintenance else "",
            "resume_mode": self.resume_mode,
            "firewall": "inactive" if not active else "active" if intact else "error",
            "enforced": bool(active and intact and not degraded and not self.error and not gap),
            "notice": " ".join(note for note in (self.notice, self.keeping_notice, self.held_notice,
                                                 self.boot_radios.notice if self.boot_radios else "",
                                                 self.mac_guard.latest() if self.mac_guard else "")
                               if note),
            "keeps_permissions": bool(self.keeps_permissions),
            "error": error,
            "internet": "maintenance" if maintenance else _INTERNET[self.mode],
            # Permissions on record. They are worth nothing in Radio Silence, and
            # with no mode on they wait ("enforced" is false then).
            "authorized_apps": 0 if self.mode == "silent" else len(self._active_permissions()),
            "maintenance_remaining": maintenance,
            "vpn": self.tunnel.interface if self.tunnel else "",
            "kill_switch": self.mode == "vpn",
            **self._mac_status(),
            "rollback_remaining": self._rollback_left(),
            "local_subnets": list(self.settings.get("approved_local_subnets", [])),
            "dropped_out": int(dropped.get("out", 0)),
            "dropped_in": int(dropped.get("in", 0)),
            # Do the rules in force let only what holds a permission put a question to the
            # resolver on this computer (network.resolver_stubs)? In Radio Silence nothing
            # leaves at all. Said of what the kernel holds, and only while that is intact.
            "lookups_guarded": bool(active and intact and applied is not None
                                    and (applied.effective.mode == "silent"
                                         or applied.effective.resolver_stubs)),
            "capabilities": list(self.capabilities),
        }
