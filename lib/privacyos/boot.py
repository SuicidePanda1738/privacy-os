"""Authenticated startup preferences; never restart services or change live rules.

Use the existing installer overlay and early firewall unit. Administrator local
configuration still wins. The same lock as install/update serializes changes.
"""
from __future__ import annotations

import fcntl
import os
import shutil
import stat
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

import yaml

from . import config, paths
from .ipv6 import Configurator as AtomicFiles, ENV, IPv6Error, _read

HELPER = '/usr/lib/privacy-os/privacy-os-boot'
ACTION_FILE = '/usr/share/polkit-1/actions/org.privacyos.boot.policy'
OVERLAY = '/etc/privacy-os/installer.yaml'
LOCAL = '/etc/privacy-os/local.yaml'
SERVICE = 'privacy-os-netpolicy.service'
FIREWALL = 'privacy-os-firewall.service'
LOCK = '/run/privacy-os-install.lock'
MODES = {'controlled': 'Controlled Internet', 'local': 'Local Network Only',
         'silent': 'Radio Silence', 'none': 'off'}


class BootError(Exception):
    pass


@dataclass(frozen=True)
class State:
    enabled: bool | None
    mode: str = 'none'
    problem: str = ''

    @property
    def text(self) -> str:
        if self.problem:
            return self.problem
        if self.enabled:
            return (f'On at the next boot: {MODES.get(self.mode, self.mode)}. '
                    'Default-deny rules load before the network starts.')
        return 'Off at the next boot. Choose a mode manually when you want protection.'


@dataclass(frozen=True)
class Outcome:
    ok: bool
    message: str


class Configurator:
    def __init__(self, root: Path = Path('/'), run=None):
        self.root = Path(root).absolute()
        self.run = run or self._run

    def path(self, name: str) -> Path:
        path = self.root / name.lstrip('/')
        for parent in (path, *path.parents):
            if parent.is_symlink():
                raise BootError(f'Refusing a symbolic link: {parent}')
            if parent == self.root:
                break
        return path

    @staticmethod
    def _run(argv):
        return subprocess.run(argv, capture_output=True, text=True, check=False,
                              stdin=subprocess.DEVNULL, timeout=30, env=ENV)

    def read(self, name: str) -> bytes | None:
        try:
            return _read(self.path(name), 1024 * 1024)
        except FileNotFoundError:
            return None

    @staticmethod
    def mapping(data: bytes | None) -> dict:
        value = yaml.safe_load(data) if data is not None else {}
        if value is None:
            return {}
        if not isinstance(value, dict):
            raise BootError('Startup configuration must be a YAML mapping.')
        return value

    def configuration(self, overlay: bytes | None) -> dict:
        profile = (self.read('/etc/privacy-os/profile') or b'').decode().strip()
        if profile not in ('development', 'production'):
            raise BootError('Install the Privacy OS system update before changing startup protection.')
        # Deliberately no per-user overrides: these are system startup facts.
        cfg = config.read_yaml(paths.CONFIG_DIR / 'defaults.yaml')
        for part in (config.read_yaml(paths.CONFIG_DIR / f'{profile}.yaml'),
                     self.mapping(overlay), self.mapping(self.read(LOCAL))):
            cfg = config.deep_merge(cfg, part)
        config.validate_config(cfg)
        return cfg

    @staticmethod
    def mode(cfg: dict) -> str:
        mode = cfg['network']['boot_mode']
        if mode not in MODES or (mode != 'none' and cfg['network'].get('strict_boot')):
            return 'silent'
        return mode

    def unit(self, name: str) -> str:
        result = self.run(['/usr/bin/systemctl', 'is-enabled', name])
        value = result.stdout.strip()
        if value not in ('enabled', 'disabled'):
            raise BootError(f'Cannot manage {name}: {value or result.stderr.strip() or "unknown state"}. '
                            'Check the system service configuration.')
        return value

    def command(self, action: str, name: str) -> None:
        result = self.run(['/usr/bin/systemctl', action, name])
        if result.returncode:
            raise BootError(f'{action} {name}: {(result.stderr or result.stdout).strip()[-1200:]}')

    def requirements(self) -> None:
        for name in (f'/usr/lib/systemd/system/{SERVICE}',
                     f'/usr/lib/systemd/system/{FIREWALL}', '/usr/lib/privacy-os/firewall/boot.nft'):
            if not self.path(name).is_file():
                raise BootError('Install the Privacy OS system update before changing startup protection.')

    def state(self) -> State:
        try:
            self.requirements()
            mode = self.mode(self.configuration(self.read(OVERLAY)))
            early, service = self.unit(FIREWALL), self.unit(SERVICE)
            if early != ('enabled' if mode != 'none' else 'disabled') or service != 'enabled':
                return State(None, mode, 'Startup configuration and service enablement disagree. '
                             'Choose the startup setting again to repair it; protection at boot is unverified.')
            return State(mode != 'none', mode)
        except (BootError, IPv6Error, config.ConfigError, OSError, ValueError, yaml.YAMLError,
                subprocess.SubprocessError) as exc:
            return State(None, problem=str(exc))

    def change(self, enabled: bool, *, only_if_unset=False) -> str:
        if type(enabled) is not bool:
            raise BootError('Expected enable or disable.')
        self.requirements()
        lock = self.path(LOCK)
        fd = os.open(lock, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid():
                raise BootError('The installer lock is not a regular file owned by this administrator.')
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError as exc:
                raise BootError('Another Privacy OS installer or startup change is running.') from exc
            return self._change(enabled, only_if_unset)
        finally:
            os.close(fd)

    def _change(self, enabled: bool, only_if_unset: bool) -> str:
        original = self.read(OVERLAY)
        local = self.read(LOCAL)
        cfg = self.configuration(original)
        overlay = self.mapping(original)
        network = overlay.setdefault('network', {})
        if not isinstance(network, dict):
            raise BootError('The installer network configuration must be a mapping.')
        # An explicit administrator or UI preference survives rerunning setup.
        if only_if_unset:
            admin_network = self.mapping(local).get('network', {})
            if 'boot_mode' in network or (isinstance(admin_network, dict)
                    and ('boot_mode' in admin_network or 'strict_boot' in admin_network)):
                state = self.state()
                if state.problem:
                    raise BootError(state.problem)
                return 'Existing startup preference preserved. ' + state.text
        before = self.mode(cfg)
        wanted = 'none'
        if enabled:
            wanted = before if before != 'none' else network.get('boot_mode_when_enabled', 'controlled')
            if wanted not in ('controlled', 'local', 'silent'):
                wanted = 'controlled'
        elif before != 'none':
            network['boot_mode_when_enabled'] = before
        network['boot_mode'] = wanted
        payload = ('# Managed by Privacy OS startup controls. local.yaml overrides this file.\n'
                   + yaml.safe_dump(overlay, sort_keys=False)).encode()
        effective = self.mode(self.configuration(payload))
        if (effective != 'none') != enabled:
            raise BootError('The startup choice is overridden by /etc/privacy-os/local.yaml. '
                            'Update network.boot_mode there first. No setting was changed.')
        previous = {name: self.unit(name) for name in (SERVICE, FIREWALL)}
        changed_units = []
        wrote = False
        target = self.path(OVERLAY)
        try:
            # On enable, arrange early deny before writing the mode; on disable,
            # leave early deny in place until the no-enforcement mode is written.
            # Neither path starts/stops/restarts a unit or edits live firewall rules.
            desired = {SERVICE: 'enabled', FIREWALL: 'enabled' if enabled else 'disabled'}
            if enabled:
                for name in (SERVICE, FIREWALL):
                    if previous[name] != desired[name]:
                        changed_units.append(name)
                        self.command('enable', name)
            if self.read(OVERLAY) != original or self.read(LOCAL) != local:
                raise BootError('Startup configuration changed during this operation. Try again.')
            wrote = True
            AtomicFiles._atomic(target, payload)
            if not enabled:
                for name in (FIREWALL, SERVICE):
                    if previous[name] != desired[name]:
                        changed_units.append(name)
                        self.command('enable' if desired[name] == 'enabled' else 'disable', name)
            state = self.state()
            if state.problem or state.enabled != enabled:
                raise BootError(state.problem or 'Startup protection could not be verified.')
        except (BootError, IPv6Error, OSError, ValueError, subprocess.SubprocessError) as exc:
            failures = []
            try:
                if wrote:
                    current = self.read(OVERLAY)
                    if current not in (payload, original):
                        raise BootError('The startup file was changed elsewhere; it was not overwritten.')
                    if current == original:
                        pass
                    elif original is None:
                        target.unlink()
                        AtomicFiles._sync_parent(target)
                    else:
                        AtomicFiles._atomic(target, original)
            except (OSError, BootError, IPv6Error) as error:
                failures.append(str(error))
            for name in reversed(changed_units):
                try:
                    self.command('enable' if previous[name] == 'enabled' else 'disable', name)
                    if self.unit(name) != previous[name]:
                        raise BootError(f'Could not restore {name}.')
                except (BootError, OSError, subprocess.SubprocessError) as error:
                    failures.append(str(error))
            suffix = (' Recovery needs attention: ' + '; '.join(failures)) if failures else ' Previous startup settings restored.'
            raise BootError(str(exc) + suffix) from exc
        return state.text + ' The current protection mode is unchanged. Restart to apply the startup choice.'


class Controller:
    def state(self) -> State:
        return Configurator().state()

    def unavailable(self) -> str:
        if not Path(HELPER).is_file() or not Path(ACTION_FILE).is_file():
            return 'Install the system update for this option: sudo ./update.sh'
        if not shutil.which('pkexec'):
            return 'Administrator authentication needs the pkexec package.'
        return ''

    def change(self, enabled: bool) -> Outcome:
        if type(enabled) is not bool:
            return Outcome(False, 'Expected enable or disable.')
        reason = self.unavailable()
        if reason:
            return Outcome(False, reason)
        try:
            result = subprocess.run(['/usr/bin/pkexec', HELPER, 'enable' if enabled else 'disable'],
                                    capture_output=True, text=True, check=False, stdin=subprocess.DEVNULL)
        except OSError as exc:
            return Outcome(False, str(exc))
        if result.returncode in (126, 127):
            return Outcome(False, 'Administrator authentication was cancelled or refused. No setting was changed.')
        message = (result.stdout if result.returncode == 0 else result.stderr or result.stdout).strip()
        return Outcome(result.returncode == 0, message or 'The startup setting could not be changed.')


def helper_main(argv: list[str], *, euid=os.geteuid, tool=None) -> int:
    if len(argv) != 1 or argv[0] not in ('enable', 'disable', 'enable-if-unset'):
        print('usage: privacy-os-boot enable|disable|enable-if-unset', file=sys.stderr)
        return 2
    if euid() != 0:
        print('Changing startup protection requires administrator authentication.', file=sys.stderr)
        return 5
    previous = os.umask(0o077)
    try:
        from .harden import _own_limits
        _own_limits()
        print((tool or Configurator()).change(argv[0] != 'disable', only_if_unset=argv[0] == 'enable-if-unset'))
        return 0
    except (BootError, IPv6Error, config.ConfigError, OSError, ValueError, yaml.YAMLError,
            subprocess.SubprocessError) as exc:
        print(str(exc), file=sys.stderr)
        return 1
    finally:
        os.umask(previous)
