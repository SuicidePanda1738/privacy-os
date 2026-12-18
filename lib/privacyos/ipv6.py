"""Opt-in, system-wide IPv6 disablement at the next GRUB boot.

The kernel's ipv6.disable=1 prevents IPv6 sockets as well as addresses. A
per-interface sysctl can be undone by a network manager and is not equivalent.
Only our own GRUB drop-in is changed. Generate and validate a candidate menu
before atomically replacing the existing one; errors keep the working menu.
The privileged entry point accepts only disable or restore, with no paths.
"""
from __future__ import annotations

import fcntl
import os
import shlex
import shutil
import stat
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path

DROPIN = '/etc/default/grub.d/99-privacy-os-ipv6.cfg'
BOOT_CONFIG = '/boot/grub/grub.cfg'
GENERATOR = '/usr/sbin/grub-mkconfig'
CHECKER = '/usr/bin/grub-script-check'
HELPER = '/usr/lib/privacy-os/privacy-os-ipv6'
ACTION_FILE = '/usr/share/polkit-1/actions/org.privacyos.ipv6.policy'
CONTENTS = (b'# Managed by Privacy OS: disable IPv6 entirely after restarting.\n'
            b'# Remove through Network Interfaces, then restart, to undo.\n'
            b'GRUB_CMDLINE_LINUX="${GRUB_CMDLINE_LINUX} ipv6.disable=1"\n')
ENV = {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LANG': 'C', 'LC_ALL': 'C'}


class IPv6Error(Exception):
    """A refused or unsuccessful change, suitable for display."""


def _read(path: Path, limit: int = 4096) -> bytes:
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise IPv6Error(f'{path} is not a regular file.')
        with os.fdopen(fd, 'rb', closefd=False) as stream:
            data = stream.read(limit + 1)
        if len(data) > limit:
            raise IPv6Error(f'{path} is unexpectedly large.')
        return data
    finally:
        os.close(fd)


@dataclass(frozen=True)
class State:
    requested: bool | None
    disabled: bool | None
    problem: str = ''

    @property
    def text(self) -> str:
        if self.disabled is True:
            current = 'IPv6 is disabled in the running kernel.'
        elif self.disabled is False:
            current = 'The IPv6 stack is enabled in the running kernel.'
        else:
            current = 'The running IPv6 state could not be confirmed.'
        if self.requested is True:
            return current + (' Restart the computer to disable IPv6.' if self.disabled is not True
                              else ' Privacy OS keeps it disabled at startup.')
        if self.requested is None:
            return current + ' The startup setting could not be confirmed.'
        return current + ' No Privacy OS startup restriction is set.'


def read_state(root: Path = Path('/')) -> State:
    requested, disabled, problem = False, None, ''
    try:
        data = _read(root / DROPIN.lstrip('/'))
        if data != CONTENTS:
            raise IPv6Error('The IPv6 startup file was changed outside Privacy OS; it will not be overwritten.')
        requested = True
    except FileNotFoundError:
        pass
    except (OSError, IPv6Error) as exc:
        requested, problem = None, str(exc)
    try:
        value = _read(root / 'sys/module/ipv6/parameters/disable', 32).strip().lower()
        disabled = {b'1': True, b'y': True, b'0': False, b'n': False}.get(value)
    except (OSError, IPv6Error):
        pass
    return State(requested, disabled, problem)


def requirements(root: Path = Path('/')) -> str:
    for name in ('/etc/default/grub', BOOT_CONFIG, GENERATOR, CHECKER):
        if not (root / name.lstrip('/')).is_file():
            return 'This option requires an installed GRUB boot menu and its configuration tools.'
    return ''


class Configurator:
    """Root-only writer. Alternate roots and runners are for isolated tests."""
    def __init__(self, root: Path = Path('/'), run=None):
        self.root = Path(root).absolute()
        self.run = run or self._run

    def path(self, name: str) -> Path:
        path = self.root / name.lstrip('/')
        # In a scratch tree a symlink must never escape to the real machine;
        # on the live system neither boot files nor their parents may be links.
        for parent in (path, *path.parents):
            if parent.is_symlink():
                raise IPv6Error(f'Refusing a symbolic link: {parent}')
            if parent == self.root:
                break
        return path

    @staticmethod
    def _run(argv: list[str]):
        return subprocess.run(argv, capture_output=True, text=True, check=False,
                              timeout=180, env=ENV, stdin=subprocess.DEVNULL)

    def command(self, argv: list[str]) -> None:
        result = self.run(argv)
        if result.returncode:
            detail = (result.stderr or result.stdout or 'command failed').strip()[-1600:]
            raise IPv6Error(f'{Path(argv[0]).name}: {detail}')

    @staticmethod
    def _sync_parent(path: Path) -> None:
        directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)

    @staticmethod
    def _atomic(path: Path, data: bytes, mode: int = 0o644) -> None:
        fd, temporary = tempfile.mkstemp(prefix='.privacy-os-', dir=path.parent)
        try:
            with os.fdopen(fd, 'wb') as stream:
                os.fchmod(stream.fileno(), mode)
                stream.write(data)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temporary, path)
            Configurator._sync_parent(path)
        finally:
            if os.path.exists(temporary):
                os.unlink(temporary)

    @staticmethod
    def kernel_options(data: bytes) -> list[list[str]]:
        options = []
        memory_test_section = False
        # Ubuntu's memory-test generator uses the Linux boot protocol, but its
        # payload is not a Linux kernel and does not take Linux IPv6 options.
        # Exempt only its known images inside its own generated section.
        memory_test_images = {'mt86+x64', 'mt86+ia32', 'memtest86+.bin',
                              'memtest86+x64.bin', 'memtest86+ia32.bin'}
        for line in data.decode('utf-8').splitlines():
            stripped = line.strip()
            if stripped.startswith('### BEGIN ') or stripped.startswith('### END '):
                memory_test_section = stripped == '### BEGIN /etc/grub.d/20_memtest86+ ###'
            if line.lstrip().startswith(('linux ', 'linux\t', 'linuxefi ', 'linuxefi\t')):
                words = shlex.split(line, comments=True)
                if len(words) < 2:
                    raise IPv6Error('A boot entry has no identifiable Linux image; the old menu was kept.')
                if memory_test_section and Path(words[1]).name in memory_test_images:
                    continue
                options.append([word for word in words[2:] if word.startswith('ipv6.disable=')])
        if not options:
            raise IPv6Error('The generated boot menu contains no Linux boot entries; the old menu was kept.')
        return options

    def change(self, disable: bool) -> str:
        if type(disable) is not bool:
            raise IPv6Error('Expected disable or restore.')
        reason = requirements(self.root)
        if reason:
            raise IPv6Error(reason)
        lockdir = self.path('/run/privacy-os-ipv6')
        lockdir.mkdir(mode=0o700, parents=True, exist_ok=True)
        if stat.S_IMODE(lockdir.stat().st_mode) != 0o700 or lockdir.stat().st_uid != os.geteuid():
            raise IPv6Error('The IPv6 lock directory is not private to this administrator.')
        fd = os.open(self.path('/run/privacy-os-ipv6/lock'),
                     os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise IPv6Error('The IPv6 lock is not a regular file.')
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return self._change(disable)
        except BlockingIOError as exc:
            raise IPv6Error('Another IPv6 change is already running. Try again when it finishes.') from exc
        finally:
            os.close(fd)

    def _change(self, disable: bool) -> str:
        dropin, boot = self.path(DROPIN), self.path(BOOT_CONFIG)
        self.path('/etc/default/grub')
        original_boot = _read(boot, 16 * 1024 * 1024)
        boot_metadata = boot.stat()
        boot_mode = stat.S_IMODE(boot_metadata.st_mode)
        try:
            original = _read(dropin)
        except FileNotFoundError:
            original = None
        if original not in (None, CONTENTS):
            raise IPv6Error('The IPv6 startup file was changed outside Privacy OS; it will not be overwritten.')
        if not disable and original is None:
            return 'No Privacy OS IPv6 restriction is set. Other system settings are unchanged.'
        if not dropin.parent.exists():
            dropin.parent.mkdir(mode=0o755, parents=True)
            os.chmod(dropin.parent, 0o755)
        committed = False
        generated = None
        try:
            if disable:
                self._atomic(dropin, CONTENTS)
            else:
                dropin.unlink()
                self._sync_parent(dropin)
            with tempfile.TemporaryDirectory(prefix='.privacy-os-ipv6-', dir=boot.parent) as temporary:
                candidate = Path(temporary) / 'grub.cfg'
                self.command([GENERATOR, '-o', str(candidate)])
                generated = _read(candidate, 16 * 1024 * 1024)
                options = self.kernel_options(generated)
                if disable and any(not flags or any(flag != 'ipv6.disable=1' for flag in flags)
                                   for flags in options):
                    raise IPv6Error('A Linux boot entry overrides or omits the IPv6 disable setting. '
                                    'The existing boot menu was kept.')
                self.command([CHECKER, str(candidate)])
                if _read(boot, 16 * 1024 * 1024) != original_boot:
                    raise IPv6Error('The boot menu changed during this operation; retry after that update finishes.')
                expected = CONTENTS if disable else None
                try:
                    actual = _read(dropin)
                except FileNotFoundError:
                    actual = None
                if actual != expected:
                    raise IPv6Error('The IPv6 startup setting changed during this operation.')
                os.chown(candidate, boot_metadata.st_uid, boot_metadata.st_gid)
                os.chmod(candidate, boot_mode)
                with candidate.open('rb') as stream:
                    os.fsync(stream.fileno())
                os.replace(candidate, boot)
                committed = True
                self._sync_parent(boot)
        except Exception as exc:
            failures = []
            try:
                # Keep changes made concurrently by another administrator.
                if committed and _read(boot, 16 * 1024 * 1024) == generated:
                    self._atomic(boot, original_boot, boot_mode)
                try:
                    actual = _read(dropin)
                except FileNotFoundError:
                    actual = None
                if actual == (CONTENTS if disable else None):
                    if original is None:
                        dropin.unlink(missing_ok=True)
                        self._sync_parent(dropin)
                    else:
                        self._atomic(dropin, original)
            except (OSError, IPv6Error) as rollback:
                failures.append(f'Could not restore the previous startup setting: {rollback}')
            suffix = ' ' + ' '.join(failures) if failures else ''
            raise IPv6Error(f'The IPv6 change did not complete: {exc}.{suffix}') from exc
        if disable:
            return 'IPv6 will be disabled entirely after you restart the computer. It has not changed in this session.'
        if any('ipv6.disable=1' in flags for flags in options):
            return ('Privacy OS’s IPv6 restriction was removed, but another boot setting still disables IPv6. '
                    'That setting must be changed separately.')
        return 'Privacy OS’s IPv6 restriction was removed. Restart the computer to allow IPv6 again.'


@dataclass(frozen=True)
class Outcome:
    ok: bool
    message: str


class Controller:
    """Desktop side: read facts without privileges; authenticate every write."""
    def state(self) -> State:
        return read_state()

    def unavailable(self) -> str:
        reason = self.state().problem or requirements()
        if reason:
            return reason
        if not Path(HELPER).is_file() or not Path(ACTION_FILE).is_file():
            return 'Install the system update for this option: sudo ./update.sh'
        if not shutil.which('pkexec'):
            return 'Administrator authentication needs the pkexec package.'
        return ''

    def change(self, disable: bool) -> Outcome:
        if type(disable) is not bool:
            return Outcome(False, 'Expected disable or restore.')
        reason = self.unavailable()
        if reason:
            return Outcome(False, reason)
        try:
            result = subprocess.run(['/usr/bin/pkexec', HELPER, 'disable' if disable else 'restore'],
                                    capture_output=True, text=True, stdin=subprocess.DEVNULL, check=False)
        except OSError as exc:
            return Outcome(False, str(exc))
        if result.returncode == 126:
            return Outcome(False, 'Authentication was cancelled. No setting was changed.')
        if result.returncode == 127:
            return Outcome(False, 'Administrator authentication was refused. No setting was changed.')
        message = (result.stdout if result.returncode == 0 else result.stderr or result.stdout).strip()
        return Outcome(result.returncode == 0, message or 'The IPv6 setting could not be changed.')


def helper_main(argv: list[str], *, euid=os.geteuid, tool=None) -> int:
    if len(argv) != 1 or argv[0] not in ('disable', 'restore'):
        print('usage: privacy-os-ipv6 disable|restore', file=sys.stderr)
        return 2
    if euid() != 0:
        print('Changing IPv6 startup settings requires administrator authentication.', file=sys.stderr)
        return 5
    previous = os.umask(0o077)
    try:
        from .harden import _own_limits
        _own_limits()
        print((tool or Configurator()).change(argv[0] == 'disable'))
        return 0
    except (IPv6Error, OSError, ValueError) as exc:
        print(str(exc), file=sys.stderr)
        return 1
    finally:
        os.umask(previous)


if __name__ == '__main__':
    sys.exit(helper_main(sys.argv[1:]))
