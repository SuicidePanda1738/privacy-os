"""Explicit fresh-desktop setup; ordinary install/update remain offline operations."""
from __future__ import annotations

import argparse
import os
from pathlib import Path
import platform
import re
import shlex
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
SYSTEM_PROFILE = Path('/etc/privacy-os/profile')
SECTIONS = ('preview', 'network', 'vpn', 'optional')
BOOTSTRAP = ('python3', 'python3-yaml', 'extrepo', 'ca-certificates')


class SetupError(RuntimeError):
    pass


def package_list(path: Path) -> list[str]:
    import yaml  # Installed by the bootstrap step, before this function is called.
    try:
        manifest = yaml.safe_load(path.read_text())
    except yaml.YAMLError as exc:
        raise SetupError('Invalid dependency manifest.') from exc
    if not isinstance(manifest, dict) or manifest.get('schema') != 1:
        raise SetupError('Unsupported dependency manifest.')
    packages = set()
    for section in SECTIONS:
        group = manifest.get(section)
        if not isinstance(group, dict) or not group:
            raise SetupError(f'Missing dependency section: {section}')
        for name in group:
            if not isinstance(name, str) or not re.fullmatch(r'[a-z0-9][a-z0-9+.-]+', name):
                raise SetupError(f'Invalid package name in {section}.')
            packages.add(name)
    return sorted(packages)


class Setup:
    def __init__(self, root: Path = ROOT, dry_run: bool = False):
        self.root = root
        self.dry_run = dry_run
        self.stage = 'checking this computer'
        self.env = {key: value for key, value in os.environ.items()
                    if not key.startswith(('POS_', 'PRIVACY_OS_TEST_', 'PYTHON'))
                    and key not in ('BASH_ENV', 'ENV', 'APT_CONFIG')}
        self.env['PATH'] = '/usr/sbin:/usr/bin:/sbin:/bin'

    def run(self, argv: list[str], *, read_only: bool = False) -> str:
        if self.dry_run and not read_only:
            print('  [dry-run] ' + shlex.join(argv), flush=True)
            return ''
        result = subprocess.run(argv, check=True, env=self.env, text=True,
                                stdout=subprocess.PIPE if read_only else None)
        return result.stdout.strip() if read_only else ''

    def preflight(self) -> None:
        if os.getuid() == 0:
            raise SetupError('Run this command as your desktop user, without sudo. Setup requests sudo when needed.')
        release = platform.freedesktop_os_release()
        arch = self.run(['/usr/bin/dpkg', '--print-architecture'], read_only=True)
        if release.get('ID') != 'ubuntu' or release.get('VERSION_ID') != '26.04' or arch != 'amd64':
            raise SetupError('This installer requires Ubuntu 26.04 Desktop amd64.')
        if os.environ.get('XDG_SESSION_TYPE') != 'wayland' or 'GNOME' not in os.environ.get('XDG_CURRENT_DESKTOP', ''):
            raise SetupError('Run setup from a terminal in your GNOME Wayland desktop session.')
        shell = self.run(['/usr/bin/gnome-shell', '--version'], read_only=True)
        if not re.search(r'\b50(?:\.|\b)', shell):
            raise SetupError('The Privacy OS panel requires GNOME Shell 50.')
        if SYSTEM_PROFILE.exists() and SYSTEM_PROFILE.read_text().strip() != 'development':
            raise SetupError('An existing system profile is installed. Use sudo ./update.sh from this checkout to update it.')
        for name in ('install.sh', 'packaging/dependencies.yaml', 'lib/privacyos/browser/librewolf.py'):
            if not (self.root / name).is_file():
                raise SetupError(f'The source package is incomplete: {name}')

    def apt(self, *arguments: str) -> None:
        self.run(['/usr/bin/sudo', '/usr/bin/env', 'DEBIAN_FRONTEND=noninteractive',
                  '/usr/bin/apt-get', '-o', 'DPkg::Lock::Timeout=120',
                  '-o', 'Dpkg::Options::=--force-confdef', '-o', 'Dpkg::Options::=--force-confold',
                  *arguments])

    def step(self, message: str) -> None:
        self.stage = message
        print('\n==> ' + message, flush=True)

    def ask(self, question: str) -> bool:
        """Optional choices never default to a reboot or an IPv6 change."""
        if self.dry_run:
            print('  [dry-run] Ask: ' + question + ' [y/N]')
            return False
        if not sys.stdin.isatty():
            print(question + ' [y/N] No interactive terminal; leaving this choice unchanged.')
            return False
        while True:
            try:
                answer = input(question + ' [y/N] ').strip().lower()
            except EOFError:
                return False
            if answer in ('y', 'yes'):
                return True
            if answer in ('', 'n', 'no'):
                return False
            print('Please enter yes or no.')

    def install(self) -> None:
        self.preflight()
        print('Privacy OS setup installs Ubuntu dependencies, enables the LibreWolf package\n'
              'repository with extrepo, and installs the system backend and your desktop.\n'
              'Startup protection is enabled by default: Controlled Internet after restarting.\n'
              'An existing explicit startup preference is preserved. Current protection stays as it is.', flush=True)
        print('\nDisabling IPv6 affects every interface, including VPNs and loopback, after a reboot.\n'
              'IPv6-only networks and services will not work. Answering no keeps your current IPv6 setting.')
        disable_ipv6 = self.ask('Disable IPv6 entirely after restarting?')
        self.step('Authenticating for system installation')
        self.run(['/usr/bin/sudo', '-v'])
        self.step('Installing package setup tools')
        self.apt('update', '--error-on=any')
        self.apt('install', '--yes', '--no-remove', *BOOTSTRAP)
        self.step('Installing Privacy OS dependencies')
        try:
            packages = package_list(self.root / 'packaging/dependencies.yaml')
        except ImportError:
            if not self.dry_run:
                raise
            print('  [dry-run] Install every package in packaging/dependencies.yaml\n'
                  '            (preview, network, vpn, optional); PyYAML is installed in the previous step.')
        else:
            self.apt('install', '--yes', '--no-remove', *packages)
        self.step('Installing LibreWolf from its repository')
        self.run(['/usr/bin/sudo', '/usr/bin/extrepo', 'enable', 'librewolf'])
        self.run(['/usr/bin/sudo', '/usr/bin/extrepo', 'update', 'librewolf'])
        self.apt('update', '--error-on=any')
        self.apt('install', '--yes', '--no-remove', 'librewolf')
        if not self.dry_run:
            from .browser.librewolf import package_directory
            package_directory()  # Do not declare a Snap/Flatpak wrapper usable.
        self.step('Installing the Privacy OS system service')
        self.run(['/usr/bin/sudo', str(self.root / 'install.sh'), '--network', '--yes'])
        self.step('Installing Privacy OS for your desktop user')
        # Separate calls propagate desktop failures; --development only warns if
        # its sudo -> user handoff fails. This process stays the desktop user.
        self.run([str(self.root / 'install.sh'), '--desktop', '--yes'])
        self.step('Checking the installed service and browser helper')
        self.run(['/usr/bin/systemctl', 'is-active', '--quiet', 'privacy-os-netpolicy.service'])
        if not self.dry_run:
            from .browser.launcher import check_helper
            check_helper()
        self.step('Configuring protection at startup')
        self.run(['/usr/bin/sudo', '/usr/lib/privacy-os/privacy-os-boot', 'enable-if-unset'])
        if disable_ipv6:
            self.step('Disabling IPv6 for the next boot')
            self.run(['/usr/bin/sudo', '/usr/lib/privacy-os/privacy-os-ipv6', 'disable'])
        elif self.dry_run:
            print('  [dry-run] If requested: sudo /usr/lib/privacy-os/privacy-os-ipv6 disable')
        if self.dry_run:
            print('\nDry run complete. No packages, repositories or Privacy OS settings were changed.')
        else:
            print('\nPrivacy OS and both LibreWolf browsers are installed.\n'
                  'Restart to apply startup protection and any IPv6 change.\n'
                  'Open Privacy OS Control to approve applications. Startup protection can be changed\n'
                  'under Settings → Startup protection → Enable protection at startup.\n'
                  'Add this machine\N{RIGHT SINGLE QUOTATION MARK}s VPN configuration in VPN Management.\n'
                  'Keep the source directory for updates: ' + str(self.root) + '\n'
                  'Update later: sudo ' + shlex.quote(str(self.root / 'update.sh')), flush=True)
        self.step('Restarting after installation')
        if self.ask('Reboot now? Save your work before choosing yes.'):
            self.run(['/usr/bin/sudo', '/usr/bin/systemctl', 'reboot'])
        elif not self.dry_run:
            print('Reboot skipped. Restart when you are ready to apply the startup settings.')


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description='Install dependencies, native LibreWolf and Privacy OS on Ubuntu 26.04 Desktop.')
    parser.add_argument('--dry-run', action='store_true', help='show setup operations without installing or changing settings')
    args = parser.parse_args(argv)
    setup = Setup(dry_run=args.dry_run)
    try:
        setup.install()
        return 0
    except (SetupError, OSError, RuntimeError, ValueError, ImportError, subprocess.CalledProcessError) as exc:
        print(f'\nSetup stopped while {setup.stage}: {exc}\n'
              'Completed package/repository changes are kept. Fix the reported problem and rerun the same command.', file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print('\nSetup interrupted. Rerun the same command to finish.', file=sys.stderr)
        return 130
