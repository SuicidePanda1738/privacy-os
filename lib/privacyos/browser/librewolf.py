"""Native LibreWolf inside Privacy OS's existing network/filesystem compartment.

Policies are merged with the installed LibreWolf defaults, then mounted read-only
inside this launch only. Neither the package nor the user's ordinary profile is
modified. The kernel namespace and host-side broker remain the network boundary.
"""
from __future__ import annotations

import copy
import html
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import threading

from . import APP_IDS, TITLES
from .network import Relay

BINARY = Path('/usr/bin/librewolf')
START = 'file:///run/browser/start.html'
PROFILE = '/home/browser/profile'


def package_directory(binary: Path = BINARY) -> Path:
    try:
        resolved = binary.resolve(strict=True)
    except OSError as exc:
        raise RuntimeError('Install the native LibreWolf package from librewolf.net/installation before opening these browsers.') from exc
    if not os.access(resolved, os.X_OK) or not (resolved.parent / 'libxul.so').is_file():
        raise RuntimeError('Install the native LibreWolf package before opening these browsers. Snap and Flatpak launchers are not supported here.')
    if not str(resolved).startswith('/usr/'):
        raise RuntimeError('This launcher requires the native LibreWolf package installed under /usr.')
    return resolved.parent


def policies(mode: str, original: dict) -> dict:
    if mode not in APP_IDS:
        raise ValueError('Unknown browser')
    result = copy.deepcopy(original)
    rules = result.setdefault('policies', {})
    rules.update({
        'Proxy': {'Mode': 'manual', 'Locked': True, 'SOCKSProxy': '127.0.0.1:8765',
                  'SOCKSVersion': 5, 'UseProxyForDNS': True, 'Passthrough': ''},
        'DNSOverHTTPS': {'Enabled': False, 'Locked': True},
        'Homepage': {'URL': START, 'Locked': True, 'StartPage': 'homepage'},
        'DontCheckDefaultBrowser': True,
        'DisableTelemetry': True,
        'DisableFirefoxStudies': True,
        'DisableDefaultBrowserAgent': True,
        'DisableSecurityBypass': {'InvalidCertificate': mode == 'web', 'SafeBrowsing': True},
        'DefaultDownloadDirectory': '/home/browser/Downloads',
        'PromptForDownloadLocation': False,
        'NoDefaultBookmarks': True,
        'SupportMenu': {'Title': TITLES[mode], 'URL': START, 'AccessKey': 'P'},
    })
    prefs = rules.setdefault('Preferences', {})
    if not isinstance(prefs, dict):
        raise RuntimeError('LibreWolf preferences policy has an unsupported format.')
    required = {
        'network.proxy.no_proxies_on': '',
        'network.proxy.socks_remote_dns': True,
        'network.proxy.socks5_remote_dns': True,
        'network.proxy.failover_direct': False,
        'network.proxy.allow_hijacking_localhost': True,
        'network.trr.mode': 5,
        'network.dns.disablePrefetch': True,
        'network.prefetch-next': False,
        'network.predictor.enabled': False,
        'network.http.speculative-parallel-limit': 0,
        'media.peerconnection.enabled': False,
        'media.navigator.enabled': False,
        'geo.enabled': False,
        'permissions.default.camera': 2,
        'permissions.default.microphone': 2,
        'permissions.default.geo': 2,
        'browser.download.useDownloadDir': True,
        'browser.download.folderList': 2,
        'browser.download.dir': '/home/browser/Downloads',
        'browser.download.always_ask_before_handling_new_types': True,
        'browser.download.alwaysOpenPanel': True,
        'browser.shell.checkDefaultBrowser': False,
        'browser.aboutwelcome.enabled': False,
        'browser.startup.homepage_override.mstone': 'ignore',
        'browser.newtabpage.enabled': False,
        'toolkit.legacyUserProfileCustomizations.stylesheets': True,
        'gfx.webrender.software': True,
        'layers.acceleration.disabled': True,
        'widget.use-xdg-desktop-portal.file-picker': 0,
        'widget.use-xdg-desktop-portal.open-uri': 0,
        'network.protocol-handler.external-default': False,
    }
    for key, value in required.items():
        prefs[key] = {'Value': value, 'Status': 'locked'}
    return result


def start_page(mode: str) -> str:
    private = mode == 'private'
    description = ('Reach private LAN and VPN services. Public destinations are blocked.' if private
                   else 'Browse public websites. Private network destinations are blocked.')
    guidance = ('Enter a private service address, such as http://192.168.1.1 or https://10.8.0.1.' if private
                else 'Enter a website address or search in the address bar.')
    ranges = ('Allowed by default: 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, '
              '100.64.0.0/10 (including Tailscale), and fc00::/7.' if private
              else 'Public IPv4 and IPv6 destinations are allowed. Localhost, private, link-local and multicast addresses are blocked.')
    color = '#a4dcad' if private else '#7dc4ff'
    return f'''<!doctype html><html lang="en"><meta charset="utf-8"><title>{html.escape(TITLES[mode])}</title>
    <meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
    <style>body{{background:#171c25;color:#e6edf5;font:18px system-ui;margin:7vh auto;padding:30px;max-width:800px;line-height:1.6}}
    .tag{{color:{color};font-size:14px;letter-spacing:.08em}}h1{{font-size:36px;line-height:1.2}}small{{color:#aab8c8}}</style>
    <p class="tag">LIBREWOLF · PRIVACY OS</p><h1>{html.escape(TITLES[mode])}</h1>
    <p>{description}</p><p>{guidance}</p><p><small>{ranges}</small></p><hr>
    <p>If protection is on, open <b>Privacy OS Control → Applications</b>, select this browser and approve its access.
    Internet works in Controlled Internet mode. VPN only requires the managed VPN.</p>
    <p><small>Each browser has its own profile, bookmarks, cookies and downloads. Your regular LibreWolf profile is separate.
    Copy files into this browser’s Downloads folder to upload them. LibreWolf’s normal privacy and history settings apply.</small></p>
    <p><small>Private services need a working LAN or VPN route. DNS uses the computer’s configured resolver.
    Localhost and link-local addresses are blocked. Use Privacy OS’s VPN Only mode to require the managed tunnel.</small></p></html>'''


def chrome_style(mode: str) -> str:
    private = mode == 'private'
    label = 'VPN & LOCAL · private addresses only' if private else 'WEB · public websites only'
    background, foreground = ('#193b2d', '#c0f0cd') if private else ('#17334c', '#b9dfff')
    return f'''/* Generated by Privacy OS; scoped to this browser only. */
    #navigator-toolbox::before {{ content: "{label}"; display: block; padding: 5px 12px;
      background: {background}; color: {foreground}; font: 600 12px sans-serif; letter-spacing: .06em; }}
    '''


def prepare_bundle(directory: Path, mode: str, package: Path) -> None:
    source = package / 'distribution/policies.json'
    if source.stat().st_size > 1024 * 1024:
        raise RuntimeError('LibreWolf policy file is unexpectedly large.')
    original = json.loads(source.read_text())
    if not isinstance(original, dict) or not isinstance(original.get('policies', {}), dict):
        raise RuntimeError('LibreWolf policy file has an unsupported format.')
    (directory / 'policies.json').write_text(json.dumps(policies(mode, original), indent=2))
    (directory / 'start.html').write_text(start_page(mode))
    (directory / 'userChrome.css').write_text(chrome_style(mode))


def command(mode: str, binary: str = str(BINARY)) -> list[str]:
    return [binary, '--no-remote', '--new-instance', '--profile', PROFILE,
            '--name', APP_IDS[mode], '--class', APP_IDS[mode], START]


def run(mode: str) -> int:
    if mode not in APP_IDS or not Path('/run/browser/network.sock').is_socket():
        raise RuntimeError('Use privacy-os-web or privacy-os-private to start this browser.')
    with Relay('/run/browser/network.sock') as relay:
        threading.Thread(target=relay.serve_forever, daemon=True).start()
        child = subprocess.Popen(command(mode))
        old = {sig: signal.signal(sig, lambda *_: child.terminate())
               for sig in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP)}
        try:
            return child.wait()
        finally:
            for sig, handler in old.items():
                signal.signal(sig, handler)
            if child.poll() is None:
                child.terminate()
                child.wait(timeout=10)
            relay.shutdown()


if __name__ == '__main__':
    sys.exit(run(sys.argv[1]))
