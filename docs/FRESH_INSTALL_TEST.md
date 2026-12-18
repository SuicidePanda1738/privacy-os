# Fresh Ubuntu 26.04 installation test

Tested December 18, 2026. **Passed.**

The exact `privacy-os-alpha19.run` installer was run on a new Ubuntu 26.04
Desktop amd64 VM. The official Desktop ISO was verified against Ubuntu's signed
checksum list. The default minimized Desktop source and installation security
updates were used. A clean backing disk was saved before installing Privacy OS.

- QEMU/KVM: 4 virtual CPUs, 8 GiB RAM, new 64 GiB disk.
- Ubuntu 26.04 LTS, GNOME Shell 50.1 on Wayland, kernel 7.0.0-48-generic.
- LibreWolf 162.0.1-1, bubblewrap 0.11.1-1ubuntu0.3, AppArmor enabled.
- `kernel.apparmor_restrict_unprivileged_userns` remained `1`.
- Test-only SSH access and desktop autologin were configured in the disposable VM.

Installer SHA256:

```text
2eefa73b112d066acec958affe1a7dbc61304e3d9c988e70ac3408a0414aa08d
```

## Installation and desktop

The clean machine had neither Privacy OS nor LibreWolf. Setup installed every
declared dependency, enabled LibreWolf's repository, installed its native browser,
and installed the Privacy OS backend, verified browser helper and user desktop.
The successful invocation exited zero after 57 seconds. Package audit reported
no incomplete packages. After reboot, the Privacy OS panel was ACTIVE, the backend
was running, and both desktop browser launchers opened. Initial enforcement was
off, as intended.

## Browsers and enforcement

| Check | Result |
|---|---|
| LibreWolf Web | Loaded public HTTPS sites; rejected the private test service. |
| LibreWolf VPN & Local | Reached the private service at 10.0.2.2; rejected a public site. |
| Controlled Internet | Both approved browser applications reached their permitted destinations. |
| Web permission revoked | A new public HTTPS connection failed. |
| Web permission restored | The same public page loaded. |
| Native browser integration | All 23 checks passed. |
| Browser unit tests | All 25 passed, including all default private address ranges. |

Native checks covered locked policies, broker DNS, direct socket isolation,
filesystem and bus isolation, renderer seccomp and no-new-privileges, blocked
cross-boundary redirects, tabs, confined downloads, TLS handling, and separate
profiles across launches. The HTTP-only private fixture required LibreWolf's
explicit HTTP exception. The Web browser sent no request to that fixture.

The test driver used a terminal for sudo authentication. Generic `unshare` is
restricted by fresh Ubuntu, so the isolated fixture now uses the installed,
verified browser bubblewrap entry point's AppArmor allowance. No global security
setting or production browser behavior was changed for the test.

Run the browser checks from an installed project checkout as the desktop user:

```bash
python3 -m unittest tests.test_browsers -v
tests/headless/run.sh -- /usr/bin/python3 tests/headless/check-browsers.py
```

The headless checks use separate temporary profiles and a private desktop session.
The fixture network contains synthetic public and private IPv4 addresses and no
external route. For an installation rehearsal, use a disposable Ubuntu Desktop
VM, run `./setup.sh` from its Wayland session, reboot, and exercise both desktop
launchers and their permissions in Privacy OS Control.

## Scope

This tested private-service access on the VM network and in isolated fixtures.
It did not test a user's actual WireGuard server, physical Wi-Fi hardware, or live
IPv6 routing. The results establish the observed behavior above, not a complete
security audit. Temporary permissions were removed, enforcement returned to off,
the test service stopped, and the VM shut down after collecting results.
