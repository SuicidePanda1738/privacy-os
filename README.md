# Privacy OS

A configuration system that turns a clean Ubuntu 26.04 Desktop (amd64) into a
privacy-focused workstation: no unsolicited network communication, default-deny
internet access, per-application network permissions, and a purpose-built
GNOME desktop that always shows the real enforcement state.

## Current state — version 0.4.0-alpha.19

**Fresh Ubuntu 26.04 Desktop setup:** run `./setup.sh` as your desktop user.
It installs the Ubuntu dependencies, native LibreWolf through its repository,
and the Privacy OS backend and desktop. It asks for sudo access when needed.
Afterward, log out and back in, then enable protection in Privacy OS Control.
A fresh installation starts with protection off. `./setup.sh --dry-run` previews
its operations. A portable `.run` installer also includes the source, so a new
machine needs only one command. See [Single-command setup](docs/SETUP.md).

**Verified on a fresh Ubuntu 26.04 Desktop VM:** dependencies, LibreWolf, both
browser launchers, the panel after reboot, and application permissions in
Controlled Internet. All 23 native browser checks and 25 browser unit tests
passed. See [test results and scope](docs/FRESH_INSTALL_TEST.md).

Alpha.18 uses **LibreWolf Web** for public websites and **LibreWolf VPN & Local**
for all RFC1918 private networks, Tailscale shared addresses and IPv6 unique-local
addresses. Both have separate fresh profiles, bookmarks, cookies and downloads,
with a visible mode label. Your ordinary LibreWolf profile stays separate.

For an existing installation, update system and desktop components with
`sudo ./update.sh`. Fresh setup also installs LibreWolf. Launch either browser from the application menu. In
**Control → Applications**, approve the browser's access for the current mode;
installation does not grant network permission. Address restrictions apply even
when system enforcement is off. See [Browser setup and boundaries](docs/BROWSERS.md).

This update adds discovery and import of existing WireGuard configurations in
`/etc/wireguard`, VPN connect/disconnect and profile selection in the panel,
and the current MAC address beside each active adapter. Application permissions
also cover Electron's companion Chromium scope when live process ancestry ties
it to the same desktop launch.

An installation on alpha.9 still has the inactive Privacy Services switches.
The working switches and their privileged helper arrived in alpha.10. Updating
the desktop alone does not install the helper: update the system and desktop
together with `sudo ./update.sh`, then restart the Control application and log
out and back in to load the new panel. Review `sudo ./update.sh --dry-run` first:
the update restarts the policy service and its configured start-up mode can
apply when no mode is currently enforced.

**Disable IPv6 entirely:** open **Network Interfaces → IPv6** and switch on
**Disable IPv6 entirely**. Administrator authentication is required. Restart
the computer to apply it; logging out is not enough. The page separately shows
the running kernel state and the startup setting. Turn the option off and
restart to remove the restriction. IPv6-only networks and VPNs that require
IPv6 will not work while it is disabled. Installing the update does not enable
this option. It needs the system helper from alpha.15: install both parts with
`sudo ./update.sh`. See [IPv6 control and recovery](docs/IPV6.md).

Hover over **SILENT**, **LOCAL**, **CTRL**, **VPN** or **MAINT** in the top-panel
menu for an explanation of the mode. Keyboard focus shows the same help.

The top-panel dropdown has a **Privacy OS protection** button. **Turn off**
removes the Privacy OS firewall restrictions after administrator authentication.
**Turn on** restores the previous mode, or Controlled Internet the first time;
the existing Keep/Revert countdown still applies. Permissions are retained.
This controls enforcement while the background service stays available. VPN
connections, radio switches, MAC policy and individual service restrictions
keep their current settings. A VPN Only mode needs its tunnel before resuming.

In VPN Management, choose a configuration under **Configurations in
/etc/wireguard**, import it, then press **Connect**. Import requires administrator
approval, copies the configuration into the private store, leaves the original
unchanged and does not execute its hook commands. The panel can then connect or
disconnect it; with several imported profiles it offers a choice. VPN Only
must be left before disconnecting its tunnel. The top-bar key follows the managed
WireGuard connection even when Tailscale is also present. Its normal connected
colour indicates a connected tunnel; it does not verify DNS or internet access.
Yellow remains the indication for an external tunnel whose state is unconfirmed.
Endpoint hostnames remain unsupported: the configuration must give an IP address.

**Ready for a first test by its owner: [`docs/ALPHA.md`](docs/ALPHA.md)** says
what stands behind it, what nobody has seen yet, the steps, and the way out
at each of them.

**Everything in the plan that can be built without the target machine
exists. On real hardware, very little of it has run.**

- *Run on its owner's machine:* the network backend in the development
  profile (an earlier version, 0.2.1), with Controlled Internet switched on
  and confirmed, one terminal authorised, everything else blocked.
- *Run on a real Ubuntu 26.04 with systemd, in a throw-away container
  (`tests/run.sh --container`):* the installers and the service themselves —
  development profile from install to uninstall, the production profile
  across a reboot, the upgrade from 0.2.1, the system-wide desktop.
- *Tested in a throw-away network namespace (`tests/run.sh --netns`, real
  nftables and WireGuard) and an isolated desktop session:* the firewall's
  behaviour packet by packet, and the panel and application.
- *Tested on a fresh Ubuntu 26.04 Desktop VM:* the single-command installer,
  the panel after reboot, both LibreWolf launchers, public/private destination
  separation, and application permission revocation/restoration.
- *Still requiring target-hardware validation:* physical radios and adapters,
  actual VPN server connectivity, and live IPv6 routing.

Independent reviews of the code found dozens of defects that the tests had
passed, some of them severe; they are fixed (`CHANGELOG.md`). Expect more of
that kind in what has not run on real hardware. `docs/STATUS.md` says for
each item what was tested and where.

> **The preview protects nothing.** No firewall rule, network interface, VPN,
> system service or update setting is changed, and the panel says `PREVIEW`
> for that reason.
>
> **Installing the backend protects nothing either, until you switch a mode
> on.** `sudo ./install.sh --network` starts the service with no mode active.
> See `docs/STATUS.md` for what is and is not tested, and
> `SECURITY_MODEL.md` for the limits of the approach.

`docs/STATUS.md` lists exactly what is implemented, tested, untested and
missing.

## Quick start

No `sudo`, no network access, nothing system-wide:

```bash
./install.sh --inspect               # read-only report about this machine
./install.sh --preview --dry-run     # show every file and setting that would change
./install.sh --preview               # install for the current user

privacy-os-control                   # control application (works immediately)
# log out and back in → the panel appears

./install.sh --rollback              # restore previous desktop settings
./uninstall.sh                       # restore settings and remove all files
```

Full instructions: [`docs/PREVIEW.md`](docs/PREVIEW.md).

## Commands

| Command | State | Purpose |
|---|---|---|
| `./install.sh --inspect` | works | Identify OS, hardware, interfaces, firewall managers, extensions, services |
| `./install.sh --preview` | works | Desktop, panel, control application for the current user |
| `./install.sh --desktop` | works | Rebuild and re-apply the desktop only |
| `./install.sh --audit` | works | Read-only privacy audit report (more complete with `sudo`) |
| `./install.sh --rollback` | works | Restore the configuration recorded before installation |
| `./install.sh … --dry-run` | works | Show what would happen; change nothing |
| `./uninstall.sh` | works | Roll back, then remove installed files (`--purge` also removes backups) |
| `./update.sh` | works | Re-install the current profile from this tree |
| `privacy-os-check` | works | Local validation; sends nothing unless `--probe` is given, which tests enforcement with one packet to a documentation address (needs the service of this version) |
| `sudo ./install.sh --network` | works (one machine) | Installs and starts the policy service with no mode active |
| `sudo ./install.sh --development` | never run for real | The same, plus the desktop for the invoking user |
| `privacy-os-netctl` | tested in a namespace | Modes, permissions, confirm/revert, emergency, from a terminal or TTY |
| `tests/run.sh --netns` | works | Firewall behaviour tests in a throw-away namespace; no effect on the host |
| `sudo ./install.sh --production` | never run for real | Hardening, backend enforcing from boot, radios off at start; asks for a typed word; `--dry-run` shows everything ([docs/PRODUCTION.md](docs/PRODUCTION.md)) |
| `./install.sh --privacy` | tested in scratch trees only | Lists what can be restricted; `--dry-run --only a,b` shows a plan; with sudo applies it; `--revert` undoes it |
| `./install.sh --first-run` | seen in the test session | Opens the first-run assistant for the current user; it changes nothing by itself |

Desktop configuration always runs as the desktop user and refuses to run as
root. With `sudo`, the rollback and uninstall scripts hand the desktop part to
the invoking user.

## Requirements

Ubuntu 26.04 LTS amd64 with GNOME Shell 50. `packaging/dependencies.yaml` lists
the required packages. `./setup.sh` installs them; ordinary installation checks
that they are already present. Other Ubuntu releases and other GNOME
Shell versions are refused rather than attempted.

## Changing the appearance

All colours, fonts, sizes, spacing, radii, the wallpaper and dock behaviour
are in [`config/theme.yaml`](config/theme.yaml). Edit, then
`./install.sh --desktop`. Nothing in the networking design reads that file.

## Layout

```
install.sh  uninstall.sh  update.sh
config/           defaults, profiles, theme, privacy catalogue
modules/          installer modules (bash)
lib/privacyos/    shared Python library: probes, status rule, checks, apply/restore
frontend/         Privacy OS Control (GTK4/libadwaita)
gnome-extension/  panel extension for GNOME Shell 50
backend/dbus/     D-Bus contract of the network policy service
themes/ icons/ wallpapers/   templates and generators
tests/            unit tests and the headless GNOME Shell harness
tools/            build.py, desktop-apply.py, privacy-os-check, privacy-os-control
docs/             STATUS, PREVIEW, INSPECTION, RECOVERY, TROUBLESHOOTING
```

## Tests

```bash
tests/run.sh             # unit tests and syntax checks, a second or two
tests/run.sh --desktop   # plus install → verify → uninstall in an isolated headless GNOME Shell
```

The desktop test uses a private HOME, D-Bus session and Wayland display. It
does not touch the running session.

## Documents

| | |
|---|---|
| [`ARCHITECTURE.md`](ARCHITECTURE.md) | Components, what is implemented, and the enforcement design |
| [`SECURITY_MODEL.md`](SECURITY_MODEL.md) | Boundary, targeted guarantees, known limits |
| [`IMPLEMENTATION_PLAN.md`](IMPLEMENTATION_PLAN.md) | Phases, authorisation gates, open decisions |
| [`docs/STATUS.md`](docs/STATUS.md) | Implemented / tested / untested / missing |
| [`docs/PREVIEW.md`](docs/PREVIEW.md) | Install, launch, test and remove the preview |
| [`docs/PRODUCTION.md`](docs/PRODUCTION.md) | What the production profile does, and the way back |
| [`docs/ISO.md`](docs/ISO.md) | What an image must not carry; auditing and cleaning a staging copy |
| [`docs/VERIFICATION.md`](docs/VERIFICATION.md) | Checking network silence with separate equipment |
| [`docs/HARDWARE_CHECKLIST.md`](docs/HARDWARE_CHECKLIST.md) | Per-machine checklist; nothing is pre-filled as passed |
| [`docs/INSPECTION.md`](docs/INSPECTION.md) | Findings on the development machine |
| [`docs/RECOVERY.md`](docs/RECOVERY.md) | Getting the desktop back, including from a text console |
| [`docs/TROUBLESHOOTING.md`](docs/TROUBLESHOOTING.md) | Common problems |
| [`CHANGELOG.md`](CHANGELOG.md) | Release notes |

## Principles

- Enforcement lives in the kernel and does not depend on the desktop.
- The interface shows a protective state only when it has been confirmed.
- Controls without a working backend are disabled and say why.
- Every change is recorded before it is made and can be undone.
- The explicit setup command downloads packages and configures the LibreWolf
  repository. Ordinary installation and updates use local source.
