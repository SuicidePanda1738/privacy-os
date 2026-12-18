# Preview profile: install, launch, test, remove

The preview profile lets you evaluate the desktop and the control application
on your own session. It installs per-user files and changes desktop settings.

**It does not touch** firewall rules, network interfaces, existing VPN
configurations, system services, operating-system updates or installed
packages, and it never needs `sudo`. The panel will read `PREVIEW` in amber:
nothing is being enforced.

All commands are run from the repository root.

## 0. Look before installing (changes nothing)

```bash
./install.sh --inspect                 # what was detected on this machine
./install.sh --preview --dry-run       # every file and setting that would change
tools/privacy-os-control               # run the application straight from the source tree
```

Running from the source tree shows `NO BACKEND` instead of `PREVIEW`, because
no profile is installed yet. Close it with Ctrl+Q.

## 1. Install

```bash
./install.sh --preview
```

Takes a few seconds. It checks the system, backs up the affected settings,
builds the theme, copies files into your home directory and applies the
desktop settings. The log is in `~/.local/state/privacy-os/logs/`.

### What changes

| Area | Change | Controlled by |
|---|---|---|
| Colours | dark scheme, slate accent, Privacy OS palette for GTK4/libadwaita and GTK3 | `config/theme.yaml` → `colors` |
| Fonts | Ubuntu Sans 10 and Ubuntu Sans Mono 10 | `typography` |
| Wallpaper, lock-screen background | generated charcoal grid | `wallpaper.variant` |
| Window buttons | minimise, maximise, close — where Ubuntu has them | `gnome.button_layout` |
| Icons | Yaru sage (dark) | `gnome.icon_theme` |
| Dock | bottom, auto-hide, 32 px icons, opaque | `dock` |
| Desktop icons | hidden (the files in `~/Desktop` are untouched) | `desktop.icons` |
| Workspaces | six fixed workspaces | `desktop.workspaces` |
| Tiling gaps | 4 px (Ubuntu Tiling Assistant) | `desktop.tiling_gap_px` |
| Shortcuts | Super+1…6 switch workspace, Super+Shift+1…6 move window, Super+Return terminal, Super+Q close window; Super+1…9 no longer launch dock applications | `config/defaults.yaml` → `desktop.shortcuts` |
| Clock | weekday shown | `desktop.clock` |
| Notifications | hidden on the lock screen | `desktop.notifications` |
| Files | list view, folders first | `desktop.files` |
| Terminals | Privacy OS palette for Ptyxis and GNOME Terminal | `terminal` |
| Extensions | user extensions allowed; Privacy OS Panel enabled | — |

Every one of these is recorded before it is changed and is put back by
rollback or uninstall.

Three effects worth knowing before you install on a session you use:

- **If extensions are switched off as a whole** in your session
  (`gsettings get org.gnome.shell disable-user-extensions` says `true`), the
  installer says so and asks: the panel is an extension, and switching them
  back on switches on every extension in your enabled list, not only this
  one. Rollback switches them off again.
- **Desktop icons disappear at once** (the files in `~/Desktop` are
  untouched), and the dock's own use of Super+Q is cleared so that the key
  only closes the window. Both come back with rollback.
- **Radio Silence and the emergency disconnect act on one click** and need no
  password. They block Bluetooth too: a Bluetooth keyboard or mouse stops
  working until the mode is left. In the development profile the change
  undoes itself after a minute unless you keep it; in the production profile
  it stays.

What rollback does and does not put back: a setting is restored only if it
still has the value the installer gave it. A setting you changed yourself
afterwards is left as you set it (the log says "changed since it was
installed"). A `gtk.css` of your own gets one line added at the top and comes
back byte for byte; one that is a link (a dotfiles checkout) is not touched —
the installer tells you the line to add yourself.

## 2. Launch

**Control application** — available immediately:

```bash
privacy-os-control                     # or "Privacy OS Control" in the application grid
privacy-os-control --page privacy      # open a specific page
```

If `privacy-os-control` is not found, `~/.local/bin` is not yet on your PATH
(it is added at login when the directory exists). Use
`~/.local/bin/privacy-os-control` until you next log in.

**Panel** — appears after you log out and back in. GNOME Shell on Wayland only
discovers a newly installed extension when the session starts; there is no
supported way to load it into a running session. Do this when convenient.

## 3. What to look at

Panel, left to right:

- launcher (opens the application grid), workspaces 1–6 (click or scroll),
  name of the focused application
- clock and date in the centre
- `● PREVIEW` in amber, then Wi-Fi, Ethernet, Bluetooth and VPN glyphs
  (a slashed glyph means disabled; amber means the state is not under
  Privacy OS control, such as an externally managed tunnel)
- the stock system menu for audio, battery and power

Click `PREVIEW` for the quick network menu. Mode buttons, interface switches
and Emergency Disconnect are visibly disabled, each with the reason. The
values next to them are real.

Control application — nine pages:

| Page | Real data in the preview | Disabled until the backend exists |
|---|---|---|
| Overview | mode, privacy audit summary, interfaces, throughput | blocked communications, security events |
| Network Interfaces | every interface, radios, cached Wi-Fi list, saved networks | enable/disable, scan, connect, forget |
| Applications | installed and running applications, connection counts | permissions |
| Network Activity | live sockets with application attribution, export | blocked/permitted log, clear |
| Privacy Services | 37 audited components, activation paths, report | restrict/restore |
| VPN Management | profile names, tunnel interfaces, routes, DNS | import, connect, kill switch |
| MAC Randomization | actual vs permanent addresses, configured policy | regenerate, strict mode |
| Settings | theme, wallpaper switch, re-apply, restore, export | network policy values, import |
| Diagnostics | check results, hardware, versions, export | — |

Checks from a terminal:

```bash
privacy-os-check                       # everything; enforcement items read NOT SUPPORTED
privacy-os-check --desktop --verbose
./install.sh --audit                   # writes a privacy audit report under ~/.local/state/privacy-os/audit/
```

### Things worth judging

- density and legibility at your display scale; panel height (28 px)
- the amber/green/red vocabulary and the monospace status labels
- dock behaviour, close-only window buttons, hidden desktop icons
- wallpaper: Settings → Wallpaper → Grid / Crosses / Plain → Apply wallpaper
- the workspace shortcuts

## 4. Change the appearance

Edit `config/theme.yaml` in the repository (or
`~/.config/privacy-os/theme.yaml` for a personal override: Settings → Open
theme file), then:

```bash
./install.sh --desktop                 # rebuilds and re-applies; safe to repeat
```

GTK applications pick up colour changes when restarted. Panel changes appear
at the next login.

## 5. Undo

```bash
./install.sh --rollback                # put your desktop settings back; keep the files (no sudo:
                                       # with sudo it also removes the network backend, and asks)
./uninstall.sh                         # settings back, then remove every installed file
./uninstall.sh --purge                 # additionally delete backups, logs and reports
```

Both accept `--dry-run`. After uninstalling, the panel disappears at the next
login (it is disabled at once but stays drawn in the running shell).

If the desktop is unusable, see `docs/RECOVERY.md` — everything can be undone
from a text console.

## 6. Verify it is gone

```bash
./install.sh --preview --dry-run | grep -c ' set \| add '    # same count as before installing
ls ~/.local/share/privacy-os ~/.config/privacy-os 2>&1       # both: No such file or directory
gnome-extensions list | grep privacy-os                      # no output after the next login
```
