# Troubleshooting

## The panel did not change after installing

Expected until you log out and back in: GNOME Shell on Wayland discovers new
extensions only at session start. After logging in:

```bash
gnome-extensions info privacy-os-panel@privacyos.local
```

| State | Meaning |
|---|---|
| `ACTIVE` | Loaded. |
| `INACTIVE` | Installed but not enabled: `gnome-extensions enable privacy-os-panel@privacyos.local`. Also check `gsettings get org.gnome.shell disable-user-extensions` is `false`. |
| `OUT OF DATE` | GNOME Shell is not version 50. The extension is built for 50 only and is not forced onto other versions. |
| `ERROR` | `journalctl --user -b -g privacy-os` shows the reason. Please keep the output. |
| "does not exist" | Not installed for this user, or the session started before the install. |

## The panel shows `NO BACKEND` instead of `PREVIEW`

The profile marker is missing. `cat ~/.config/privacy-os/profile` should print
`preview`; `./install.sh --preview` writes it. `NO BACKEND` is the correct
label whenever neither a backend nor a preview marker exists.

## `privacy-os-control: command not found`

`~/.local/bin` is added to PATH at login if it exists. Start it once with
`~/.local/bin/privacy-os-control`, or from the application grid.

## The application does not start

```bash
~/.local/bin/privacy-os-control        # run from a terminal to see the error
./install.sh --preview --dry-run       # re-runs the dependency check
```

A `ValueError: Namespace … not available` names a missing GObject binding;
the dependency check prints the `apt install` line for it.

## An application does not follow the theme

- **libadwaita / GTK4**: restart it; colours are read at start.
- **GTK3**: only base colours are overridden on top of Yaru-dark.
- **Snaps and Flatpaks** (Firefox is a snap): they see your GTK configuration
  only as far as their sandbox allows.
- **Qt and Electron applications**: not themed.

## Window buttons, fonts or shortcuts did not change

These are applied through GSettings and picked up by running programs with a
short delay. `./install.sh --desktop` re-applies them. To see what the
installer thinks is still different: `./install.sh --desktop --dry-run`.

## The windows have no minimise/maximise buttons

They have since 0.4.0-alpha.8; before that the close button was alone. An
installation made earlier gets them with `./update.sh` (no sudo).

To have the close button alone again: in `~/.config/privacy-os/theme.yaml`

```yaml
gnome:
  button_layout: ":close"
```

then `./update.sh`.

## Super+number no longer launches dock applications

By design: Super+1…6 switch workspaces. Set
`desktop.shortcuts.workspace_keys: false` in `config/defaults.yaml` (or in
`~/.config/privacy-os/local.yaml`) and run `./install.sh --desktop`.
Re-applying undoes changes the configuration no longer asks for, so the
original bindings return.

## The Bluetooth row says "state not available"

The panel reads the Bluetooth kill switch from gnome-settings-daemon. If that
service is not running the state cannot be read and is shown as unknown rather
than guessed.

## Some sockets show `unknown (user)` in Network Activity

Without privileges a process can map a socket to a program only for its own
user. Sockets of root and system users are listed with their owner and no
application. The backend will attribute these.

## A program says "could not resolve host" at once

It holds no permission. Since 0.4.0-alpha.10 a program without one is not
let through to the resolver on this computer, so its lookups do not leave
the computer either; it is refused immediately instead of waiting. Network
Activity lists the attempt as "resolver (name lookup)". Give the program a
permission (Applications, or `privacy-os-netctl grant …`) and names resolve.

One exception: an application that does hold a permission and was started a
fraction of a second ago. Its new scope is not in the rules yet (the service
looks for new ones four times a second), and a lookup in that moment is
refused. Try again; if it keeps happening with one application, tell me
which.

If something that does hold a permission cannot resolve names, that is a
defect: please report it, and until then this can be switched off — in
`/etc/privacy-os/local.yaml`:

```yaml
network:
  resolver_stubs: []
```

then `sudo systemctl restart privacy-os-netpolicy.service` (the rules stay
loaded while it restarts; the mode and the permissions are taken up again).

## Privacy Services: the "Restrict this component" switch is greyed out

The words next to it say why. "Reading what is restricted…" passes by
itself. "Not installed: the helper for this switch…" means the system part
is older than the page (the helper came with 0.4.0-alpha.10):
`sudo ./update.sh`. "The record of what is restricted system-wide … cannot be read" means the
same: an older version kept that record for root only, and the update opens
it for reading. "Nothing of it can be switched off from here" means the
component has nothing this tool can change — what would have to be done by
hand is listed in its detail. "Already off, and not by this switch" means
somebody closed it by other means; there is nothing for the switch to take
back.

## Privacy Services shows a service as "Running" and "Blocked by firewall"

Both are true. It runs; the firewall gives it nothing: it can open no
connection, accepts none, and gets no name looked up. To make it stop trying as well,
restrict it (the switch, or "Restrict a set").

## Privacy Services shows "Configuration unknown"

A setting could not be read as an ordinary user (for example snap or Ubuntu
Pro configuration). `sudo ./install.sh --audit` reads more.

## Installer says "another Privacy OS installer is already running"

A previous run is still active, or was killed. The lock is released when the
process exits; if none is running, remove
`~/.local/state/privacy-os/install.lock`.

## Collecting information for a bug report

All local; nothing is sent anywhere:

```bash
./install.sh --inspect > inspect.txt           # addresses and names are masked
privacy-os-check --verbose --json > check.json
journalctl --user -b -g privacy-os > shell.txt
ls ~/.local/state/privacy-os/logs/
```
