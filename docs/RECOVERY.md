# Recovery

Two things can need recovering. The desktop: per-user settings and files,
which cannot affect networking or booting — the first part of this document.
And the network: the policy service and its firewall rules — the second part,
"Network recovery", including what to do from a text console and at the boot
menu.

Nothing here needs an internet connection.

## Restore IPv6 after using its startup switch

In **Network Interfaces → IPv6**, turn **Disable IPv6 entirely** off and
restart the computer. Logging out does not reload the kernel. From a local
terminal, the same recovery is available without network access:

```bash
sudo /usr/lib/privacy-os/privacy-os-ipv6 restore
```

Then restart when ready. This removes only Privacy OS's GRUB setting; settings
added separately by an administrator stay. If its drop-in was modified or GRUB
cannot generate a valid menu, the helper explains the error and keeps the
existing menu. See [IPv6 control and recovery](IPV6.md).

## From a working desktop

```bash
cd <repository>
./install.sh --rollback      # settings back, files stay
./uninstall.sh               # settings back, files removed
```

If the repository is gone, the installed copy can do the same:

```bash
python3 ~/.local/share/privacy-os/tools/desktop-apply.py restore
```

## From a text console (desktop unusable)

1. Switch to a console: **Ctrl+Alt+F3**, log in.
2. Point the tools at your session's bus (your graphical session keeps
   running, so the settings service is reachable):

   ```bash
   export XDG_RUNTIME_DIR=/run/user/$(id -u)
   export DBUS_SESSION_BUS_ADDRESS=unix:path=$XDG_RUNTIME_DIR/bus
   ```

3. Fastest fix if the panel is the problem — turn the extension off:

   ```bash
   gnome-extensions disable privacy-os-panel@privacyos.local
   ```

   or, if the shell does not answer:

   ```bash
   rm -rf ~/.local/share/gnome-shell/extensions/privacy-os-panel@privacyos.local
   ```

4. Put every setting back:

   ```bash
   cd <repository> && ./uninstall.sh --yes
   ```

5. Return to the desktop (**Ctrl+Alt+F2**, or F1) and log out and in again.
   If you cannot log out from the desktop: `loginctl terminate-user "$USER"`
   from the console ends the session (unsaved work in graphical applications
   is lost).

## Manual restore without any Privacy OS tool

Every install writes a plain backup first:

```
~/.local/state/privacy-os/backups/<timestamp>/
    README.txt
    dconf/INDEX                 dconf path → file
    dconf/_org_gnome_…_.ini     dconf dump of that subtree, taken before the change
    files/…                     original gtk.css and settings.ini, full paths preserved
    enabled-extensions.txt
~/.local/state/privacy-os/backups/latest → the most recent one
```

Restore one subtree, or all of them:

```bash
cd ~/.local/state/privacy-os/backups/latest/dconf
dconf load /org/gnome/desktop/interface/ < _org_gnome_desktop_interface_.ini

while IFS=$'\t' read -r path file; do dconf load "$path" < "$file"; done < INDEX
```

`dconf load` writes the keys that were set at backup time; it does not unset
keys that were added afterwards. To clear a subtree completely first:
`dconf reset -f /org/gnome/shell/extensions/dash-to-dock/` (this removes your
own customisations in that subtree too, which the backup then restores).

The theme import is one line, the first one. Remove it from
`~/.config/gtk-4.0/gtk.css` and `~/.config/gtk-3.0/gtk.css`. It names the
stylesheet by its full address (versions before 0.4.0-alpha.2 by its name
alone):

```
@import url("file:///home/YOU/.config/gtk-4.0/privacy-os.css");
@import url("privacy-os.css");
```

## What rollback restores

The manifest `~/.local/state/privacy-os/desktop/manifest.json` lists every
GSettings key that was changed, with its previous value or a note that it was
at its default, and every file that was written. Rollback walks it backwards.
After a successful restore the manifest is renamed to
`manifest-restored-<timestamp>.json` and kept.

## No network after a restart: the radios are off

On a computer set up with `--enforce-from-boot` (and in the production
profile) every radio is switched off when the computer starts. That is the
setting, not a fault. Switch on what you need: the system menu (airplane
mode off, Wi-Fi on), the panel, or from a terminal or a text console:

```bash
sudo privacy-os-netctl radio wifi on     # through the service (wifi | bluetooth | cellular)
nmcli radio wifi on                      # without it: Wi-Fi, as the system menu does it
rfkill unblock bluetooth                 # without it: any other radio
```

In the first seconds after the start (20 at most) a radio that comes on is
switched off again — the system puts radios back as it starts, and one
switched on by hand in that moment cannot be told from that. The status
says so while it lasts; a radio switched on through the service ends it.

The recovery tool (`privacy-os-rollback`) removes the firewall and does not
switch radios on that it has no record of switching off: run by hand it
says which are off, and how to switch each on.

If no mode could be enforced since the computer started (a configuration
error, say), the next start of the service still counts as the start of the
computer: radios are switched off then.

To have a radio stay as it was across restarts, in `/etc/privacy-os/local.yaml`
(a keyboard on Bluetooth needs this):

```yaml
network:
  radios_at_boot:
    bluetooth: on
```

`sudo ./install.sh --start-open` takes the whole setting back.

**Wi-Fi was disconnected and does not reconnect by itself** — the status
(`privacy-os-netctl mac`) says strict mode disconnected it: it came up with
the adapter's own address although the policy has it randomised. Either the
saved network asks for that address itself (Settings → the network →
Identity → Cloned Address: leave it empty), or the adapter cannot change its
address. To use it as it is: `privacy-os-netctl mac set --wifi off`, then
connect again.

## Network recovery

Applies once the network backend is installed (`sudo ./install.sh --network`,
`--development` or `--production`). On a real system only one piece of this
has been exercised: a mode change that was confirmed, with the rollback timer
armed and then stopped. Everything else here — the automatic undo, the timer
firing, the recovery tool, the boot-menu way out — is tested in a network
namespace or in scratch directories only (see `docs/STATUS.md`).

**A change undoes itself.** In the development profile a mode change or an
emergency disconnect is on trial for 60 seconds. Unless it is confirmed, the
previous mode comes back and the interfaces and radios that were switched off
are switched on again. Doing nothing is therefore the first recovery step.

**From a terminal:**

```bash
privacy-os-netctl status      # what is enforced, and whether a change is on trial
privacy-os-netctl revert      # undo the change on trial now
privacy-os-netctl off         # stop enforcing altogether (administrator password)
```

**From a text console** (Ctrl+Alt+F3, log in), when the desktop is unusable
or cannot show a password prompt:

```bash
sudo privacy-os-netctl revert
sudo privacy-os-netctl off
```

**When the service does not answer at all:**

```bash
sudo /usr/lib/privacy-os/privacy-os-rollback
```

This tool depends on nothing else from Privacy OS and takes no options. It
stops the service, removes the firewall tables named `privacyos` (and no
others), discards the service's saved decisions
(`/run/privacy-os/state.json`) so the mode is not put back, switches the
radios and then the interfaces from the last restore point back on, and
starts the service again **with nothing enforced — also on a computer that
enforces a mode at every start** (`--enforce-from-boot`, the production
profile). For that it leaves word for the service in
`/run/privacy-os/recovered`. Nothing is enforced until you choose a mode, or
until the computer restarts: `/run` is emptied then, and start-up is as
configured again. To change what is configured: `sudo ./install.sh
--start-open`. `privacy-os-netctl status` says under `note` that the tool was
used and what the next start of the computer will enforce.
(Up to 0.4.0-alpha.5 the service enforced the start mode again at once, and
without any permission: on a computer set up with `--enforce-from-boot` the
tool did not give the network back. Found by an independent read before that
command was first run on a real machine.)
If the tables cannot be removed the tool says so in capitals, leaves no such
word, and the service takes the rules over as at any start.
Permissions kept for after a restart of the computer, where
an administrator switched that on, are left: they can only allow, and the
service takes them up again when it starts (see "Kept permissions" below).

The same tool is what the independent rollback timer
(`privacy-os-rollback.timer`) runs if the service was unable to undo an
unconfirmed change itself. In that case it does one thing differently: after
unlocking the machine it leaves the service the decisions that were in force
*before* the unconfirmed change, and the service resumes them. An unconfirmed
change therefore ends where it started, not with the firewall off — and
where it started with nothing enforced, the tool leaves the same word as by
hand, so that the mode configured for start-up does not take the place of
"nothing". If the service cannot start, nothing is enforced.

**By hand, with no Privacy OS tool:**

```bash
sudo systemctl stop privacy-os-netpolicy.service
sudo rm -f /run/privacy-os/state.json          # or the service resumes the mode when started
sudo nft delete table inet privacyos
sudo nft delete table arp privacyos      2>/dev/null
sudo nft delete table netdev privacyos   2>/dev/null
sudo rfkill unblock all
sudo nmcli radio wifi on                 # NetworkManager's own switch: off with the kernel's since 0.4.0-alpha.9
sudo nmcli networking on
```

**A computer set up to start blocked** (`sudo ./install.sh
--enforce-from-boot`) has `/etc/privacy-os/installer.yaml` with
`network.boot_mode: controlled`, and `privacy-os-firewall.service` enabled.
`sudo ./install.sh --start-open` removes the one and disables the other; by
hand: `sudo rm /etc/privacy-os/installer.yaml` and `sudo systemctl disable
privacy-os-firewall.service`. Neither changes the mode in force.

**Kept permissions.** Nothing about permissions is on disk unless
`network.permissions_persist_across_reboot: true` is in
`/etc/privacy-os/local.yaml`. Then the lasting ones are in
`/var/lib/privacy-os/permissions.json` (root only). To forget them all: set
the line to `false` or remove it, and restart the service — it removes what
it saved. (The permissions themselves stay in force until the computer
restarts or you take them back; this only stops them from coming back.)

Removing the files by hand does not do that while keeping stays on: the
service writes what is in force again the next time it starts or a
permission changes. By hand it is the setting first, then the files:

```bash
sudo systemctl stop privacy-os-netpolicy.service
sudo sed -i 's/permissions_persist_across_reboot: *true/permissions_persist_across_reboot: false/' /etc/privacy-os/local.yaml
sudo rm -f /var/lib/privacy-os/permissions.json /var/lib/privacy-os/permissions.json.new \
           /var/lib/privacy-os/permissions.json.unreadable
```

A file the service could not use is put aside as `permissions.json.unreadable`
(root only) and no permission is taken from it; the status says why.

**Removing the backend:** `sudo ./install.sh --rollback` (or
`sudo ./uninstall.sh`) removes the firewall tables and the service first,
then reverts privacy hardening and the system-wide desktop defaults. Each
part is attempted even if another one fails, and what failed is listed at the
end. Under the production profile it asks before it starts; `--yes` answers
for a script.

**If the computer starts without any network** (a computer that enforces a
mode at boot — the production profile, or the development profile after
`--enforce-from-boot` — loads a default-deny ruleset before the network comes
up): log in at a text console (Ctrl+Alt+F3) and run
`sudo /usr/lib/privacy-os/privacy-os-rollback` for this start, and
`sudo ./install.sh --start-open` so that later starts are open again. That
command asks for nothing first — no check of the system, no valid
configuration — because a configuration that is not valid is the very state
in which the service does not start and nothing lifts those rules. If it
does not get as far as a login: at the GRUB menu press `e`, and add to the end
of the line that starts with `linux`:

```
systemd.mask=privacy-os-firewall.service systemd.mask=privacy-os-netpolicy.service
```

then boot with Ctrl+X. That start runs without the early ruleset and without
the policy service, for this one boot only. Nothing is changed on disk; from
there `sudo ./install.sh --rollback` removes the backend. This needs physical
access and the ability to edit the boot entry, which is the intent.


## Browser startup and removal

If either new browser reports that its system helper is missing or outdated,
run `sudo ./update.sh` from the source checkout. A bubblewrap package upgrade
requires this refresh too. The installer loads only the browser's dedicated
AppArmor profile; it does not disable system AppArmor restrictions. If its
profile failed to load, the installer reports that failure. The browsers never
fall back to an unsandboxed window.

Close the browsers before updating or uninstalling. Browser profiles under
`~/.local/share/privacy-os-browsers/` and their separate folders under
`~/Downloads/` survive removal. Delete those folders separately, while the
browsers are closed, if their data should be erased. See [Browsers](BROWSERS.md).
