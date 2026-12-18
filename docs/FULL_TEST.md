# The full test

One command to set the machine up, then the tests in order. Each says what to
do, what should happen, and what to do if it does not. Nothing here sends
anything anywhere.

Version 0.4.0-alpha.10. What stands behind it and what nobody has seen yet:
`docs/ALPHA.md`. What every part is and is not: `docs/STATUS.md`.

## Before you start

- Work from a terminal tab on the desktop (GNOME Terminal or Ptyxis), not a
  text console: the set-up keeps the tab it is started from online — and,
  with `--keep-open-tabs`, the other tabs that are open at that moment (the
  one an assistant or a download runs in). It names them before it asks.
- **The way out, at any point:**

  ```bash
  privacy-os-netctl off                             # stop enforcing now (asks for your password)
  sudo /usr/lib/privacy-os/privacy-os-rollback      # if nothing answers; also from Ctrl+Alt+F3
  ```

  After the second one nothing is enforced until you choose a mode or restart
  the computer; a restart enforces again, as set up. So that it does not:
  `sudo ./install.sh --start-open`.

## Set-up — one command

```bash
./install.sh --enforce-from-boot --keep-open-tabs --dry-run      # what it will do; changes nothing
sudo ./install.sh --enforce-from-boot --keep-open-tabs
```

It gives the terminal you are in, and the other terminal tabs open now,
internet access; brings the service up to date and restarts it once; from
that moment Controlled Internet is enforced — now, and at every start of the
computer, before the network comes up. Then it updates your desktop part and
says once more, as its last word, what is enforced. There is no trial for
this step, and it refuses to start if another mode is in force, a change is
still on trial, or rules of an earlier run are still loaded.

Since 0.4.0-alpha.9 the same command sets two more things, and neither takes
anything away from the session it is run in:

- **Radios:** at every start of the computer every radio is switched off
  (Wi-Fi, Bluetooth, anything with a kill switch) and stays off until you
  switch it on. Not now — the Wi-Fi you are on stays on. A keyboard or mouse
  on Bluetooth: see `docs/RECOVERY.md` first ("the radios are off").
- **MAC addresses:** networks are joined with a randomised address (Wi-Fi:
  one per saved network; Ethernet: a new one after every start; scanning
  randomised), and a connection that comes up with the adapter's own address
  all the same is disconnected (strict mode). The connection you are on keeps
  the address it has until it is next connected.

Run it again after updating: it is made to be run again.

Without `--keep-open-tabs` only the tab it is typed in stays online; the
others are named beforehand as what will be offline.

Among its lines, before the desktop part:

```
The service is running and enforces: mode controlled, enforced: yes.
2 terminal tabs are in the rules the kernel holds: they stay online.
```

(With one tab: "This terminal is in the rules the kernel holds: it stays online.")

Then check it:

```bash
tools/privacy-os-check --network --probe
```

`Network backend: running, version 0.4.0-alpha.10`, `Operating mode: PASS`,
and PASS for IPv4, DNS, Application and Name-lookup enforcement (the last: a
program without a permission is refused by the resolver on this computer).

If a terminal is offline afterwards, from inside it: `privacy-os-netctl grant-this-terminal internet`
(in an assistant's session that takes shell commands with `!`: `! privacy-os-netctl grant-this-terminal internet`).
If the command stops with an error, it says whether anything was changed;
`privacy-os-netctl status` shows what is in force, and
`sudo ./install.sh --start-open` takes the setting back.

Log out and in once, so that the panel is this version too. After logging in,
the terminal you open is a new tab: `privacy-os-netctl grant-this-terminal internet`.

## 1 — What has no permission is blocked

| Do | Should happen |
|---|---|
| Open a second terminal tab; `curl -sI --max-time 8 https://example.org \| head -1` | fails within a second or two with "Could not resolve host": that tab has no permission, so it does not even get the name looked up |
| In that tab: `curl -sI --max-time 8 https://1.1.1.1 \| head -1` | fails after a few seconds: an address needs no lookup, and the connection itself is blocked |
| In that tab: `privacy-os-netctl grant-this-terminal internet`, then the same `curl` | asks for your password; then `HTTP/2 200` |
| `privacy-os-netctl apps` | both tabs with `internet`, everything else `blocked` |
| Start Firefox, open any page | does not load |

## 2 — Applications, from the window

Open Privacy OS Control → Applications.

| Do | Should happen |
|---|---|
| Select Firefox, press Internet | a password dialog (the first one from the application: tell me how it looked); then pages load |
| Start a large download, press Blocked | it stops within a second |
| Choose "For 5 minutes" (any limit), press Internet | "Ends" counts down; at zero it is blocked again |
| Select your terminal application itself ("Terminal"), press Internet; open a new tab and `curl` | the new tab is still blocked — a terminal's permission is not its tabs'. Press Blocked again |
| The "Ends" column | `restart` for a permission without a limit, `exit` for "until it exits", never `kept` |

Whether a snap (Firefox), a Flatpak and an ordinary application are all listed
under names you recognise is one of the things nobody has seen.

## 3 — The panel

| Do | Should happen |
|---|---|
| Look at the top bar | `CONTROLLED` |
| Open its menu | modes, radios, the applications that hold a permission, EMERGENCY DISCONNECT |
| Click a radio row (Bluetooth) with the pointer | it switches, the row follows, **and the drop-down stays open** |
| Click a mode (LOCAL), type the password | the drop-down is gone while the password dialog is up and **comes back** when it is done, showing the new mode; then Keep or Revert |
| `sudo systemctl stop privacy-os-netpolicy.service`, wait ten seconds | `NO BACKEND`; the firewall stays loaded (the second tab's `curl` still works, Firefox without permission still does not) |
| `sudo systemctl start privacy-os-netpolicy.service` | `CONTROLLED` again, permissions as before |

## 4 — Modes, on trial

From here each change undoes itself after 60 seconds unless confirmed. This
session is offline for that minute in the first two.

| Do | Should happen |
|---|---|
| `privacy-os-netctl mode local`, then leave it alone | internet off for everything; the panel offers Keep / Revert and counts down; after 60 s `CONTROLLED` again and the terminal is online |
| `privacy-os-netctl emergency`, leave it alone | Wi-Fi and Bluetooth off, the network gone; after 60 s Controlled Internet is back and what was on is on again. **Watch:** does Wi-Fi reconnect by itself; does anything stay off; what `privacy-os-netctl status` shows under `note` |
| `privacy-os-netctl mode local`, then `privacy-os-netctl revert` | back at once |
| `privacy-os-netctl mode silent`, then `privacy-os-netctl confirm`; then `privacy-os-netctl mode controlled` (password) and `confirm` | Radio Silence stays until you leave it. Leaving it does not switch anything back on: `privacy-os-netctl radio wifi on` and `privacy-os-netctl interface wlan0 on` (the names are in `privacy-os-netctl status` and the Network Interfaces page) |

## 5 — Updates and time

| Do | Should happen |
|---|---|
| `snap refresh --list` | fails or hangs: snapd has no permission |
| `privacy-os-netctl maintenance 5`, then the same | works; the panel says `MAINTENANCE` with a countdown; after five minutes it fails again |
| `privacy-os-netctl grant unit:systemd-timesyncd.service internet`; `timedatectl timesync-status` | a server is contacted (the clock on this machine is hours off after Windows was used) |

## 6 — What was blocked

Privacy OS Control → Network Activity.

Attempts from steps 1–5 are listed with the application that made them
(Firefox, the second tab), the address and the port. A name lookup that was
refused is listed as "resolver (name lookup)", port 53: the program asked the
resolver on this computer and was not let through to it. An attempt whose program
had already exited is listed without a name, never under a guessed one.

## 7 — A restart

Restart the computer.

| After it | Should be so |
|---|---|
| The system menu (top right) | airplane mode: Wi-Fi off, Bluetooth off — nothing was joined |
| `privacy-os-netctl status` | a note: "Radios were switched off when the computer started (…)" |
| `journalctl -b -u privacy-os-netpolicy \| grep -i radio` | "radios switched off at start: …", perhaps "on again at start (put back by the system): … — switched off again", then "radios are left alone from here on" |
| Wait until the journal line "radios are left alone from here on" is there (20 s after the start at most), then switch Wi-Fi on in the system menu | it connects to your network; the note about radios is gone. (Switched on earlier it goes off again once, and the status says why) |
| `privacy-os-netctl mac`, or the MAC Randomization page | strict mode on; Wi-Fi's Active MAC is **not** its hardware address ("Randomised: yes") |
| The panel | `CONTROLLED` |
| `privacy-os-netctl status` | `enforced yes`, `authorised applications 0`, `permissions after restart   all end` |
| Firefox, a new terminal tab | blocked |
| `systemctl is-active privacy-os-firewall.service` | `active`: the default deny was loaded before the network |
| `privacy-os-netctl grant-this-terminal internet`, then `claude --resume` | online again |

If the desktop does not come up or nothing can be granted: Ctrl+Alt+F3, log
in, `sudo /usr/lib/privacy-os/privacy-os-rollback` — nothing is blocked any
more (it says which radio is off: `nmcli radio wifi on`) and nothing is
enforced until the next restart; `sudo ./install.sh --start-open`
keeps later starts open too. If it does not get that far: the boot entry in
`docs/RECOVERY.md`.

## 8 — Privacy Services, and hardening

Privacy OS Control → Privacy Services. The page shows three different things
for every component, and takes none for another: what the audit found
(running, enabled, disabled), what the firewall does to it right now, and
whether Privacy OS has switched it off at the source.

| Do | Should happen |
|---|---|
| Read the line above the table | "Controlled Internet is enforced: whatever runs here can open no connection and accepts none, and gets no name looked up, unless it holds a permission", and how many applications hold one |
| Look at Avahi (mDNS), Snap daemon, Unattended upgrades, NetworkManager connectivity check | Restriction "Blocked by firewall", Firewall "blocked" — also where Running says "yes": it runs, and nothing of it gets out or in |
| Look at Bluetooth, Automatic Wi-Fi connections, MAC address randomisation | Firewall "not its matter": they happen at the radio or link level, and no network mode stops them (the radios being off at start does) |
| Select MOTD news; read the detail; switch "Restrict this component" on | a password dialog (an administrator's); then the switch is on, Restricted "yes", Restriction "Disabled" |
| Switch it off again | the dialog again — it asks every time; then everything as it was |
| Switch it on and press Cancel in the dialog | "Not authorised: nothing was changed", the switch stays off |
| "Restrict a set" → Standard set | it lists what it covers and asks; after the password, those components are restricted — telemetry and unsolicited call-outs, no security feature is lost |
| "Restrict a set" → Put everything back | asks; then nothing is restricted any more |
| `privacy-os-netctl grant unit:avahi-daemon.service local`, then Re-scan | Avahi: Restriction "Running", Firewall "permitted". `privacy-os-netctl block unit:avahi-daemon.service` takes it back |

The strict set also switches off what needs the network by itself: update
checks, printer and service discovery, time and account synchronisation.
Each component's detail says what is lost without it. With everything
blocked by the firewall anyway, what the sets add is that those programs stop
trying.

If the switch is greyed out, the words next to it say why. "Not installed:
the helper for this switch…" means the system part is older than this page:
`sudo ./update.sh`.

The same from a terminal:

```bash
./install.sh --privacy                          # what can be restricted, and what each costs
sudo ./install.sh --audit                       # the state before
sudo ./install.sh --privacy --only motd-news,ubuntu-insights
sudo ./install.sh --audit                       # those two: restricted
sudo ./install.sh --privacy --revert --only motd-news,ubuntu-insights
```

The revert starts again what was running before and says so. More of it,
when you want: `--level standard` instead of `--only …`.

## 9 — MAC addresses, from the window

Privacy OS Control → MAC Randomization. Since the set-up the policy is on
(Wi-Fi "One address per saved network", Ethernet "…, new after every start")
and strict mode shows as on; after step 7 Wi-Fi is on a randomised address.
Nothing here had been done on real hardware before your test.

| Do | Should happen |
|---|---|
| Look at the table | Wi-Fi: "Randomised: yes", an Active MAC that is not the Permanent one. Strict mode: "on: …"; "Disconnected by strict mode: nothing" |
| Policy: Wi-Fi "A new address every time it connects", press Apply | a password dialog; then "An interface uses the policy the next time it connects; nothing was reconnected". Wi-Fi stays connected, its address unchanged |
| Disconnect and reconnect Wi-Fi from the system menu | another Active MAC; the network treats this computer as a new device (a new address from the router is normal) |
| Policy back to "One address per saved network", Apply; select the Wi-Fi interface, press "Regenerate address", then "New address" | it asks first (and for your password, unless you gave it a few minutes ago); then Wi-Fi drops for a moment and comes back with yet another address, shown in the table. **This session loses its connection for that moment.** (If the answer is that only you can connect this network, it was not reconnected: disconnect and connect it from the system menu) |
| Reconnect once more without regenerating | the address stays the one from the previous line: it is stable until you ask again |
| `privacy-os-netctl mac` in a terminal | the same policy, in words, and "strict mode on: …" |
| Strict mode, if you want to see it act: Settings → Wi-Fi → your network → Identity → Cloned Address: "Permanent"; reconnect | Wi-Fi is disconnected again within a moment and does not reconnect by itself; the window's notice and `privacy-os-netctl mac` say "… was disconnected at HH:MM: it came up with the adapter's own address …". Put Cloned Address back to empty and connect again |

If Wi-Fi does not come back after a new address — after the policy was
applied and you reconnected, or after "Regenerate address": the router may
only know the old one (an address filter). Nothing puts the old address back
by itself. `privacy-os-netctl mac set --wifi off` (it needs no network), then
connect again from the system menu.

## 10 — The rest of the window

Open every page of Privacy OS Control once. Tell me about anything that looks
clickable and does nothing, says something that is not so, or is cut off.
Settings → "Re-apply theme" and "Restore desktop defaults" have never been
pressed in a real session; `./install.sh --first-run` opens the first-run
assistant.

## 11 — Optional: a tunnel

```bash
sudo privacy-os-netctl vpn import NAME /etc/wireguard/FILE.conf
privacy-os-netctl vpn connect NAME
privacy-os-netctl vpn list            # the handshake line says whether the other side answered
privacy-os-netctl mode vpn            # VPN Only: nothing may leave outside the tunnel
```

An endpoint given as a host name is refused; use the address.

## 12 — The way back

| Do | Should happen |
|---|---|
| `sudo ./install.sh --start-open` | from the next start nothing is enforced. Nothing else changes: the service is not restarted and the mode in force stays |
| `privacy-os-netctl off` | `UNENFORCED`; everything online |
| Only if you want it gone: `sudo ./install.sh --rollback`, then `./uninstall.sh` | the service, its rules, the hardening and the desktop are removed; your settings are back |

## Afterwards

Say that you are done, or where it went wrong. The service's log, the
record of blocked attempts and the installer's logs are on this machine; I
read them from here. What you saw on the screen — a dialog, a label, a row
that did not react — is what only you can tell me.
