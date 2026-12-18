# Alpha test

**The test to run now is `docs/FULL_TEST.md`**: one command to set the machine
up, then every test in order. This document is the background to it — what
stands behind the build, what nobody has seen yet, and what the first
installation showed.

This is the first state of Privacy OS meant to be installed and tried by its
owner on a real machine: version 0.4.0-alpha.10. "Alpha" is meant literally.
It has been tested in every way that does not need your machine; it has not
been used.

## After the first installation (2026-12-11)

Steps 1 and 4 have been done on the machine this was written for, and the
machine was restarted. What its logs show: the upgrade took up the enforced
mode as announced, the panel extension is active without an error, the
application runs. After the restart no mode is enforced and no permission is
on record — the development profile starts that way.

**Before you switch a mode on again, update the service.** Three defects
showed on this machine, and the installed service (0.4.0-alpha.1) has the
first two:

- **A GNOME Terminal tab cannot be authorised.** `grant-this-terminal`
  reports success and the tab stays blocked: GNOME Terminal keeps its tabs
  one level deeper than Ptyxis, where the service did not look. Your first
  grant worked because it came from Ptyxis.
- **A permission for GNOME Terminal itself** ("org.gnome.Terminal" in the
  application list) **would open every tab and every command in it.**
- The Diagnostics page squeezed a long value into a column a few characters
  wide; applications packaged as snaps could not find the stylesheet; the
  Settings page said permissions are remembered across a restart.

All fixed since 0.4.0-alpha.3. The first two are in the service; the set-up
command of the full test (`sudo ./install.sh --enforce-from-boot`,
`docs/FULL_TEST.md`) brings the service up to date before it does anything
else, and your desktop part after it.

Until then: use Ptyxis for a terminal that needs a permission, and do not
authorise "org.gnome.Terminal". If you switched a mode on from GNOME
Terminal and are cut off: `privacy-os-netctl revert` within the trial, or
`privacy-os-netctl off`.

Also seen in the boot log, and not a defect: the clock started five hours
behind and was corrected by the first time synchronisation a minute later.
That is what a hardware clock left in local time looks like, which Windows —
also installed on this machine — does. It matters here because time
synchronisation is a system service, and system services are blocked while a
mode is enforced. If the clock is wrong while you are in Controlled Internet:

```bash
privacy-os-netctl grant unit:systemd-timesyncd.service internet
```

Like every permission it ends when the computer restarts — unless you switch
keeping on (step 6).

## What stands behind it, and what does not

| Evidence | What it covers |
|---|---|
| Unit tests | logic, rule generation, the installers' decisions, the recording and restoring of desktop settings (in-memory settings, scratch homes) |
| Namespace tests (`tests/run.sh --netns`) | the real kernel firewall, real packets, real WireGuard, the real service — in a throw-away network namespace |
| Headless desktop tests (`tests/run.sh --desktop`) | the real panel in a real GNOME Shell 50 and the real application pages, in an isolated session against a stand-in for the service |
| Rehearsal (`tests/run.sh --container`) | **the real installers and the real service on a real Ubuntu 26.04 with systemd, D-Bus, polkit and NetworkManager**, in a throw-away container: development profile from install to uninstall, the production profile across a reboot, the upgrade from the version you have installed, the system-wide desktop |
| Headless cycle on a session with a history (`tests/headless/seeded-cycle.sh`) | the desktop installed and rolled back in a real GNOME Shell with real dconf, starting from a used session — it was also run once on a copy of this machine's own settings: all 210 values were exactly as before |
| Independent reviews | by reviewers who did not write the code: what runs as root, the fixes to it, what runs in your session, and then three rounds on the last fixes, read with these steps in mind. Those three found nothing that damages a machine or cuts you off on these steps — the last, nothing at all in the state this machine is in; together they found some fifty places where a screen or message said something that was not so, and that two of my test scripts could have acted on a real session or — started with sudo — on the real system. All of that is fixed |

What none of this could do, and you will be the first to see:

- **Radios and hardware network adapters.** Switching Wi-Fi, Bluetooth and
  Ethernet off and on, and how NetworkManager reacts to it. In every test the
  adapters were stand-ins.
- **The desktop in your real session.** It ran in an empty, private session
  only. Yours has history: extensions are switched off as a whole there, for
  one thing.
- **A password dialog from the panel or the application** (it has been seen
  once, from the command line).
- **A click with a real pointer on the panel's rows.** The tests activate a
  row the way GNOME Shell does after a click; no test moves a pointer.
- **Real applications** — Firefox, a snap, a Flatpak — being authorised and
  blocked. The tests used scopes named like theirs.
- **A real tunnel to a real VPN provider.**
- Anything below the operating system. See `docs/VERIFICATION.md`.

Expect defects. The reviews found dozens that the tests had passed, and the
rehearsal found more within its first minute.

## The way out, at every step

Read this first; it is short.

| If | Do |
|---|---|
| The network is blocked and you do not know why | `sudo /usr/lib/privacy-os/privacy-os-rollback` — from any terminal, or a text console (Ctrl+Alt+F3). Removes the Privacy OS rules, switches radios and adapters back on, restarts the service with nothing enforced — also on a computer set up to enforce from boot: until you choose a mode, or until the computer restarts (then it starts as configured; `sudo ./install.sh --start-open` changes that). |
| You changed the mode and regret it | wait. In this profile a change undoes itself after 60 seconds unless you run `privacy-os-netctl confirm`. Or at once: `privacy-os-netctl revert` |
| The desktop looks wrong | `./install.sh --rollback` (no sudo). From a text console too. |
| You want all of it gone | `sudo ./install.sh --rollback` (asks first), then `./uninstall.sh` |

`docs/RECOVERY.md` has the long version, including what to do at the boot menu.

**About this terminal.** While a mode is enforced, a terminal tab reaches the
network only if it was authorised (`privacy-os-netctl grant-this-terminal
internet`). The one you authorised keeps its permission through step 1. A
*new* tab has none. An AI coding session running in a tab is cut off like
anything else when that tab loses its permission or when you switch to Local
Network Only or Radio Silence — for the minute of the trial, or for good if
you confirm.

## Step 0 — optional: watch it work somewhere else first

```bash
tests/run.sh                 # unit tests, half a minute
tests/run.sh --container     # the rehearsal; builds its image the first time (downloads ~300 MB)
```

The rehearsal needs internet for the terminal it runs in, once, for the image.

## Step 1 — upgrade the service

Your machine runs version 0.2.1 of the service, enforcing Controlled Internet.

```bash
./install.sh --network --dry-run      # what it will do; changes nothing
sudo ./install.sh --network           # asks once before it installs
privacy-os-netctl status
```

Expected: before it asks, the installer says "A mode is in force now:
controlled" and that the new service takes it up; it ends with "The service
is running and has taken up what was in force before: mode controlled,
enforced: yes". The status says `CONTROLLED`, `enforced yes`, `authorised
applications 1`. The mode and your terminal's permission carry over; nothing
is on trial. This exact upgrade is part of the rehearsal.

If it ends with anything else — "does not answer yet", "enforced: no", or
"did not start" — it says what to do next; the last of these leaves the old
service's rules loaded with no service behind them, and names the command
that removes them.

Then let it test itself:

```bash
tools/privacy-os-check --network --probe
```

Expected: `PASS` for IPv4 enforcement, DNS enforcement and Application
enforcement (IPv6: `PASS`, or `NOT TESTED` if you have no IPv6 route), and no
`WARNING` about the service's version any more. What `--probe` sends is in
`docs/VERIFICATION.md`.

*If the service does not start:* `journalctl -u privacy-os-netpolicy.service -b`
says why; the firewall rules of the old service stay in place until you run
the recovery tool above.

## Step 2 — the modes, one at a time

Each change is on trial for 60 seconds. Let the first ones run out instead of
confirming, to see the undo work.

```bash
privacy-os-netctl mode local          # internet off for everything; your LAN only where approved
privacy-os-netctl status              # says UNCONFIRMED CHANGE and counts down
# wait a minute …
privacy-os-netctl status              # CONTROLLED again
```

Then the ones that touch hardware — **the part nobody has seen work**:

```bash
privacy-os-netctl emergency           # everything off: Wi-Fi, Bluetooth, the lot
```

Expected: the network is gone at once; Wi-Fi and Bluetooth are switched off
(a Bluetooth keyboard or mouse stops working); after 60 seconds without
`confirm`, Controlled Internet is back and the radios and adapters that were
on are on again. Things to watch for and tell me: does Wi-Fi reconnect by
itself; does anything stay off; does the panel (once installed) flicker; what
does `privacy-os-netctl status` show under `note`.

Also worth one try each:

- **A maintenance window.** It opens the network for the system's own update
  services (snapd, PackageKit, the apt timers, fwupd) and for nothing else —
  not for `apt` typed in a terminal, which is as authorised as its terminal.
  `snap refresh --list` should fail or hang now (snapd is blocked), work
  after `privacy-os-netctl maintenance 5`, and fail again five minutes later.
- **A real application.** `privacy-os-netctl apps` lists what the service
  knows, under the names to use. Authorise one
  (`privacy-os-netctl grant NAME internet`, asks for your password), use it,
  then `privacy-os-netctl block NAME` during a download: it should stop
  within a second. Whether Firefox (a snap) and a Flatpak application are
  listed and recognised at all is one of the things nobody has seen.

## Step 3 — two hardening components

```bash
./install.sh --privacy --only motd-news,ubuntu-insights --dry-run
sudo ./install.sh --privacy --only motd-news,ubuntu-insights
sudo ./install.sh --audit
sudo ./install.sh --privacy --revert --only motd-news,ubuntu-insights
```

These two only stop a news fetch at console login and a statistics upload.
The revert starts again what was running before, and says so: Ubuntu's two
statistics timers in your session count from start-up, so started again
they run at that moment (as they do at every login). While Controlled
Internet is enforced an upload is blocked like anything else without a
permission; if one is attempted it appears in the record of blocked
connections.
`./install.sh --privacy` without arguments lists everything else that can be
restricted, with what each costs.

## Step 4 — the desktop

```bash
./install.sh --desktop --dry-run      # every setting it would change, on your session
./install.sh --desktop
```

It will tell you that extensions are switched off in your session and ask
before switching them back on: the panel is an extension, and that switch is
all or nothing. Then log out and in.

After logging in again every terminal tab is a new one, and the permission
you gave belonged to the old tab: the terminal you work in has no network
until you authorise it again (`privacy-os-netctl grant-this-terminal
internet`; this works without network). The same after a reboot, where in
this profile nothing is enforced until you switch a mode on.

Look at: the panel's label (it must say `CONTROLLED`, and `NO BACKEND` if you
stop the service); the menu (modes, the Keep/Revert row while a change is on
trial, the radio rows, the application list); the application
(`privacy-os-control`): every page, and especially anything that looks
clickable and does nothing, or claims something that is not so. A password
dialog should appear when you relax a mode or authorise an application from
there.

`docs/PREVIEW.md` lists everything the desktop changes. To put it back:
`./install.sh --rollback` — settings you changed yourself in the meantime
are left as you set them. (That command also takes back per-user privacy
settings, if step 3 left any applied.)

Known, and left as they are for now — tell me if they get in the way:

- The panel asks the service for its state every ten seconds and gives it
  five to answer. If the service is ever busy for longer than that, the label
  shows `NO BACKEND` and the EMERGENCY DISCONNECT button is greyed out until
  the next answer. Whether that ever happens on real hardware is not known.
- A row in the open panel menu that becomes usable while the menu has no
  highlighted row takes the keyboard focus (GNOME Shell does that); Enter
  would then act on it.
- The Applications page shows what came of your last action on a line below
  its controls, for twenty seconds.

## Step 5 — optional: a tunnel

```bash
sudo privacy-os-netctl vpn import NAME /etc/wireguard/FILE.conf
privacy-os-netctl vpn connect NAME
privacy-os-netctl vpn list            # the handshake line says whether the other side answered
privacy-os-netctl mode vpn            # VPN Only: nothing may leave outside the tunnel
```

An endpoint given as a host name is refused (it would have to be looked up
before the tunnel exists); use the address. Whether a tunnel brought up by
the service works under the service's real unit has only been seen in the
rehearsal, without a far end.

## Step 6 — optional: keeping permissions across a restart

New in 0.4.0-alpha.3, and it needs the new service: `sudo ./update.sh` first
(step 1 again; `./update.sh --dry-run` shows what it will do).

By default every permission ends when the computer restarts, and nothing
about permissions is written to disk. That stays the default. To keep the
lasting ones, an administrator says so once — the file does not exist on
this machine yet — and restarts the service, which takes up its mode and its
permissions again while the firewall rules stay loaded:

```bash
printf 'network:\n  permissions_persist_across_reboot: true\n' | sudo tee /etc/privacy-os/local.yaml
sudo systemctl restart privacy-os-netpolicy.service
privacy-os-netctl status        # "permissions after restart   kept: …"
```

Kept: a permission given without an end to an application or to a system
service, such as `unit:systemd-timesyncd.service`. Never kept: one with a
time limit, "until it exits", "until the computer restarts"
(`--until restart`), and a terminal tab — its name is new every time, so
`grant-this-terminal` is needed after every restart as before.
`privacy-os-netctl apps` marks the kept ones; the application shows "kept" or
"restart" in the "Ends" column. From the moment keeping is on, every
permission without an end that is held then is kept as well — look at
`privacy-os-netctl apps` after the restart of the service, and give again
with `--until restart` whatever should not be.

What to try: give two permissions, one of them with `--until restart`;
restart the computer; `privacy-os-netctl apps` should show the first and not
the second. In the development profile no mode is enforced after the restart,
so the kept permission is on record and takes effect when you switch a mode
on. To stop keeping: set the line to `false` (or delete the file) and restart
the service; it removes what it had saved.

Seen so far only in the lab and in the rehearsal's container, across its
restart — not on a real machine.

## Step 7 — everything blocked from the moment the machine starts

The development profile starts with nothing enforced; that is why the
internet was open after the restart of 2026-12-11. One command makes this
machine come up with everything blocked until you give a permission:

```bash
./install.sh --enforce-from-boot --dry-run      # what it will do; changes nothing
sudo ./install.sh --enforce-from-boot
```

It gives the terminal it is started from internet access, writes the setting
into a file of its own (`/etc/privacy-os/installer.yaml`; your own
`local.yaml` is read after it, wins, and is never touched), brings the
service up to date and restarts it once. The service then enforces Controlled
Internet — at once, and at every start of the computer, before the network
comes up. There is no trial for this step, which is why the permission comes
first; and it refuses to start while another mode is in force or a change is
on trial. The way back: `sudo ./install.sh --start-open` (only the start
changes), and `privacy-os-netctl off` for the mode in force.

A stricter start — Local Network Only, Radio Silence — is
`network.boot_mode: local` or `silent` in your own `local.yaml`. The command
does not offer them: in those modes no permission keeps a terminal online.

Keeping permissions (step 6) is a separate setting and stays off: after a
restart no permission is on record.

What to do with the machine once it is set up this way is
`docs/FULL_TEST.md`, from its first step to the way back.

Rehearsed in the container across a real restart
(`tests/container/run.sh enforcing`). Not yet done on a real machine.

## What to send back

For anything that goes wrong, these four say most of it:

```bash
privacy-os-netctl status
tools/privacy-os-check
journalctl -u privacy-os-netpolicy.service -b --no-pager | tail -50
ls -t ~/.local/state/privacy-os/logs /var/log/privacy-os 2>/dev/null | head
```

None of them sends anything anywhere.

## Not in this alpha

The production profile (`--production`) is for the clean target machine, not
this one. Not built: the stronger attribution tier ("contained launch"),
OpenVPN, Debian
packages, building an image.
