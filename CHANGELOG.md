# Changelog

## 1.0.1 — 2026-12-19

- Enable startup protection by default during fresh/portable setup, including
  upgrading a 1.0.0 installation that has no explicit startup preference.
- Add an authenticated **Settings → Startup protection** switch for the next
  boot. Verify both the configured mode and systemd enablement, preserve explicit
  choices on later setup runs, and restore previous settings if a change fails.
- Ask whether to disable IPv6 during setup and offer a reboot only after all
  installation steps succeed. Both optional choices default to no.
- Preserve the current protection mode when changing the startup preference.
  Startup controls do not restart services or change live firewall rules.

## 1.0.0 — 2026-12-18

- Set the application and installer version to 1.0.0.
- Put the single-command GitHub installation at the top of the README, followed
  by first-run steps, network modes, browser separation and other privacy controls.
- Replace the README's development chronology with installation, use, update
  and removal instructions; update the current setup and browser guides.

This release changes version metadata and documentation. Network enforcement,
browser isolation and setup behavior are unchanged from the build exercised in
[FRESH_INSTALL_TEST.md](docs/FRESH_INSTALL_TEST.md).

Validation: 55 focused setup, version-check and browser tests passed.

## 0.4.0-alpha.19 — 2026-12-18

**0.4.0-alpha.19:** adds `./setup.sh` and a portable single-command `.run`
installer. Setup installs the declared Ubuntu dependencies and native LibreWolf
using extrepo, then installs the system backend and the invoking user's desktop.
Fresh installs start with protection off. Package/repository failures stop the
process; desktop failures propagate, and unsupported systems/profiles are refused.
The portable file embeds current source, checks payload integrity and retains a
source directory for updates. Added pkexec to the declared backend dependencies.
Ordinary install/update commands retain their dependency-check-only behavior.

Validation passed: 1,939 unit/syntax tests (172 skipped), including 14 new
setup/archive tests; real source and portable-file dry runs; APT dependency
resolution with no installation; theme rendering; and payload checksum plus
byte-for-byte verification of every embedded source file. No packages or system
settings were changed on the host. A subsequent fresh Ubuntu 26.04 Desktop
QEMU/KVM rehearsal passed: the exact alpha.19 installer installed every declared
dependency, native LibreWolf and Privacy OS; the panel was active after reboot.
Both browser launchers worked with enforcement off and in Controlled Internet,
and Web permission revocation/restoration took effect. All 23 native browser
checks and 25 browser unit tests passed. See [fresh installation results](docs/FRESH_INSTALL_TEST.md).

## 0.4.0-alpha.18 — 2026-12-18

**0.4.0-alpha.18:** both browser compartments now use native LibreWolf, with
separate fresh profiles and downloads, a visible mode label, read-only merged
policies and the existing destination broker. Private defaults include RFC1918,
100.64/10 and IPv6 ULA. Ordinary LibreWolf and old WebKit data are preserved.
Existing application IDs and permissions remain in use. Native LibreWolf must be
installed separately; Privacy OS does not add third-party package repositories.
No host VPN, DNS, firewall, IPv6 or personal browser setting is changed by this build.

Validation passed: 1,925 unit/syntax tests (172 skipped), 214 focused browser and
installer tests (one skipped), 23 real LibreWolf checks, and 48 isolated desktop
install/update/uninstall checks. The native renderer retained seccomp and
no-new-privileges. Web rejected invalid-certificate overrides; VPN & Local loaded
a private HTTPS fixture only after explicit native confirmation. Profiles stayed
separate across restarts, redirects could not cross address classes, and downloads
stayed in their own folders. The build, updater preview and reviewed screenshots
passed. A shell rollback test was isolated from the host's newly enabled IPv6
restriction and AppArmor profile. The owner subsequently installed alpha.18 and confirmed both browser launchers appear.

## 0.4.0-alpha.17 — 2026-12-18

- Fixed the IPv6 switch rejecting Ubuntu's Memtest86+ entries as Linux kernels
  missing `ipv6.disable=1`. Only recognized memory-test images in their own
  generated section are exempt; real Linux entries still need the restriction,
  and validation failures preserve the original boot menu.
- Replaced the browsers' bare connection error with a page explaining application
  permissions, destination restrictions and VPN/DNS checks. DNS errors, refused
  connections, unreachable routes and timeouts now keep distinct SOCKS results.
- A disabled IPv6 socket family no longer stops the broker from trying another
  already-validated IPv4 address. No destination restriction is weakened.

The owner installed alpha.16. Read-only diagnosis confirmed that Privacy OS Web
was Blocked in Controlled Internet, and that Ubuntu's memory-test generator uses
`linux` commands for the installed memory-test images. No host permission, VPN,
DNS, IPv6 startup setting or boot menu was changed during this fix.

Validation: the full unit/syntax suite passed (1,921 tests, 172 skipped), as did
53 focused regression tests and all 25 isolated browser checks. Output from the
installed Ubuntu memory-test generator was verified; the build and desktop
update preview passed, and the error-page preview was reviewed.

## 0.4.0-alpha.16 — 2026-12-18

- Added **Privacy OS Web** and **Privacy OS VPN & Local** as separate application
  menu entries and commands. They have separate tabs, cookies, history, site
  storage and downloads, using the Ubuntu WebKitGTK engine.
- Web accepts public destinations; VPN & Local accepts all RFC1918 networks,
  Tailscale shared addresses and IPv6 unique-local addresses by default. Both
  reject loopback, link-local and multicast. Each connection is checked after
  DNS resolution; mixed answers and cross-boundary redirects are blocked.
- Each browser runs in a filesystem and network namespace with WebKit's native
  sandbox also enabled. A bounded TCP broker is its only network exit. Existing
  Privacy OS application permissions continue to apply. VPN, DNS and system-wide
  subnet settings are unchanged by this feature.
- Installed a non-setuid, verified copy of distribution bubblewrap with an
  app-specific AppArmor profile to support nested sandboxing on Ubuntu. The
  browser refuses a stale copy after package upgrades until the updater is run.
- Added isolated downloads, failure reporting, denied camera/microphone/location,
  and explicit session-only certificate trust for private services. Browser
  data survives application updates and removal.

Validation: 1,915 unit tests passed (172 skipped), syntax checks passed, and all
25 real browser checks passed in isolated desktop/network namespaces. Tests
covered allowed connections, blocked redirects and direct sockets, separate
storage across restarts, downloads (including truncation), invalid certificates
and inaccessible host files/buses. The install/update/uninstall cycle, theme
build, desktop update preview and AppArmor syntax check passed. Preview images
were reviewed. The new helper/profile has not been activated on the host; that
requires the system update. No host VPN, DNS, IPv6 or firewall state was changed.

## 0.4.0-alpha.15 — 2026-12-18

- Added **Disable IPv6 entirely** in Network Interfaces. It is opt-in, requires
  administrator authentication, and takes effect after a full restart. The
  page reads the running kernel separately from the requested startup setting.
- A separate helper manages one GRUB drop-in containing `ipv6.disable=1`.
  It validates a generated menu before replacing the old one, preserves other
  settings, refuses modified files and symlinks, and rolls back failed changes.
- Turning the option off removes only Privacy OS's restriction. System removal
  also removes its unmodified setting; a restart is needed to restore IPv6.
  No current connection is changed, and installing the update does not select the option.
- This feature requires the system update as well as the desktop update.

Validation: all unit and syntax checks passed (1,895 tests, 172 skipped),
including 29 isolated IPv6 tests and installed-helper checks. Six real GTK
control checks passed in a private GNOME session; the full-page screenshot
was reviewed. The theme build and desktop update dry run passed. The host
boot configuration and running IPv6 state were not changed.


## 0.4.0-alpha.14 — 2026-12-18

- Added hover explanations for SILENT, LOCAL, CTRL, VPN and MAINT in the
  top-panel dropdown. Each hint gives the full mode name and what it allows.
  Keyboard focus shows the same explanation; disabled modes still explain
  their purpose on hover. Hints close with the menu and when a mode is chosen.
- Includes alpha.13's VPN key correction. A desktop update is sufficient;
  no backend, VPN or DNS change is needed.

Validation: all five hints were exercised with the pointer and keyboard in an
isolated GNOME session, including disabled controls and dismissal. Screenshots
were reviewed. The existing protection and VPN dropdown checks passed; the
theme build and desktop installer dry run passed.

## 0.4.0-alpha.13 — 2026-12-18

- The top-bar VPN key now uses the policy service's managed WireGuard state,
  matching the dropdown row. An unrelated unmanaged Tailscale interface no
  longer keeps it yellow while a managed VPN is connected.
- Disconnecting, or losing the backend, restores NetworkManager's indication.
  This display fix does not change VPN connections, DNS or firewall policy.
  It is compatible with the alpha.12 backend; a desktop update is sufficient.

Validation: isolated dropdown checks passed with protection on and off,
including key color, closed-menu updates, disconnection and backend loss.

## 0.4.0-alpha.12 — 2026-12-18

- Added a Privacy OS protection on/off button to the top-panel dropdown. Off
  removes enforcement with the existing administrator authorization; On
  restores the previous mode and retains the existing confirmation countdown.
- The service remembers the mode across session/service restarts. Maintenance
  resumes its base mode, and VPN Only cannot resume without a connected tunnel.
- The button follows the reported state, disables itself during a request or
  when the backend is unavailable, and leaves its state unchanged on refusal.

Validation: 1,865 tests ran, 172 skipped; unit/syntax checks passed. Nine
isolated dropdown checks passed for protection on/off and failure handling.

## 0.4.0-alpha.11 — 2026-12-18

- Existing WireGuard configurations in `/etc/wireguard` can be discovered and
  imported from VPN Management, including files readable only by root. Import
  requests administrator authorization, accepts only a validated name in that
  fixed directory, refuses symlinks and non-regular or oversized files, drops
  shell hooks, and leaves the original untouched. The imported row is selected
  for Connect. Nothing is connected merely by importing it.
  User-owned private directories are also supported: the desktop lists them
  and hands over a checked file descriptor without reading the keys. The
  daemon's filesystem capabilities are not expanded.
- The panel's WireGuard row now controls managed tunnels. Multiple imported
  profiles have a chooser; without an imported profile the row opens VPN
  Management. VPN Only still requires a mode change before disconnecting.
- The dropdown lists each active physical adapter's actual MAC address. A
  missing permanent/current address is reported as unconfirmed rather than
  claimed to be randomised or the hardware address.
- Electron can move its leader and networking helpers into a separate Chromium
  scope. A permission for its desktop application now includes that specific
  companion only with matching launch PID, user subtree, live leader membership
  and descendant ancestry. Unrelated Chromium applications remain separate.
- A delayed polkit authorization cannot apply a transition whose required
  action changed while it waited, such as relaxing a newly selected Radio Silence.
- Documented that alpha.9 installations need the system update as well as the
  desktop update to get alpha.10's working Privacy Services switches and helper.

Validation: 1,856 tests ran, 172 skipped; unit and syntax checks passed.
Isolated desktop checks passed for the Privacy Services switches, VPN page,
panel connect/disconnect and multi-profile selection, and current MAC display.
The updated scope mapping was verified read-only on the running ChatGPT app.
Real VPN connectivity and network enforcement on the host remain untested.

## 0.4.0-alpha.10 — 2026-12-12

Its owner, looking at the Privacy Services page after the second restart:
"mDNS is running Snap daemon unattened upgrades and a bunch more are running
i dont want anything that calls out or answers to be able to comunicate out
on boot or until i give it permission also the restrict compenent slider is
greyed out".

What the machine's own record of blocked attempts showed at that moment: the
firewall was stopping every one of them (NetworkManager's connectivity
check, tailscaled, Avahi, NTP — thousands of packets). The page did not say
so: it showed what systemd says ("Running") and nothing of what the firewall
does. And the same record showed one thing that was getting out.

- **A program without a permission no longer gets a name looked up.** The
  blocked connectivity checks went to real addresses of
  connectivity-check.ubuntu.com: the name had been resolved. While any
  application held a permission the resolver was allowed to ask upstream —
  for whoever asked it, on this computer's loopback, which was open to all.
  So the lookups of blocked programs left the computer. Now what is sent to
  the resolver's own addresses (127.0.0.53, 127.0.0.54, port 53) is judged
  first: only a cgroup that holds a permission which reaches something in the
  current mode may ask; everyone else's question is dropped, counted, and
  listed in Network Activity as "resolver (name lookup)". A lookup is a
  datagram, and the kernel answers the send of one that a rule on this
  computer dropped with "operation not permitted": a blocked program fails at
  once instead of waiting. (Over TCP, which lookups rarely use, it waits like
  any blocked connection.) `network.resolver_stubs`; an empty list switches it
  off. Against a real kernel: 11 tests in the namespace, two through the
  service, and in the rehearsal container against a real systemd-resolved;
  `privacy-os-check --network --probe` has a row for it. Not closed, and said
  in `SECURITY_MODEL.md`: the resolver can also be asked over D-Bus and its
  Varlink socket, which no packet filter sees; the C library's lookups do not
  go that way on Ubuntu.
  With it, something that had been a second's delay became a failure: an
  application that holds a permission and has just started is not in the
  rules until they are loaded again, and its first lookup was now refused for
  good. The service used to look for new scopes once a second; it now looks
  four times a second (`Engine.follow`), which the namespace shows to be
  enough half a second after a start, six times out of six. A program that
  asks within its first quarter of a second can still be refused once.
- **The page says what the firewall does to each component**, on the
  service's word and on nothing else. A new request, `Reach`, tells for a list
  of cgroups what the rules in force give each — from what the kernel was
  given, not from what is on record. The audit now finds where each component
  runs or would run (the cgroup of its services, of the service it acts
  through, of the shell for an extension; an application id for what is
  started at login or over the session bus). A row reads **"Blocked by
  firewall"** only when a mode is enforced and verified, every one of those
  places was answered "no permission covers it", and nothing about the
  component was left that could not be tied to a place. Otherwise it says
  what is so: permitted (and who holds the permission), not enforced, not
  known, or "not its matter" for what happens below the firewall (Wi-Fi
  joining saved networks, Bluetooth, the MAC address). One line above the
  table says what the mode means for everything listed — and says "gets no
  name looked up" only where the service reports that the rules in force
  guard the resolver (`lookups_guarded` in its status).
  Three things found while building it, each of which would have shown
  "blocked" where it was not so, and each now has a test: an application
  whose scope was given a permission by the unit's name (as terminal tabs
  are) is "blocked" in the list of application permissions — so an
  application is asked about as such (`app:` and its id), and judged by the
  cgroups it runs in and by the permission on record for it; an answer from
  before a permission changed must not stand — the page asks again after
  every change the service reports, not only when a count in its status
  moves; and a name the service would refuse is never sent, because one such
  name makes it refuse the whole question.
  What the word covers is said with it: the component's own services and
  programs. `apt` typed into a terminal tab that holds a permission is that
  tab's traffic.
- **"Restrict this component" works.** It was a switch without anything
  behind it. Switching a component off at the source (masking its units,
  changing its settings) is root's work, and the network policy service is
  confined to what the firewall needs — it can neither mask a unit nor write
  below `/etc`. So the page runs one program through `pkexec`, under a polkit
  action of its own that asks for an administrator's password every single
  time (`auth_admin`, nothing kept):
  `/usr/lib/privacy-os/privacy-os-harden apply|revert NAME[,NAME…]`. It takes
  components of the installed catalogue by name and nothing else — no
  option, no other directory tree, no other catalogue, no "everything". The
  per-user part (desktop settings, entries started at login) is done by the
  page itself, as the user, and only after the privileged part: a dismissed
  password dialog changes nothing at all. The switch shows what is on record,
  and the page plans from the same record as root: the record of what was
  changed system-wide (`/var/lib/privacy-os/privacy`) is now for everyone to
  read and for root alone to write; the copies of what was there before stay
  root's. What the page says afterwards is worded from what is on record
  then, not from the exit status of a program. "Restrict a set" does the
  standard or the strict set in one request, after asking; "Put everything
  back" takes it all back.
- A test that read this machine: three tests of the system rollback began to
  fail the moment a MAC address policy existed in `/etc` here, and one of the
  desktop cycle when its Wi-Fi was on a randomised address. They pointed the
  installer's functions at nothing of their own, or looked at more of the
  panel than they meant. Fixed, with a guard.

**An independent read before any of it reached a machine** found one severe
defect and five of weight; all are fixed, each with a test that fails
without the fix. The fixes were then read independently a second time: the
severe one and the kept authorisation are closed; that read found one new
defect of weight in a fix, and four small ones (after the list).

- *Severe:* `pkexec` hands the helper the file-creation mask of the program
  that started it, and nothing on Ubuntu resets it for root. From a process
  with a mask of 0 the helper would have made `/etc/systemd/resolved.conf.d`
  and `/etc/firefox/policies` writable by everyone, for good — a way for any
  program in the session to set the system's DNS or the browser's policy.
  The helper now sets its own mask (and file-size limit) before anything
  else; the rehearsal starts it through a real `pkexec` with a mask of 0.
  The authorisation is no longer kept either (it had been `auth_admin_keep`:
  the program that started `pkexec` could have gone on without a dialog for
  minutes).
- The first lookup of a just-started permitted application (above).
- A service that holds a permission and is not running at the moment (one a
  timer starts) was shown as "Blocked by firewall": nothing of it was in the
  kernel. A permission on record for a unit, and the package services while
  the maintenance window is open, now count.
- The page planned the system part without root's record, which it could not
  read, and so offered changes root's plan would not make ("switch it off and
  on again" — for a password and nothing). Hence the readable record.
- Components judged by the wrong program: the search extension runs in the
  shell, but it is snapd that asks the Snap Store; the App Center's notifiers
  fetch through snapd and fwupd; a VPN that connects by itself is brought up
  by NetworkManager; ModemManager is a matter of the radio. And a program the
  session bus starts by name runs, with the classic bus daemon, in that
  daemon's cgroup — which is now asked about, instead of assuming a unit of
  the bus name.
- Smaller ones: the rules no longer use `reject` (a kernel module of its own;
  rules that cannot be loaded at a start end in everything blocked — a drop
  tells the local sender just the same); the switch stays locked until what
  is restricted has been read again after a change; a variable of the
  environment that could put another program in the helper's place is gone
  from the shipped page; the record of the hardening is hidden from the
  network policy service (`InaccessiblePaths=`), which runs confined while
  the helper that obeys that record does not; a unit known to the bus by an
  alias is placed under its own name.

What the second read found in the fixes — fixed, each again with a test that
fails without it, but for one left as it is: the helper sets its own
file-creation mask and file-size limit, and still takes its other resource
limits from the program that started it (no way was found to make more of
that than a run that fails). A third read, of these last fixes alone, found
nothing to hold the release; the one legitimate case it found refused — a
user's own record kept behind a link — is allowed again.

- *Of weight:* looking for new scopes four times a second also retried a
  load that had failed four times a second — loads, runs of `nft`, a
  rewritten state file and an announcement to every open page, for as long as
  no ruleset could be loaded. What failed, fell back or was found damaged is
  now the once-a-second tick's alone to try again; and between ticks nothing
  is asked but where the applications are (it had asked the kernel for its
  links each time).
- A unit of the session that is an application (a snap's service) and holds
  its permission under the application's id was still called blocked when
  not running.
- The helper followed a link standing where its record belongs. That place
  lay within the policy service's reach until this version, and the helper
  runs unconfined: a link in place of the directory, the record or the copies
  is now refused before anything is changed, and one under the name of the
  temporary file no longer costs the record of a change already made. Not
  told apart: a plain record such a service might have left there before the
  update — it looks like a real one (`SECURITY_MODEL.md`).
- Where an older version had left its record for root only, rows with
  nothing left to do said "Already off, and not by this switch" and "Put
  everything back" said nothing was restricted. Every row and both set
  actions now say that it cannot be read, and what to run.

Not done, on purpose: the set-up does not restrict any component by itself.
What stops them from communicating — at start and until a permission is
given — is the firewall, and that is what the page now shows. Switching them
off at the source as well is the switch, the set, or
`sudo ./install.sh --privacy --level strict`.

## 0.4.0-alpha.9 — 2026-12-12

Its owner's first restart with everything blocked from the start, and three
things seen at once: "wifi automaticlly on reboot it should have all radios
off when rebooted", "everytime i select an option in the drop down it closes
the window", "it should never connect to a network with its true mac". The
log of that start is what the first and the third are built on.

- **Every radio is off when the computer starts**, and stays off until it is
  switched on (`network.radios_at_boot: {all: off}`, written by
  `--enforce-from-boot`, the default of the production profile; a kind can be
  left out: `bluetooth: on`). Who had switched Wi-Fi on at that start:
  NetworkManager, from its saved state, as it started ("rfkill: Wi-Fi hardware
  radio set enabled" — nm-manager.c: "Force kernel Wi-Fi/WWAN rfkill state to
  follow NM saved Wi-Fi/WWAN state"); and systemd-rfkill puts every kill
  switch back as its adapter appears. Both act at about the moment the
  service starts. So: every radio the kernel has a switch for is switched off
  (Wi-Fi and mobile broadband also in NetworkManager's own switches, which it
  saves), and for a short while one found on again is switched off again
  (until nothing has come back for 5 s; 20 s at most). After that radios are
  left alone; one switched on through the service ends the hold at once.
  **Only at the start of the computer** — told from a restart of the service
  by the rules loaded before the network. The set-up command and an update
  restart the service in a running session: they touch no radio.
  Not claimed: that nothing is sent before the first switch-off. The service
  starts next to NetworkManager, not before it. NetworkManager switches Wi-Fi
  on as it starts and can be told only once it has its name on the bus; the
  moment it has, radios are switched off once more. In the one start on
  record that was 0.26 s after it had switched Wi-Fi on and 0.3 s before the
  adapter was ready to scan — one start, on one machine.
- **Switching a radio on through the service now works after it was switched
  off in the system menu** (or at start): NetworkManager's own switch is moved
  with the kernel's. Before, "on" freed the kernel's switch and NetworkManager
  left the radio unused.
- **The panel's drop-down stays open when something in it is chosen.** A radio
  row closed it (a row of a shell menu tells its menu it was activated), and
  every request that needs a password took it away for the shell's dialog. A
  radio row is a switch now and leaves the menu open; after a password dialog
  the drop-down comes back, whatever came of the request. The window's own
  drop-downs were opened and chosen from in the isolated session as a click
  does it (a new check: the other page checks set selections from the
  program and could never have seen a list close) — they were not the cause.
- **A connection on the adapter's own address does not stay: strict mode is
  real.** The set-up command sets the MAC address policy through the service
  (Wi-Fi one address per saved network, Ethernet a new one after every start,
  scanning randomised; a policy somebody set stays). And because a policy is
  not "never" — NetworkManager 1.54 goes on with the address the adapter has
  when the randomised one cannot be set ("ignore error changing the MAC
  address to globally configured value", and returns success), and a saved
  network can ask for the adapter's own — the service now looks at what
  NetworkManager brings up and disconnects what is on the adapter's own
  address where the policy has that kind of adapter randomised
  (`mac_randomization.strict`, on unless the configuration says no). Limits,
  all in `privacyos_netpolicyd/macguard.py`: judged from what is so at that
  moment, the adapter looked at once more immediately before; only what
  NetworkManager manages and brought up itself (an adapter in monitor mode is
  not touched); nothing where no policy is set or the kind is "off"; a start
  of the service in a running session leaves alone what is up (the
  connection the set-up is run on keeps its address until it is next
  connected). **It comes after the fact:** when it disconnects, the network
  has seen the address. What it prevents is staying connected with it.
  This is the one thing the service does about addresses without being
  asked — alpha.7's "nothing later by itself" has this exception now,
  because its owner asked for "never".
- The window and `privacy-os-netctl mac` say whether strict mode is enforced
  by the running service — not what a file asks for — and what it
  disconnected.

**An independent read before it reached a machine** found no way for the
set-up command or an update to switch off a radio or disconnect anything in
a running session, and these, all fixed with a test that failed first:
the recovery tool no longer gave Wi-Fi back (since "off" moves
NetworkManager's own switch too, freeing the kernel's alone does nothing:
the tool now moves both for what it has on record, and run by hand says which
radios are off and how to switch each on); the hold asked whether a kind of
radio is usable, not whether one adapter of it is on, and missed an adapter
put back next to one that stays blocked; it acted only at its one-second
look (now also the moment NetworkManager appears); the drop-down came back
after its user had closed it on purpose (now only after something modal was
up); the set-up said "randomised" over a policy it had left alone that
randomised nothing; a look by strict mode that failed left that adapter
unlooked-at for good; strict mode went on disconnecting after the recovery
tool had said nothing is enforced; a bare `off` in the administrator's file
(`mac_randomization: {wifi: off}`) was a configuration error the service
does not start on. These fixes went through the tests, the namespace and the
container; they were not read independently again.

**Checked:** unit tests for each part, written first; the container, against
the real units: the set-up writes both settings and sets the policy through
the service, touches no radio, strict mode is on and leaves alone what is up;
after a real start of the container the service knew it had just started, and
— the container sees the machine's kill switches and cannot move them — a
radio it could not switch off was said once, never called off, and was in
the status. That last behaviour was wrong at first (the same three lines
every second, ending "switched off again"): found there, fixed.
**Not seen anywhere yet:** a radio actually switched off at a real start (no
kill switch can be moved in a container), and strict mode disconnecting
anything (a virtual adapter has no address of its own; against a stand-in
only).

## 0.4.0-alpha.8 — 2026-12-12

- **Windows can be minimised and maximised again.** Its owner, before the
  first full test: "add back in the ability to minimize and maximize
  windows". The appearance had shipped with the close button alone
  (`gnome.button_layout: ":close"`); it is `:minimize,maximize,close` now,
  where Ubuntu has them. An installation made earlier gets them with
  `./update.sh` — which `sudo ./install.sh --enforce-from-boot` runs for the
  user behind sudo at its end — and rollback still puts back whatever the
  session had before Privacy OS. The close button alone remains a line in
  `~/.config/privacy-os/theme.yaml` away (`docs/TROUBLESHOOTING.md`).

## 0.4.0-alpha.7 — 2026-12-12

MAC address randomisation from the window and the command line. Until now
only the installer could switch it on; the page showed it and its two
controls could not be pressed.

- **The policy, through the service.** `SetMacPolicy` writes the one file
  NetworkManager reads the policy from and has NetworkManager read it —
  over the system bus, never by starting it. For Wi-Fi and for Ethernet: one
  generated address per saved network; the same, new after every start of
  the computer; a new one at every connection; off. And whether the address
  used while scanning is randomised. Nothing is reconnected: an interface
  uses the policy the next time it connects. The MAC Randomization page has
  the selectors and an Apply button; `privacy-os-netctl mac` shows it and
  `privacy-os-netctl mac set …` changes it. Needs an administrator's
  password in either direction (a new polkit action, `manage-mac`).
- **A new address for one interface, on request.** `RegenerateMac`
  ("Regenerate address" on the MAC Randomization and Network Interfaces
  pages, asked first; `privacy-os-netctl mac new INTERFACE`). Where the
  policy derives addresses, the interface gets a token of its own, drawn at
  random each time, in what they are derived from, and is connected again
  if it is connected; where they are drawn, connecting again is all it
  takes. Tried against NetworkManager 1.54.3 before any of it was written: a
  section that matches one interface and sets only the stable-id changes
  that interface's address and no other's.
- **What it refuses, with the reason:** an interface NetworkManager does not
  manage (the specification: adapters in monitor mode are not interfered
  with) or that something else configured and NetworkManager only lists; an
  adapter NetworkManager's own configuration exempts from address changes;
  a saved connection that sets its own address or its own stable-id; a kind
  of interface whose policy is off; an interface that is neither Wi-Fi nor
  Ethernet; a policy file somebody edited by hand, which is not replaced.
  Nothing that is down is brought up, and in Radio Silence nothing is
  reconnected.
- **The one place outside its own directories the service may write** is
  NetworkManager's directory for additional configuration
  (`ReadWritePaths=-/etc/NetworkManager/conf.d` in the unit). The file is
  replaced as a whole, never through a link, and never while NetworkManager
  could read it half-written. `SECURITY_MODEL.md` says what that costs.

**Three independent reads, and a check of the last fixes, before it reached
any machine.** The first, of the
first version, found no way to put a line into NetworkManager's
configuration that was not meant, and nothing in the policy change that
reconnects anything — and the defects below in "a new address" and around
it. The second, of the rework, found that what the rework had added was
worse than what it replaced, and more. The third, of the second rework,
found that gone and the request itself right in every one of its 1080
combinations — and a new way for the installer's component to write through
a link when it reverts, with smaller things. The check of those fixes found
one of them had made the service run a program at every request for its
status, and two not complete. Each is fixed here with a test that failed
first.

- *It said "reconnects with a new address" without having looked.* For an
  adapter NetworkManager's configuration exempts from address changes — its
  exception is repeated ahead of the policy on purpose — the connection was
  cut and the address stayed. What is known beforehand is a refusal now, and
  the answer says what was asked of NetworkManager, not what came of it.
- *The first rework then had the service look again 40 seconds later* and,
  if the interface was not back, put the old address back and connect it
  once more. The second read showed what that does: it acted on the picture
  it had at the request — after the user had disconnected the interface,
  switched it off, or closed the lid; and "is it back?" was a question to
  the kernel that some adapters never answer with yes. **It is gone**, and
  so is, after the third read, telling NetworkManager again on the service's
  rounds when it had not heard: the service does what it is asked when it is
  asked, and nothing later by itself. Whether NetworkManager has the policy
  is asked at every request, before anything is said or reconnected, and
  said in the answer. The address in use is what the kernel says; the page
  shows that.
  If a network refuses the new address, switching randomisation off and
  reconnecting is the user's to do, and the documents say so.
- *It needed no password*, as switching an interface on does not. But it
  rewrites NetworkManager's configuration, has it read again and changes
  what a network takes this computer for — each of which NetworkManager
  itself asks an administrator for — and any program in the session could
  have asked for it over and over. It needs the administrator's password
  now, like the policy.
- *An interface configured by something else* that NetworkManager lists as
  connected would have been taken over by it. Refused.
- *A connection only its user can make* — its password kept by that user's
  session or asked for every time, or the connection that user's alone — is
  not for a service that runs as root to connect: NetworkManager would not
  ask that session for the password. The token is written and the user is
  told to reconnect. Which secrets a connection can need is taken from
  NetworkManager's own list, PPPoE over Ethernet among them.
- *An earlier address could come back:* the count that made addresses new
  went backwards when the installer's component was reverted, and began
  again when the file was removed. It is a token drawn at random now.
- *Up to ten requests to NetworkManager of five seconds each* could hold the
  service's one thread — the status for the panel, an emergency disconnect
  — for fifty seconds. Now a second and a half each and four seconds for
  all the requests of one operation together, and fewer of them; the
  connection that was looked at is the one that is reconnected, not one
  looked up again. A reconnection that was never asked for, because the
  time was used up, is said as that, not as "it may still do so".
- *With no policy of ours yet, "scanning: off" was reported* and then
  written, by the first change made from the window, over a "yes" somebody
  had set in another file. Reported now is what the other files come to,
  weighed as NetworkManager weighs them — which took four attempts: the
  order of the files; the plain section, which counts last of all and not
  last in its file; sections of one name in several files, which are one
  section; and the sections of the file read last, which come first. It is
  held now against what the installed NetworkManager prints
  (`NetworkManager --print-config`) for two hundred made-up trees of files,
  in the tests — not by the service, which runs no program for it (one of
  the attempts did, at every request for the status).
- *The selectors of a policy that is not known* showed their first entry as
  if it were the policy; they say "Not known" now. "In NetworkManager's
  configuration" was said from a fresh reading of the files, not from what
  the running NetworkManager has loaded: the page says what the files come
  to, and the service says in its answer when NetworkManager could not be
  told.
- *A file is ours only if it is exactly what would be written.* Read back
  loosely, a comment or a line of somebody's passed as ours and was dropped
  at the next write.
- *The installer's component* (`--privacy --only mac-randomization`) removed
  on revert, and overwrote when applied again, a policy that had been set
  from the window since. It leaves such a policy and says so — judged by the
  policy in the file, not by its bytes: an address given to an interface
  since does not make the component's policy somebody else's. A policy that
  was there before it is backed up and put back, with the tokens given
  since; a copy that was not put back is discarded, not kept to come back
  at a later revert. All the component's records about the file are taken
  back at once, by what the file is now: a link put in its place since, or
  a file that is no longer there, is left as it is. (The third read: undone
  one by one, a second apply lost the tokens — and a link was written
  through, its target given the copy's content and mode.)
- *In what was there before:* on a running system the hardening wrote its
  files through a link and set the mode of the link's target — as root, with
  a file switched off by a link to `/dev/null`, that would have changed
  `/dev/null`. A file of its own is never written through a link now, and
  the component stops before it has changed anything, and its revert does
  not either — for any file of its own, not only the MAC policy (which was
  as far as the first fix went). An exception the administrator had switched off — by a file of
  the same name, or by the same section in a later file — was imposed
  again; one written with `;` was dropped and then overridden; one on an
  indented line was not seen. Which adapter an exception names is worked
  out as the manual's "Device List Format" has it, `except:` included.
  And `sudo ./install.sh --rollback` said "removed" when the file could not
  be removed.

The status carries the policy (`mac_wifi`, `mac_ethernet`, `mac_scan`);
`mac_randomization` is "unknown" — never "on" — for a file that is not as
the service writes it. It is about the policy, not about an address in use:
the page reads those from the kernel, as before. The strict-mode switch
stays unusable and says that nothing would enforce it.

Behind it: unit tests for the file, the engine, the bus part, the command
line and the page's logic (safeguards checked by removing them); the real
service over a private bus in the namespace; the real page in the isolated
desktop session against a test double; and a sixth rehearsal phase against a
real NetworkManager under the service's real unit, with a virtual Ethernet
pair as the adapter — 48 checks. **Not on real hardware:** no Wi-Fi adapter,
no real access point, no driver that refuses an address; whether
NetworkManager reconnects a Wi-Fi network at root's request as it does at
the user's is known for a virtual Ethernet pair only. An interface
"connected (externally)" could not be staged in the container (that refusal
is tested with the flag as read from this machine's NetworkManager). That is
step 9 of `docs/FULL_TEST.md`.

Decided, not asked: per-boot and per-connection are chosen per kind of
interface, not per saved network; changing the policy never reconnects
anything by itself; a new address needs the administrator's password; the
service never acts later by itself, also not to undo.

Known and left: a policy set from the window that happens to equal the one
the installer's component wrote is the component's to the revert, and goes
with it. With the policy switched off again an interface that was
given a new address keeps the token in what its stable IPv6 address is
derived from, until `sudo ./install.sh --rollback` removes the file. Turning
"Scanning" on lets NetworkManager change the address of any idle Wi-Fi
adapter it manages before a scan — also a USB adapter that is used for
surveys at other times, while it is not in monitor mode. Asking
NetworkManager to read its configuration again also puts into force what
anybody else changed in its files since it last read them. An exception for
an adapter written in a form this cannot work out (by hardware address, with
a driver's version) is not known to it: such an adapter is reconnected and
keeps its address, which the table shows. The last fixes — after the check
of the fixes — went through the tests, the namespace and the container;
they were not read independently again.

## 0.4.0-alpha.6 — 2026-12-12

A third independent read of `--enforce-from-boot`, of the code as it stood in
alpha.5 and before its first run on a real machine. It found that the main
path is sound for the machine it is meant for — and these, all fixed here,
each reproduced by a test before it was changed:

- **The recovery tool did not give the network back on a computer set up to
  enforce from boot.** `privacy-os-rollback` removed the rules and started
  the service again; the service, finding nothing to resume, enforced the
  start mode at once — Controlled Internet with not one permission. The
  set-up command's own closing text, `docs/FULL_TEST.md` and `docs/ALPHA.md`
  named that tool as the way out "if nothing answers". Now the tool leaves
  word for the service (`/run/privacy-os/recovered`): nothing is enforced
  until a mode is chosen or the computer restarts (`/run` is emptied then,
  and start-up is as configured again). The service says so in its status.
  The word counts only while the kernel holds no rules of ours, and only as
  an ordinary file of root's; where the tool could not remove the rules it
  leaves none. The rollback timer leaves the same word where a trial began
  with nothing enforced, so that "an unconfirmed change ends where it
  started" also holds there. Run for real in the rehearsal container:
  network back, a restart of the service alone does not put the mode back,
  a chosen mode ends it, and after a restart of the container the start
  mode is enforced again.
- **Only the tab the command was typed in stayed online.** Whoever works in
  one tab types `sudo` in another. The command now names the other terminal
  tabs open at that moment as what will be offline, before it asks; with
  `--keep-open-tabs` they get their permission as well, before anything
  else changes, and are checked against the kernel's rules afterwards.
- `--start-open` works on a machine that is not in good order. It ran the
  preflight and the dependency check first, and stopped there with a
  configuration that was not valid — the very state in which the service
  does not start and nothing lifts the rules loaded before the network. It
  asks for nothing first now, and in that state switches those rules off
  for the next start. It disables them before it removes the setting, not
  after: a disable that fails leaves the computer starting as it did, never
  with the rules loaded and no mode configured (the service would then
  start in Radio Silence). What it announces before asking is what this
  computer will do, also where the administrator's own file asks for a mode.
- The command no longer ends on the desktop part's closing line ("No
  firewall rule … was changed", true of that part alone, right after
  enforcement had begun): the desktop part is announced, and the last word
  is about the whole.
- Interrupted with Ctrl+C after the setting was written, it says what is
  written and the way back from that, not the general advice to roll
  everything back. A failure is reported under the step it happened in, not
  under "dependency check".
- Refused before anything is changed: rules of ours in the kernel while no
  mode is in force (left by an earlier run; the service would take them
  over and start in the stricter of the two), and a service that cannot be
  asked whether a change is on trial (a failed question counted as "no").
- A ruleset the kernel refused in full, loaded without the permissions, is
  tried again at every full tick instead of staying as it fell until
  something else about the policy changed.
- A list of required packages that cannot be read is a failure, not "All
  required packages are installed"; `--network` no longer calls the step
  that starts the service in the way that makes the shell ignore a failing
  command inside it.

Not changed, and known: what the read could not determine without root is
what only the first real run shows — whether the kernel takes the tab's
control group from inside the service's sandbox exactly as the namespace and
the container did, the control group of a `sudo` child on this machine, and
the first real boot with the early ruleset. These fixes went through the
tests, the namespace and the container; they were not read independently
again.

## 0.4.0-alpha.5 — 2026-12-11

Its owner: stop asking, and get it to where it can be tested in full.

- **One command for a machine that starts with everything blocked:**
  `sudo ./install.sh --enforce-from-boot`. It does what took four steps in
  the right order: gives the terminal it is started from internet access
  through the running service, writes the setting, installs this version
  and restarts the service once — which then enforces Controlled Internet at
  once and at every start — checks what the service reports and that the
  terminal is in the kernel's rules, and updates the invoking user's desktop
  part. `--dry-run` shows all of it and changes nothing.
  `sudo ./install.sh --start-open` is the way back: only the start changes.
  The development profile as shipped is unchanged: it starts with nothing
  enforced until this is run.
- The setting is a file of the installer's own,
  `/etc/privacy-os/installer.yaml`, read before the administrator's
  `local.yaml`, which wins and which nothing of this project writes.
- An independent review of the first version of that command found two ways
  for it to end enforced with the terminal offline while saying the
  opposite — a stricter start mode, in which no permission keeps anything
  online, and a setting already written with no mode in force, where the
  first of two restarts enforced before the permission was given — and that
  a failed step did not stop it. Reworked before anybody ran it: Controlled
  Internet only; the permission first, then one restart; refused before
  anything is changed while another mode, a maintenance window or a change
  on trial is in force, and where the administrator's own file would make
  the computer start otherwise; `--yes` does not answer "go offline?"
  (`--even-if-offline` does); every failure says what was and was not
  changed.
- A second read, of the reworked command, walked it against the machine it
  is meant for — the installed 0.4.0-alpha.1 service with nothing enforced,
  started from a GNOME Terminal tab — using that service's own code: the
  permission is saved by the old service, taken over by the new one, and in
  its first ruleset. It also found that a step failing in the middle was
  still ignored (the installing and the starting were called in a way that
  switches the shell's error handling off inside them), that the setting
  could not be written on a machine where nothing was installed yet, that
  every refusal was followed by the advice to roll everything back, and
  that "nothing was changed" was said after the permission had been given.
  Fixed: the steps are plain statements; what the configuration would start
  in is checked before anything is touched; a refusal ends with its own
  sentence; a failed step says what it left and the way back from that; a
  permission that did not come through the restart is given again. These
  last fixes have been through the tests and the rehearsal, not through a
  third reading.
- **`docs/FULL_TEST.md`:** the whole test in one document — the set-up, then
  eleven steps, each with what to do, what should happen and what to do if
  it does not.
- Decided, not asked: approved local networks are not kept across a restart
  (they would outlast the network they were approved for); keeping
  permissions stays off; the start is Controlled Internet, the mode in
  which a permission can be given directly.

## 0.4.0-alpha.4 — 2026-12-11

Its owner, after the restart that left the internet open: "on restart
everything should be blocked until explicitly given permission".

- That is what a profile that enforces from boot does, and what the
  development profile on purpose does not. The setting for it has been
  there all along — `network.boot_mode` in `/etc/privacy-os/local.yaml` —
  but nobody had run the development profile with it. Now the whole
  procedure is rehearsed as `docs/ALPHA.md` (step 7) gives it: a permission
  for what has to stay online, the one line, the update; then a real
  restart, after which the default deny is loaded before the network,
  Controlled Internet is enforced and no permission is on record
  (`tests/container/run.sh enforcing`). No change to what any profile does
  as shipped.
- Keeping permissions across a restart (0.4.0-alpha.3) stays off unless
  switched on; with it off nothing about permissions is on disk, which the
  same rehearsal checks.
- The programs the unit tests start (the installer's shell functions, the
  launchers) no longer read the machine's `/etc/privacy-os` either: a test
  of the development profile's boot mode would have failed on a machine
  whose owner had just set one. `PRIVACY_OS_TEST_ETC` points them
  elsewhere; a process that is root ignores it.

## 0.4.0-alpha.3 — 2026-12-11

### Permissions across a restart of the computer

The specification: "Internet permissions should reset after reboot by
default. Saved permission preferences may be retained, but must not
automatically become active unless explicitly configured." Until now they
simply ended, and the setting for it did nothing.

- **Default, unchanged:** every permission ends with the restart. Nothing
  about permissions is written to disk.
- **`network.permissions_persist_across_reboot: true`** (an administrator's
  line in `/etc/privacy-os/local.yaml`; the service reads it at its start):
  permissions given without an end to an application or a system service
  are saved in `/var/lib/privacy-os/permissions.json`, readable by root
  only, at every change — and taken up again at the next start, before a
  mode is enforced, so that the first ruleset already holds them.
- **Never kept:** a time limit, "until it exits", "until the computer
  restarts" (that choice now exists in the application and as
  `--until restart`; it used to be accepted and mean nothing), and a
  terminal tab or any other single scope, whose name is made up at each
  start.
- **Never kept either:** a service whose name was made up when it started
  (`run-u1234.service` from `systemd-run`, `dbus-:1.42-….service`), and any
  unit that is not a service.
- **The file can only grant, so it is believed only as a whole.** Not
  root's, writable by others, a link, too large, damaged, or holding one
  entry the service would not have written: no permission is taken up, the
  file is put aside (root only), and the status says why. A file written
  under another profile is removed, and only the service's log says so.
  After a restart of the service — not of the computer — its own state
  under `/run` is newer and wins: a permission taken back is not brought
  back by the file.
- **And it never holds more than is in force.** When a change cannot be
  saved — a full disk — the older file is removed, so that a permission
  taken back cannot return from it; the status then says that none is kept.
  If the older file cannot be removed either (a file system gone
  read-only), the status says that the older set would be on record again
  after a restart, and names what was taken back since. Taking the last
  kept permission back is forced to disk like a save.
- **What is shown is the service's word.** `privacy-os-netctl status` has a
  line "permissions after restart"; `apps` marks the kept ones; the
  application's column "Ends" says a countdown, "exit", "restart" or
  "kept"; the Settings page no longer reads the answer from the
  configuration. "Kept" is said of what is on disk, with that level — not
  of what ought to be.
- Switching the setting off removes the file, and anything put aside, at
  the service's next start; removing the backend removes them; a first
  installation removes what an earlier one left; the image check fails on
  them and cleans them.
- **When keeping is switched on,** every permission without an end that is
  held at that moment is kept from then on. If
  `permissions_persist_across_reboot: true` was already in a
  `local.yaml` — earlier versions said it had no effect — it has one now. A
  value that is neither true nor false is a configuration error: the
  service does not start with it.
- The recovery tool leaves kept permissions alone: they can only allow.
- Tested in the lab against the real kernel firewall across a simulated
  restart (off, on, a file that was tampered with, a file left from a time
  when keeping was on, a restart of the service only) and in the rehearsal
  across a real restart of the container under the production profile.
  Not yet on a real machine.

Not part of it: remembering what was allowed without making it active
("preferences"), and keeping approved local networks (see `docs/STATUS.md`).

### Found on the real machine: GNOME Terminal

Its owner changed from Ptyxis to GNOME Terminal. A GNOME Terminal tab is a
scope inside the terminal's own slice
(`app.slice/app-org.gnome.Terminal.slice/vte-spawn-….scope`), one level
below where the service looked for units.

- **`grant-this-terminal` recorded a permission that matched nothing.** The
  tab stayed blocked in every enforced mode, while the command reported
  success. Units are now looked up through slices nested in `app.slice`.
- **A permission for GNOME Terminal itself was given to that slice** — to
  every tab in it and every command in every tab, which is what must never
  happen. It is now given to the terminal's own process only. No slice can
  be authorised as a whole any more.

Both are in every version up to 0.4.0-alpha.2, the installed one included.

### Found by an independent review of this version

- A save that failed left the older file in place, and the next start
  believed it: a permission taken back while the disk was full returned
  after the restart, and the notice said the opposite. (Fixed as described
  above; this was the one way found for something to open that should not.)
- `unit:NAME.service` preferred a unit of that name in a user's session
  over the system's service. Any session could have started a unit called
  like an authorised system service and received its permission. A name
  that the system has — a running service, or one defined in any of the
  directories systemd reads system units from, by itself or as an instance
  of a template — now means the system's service and nothing else. The
  other side of it: a session's own service that is called like one the
  system defines (a rootless `podman.service`, say) cannot be authorised by
  that name any more.
- A system service that runs in a slice of its own (`cups.service` in
  `system.slice/system-cups.slice`) was not found either: a permission for
  it matched nothing. Found by the second review on this machine.
- A state the service had taken over was logged as "saved state not used"
  when its rules could not be loaded, and the start went on as if the
  computer had restarted. It is now a resumed state with an error in the
  status, and the next tick tries again.
- `--minutes 0` sent no time limit at all (a permission without an end);
  it is refused. A selection that is none of the choices in the
  application no longer means "no limit".
- A unit test of the defaults read this machine's own
  `/etc/privacy-os/local.yaml`. The unit tests no longer read the
  machine's configuration, and neither do the programs they start: those
  inherit `PRIVACY_OS_TEST_ETC`, which only a process that is not root
  honours.
- Smaller: a short write went unnoticed; more could be written than would
  be read back; the unfinished file is created exclusively; what is put
  aside is made private; two log lines said something that had not
  happened.
- Tests that read as stronger than they were now exercise what they name.
  Removed in turn and noticed by a test: the owner, mode, link, size and
  file-type checks on the file; the profile check; the all-or-nothing
  adoption and its undoing when the rules cannot be loaded; the name and
  level checks; "until restart" across a service restart; not reading the
  file when the service's state was resumed; removing the file when
  keeping is off; removing it when a save fails; the forced writes of a
  save and of a removal.
  Known to be unnoticed by a unit test: that the service's start hands
  "resumed" and the setting on to this code, and does so before the boot
  mode — that is in the lab's wiring and in the rehearsal; and the
  exclusive creation of the unfinished file, which the removal just before
  it makes redundant.
- A second review, of these fixes, found nothing that opens anything. What
  it did find is fixed as well: a file that could neither be used nor moved
  aside was taken for gone; anything unforeseen while kept permissions were
  taken up left the start half done; with keeping off, a file that could
  not be removed was mentioned in the log only; three log lines said
  "removed" or "could not be loaded" of something else. Those last fixes
  have been through the tests, the lab and the rehearsal, not through a
  third reading.

## 0.4.0-alpha.2 — 2026-12-11

Found on the first real installation. Its owner upgraded the service over an
enforced Controlled Internet (taken up again as announced: "resumed saved
state: mode controlled"), installed the desktop, and restarted the machine.
The panel extension loaded without an error. Two things were wrong, both
visible only in the logs of that session:

- **Diagnostics page:** with five other firewall managers on the machine the
  value was squeezed into a column a few characters wide — twelve lines,
  words cut in the middle — and GTK logged "Trying to measure … for height of
  236, but it needs at least 2470". Software and hardware facts are now one
  per line, and the two panels stand in a grid, which asks each for its
  height at the width it gets. No value in the headless session had been
  that long: a new check (`tests/headless/check-layout.py`) opens every page
  at the default and at the smallest window size, puts a long text into
  every field, and fails on anything the toolkit logs.
- **Applications packaged as snaps** logged "Theme parser error: gtk.css:
  Failed to import: … privacy-os.css: No such file or directory" and did not
  get the stylesheet. They read `gtk.css` through a link in a directory of
  their own, where a stylesheet named without its directory is not found.
  The import now names it by its full address, which those applications are
  allowed to read. `./update.sh` replaces the line of an earlier
  installation where it stands; rollback removes either form. The skeleton
  for new accounts (system-wide installation) cannot know a home directory
  and keeps the short form: see `docs/STATUS.md`.
- **Settings page:** "Permissions after reboot" said "reset (preferences
  remembered, not active)", and "kept active" with the setting switched on.
  Nothing is remembered and nothing keeps them — after the restart the
  service had no permission on record. The page now says that all of them
  end, and that the setting has no effect. Keeping permissions across a
  restart is listed as not built.

## 0.4.0-alpha.1 — 2026-12-10

The first state meant to be installed and tried by its owner
(`docs/ALPHA.md`). It includes everything that was developed under the
number 0.3.0, which was never installed anywhere.

### Fixed after the fourth review (before anything of this version was installed)

An independent review of the last round of fixes, read with the steps of the
alpha test in mind. Nothing found damages a machine or cuts its owner off.

- **The installer over a service that enforces a mode** announced that it
  loads no firewall rule and closed with "enforces NOTHING yet … Your
  connection is unchanged" while the new service took the mode up again. It
  now asks the running service before describing anything, and says which
  mode was taken up and whether the service has verified it. A new service
  that does not start over loaded rules is no longer reported as "nothing is
  enforced".
- **Panel:** the number of authorised applications was green with nothing
  enforced; a list not yet read (or left from an earlier service) was shown
  as a list; a radio row with unknown state was a switch that always asked
  to switch on.
- **Application:** one refusal of a list lasted until the application was
  closed (Refresh, opening the page and a restart of the service now ask
  again); listeners were told every ten seconds that nothing had changed;
  "Reset permissions" without a list said nobody holds one; the result of an
  action was wiped by the next refresh; a failed clearing of the record was
  written where it is hidden; strict MAC mode was called applied; errors
  carried the bus library's prefix.
- **Rollback and removal:** `./install.sh --rollback` also takes back
  per-user privacy settings and says so (and no longer announces it for an
  empty record); `./uninstall.sh` goes on past a failed revert, keeps its
  record whatever `--purge` says, and covers a user who has only the
  hardening; user timers that were running are started again by a revert;
  an interrupted re-install of the desktop with a new value no longer hides
  the user's original from rollback; an undo that cannot be written stays on
  record; the dock gets its key back when another is chosen for closing;
  the timer's rollback keeps permissions given before a first mode; an
  autostart file the user wrote later is not deleted.
- **Smaller:** an account without a passwd entry; `./update.sh` after a
  rollback; the probe's wording when the record is silent or stops being
  readable; damage in the middle of the record's file; what is listed for
  removal when an installation stops halfway; the pointer to the original
  backup over an older installation.
- **Test harnesses:** the two desktop cycles check that home, the XDG
  directories and the session bus are the private ones before they change a
  setting (a variable being set was all they checked); the namespace suite
  and the test runner refuse real root. Five tests that only read source
  text now run the code, and two fixes no test would have missed have one.

### Fixed after a fifth read, of the fixes above

- **The test scripts for the desktop refused a real session but not root.**
  Started with sudo, their private home and session bus are private for
  root as well, and the installer they run acts on the system then: with
  `--yes` its rollback removes the network backend. The headless wrapper
  and its guard refuse root; the guard also wants the wrapper's own marker
  in the test directory and no path that climbs out of it.
- **The installer's texts**, again. It asked the installed command for the
  service's state: an older one waits five minutes for an answer and, run by
  root, leaves cache files — before anyone had agreed to anything, and in a
  dry run. It now asks the service itself, with a limit of ten seconds.
  "No answer" was described as "loads NO firewall rule" even with an earlier
  service's rules loaded or its decisions saved. "The same mode, the same
  permissions" was promised across profiles, where decisions are not
  carried over. The closing text spoke of a one-minute trial under a profile
  that has none, and of "what was in force before" on a first installation.
  A dry run before a first installation announced that everything is
  blocked from the next boot.
- A per-user record that cannot be read was "reverted" successfully (nothing
  found in it) and then purged with its backups. A user with only the
  hardening was told the desktop components were removed.
- Desktop: after an interrupted change of the close key, later installs took
  the installer's own value for the user's; two interrupted installs in a
  row could leave rollback with the installed value.
- A revert that starts units again says so, and that a timer started again
  may run at once.

A sixth, narrow read of those installer changes found nothing wrong in the
state of the machine this was developed on, and five things in other states:
installed over another profile's VPN Only the new service starts in Radio
Silence, which the text now says (it names the mode the service will start
in); a dry run without root cannot list the kernel's tables and no longer
takes that for "none loaded"; an unreadable per-user record got advice that
could never work, and now gets the steps to do by hand; the first-time text
offered commands for a trial where there is none; a revert says that systemd
was asked to start a unit, not that it started.

### Added

- A local record of blocked connection attempts. The ruleset reports dropped
  packets (rate-limited) to a kernel log group; the service names the
  application from the cgroup of the socket while it still exists, and keeps
  a bounded SQLite table. No packet content, no name lookups. New D-Bus
  methods `GetActivity` and `ClearActivity`, capability `activity-log`,
  polkit action `clear-activity`. The Network Activity page lists, clears and
  exports the record. `monitoring.enabled: false` switches it off.
- The VPN page manages the tunnels the service keeps: import a WireGuard
  file (handed over as an open handle — the application never reads it),
  connect, disconnect, remove after a question. It shows the endpoint, what
  is routed through the tunnel, a shortened public key of the other side and
  what was left out of the file; never a private key.
- The service reports when the connected tunnel's other side last answered
  (`handshake` in `ListTunnels`). The VPN page and `privacy-os-netctl vpn
  list` show it; an answer older than three minutes is shown as "no traffic
  since, or no answer", not as a working tunnel.
- `docs/ALPHA.md`: what stands behind this version, what nobody has seen
  yet, the steps of a first test on a real machine, and the way out at each.
- `tests/headless/seeded-cycle.sh`: the desktop installed and rolled back on
  a session with a history (or on a copy of your own settings:
  `POS_SEED_DCONF=<output of dconf dump />`), with every setting compared
  afterwards.
- A fourth rehearsal phase: the upgrade from the installed 0.2.1.
- A rehearsal of everything that runs as root (`tests/container/run.sh`):
  a throw-away rootless container runs a real Ubuntu 26.04 with systemd, the
  system bus, polkit, NetworkManager and nftables, and the real installers
  and the real service run in it. Development profile from install to
  rollback (a change on trial undone by the service; the independent timer
  firing with the service suspended; per-unit enforcement; the real polkit
  refusing another account; a WireGuard tunnel under the real unit;
  hardening; updating in place), the production profile across a real
  restart (default deny loaded before the network), and the system-wide
  desktop with every directory's permissions compared before and after.
- `privacy-os-check --network --probe` tests enforcement on the running
  system: a process without permission sends one packet to a documentation
  address, and the IPv4, IPv6, DNS and application checks pass only if the
  service's record of blocked connections shows it. Without `--probe` the
  validator still sends nothing. It now also reports a running service that
  is older than its files, and the first-run assistant as what it is.
- Radio Silence is kept, not only entered: at every pass the service switches
  off any link or radio that has come on since — an adapter plugged in later,
  a link brought up by another program, the desktop's own Wi-Fi switch — and
  adds new adapters to the link-layer rules. What it cannot switch off is
  reported, and the mode is then not shown as enforced. The same holds after
  an emergency disconnect, whose failed switch-offs are now retried.
- `docs/VERIFICATION.md`: how to check network silence with separate
  equipment, row by row. `docs/HARDWARE_CHECKLIST.md`: per-machine checklist.
  Neither has been carried out; nothing in them is pre-filled as passed.
- First-run assistant: `privacy-os-control --first-run`, started once per
  user at login under the production profile and at any time with
  `./install.sh --first-run`. It shows what the service reports, the
  hardware found and the network the computer is on, and can approve that
  network as local — only on a click. It never calls anything protected that
  the service has not confirmed.
- Image readiness: `privacy-os-check --iso-ready` reports what an image of
  the system would carry that it must not (machine id, SSH host keys, saved
  connections including the netplan files Ubuntu writes, NetworkManager's
  identity key, VPN keys, Tailscale and Bluetooth state, crash reports, logs,
  personal data in home directories) — places and counts, never contents.
  `python3 -m privacyos.iso sanitise --root TREE` cleans a staging copy and
  refuses the running system. `docs/ISO.md`.
- The desktop for every user: `sudo ./install.sh --desktop --system` installs
  application, extension, menu entry, icon and wallpapers under `/usr`,
  writes the desktop settings as defaults into a system dconf database (a
  user's own settings win), and adds the stylesheet import to `/etc/skel`.
  It keeps its own copy of the code, apart from the backend's, and is removed
  exactly by `--rollback`. Part of the production profile.
- The production profile: `sudo ./install.sh --production` applies the
  hardening set the configuration asks for, installs the backend so that it
  enforces Local Network Only from its start, enables default-deny before
  the network starts, and switches radios off at every start. It asks for a
  typed word (`--yes` does not answer it) and has a full dry run.
  `network.strict_boot` starts in Radio Silence instead. `docs/PRODUCTION.md`.
- WireGuard tunnel management in the service: `ImportTunnel` (by file
  handle), `ListTunnels`, `ConnectTunnel`, `DisconnectTunnel`,
  `RemoveTunnel`, capability `vpn`, polkit action `manage-vpn`, and
  `privacy-os-netctl vpn list|import|connect|disconnect|remove`. Keys are
  stored root-only and never returned; hook lines are never executed; the
  tunnel is brought up by fixed steps instead of `wg-quick`. VPN Only now has
  a tunnel to bind to, and was tested with real WireGuard.
- Firefox policy as a hardening component of the standard level
  (`config/firefox.yaml`): telemetry, studies, sponsored and recommended
  content, speculative connections and connectivity probes off; nothing
  locked; Safe Browsing, certificate checks and updates untouched. Merged
  into an existing policy file and reverted exactly.
- Default-deny before the network starts: `privacy-os-firewall.service` loads
  a generated drop-all ruleset ahead of `network-pre.target`; the policy
  service recognises it and replaces it with the configured mode. Enabled
  only where a mode is enforced at boot — not in the development profile —
  and never started by the installer. A boot-time way out is documented in
  `docs/RECOVERY.md`.
- Hardening can hold snap refreshes (`--only snapd`) and stop saved Wi-Fi or
  VPN connections from connecting on their own (`--only wifi-autoconnect`);
  both are undone by `--revert`, and only what hardening changed is restored.
- Privacy hardening and MAC address randomisation (see 0.2.1 below, where
  they were first listed).

### Fixed

- Found by the rehearsal, the first time these ran on a real system:
  the installers stopped with "HOME: unbound variable" when started without
  it (by a service manager, from cron); the network backend and the
  hardening refused to install where GNOME Shell is absent, although only
  the desktop needs it; root running an installed command left Python cache
  files in `/usr/lib/privacy-os` that removal did not know about, so the
  directory stayed behind; `privacy-os-netctl status` did not show a
  connected tunnel; `update.sh` could not be told `--yes`; the probe did not
  say why it could not run.

- **The system-wide desktop installation (`--desktop --system`, and with it
  `--production`) would have set every directory below `/usr` and `/etc` to
  mode 0755** — `/etc/ssl/private`, `/etc/polkit-1/rules.d`, a 0700
  `/etc/wireguard`, set-group-id directories — with nothing recorded and no
  way back. Found by an independent review of the code that runs as root,
  before either mode was ever run on a real system. It now sets a mode only
  on directories it creates, records each of them, and on removal deletes
  only those; a directory that was there before is not touched. Every change
  is recorded before it is made, so a run that fails midway can be undone.
- **An unconfirmed Radio Silence or emergency disconnect could end with the
  firewall removed.** Undoing it brought links up before unblocking radios;
  a Wi-Fi link cannot come up while its radio is blocked, the error escaped,
  the rest was left undone with the independent timer still running, and
  that timer's fallback removed every rule and restarted the service with
  nothing enforced. Since switching to Radio Silence needs no password, any
  local process could have used this to switch the firewall off. Now: radios
  first, each item on its own, the timer always stopped; what does not come
  back is reported as a `notice` in the status. If the timer does have to
  act (the service is gone), it still unlocks the machine first, but leaves
  the service the decisions from before the change, which it resumes.
- `privacy-os-rollback` treated any argument as a restore file and deleted it
  afterwards — `privacy-os-rollback --dry-run` did a real rollback. It takes
  no options now and only ever deletes its own record.
- Saved decisions outlived what they belonged to: installing the production
  profile over a development installation in the same boot would have kept
  the development mode (and left radios on) while reporting Local Network
  Only; and a rollback followed by a new installation re-enforced the old
  mode at once. State is now tied to its profile and deleted on removal.
- Leaving VPN Only for Local Network Only was treated as tightening and
  needed no password, although it gives applications the local network
  outside the tunnel. Only changes in which nothing can reach more than
  before are free now.
- `sudo ./install.sh --rollback` and `sudo ./uninstall.sh` removed the
  firewall last, and a failure while reverting hardening or the desktop
  defaults stopped the run before it. The firewall and the service now go
  first, every part is attempted, and failures are listed at the end.
- Python started by the installers imported modules from the current
  directory (`sudo /path/install.sh` typed in a directory someone else can
  write to would have run their `yaml.py` as root). It no longer does, and
  as root a `PYTHONPATH` from the environment is ignored.
- `sudo ./update.sh` with a system profile called a helper that no longer
  exists; it now re-runs the installer for the installed profile.
  `sudo ./install.sh --audit` exited 1 on success; `--audit --dry-run` wrote
  the report. Names with a trailing newline passed every validator.
- One name that cannot be written into a rule froze the engine: a directory
  with a space in its name below any user's `app.slice` (any user can make
  one), or an oddly named bridge, made every policy update fail — revoking a
  permission and tightening the mode included — while the status went on
  saying "enforced". Such a cgroup now simply gets no permission, such a
  bridge is left out, and a policy that cannot be built shows as an error.
- A tunnel connected in Controlled Internet could not shake hands (its own
  packets matched no rule), so a tunnel that routes everything swallowed all
  authorised traffic and the "VPN only" permission never worked there.
- Hardening: a unit whose file snapd wrote into `/etc/systemd` cannot be
  masked (systemd refuses), which made `--level strict` stop at the App
  Center and skip everything after it. Such units are now planned as "not
  done, by hand" and the rest goes on; one failing component no longer stops
  the ones after it; what was masked before a failure is stopped and loaded
  at once instead of at the next boot; a unit that could not be unmasked
  stays on record for another try; a missing backup is reported.
- The staging-tree tools followed a linked directory out of the tree:
  `iso sanitise` on a tree whose `etc` or `var` is a link (or the running
  system's directory mounted into it) would have deleted the real host keys
  and saved connections. Both `iso sanitise` and `harden --root` now check
  every place they act in before changing anything, and refuse.
- Switching off a tunnel or another virtual interface (`tailscale0`, a
  hand-started `wg0`) counted as a restriction and needed no password,
  although it sends traffic back to the physical link. Only switching off a
  hardware device is free now.
- Any account on the machine, also over SSH, could read the record of
  blocked connections, the application permissions and the tunnels; they
  are now for the person at the keyboard (others as administrator), the
  bare status stays readable by all. Erasing the record of blocked
  connections needs an administrator's password instead of nothing.
- Disconnecting one of our tunnels deleted a routing rule that reads the
  same as ours even when someone else's tunnel (started with `wg-quick`)
  had made it. Ours now carry a priority of their own.
- Two devices whose names differ only in punctuation (`eth0.1`, `eth0_1`)
  got the same chain name, so Radio Silence could not load its link-layer
  rules. A radio that could not be switched off at start-up left no line in
  the log; one that could not be switched off on entering Radio Silence was
  only reported a second later.
- Where `nftables.service` is enabled, its stock configuration (which starts
  by emptying every table) could run after the boot-time default deny and
  remove it. Both units are now ordered after it.
- A damaged database of blocked connections (a power cut, a full disk) would
  have stopped the policy service from starting, every time, until someone
  deleted the file. It is now put aside (one copy is kept) and a new record
  started; saved state of a shape nobody foresaw is likewise not used
  instead of crashing the start.
- Desktop rollback put a setting back to its value from before the
  installation even if you had changed it yourself since; it now restores a
  setting only if it still has the value the installer gave it. Lists that
  had no value of yours are reset instead of being left pinned. Every change
  is written to the record before it is made (it used to be written once at
  the end, so a killed run left changes with no record). A restore that
  could not write says so and keeps its record.
- Your own `gtk.css` comes back byte for byte (it used to lose its line
  endings); one that is a link is not written through; one that is not text
  no longer crashes the installation.
- Reverting per-user hardening could delete a file you already had, after it
  had been applied twice. A file that was yours is now never deleted.
- The installer asks before switching extensions back on as a whole (the
  panel is an extension; on a session where they are switched off that
  switches every enabled one back on). The dock's own Super+Q is cleared, and
  given back on rollback, instead of two things answering one key.
- A dry run rebuilt `build/` in the source tree; the pointer a failed
  rollback sends you to named the latest snapshot, which after a second
  install is not the original; a home directory with a space or `&` gave a
  broken menu entry; a checkout inside the installation directory would have
  deleted its own source.
- **Radio Silence followed by the automatic undo destroyed a connected
  tunnel's routes.** Every link was taken down, tunnels included; the kernel
  then drops the routes through them and nothing put them back. Afterwards
  the status still named the tunnel while authorised traffic went over the
  physical link. Only hardware is switched off now (a virtual interface sends
  nothing without it). Found by a second review, of the fixes themselves.
- The rollback timer still removed the firewall when it fired without a
  record (after a `systemctl stop` that failed, or after the tool had been
  run by hand). Run by the timer without a record, the tool now does nothing.
  The timer's record follows every decision made during the trial, so what
  it would resume is what the service's own undo gives; it is created
  private instead of being made private a moment later (it now holds the
  permission list); and undoing back into Radio Silence switches nothing on.
- A firewall that could not be removed was reported as "backend removed" and
  the recovery tool deleted with the rules still loaded; it is now a failure
  and nothing else is removed. A system part that fails no longer keeps the
  user's own desktop from being rolled back.
- The enforcement probe could report a packet that left as a mere warning
  (any other program's dropped packet moved the counter it fell back on),
  crashed after sending when the record could not be read, and sent two SYNs
  where it said one. The record is now the only evidence, is read before
  anything is sent, and a missing entry is retried before it is a failure.
- A database that was merely locked was treated as damaged and moved aside.
  A hardening revert that left units masked exited 0. Units that are links
  in `/etc/systemd` are recognised as unmaskable too. The image tool also
  refuses a tree whose `machine-id` is the running system's own file.
- The test namespace could reach the machine's radio switches (the desktop
  user may write `/dev/rfkill`, which is not per namespace) and the real
  launcher test used the host's own state directory. The namespace now has
  private copies of both.
- The panel and the application could show "Blocked" in green without the
  service confirming it: with no mode on at all (a fresh development
  installation), under a policy error, and when the list of permissions
  could not be read (a failed read was taken for an empty list). The VPN
  kill switch was shown as "armed" whenever VPN Only was selected, verified
  or not, also during a maintenance window. One rule now decides all of
  these, and an unreadable list is shown as unknown.
- The Wi-Fi, Bluetooth and cellular rows in the panel menu could not be
  clicked at all (they were created as labels).
- The Overview page said "No blocked communications recorded" without asking
  the service; it now shows what the record holds, or that it could not be
  read. The MAC page showed configured policy as applied whenever the
  service was reachable; it now reads NetworkManager's own configuration.
- A service that stops answering kept its last label in the panel and the
  application; both now ask again at intervals. Pages that repeat a request
  never send a second one while the first is unanswered and stop after a
  refusal — otherwise a session that may not read a list would have been
  asked for an administrator's password every two seconds. Failed requests
  (reset, keep/undo, interface switch) stay readable instead of vanishing
  within a second; the service's notice is shown.
- `sudo ./update.sh` on a machine with the network backend would have gone on
  to install the whole desktop into the invoking user's live session — theme,
  dock, key bindings, extension — although that user never installed it.
  Updating now asks whether *this user* has the desktop, not whether the
  machine has a system profile.
- `./install.sh --first-run` never opened the assistant (it handed a shell
  launcher to Python, threw the error away and reported success).
- `sudo ./install.sh --rollback` and `sudo ./uninstall.sh` removed the
  enforcing network backend without asking, and the help described rollback
  only in its sudo form. Both now say what goes and ask; the help says which
  form touches what.
- `./uninstall.sh` left per-user privacy settings in place and `--purge`
  deleted the record needed to take them back.
- The application's launcher imported modules from the directory it was
  started in (the home directory). The scripts did not find their own files
  when started through a link, and then ran on without them.
- Two buttons of the application would have been enabled against the real
  service and done nothing: "Reset application permissions" on the Settings
  page (now takes every permission back and says how many) and "Regenerate
  MAC" on the Interfaces page (no service operation exists for it: now
  disabled, with the reason). The Settings page's button for the first-run
  assistant was disabled as "not implemented"; it opens the assistant.
  A check now goes through every page, selects every row, and fails if a
  control that can be pressed has nothing connected to it.
- The application and the panel waited five seconds for the service to answer
  a request. A request that needs a password is answered when the password
  has been typed, so they would have shown "Timeout was reached" with the
  dialog still open — and the change would then have been made anyway. They
  now wait longer than the service waits for the dialog (five minutes);
  reading the status still gives up after five seconds. Found by reading the
  code; the test doubles had always answered at once, and the one the tests
  use can now answer late.
- The first-run assistant, the diagnostics page and the inspection report
  treated "an NVIDIA card is present" as "its driver is missing". They now
  say whether NVIDIA's driver is in use, and the assistant gives its advice
  only when it is not.
- The test namespace could reach the host's system bus: an exploratory
  `resolvectl` call from inside it raised an authentication dialog on the
  desktop (unanswered, nothing changed). Commands in the namespace now get a
  system bus address that leads nowhere.
- Hardening would have masked more than the catalogue says for three
  components: snapd itself (stopping every snap application), all of CUPS
  instead of printer discovery only, and the firmware daemon instead of its
  refresh timer. The catalogue now names the units hardening may mask; the
  rest are shown in the plan as kept. Found by reading the plan before
  anything was applied.
- After a revert, the session of the user behind sudo is told to reload its
  units as well.

## 0.2.1 — 2026-12-10

First use on real hardware: Controlled Internet was switched on and confirmed
on the development machine.

### Added

- The service keeps its decisions in `/run/privacy-os/state.json`: mode,
  permissions (with their original end), approved subnets, maintenance and a
  change on trial survive an upgrade or crash of the service. Not a reboot.
  `privacy-os-rollback` discards the file.
- A running system service can be authorised by unit name, for example
  `privacy-os-netctl grant unit:tailscaled.service internet`.

- Applications page of the control application: select a row and give a
  permission (optionally for a limited time or until the application exits),
  block it, or reset all. Terminal tabs and system services known to the
  service have their own rows.

- Privacy hardening (Phase 3, first part): `./install.sh --privacy` lists what
  can be restricted, `--dry-run --only a,b` shows the plan, and with sudo
  applies it; `--level standard|strict` applies a set; `--revert` undoes it
  exactly. Units are masked (service, timer, socket and bus activation),
  settings are changed one key at a time or through files of our own. What
  the tool cannot do yet is listed in the plan instead of being skipped.
  Every catalogue component carries a level; your own tools (Docker,
  Tailscale, snapd, Bluetooth, …) are never part of one. Desktop settings,
  autostart entries and recorded Insights consent are handled by a per-user
  part that runs as the desktop user (`--user-part`, or automatically for the
  user behind sudo).

- MAC address randomisation: `sudo ./install.sh --privacy --only
  mac-randomization` writes one NetworkManager drop-in from the
  `mac_randomization` settings (Wi-Fi per connection, Ethernet per boot,
  randomised scanning by default; `random` is a new option), keeps the
  distribution's driver exceptions, and is reverted like any other component.
  The audit reports whether the configuration in effect meets the policy.

### Changed

- Permissions given before a mode is on are counted and shown as waiting.

## 0.2.0 — 2026-12-10

Phase 4 core: the network backend exists and enforces in a test namespace.
It is not installed on any machine by default, and the installer activates no
restrictive mode.

### Added

- `lib/privacyos/policy/`: validated policy model, nftables generator,
  firewall driver with atomic load, fail-closed fallback and verification
  against the kernel, and the policy engine (modes, application permissions,
  maintenance window, emergency disconnect, timed rollback).
- `backend/privacyos_netpolicyd/`: the D-Bus service `org.privacyos.NetPolicy1`
  with per-call polkit authorisation.
- `privacy-os-netctl` (terminal/TTY client) and `privacy-os-rollback`
  (recovery without the service).
- `sudo ./install.sh --network` and `--development`; system rollback and
  uninstall.
- `tests/netns/`: firewall behaviour tests with real rules and packets in a
  throw-away namespace (`tests/run.sh --netns`).
- D-Bus contract: `ConfirmChange`, `RevertChange`, `Deactivate`,
  `SetApprovedSubnets`, single-scope ids (`unit:<name>`), new status keys.

### Fixed

- The policy service crashed at start on a real system: it read root's
  per-user override file, which the unit's `ProtectHome=yes` makes unreadable.
  A root process now reads system configuration only. A configuration error
  exits once with a one-line message instead of restarting for ever, and the
  installer reports a service that did not start instead of its success text.
- Installing over an existing installation stopped silently after copying
  files (a locale-dependent sort check under `errexit`), skipping
  `daemon-reload` and the restart. Fixed; a failing step is now named.
- `sudo ./install.sh --audit` audited root's (empty) session instead of the
  invoking user's. Per-user components are now read through the invoking
  user; without one they are reported as unknown. Earlier baselines are
  superseded. Root-written reports are readable by the `adm` group.

## 0.1.0 — 2026-12-10

First development milestone: Phases 1 and 2. Nothing in this version changes
firewall, network, service or update configuration.

### Added

- Read-only inspection of the target machine (`./install.sh --inspect`).
- Architecture, security model and implementation plan.
- Central theme (`config/theme.yaml`) and a build pipeline that generates the
  GNOME Shell stylesheet, GTK4/libadwaita and GTK3 colours, the terminal
  palette, 21 symbolic icons, the application icon and three wallpapers.
- GNOME Shell 50 extension: launcher, numbered workspaces, focused
  application, network policy status and quick network menu.
- Privacy OS Control (GTK4/libadwaita) with nine pages on live system data.
- Status rule shared by both front ends: protective states are shown only
  when a backend confirms enforcement; otherwise PREVIEW, UNENFORCED, POLICY
  ERROR or NO BACKEND. Controls are gated on backend capabilities.
- Read-only privacy audit of 37 components that evaluates every activation
  path (service, timer, socket, path, D-Bus, autostart, extension), with a
  Markdown/JSON report and a baseline.
- `privacy-os-check` with PASS / FAIL / WARNING / NOT TESTED / NOT SUPPORTED.
- Installer: `--inspect`, `--preview`, `--desktop`, `--audit`, `--rollback`,
  `--dry-run`; `uninstall.sh`; `update.sh`.
- Exact per-user rollback: every changed setting and file is recorded first.
- D-Bus contract for the future network policy service.
- 68 unit tests and an install → verify → uninstall cycle that runs in an
  isolated headless GNOME Shell.

### Not included

- Network backend, firewall, application enforcement, VPN, monitoring,
  privacy hardening, first-run wizard, ISO preparation. The corresponding
  installer modes exit with status 3 and change nothing.
