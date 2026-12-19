# Development status

Version 1.0.1 · last updated 2026-12-19

**1.0.1:** setup enables startup enforcement when there is no explicit saved
preference, asks about disabling IPv6 and offers a reboot after successful
installation. Settings includes an authenticated startup protection switch.
Startup changes leave the current enforcement mode unchanged.

**1.0.0:** promotes the application version to 1.0.0 and replaces the README's
release chronology with a single-command GitHub installation, first-run steps,
network modes, browser behavior, privacy controls and update/removal instructions.
Setup and browser guides use the current release naming. These changes do not
alter runtime network or browser behavior. Previous validation and its scope are
recorded below and in [fresh installation results](FRESH_INSTALL_TEST.md).

Validation: 55 focused setup, version-check and browser tests passed.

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
checks and 25 browser unit tests passed. See [fresh installation results](FRESH_INSTALL_TEST.md).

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

**0.4.0-alpha.17:** fixes IPv6 validation of Ubuntu's standalone memory-test
entries, while retaining strict checks of Linux kernels. Browser connection
failures now explain application permission requirements, preserve the actual
SOCKS failure category and continue to IPv4 if the IPv6 socket family is disabled.
Validation passed: the full unit/syntax run (1,921 tests, 172 skipped),
53 focused regression tests, 25 isolated browser checks and output from the
installed Ubuntu memory-test generator. The build and desktop update preview
also passed, and the browser error-page preview was reviewed. Host settings remain
unchanged; the owner must install the new helper, retry the switch and restart
before the running kernel's IPv6 state can change.

**0.4.0-alpha.16:** separate Web and VPN & Local browsers, each with its own
profile, downloads and network namespace. Web allows public unicast addresses;
VPN & Local defaults to RFC1918, Tailscale shared space and IPv6 unique-local.
Existing application permissions also apply. System and desktop installation
are required for the nested-sandbox AppArmor helper. Full unit/syntax validation
passed (1,915 tests, 172 skipped), along with 25 real browser checks in isolated
network/desktop namespaces, the install/update/uninstall cycle, build, updater
preview and AppArmor syntax validation. Screenshots were reviewed. IPv6 address
classification was unit-tested; real browser connections used synthetic IPv4
servers. The owner installed alpha.16 and opened the Web browser. Its application
permission was still Blocked in Controlled Internet; read-only diagnosis
confirmed that the sandbox itself started.
The host VPN, DNS, IPv6 and firewall settings were not changed.

**0.4.0-alpha.15:** an opt-in IPv6 startup switch in Network Interfaces,
backed by a separate administrator helper. GRUB configuration is staged and
validated before replacement; errors preserve the previous boot menu. The UI
reports pending restart separately from the actual kernel state. System and
desktop updates are required. Nothing has been installed or disabled on the
host during development of this feature. Validation passed: 1,895 unit/syntax
tests ran (172 skipped), all six isolated GTK checks passed, the page preview
was reviewed, and the build/desktop installer dry run passed.

**0.4.0-alpha.14:** hover and keyboard-focus explanations for the five mode
cards, including the VPN prerequisite and timed system-update access. This
includes the alpha.13 VPN-key fix and needs only a desktop update.
Validation passed in an isolated GNOME session: hover and keyboard focus for
all five cards, disabled-card hover, dismissal, and the existing protection/VPN
checks. Screenshots were reviewed; the build and installer dry run passed.
The owner installed alpha.14 and confirmed that the hover explanations are visible.

**0.4.0-alpha.13:** the top-bar VPN key follows the managed WireGuard status,
so an unrelated external Tailscale interface does not keep it yellow. Desktop
validation passed: the regression failed on alpha.12 and passed after the fix,
with protection both on and off, menu closed, disconnection and backend loss.
The existing alpha.12 backend is compatible.

**0.4.0-alpha.12:** a protection on/off button in the top-panel dropdown,
with the previous mode retained by the backend. Off removes firewall
restrictions; On restores that mode through the existing mode-change API.
Validation: the full unit/syntax run passed (1,865 tests, 172 skipped), and
all nine isolated dropdown checks passed, including denied authorization,
repeated clicks, missing backend, maintenance and missing-VPN restoration.
Alpha.12 is installed on the host; the owner confirmed that the button is visible.

**0.4.0-alpha.11:** system WireGuard configuration discovery and named import,
VPN controls in the panel, actual MAC addresses on the dropdown card, and
attribution of a verified Electron companion scope to its desktop application.
An asynchronous authorization is also rechecked against the current mode before
execution. The full unit/syntax run passed (1,856 tests, 172 skipped); focused
isolated-desktop checks passed for VPN import/connect/disconnect, panel profile
selection, MAC display, and Privacy Services switches. Alpha.11 is installed on
the host. A brief live Controlled Internet test
passed DNS and HTTPS from ChatGPT's process group, then automatically restored
the prior off state. A real WireGuard configuration completed its handshake and
reached ChatGPT over HTTPS in an isolated container, with both Controlled
Internet and VPN Only rules. Its configured DNS server did not respond; other
DNS servers answered through the tunnel. The owner chose to fix the VPN server,
so neither the source configuration nor the imported profile was changed.

An installed alpha.9 has no working Privacy Services switch or privileged
hardening helper. Both system and desktop need updating; see README.md.

**0.4.0-alpha.10 (2026-12-12):** the Privacy Services page says what the
firewall does to each component ("Blocked by firewall" only on the service's
word), its "Restrict this component" switch works (through a helper of its
own, with an administrator's password), and a program without a permission
no longer gets a name looked up. The first two have been driven in the
isolated session and the rehearsal container; the page has not been used in
a real session, and `pkexec` has never shown its dialog for it on a real
desktop.

**0.4.0-alpha.9 (2026-12-12):** after its owner's first restart with
everything blocked: every radio is off when the computer starts; the panel's
drop-down stays open when something in it is chosen; the set-up sets the MAC
address policy, and strict mode disconnects a connection that comes up with
the adapter's own address all the same. Not yet seen on real hardware: a
radio switched off at a real start, strict mode disconnecting anything.

**0.4.0-alpha.8 (2026-12-12):** windows have minimise and maximise buttons
again, at their owner's request before the first full test.

**0.4.0-alpha.7 (2026-12-12):** MAC address randomisation can be set from the
window and the command line, and one interface can be given a new address on
request — through the service, against a real NetworkManager in the rehearsal
container, not yet on real hardware (`docs/FULL_TEST.md`, step 9).

**0.4.0-alpha.6 (2026-12-12):** a third independent read of the set-up
command, before its first run on a real machine, found that the recovery
tool did not give the network back on a computer set up to enforce from boot
— the tool this document and the command itself named as the way out — and
that only the tab the command was typed in stayed online. Both are fixed
(`CHANGELOG.md`); the set-up in `docs/FULL_TEST.md` is now
`sudo ./install.sh --enforce-from-boot --keep-open-tabs`.

Everything that could be tested without the owner's machine has been: unit
tests, the kernel firewall in a namespace, the desktop in an isolated
session, and — new — the real installers and service on a real Ubuntu 26.04
with systemd in a throw-away container (`tests/container/run.sh`), including
the upgrade from the installed 0.2.1. What only the real machine can show is
listed in `docs/ALPHA.md`.

**State of the development computer (2026-12-11, read from its logs and
records, nothing changed by the reading):** its owner upgraded the service
from 0.2.1 to 0.4.0-alpha.1 over an enforced Controlled Internet — the new
service logged "resumed saved state: mode controlled", as the installer had
announced — and installed the desktop for their account. The machine was then
restarted: since then no mode is enforced and no permission is on record,
which is what the development profile does at boot. The panel extension is
ACTIVE in the real session and the shell has logged no error from it; the
control application has been opened there. Two defects showed in that
session's logs and are fixed in 0.4.0-alpha.2 (`CHANGELOG.md`); the machine
still runs alpha.1 until `./update.sh` is run. No privacy hardening is
applied, and no tunnel is stored. On 2026-12-12 (04:24) Wi-Fi was switched
off and, eight seconds later, on again through the service — its first
radio switching on real hardware: `rfkill` ran under the service's unit both
times and the connection came back.

## Implemented and tested

"Tested" here means run on Ubuntu 26.04.1 / GNOME Shell 50.1, either directly
or inside the isolated headless session used by `tests/run.sh --desktop`.

| Feature | How it was tested |
|---|---|
| Central theme file → shell, GTK4, GTK3, application and terminal styles | unit tests; every template renders; built and viewed |
| Icon set (21 symbolic + application icon) and three wallpapers, generated locally | rendered and viewed |
| Panel extension: launcher, numbered workspaces, focused application, status indicator | loaded in GNOME Shell 50.1, state ACTIVE, no errors; workspace switching exercised |
| Quick network menu: policy rows, mode selector, interface rows, applications, MAC and connection, emergency button | opened and inspected in the headless shell |
| Status rule (PREVIEW / NO BACKEND / POLICY ERROR / UNENFORCED / modes) | unit tests for Python; label parity test against the extension; PREVIEW verified on screen |
| Control application, nine pages, on live data | every page opened in the headless shell |
| Read-only probes: interfaces, radios, Wi-Fi cache, MAC state, applications, sockets, VPN names, hardware | run against this machine; parsing covered by unit tests |
| Privacy audit of 37 catalogue components with activation-path logic | run against this machine; logic covered by unit tests |
| Audit report (Markdown + JSON) with baseline | `./install.sh --audit` run against this machine as an ordinary user, output redirected to a scratch directory |
| `privacy-os-check` with `--verbose --json --privacy --network --desktop --iso-ready` | run against this machine |
| `./install.sh --inspect`, `--preview`, `--desktop`, `--audit`, `--rollback`, `--dry-run` | dry run on this machine; full run in the isolated session |
| `./uninstall.sh`, `./update.sh` | isolated session |
| Exact rollback of desktop settings and files | automated: plan before install equals plan after uninstall |
| Idempotent installation | automated: second install keeps the rollback record |

### Network backend (Phase 4 core)

"Tested in the lab" means: real nftables rules loaded into the running kernel
and real packets sent, inside a private user + network namespace
(`tests/run.sh --netns`, 122 tests). The host's firewall, interfaces and
connections are not reachable from there. Every behaviour test for the
ruleset was also confirmed to fail when the generator is broken on purpose.

| Feature | How it was tested |
|---|---|
| Policy validation: nothing reaches firewall text unchecked (application ids, interface names, addresses) | unit tests, including injection attempts |
| Ruleset generator: default deny on output, input and forward; one atomic script; only tables named `privacyos` | unit tests on the text; loaded in the lab |
| Radio Silence: nothing leaves, including ARP and raw frames on listed devices | lab: zero frames counted on the far side |
| Local Network Only: approved subnets only; a private range is not trusted until approved | lab |
| Controlled Internet: per-application permission by the cgroup of the socket; unknown software denied | lab, TCP and UDP, IPv4 and IPv6 |
| VPN Only: application traffic through the tunnel only; no fallback when the tunnel drops | lab, with a stand-in tunnel interface |
| Revocation cuts an established connection (no blanket "established" rule) | lab |
| Temporary permissions end in the kernel without any reload | lab |
| Resolver confined to configured servers and DNS ports, only while an application is authorised | lab + unit tests |
| Atomic load with fail-closed fallback (mode without permissions → everything blocked) | lab |
| Verification against the kernel: flushed, edited or replaced rules are detected and repaired | lab |
| Removal deletes our tables only; tables of other software untouched | lab |
| Policy engine: modes, permissions, maintenance window, emergency disconnect (block first, then switch off) | 60 unit tests |
| Timed rollback: a mode change or emergency disconnect undoes itself unless confirmed | unit tests + lab |
| D-Bus service `org.privacyos.NetPolicy1` end to end, with the real desktop client | lab, private bus |
| `privacy-os-netctl` (terminal/TTY client) | lab |
| `privacy-os-rollback` (recovery without the service) | lab, without its `systemctl` calls |
| Installer staging: files, modes, file list, unit accepted by `systemd-analyze verify`, polkit and D-Bus policy files | staged into a scratch directory, no root |
| "Keep / Revert now" for a change on trial, in the panel menu and the application; countdown in the panel label | headless GNOME Shell against a test double of the service (`tests/headless/shoot-trial.sh`): rendered, viewed, Keep pressed, call received |
| The installed launcher as systemd starts it: uid 0, the unit's capability set, unreadable home, the installed D-Bus policy file | lab, on a private "system" bus with a polkit test double (`tests/netns/test_production_entry.py`); reproduces the start-up crash of the first real run when the fix is removed |
| `sudo ./install.sh --network` on a real system; the service under its real systemd sandbox | run on this machine 2026-12-10: the first run exposed a start-up crash and the second a re-install bug (both fixed); the third completed cleanly — unit reloaded, service restarted by the installer, clean journal; status and the application list are served to the desktop user through the real polkit, with no mode enforced |
| Controlled Internet on real hardware (gate E2) | switched on and confirmed by the owner on this machine, 2026-12-10. Observed from an unprivileged shell: the authorised terminal scope reaches the gateway in 0.01 s and resolves names; a fresh unauthorised scope gets no answer and the drop counter rises; the service reports the kernel state as verified; no error in its log. The ruleset itself was not inspected (needs root). |
| Decisions survive a restart of the service (mode, permissions with their original end, approved subnets, a change on trial); the recovery tool discards them (not what is kept for after a restart of the computer, which it leaves) | unit tests; lab: service restarted between calls, an open connection stays up; installed launcher resumes a saved mode |
| A running system service can be authorised by unit name (`unit:tailscaled.service`) | unit tests against this machine's cgroup tree |
| The development profile made to enforce from boot with one command (`sudo ./install.sh --enforce-from-boot`; the way back `--start-open`): what it is started from gets a permission first and stays online at the change-over; after a restart the default deny is there before the network, the mode is enforced, and no permission is on record | unit tests (the setting as a file of its own, against the real look-up of what a profile starts in; the order of the steps and every way they can stop, with stand-ins; the pieces that ask the service, against what it really prints); rehearsal: the command itself across a real restart of the container, refused under another mode, run twice, and the way back; two independent reads, the first of which sent it back; not on a real machine |
| Permissions across a restart of the computer: all end by default and nothing is written; with `network.permissions_persist_across_reboot` the lasting ones (no end; an application or a system service, never a terminal tab) are saved and taken up again before a mode is enforced; "until the computer restarts" is never kept; a file that cannot be believed gives no permission | unit tests (which permissions last, the file and each reason to refuse it, a save that fails with and without the older file removable, start-up in every combination); lab: the real service and kernel firewall across a simulated restart, with keeping off and on, a file that was tampered with, a file left from a time when keeping was on, a restart of the service only; rehearsal: the production profile across a real restart of the container, a first installation over an earlier one's leftovers. An independent review found a way for a permission that was taken back to return (a save that failed left the older file); fixed, with the rest of what it found (`CHANGELOG.md`). The safeguards the tests notice when removed are listed there too — it is not all of them |
| Applications page: give, limit in time, block and reset permissions; rows for terminal tabs and system services | logic: unit tests. Page: the real widgets driven in the headless shell against a test double of the service (`tests/headless/shoot-permissions.sh`), eight checks; viewed. Not yet used against the real service. |
| Privacy hardening engine (`sudo ./install.sh --privacy --only …` / `--level …` / `--revert`): masks system and per-user units, edits single settings keys, writes its own drop-ins; exact revert | 34 tests against scratch root directories using the real `systemctl --root`: apply, re-apply, revert, units the administrator had masked, shared package-manager file, refused paths. The plan was also computed read-only for this machine. **Never applied to a running system.** |
| Per-user part of hardening (`--user-part`, or automatically for the user behind sudo): desktop settings, autostart entries, Insights consent; exact revert | 10 tests in a subprocess with a private settings backend and home directory, so the tester's real settings are never written; plan computed read-only for this user. **Never applied to a real session.** |
| MAC address randomisation as a hardening component (`--privacy --only mac-randomization`): one NetworkManager drop-in from `mac_randomization` in the configuration, distribution driver exceptions kept, audit check | unit tests; file written and reverted in scratch trees; the installed NetworkManager 1.54 loads the file from a scratch directory and the merged result is as intended. **Not applied to the running NetworkManager; the effect on a real connection has not been observed.** |
| Record of blocked connection attempts: kernel packet log → application named from the socket's cgroup → bounded SQLite store → `GetActivity` / `ClearActivity` | parser and store: 26 unit tests. Against a real kernel in the lab: dropped TCP/UDP, IPv4/IPv6 reported with the right destination and application, retries merged, permitted traffic not logged, a flood rate-limited, foreign log entries ignored, the record survives a restart of the service. **Not yet running on a real system**: the service installed on this machine predates it. |
| Network Activity page: table of blocked attempts, clear, export | the real page driven in the headless shell against a test double of the service, eight checks |
| Firefox policy as a hardening component (`--privacy --only firefox-policy`, standard level): merged into the system policy file, existing policies kept, exact revert; audit check | unit tests in scratch trees; the policy set is checked against the names in Mozilla's policy documentation and against a list of things it must never contain (Safe Browsing, certificates, updates, locks). **Not applied; not checked in `about:policies` of the installed Firefox 162.** |
| Default-deny before the network starts (`privacy-os-firewall.service` + generated ruleset), replaced by the configured mode when the policy service starts | ruleset loaded in the lab: everything but loopback dropped, recognised as the boot placeholder and replaced; unit accepted by `systemd-analyze verify`; installer logic tested with a stand-in for systemctl. **Disabled in the development profile; has never run at a real boot.** |
| Hardening masks only what the catalogue allows: snapd itself, CUPS and the firmware daemon are kept (only refreshes, printer discovery and the metadata timer are restricted) | unit tests against the real catalogue. Found by reading the plan for this machine before anything was applied. |
| WireGuard tunnels: import (keys in, never out), storage, bring-up by fixed steps, VPN Only bound to the tunnel, `privacy-os-netctl vpn …` | 22 unit tests on reading and refusing configurations; with a **real WireGuard tunnel between two namespaces**: handshake, traffic only through the tunnel, a full tunnel carrying "internet" traffic with none going around it, nothing falling back when the tunnel disappears, hook lines never run, the key on no command line; through the service: import by file handle, a pipe refused, VPN Only end to end. **Not yet on a real system; the resolver step ran only as a recorder.** |
| The test namespace cannot reach the host's system services | lab test: resolvectl, busctl and nmcli fail inside it. Added after an exploratory call raised a password dialog on the desktop. |
| Production profile (`sudo ./install.sh --production`): typed confirmation, hardening set derived from the configuration, backend enforcing Local Network Only from start, default-deny before the network, radios off at start | 20 tests: the selection, the start-up behaviour, the typed confirmation (`--yes` is not an answer), the order of steps with stand-ins, and the real dry run. **Never run for real on any system.** |
| The desktop for every user (`sudo ./install.sh --desktop --system`): application, extension, menu entry, icon and wallpapers under `/usr`; desktop defaults in a system dconf database; stylesheet import in `/etc/skel`; exact removal | staged into scratch directories: 14 tests. The defaults are compiled with the real `dconf` and read back as a brand-new user through a private dconf profile; an existing dconf profile and skeleton stylesheet are kept and restored; no file is shared with the backend. **Never installed on a real system; no real second account has logged in with it.** |
| Image-readiness audit (`privacy-os-check --iso-ready`) and a sanitiser for staging trees | 18 tests on scratch trees: every kind of residue found, contents never printed, unreadable places reported as not tested, links out of the tree not followed, the running system refused. Run read-only on this machine, where it correctly finds a development machine's residue (and showed that Ubuntu stores desktop-made connections as netplan files, which the first version missed). **No image has been built; Penguins' Eggs is unverified.** |
| First-run assistant (`./install.sh --first-run`; at first login under the production profile) | wording and the list of offered networks: 15 unit tests, among them that the product's aim is stated as an aim and nothing is called protected unless the service says so. The real window driven in the headless shell against a test double of the service: 12 checks (pages, the offered networks, approval only on a click, the completion marker), and viewed with the theme applied. **Not yet seen at a real first login.** |
| Radio Silence is kept, not only entered | A link or radio that comes on later (an adapter plugged in, a link brought up by another program, the desktop's own Wi-Fi switch) is switched off again at the service's next pass; what cannot be switched off is reported and the mode is not shown as enforced. 12 engine tests; one test with real interfaces in the namespace, shown to fail without the feature. **Not tried on real hardware — in particular not against NetworkManager, which may bring a link up again and be answered every second.** |
| Requests from the application, the panel and the command line wait for a password dialog | A test double that answers after 7 seconds on a private bus: the client reported "Timeout was reached" before the fix and the answer after it. The panel's limit is checked in its source and the panel's Keep button is exercised in the headless session. **The real dialog has only been seen with the command line** (the application and panel are not installed in the real session). |
| No page shows a control that can be pressed and does nothing | A check builds every page against a test double offering what the real service offers, selects each row of each table, and requires every enabled button and switch to be connected to something (it first proves it can tell the difference). It found two dead buttons, now fixed. Controls without a backend are disabled with a reason: Wi-Fi scan/disconnect/forget, importing a configuration; the per-component switch of Privacy Services where its helper is not installed. |
| The validator tests enforcement for real when asked (`privacy-os-check --network --probe`) | A process without permission sends one packet to a documentation address; the check passes only if the service's record of blocked connections shows that packet. In the namespace against the real kernel and service: passes when blocked (and the record names the probe's scope), fails when the packet is let out, covers DNS and IPv6, says "not tested" with every link down. The namespace caught a flaw in the first version (a router's "network unreachable" was read as "nothing was tested"). The validator also points out a running service older than its files, as on this machine. **Not run against the real service yet: it needs version 0.3.0.** |
| The root-run paths on a real system (`tests/run.sh --container`) | A rootless container with Ubuntu 26.04, systemd, the system bus, polkit, NetworkManager and nftables; the real installers and the real service under its real unit. Six phases, all passing: **development** (install; a change on trial undone by the service; the independent timer firing with the service suspended and the service resuming the previous mode; the validator's probe; a unit with and without permission against the record; polkit refusing another account; a WireGuard tunnel brought up under the real unit and surviving an emergency disconnect; hardening applied and reverted on a real systemd; update in place; rollback; uninstall), **production** (typed confirmation; enforcing at once; after a real restart the default deny loaded before the network and the service enforcing by itself; rollback), **upgrade** (the installed 0.2.1 enforcing Controlled Internet, then the current tree over it: mode and permission resumed), **desktop** (the system-wide desktop as root on a real `/usr` and `/etc`, every directory's mode and owner compared before and after). **enforcing** (`--enforce-from-boot` as on the owner's machine, the recovery tool on a computer that enforces at every start, a real restart, `--start-open`), **addresses** (MAC randomisation through the service against the real NetworkManager, with a virtual Ethernet pair as the adapter: the policy written from inside the unit's sandbox and read without a restart, nothing reconnected, a new address on request, every refusal, the installer's own component over it, rollback). It found six defects on its first runs. **Not covered there: radios and hardware adapters (Wi-Fi among them), the desktop session, the unit's IPAddressDeny.** |
| Root audit reads the invoking user's session, not root's | unit tests; compared with the unprivileged audit on this machine |

## Implemented, not yet tested where it matters

| Item | What is missing |
|---|---|
| Modes other than Controlled Internet on a real system | Only Controlled Internet has been switched on outside the lab. Radio Silence, Local Network Only, emergency disconnect and the automatic undo of an unconfirmed change have not. |
| The service against real hardware | Wi-Fi/Ethernet/Bluetooth switching, NetworkManager's reaction to links going down and rfkill have only run as recorders in the lab. The independent rollback timer has been armed and disarmed for real (a confirmed mode change on 2026-12-10) but has never had to fire. |
| polkit prompts | The action mapping and the policy file are tested. A real password prompt has been seen once, from the command line (granting a terminal its permission, 2026-12-10). Not yet from the application or the panel, and not for the actions added since (`read-details`, `clear-activity` as administrator, `manage-vpn`, `manage-mac`). |
| Real application scopes | Attribution is tested with scopes named like GNOME, snap and terminal scopes, not with real Firefox/snap/Flatpak processes. |
| Coexistence with Docker and Tailscale rules | The design keeps to its own tables and drops forwarded traffic; not run next to their rules. |
| Forwarding rules (containers) | Generated and syntax-checked by the kernel; no traffic test (needs a third namespace). |
| The desktop on the real session | Installed by its owner on 2026-12-11. Known from the logs: the extension is ACTIVE without an error, the application starts, and applying the wallpaper from Settings wrote what the installer writes. Not known, because only a person at the screen can see it: how the panel and its menu look and behave there, the Bluetooth row, window-button layout, and GTK applications following the font setting (the isolated session has no gnome-settings-daemon). |
| Export dialogs (activity CSV/JSON, configuration, diagnostics) | File dialogs need the desktop portal, which the isolated session does not run. |
| Settings → Apply wallpaper / Re-apply theme / Restore desktop defaults | Same functions as the installer, which is tested. "Apply wallpaper" was pressed once in the real session (2026-12-11) and left the expected record; the other two buttons were not clicked. |
| Front-end control paths (mode switch, radio toggles, maintenance, emergency, interface enable) | The Python client is tested against the real service in the lab. The panel's and the application's buttons have been pressed against a test double of the service in the isolated session (mode trial Keep, permissions, VPN, reset, every enabled control connected to something), never, as far as its log shows, against the real service: the application and panel are installed in the real session since 2026-12-11 and have read from it. |
| `sudo` hand-off to the invoking user (`sudo ./install.sh --rollback`, `sudo ./uninstall.sh`, `sudo privacy-os-check --desktop`) | Needs root; not run. |
| 1440p, 4K, fractional scaling, multiple monitors | Only 1920×1080 was rendered. Layout uses logical pixels and wrapping, but this is unverified. |
| X11 session | Not run. Nothing Wayland-specific is used. |
| Terminal palettes (Ptyxis, GNOME Terminal) | Settings are written and restored correctly; the terminals were not opened to look at the result. |
| GTK3 colour override | Not viewed in a GTK3 application. |
| AMD graphics | No AMD hardware here. Intel + NVIDIA hybrid works. |

## Partially implemented

| Item | State |
|---|---|
| Privacy Services | Complete read-only audit and report. **Since 0.4.0-alpha.10:** each row says what the firewall does to the component, asked of the service (`Reach`): "Blocked by firewall" only under an enforced, verified mode, when no permission covers any cgroup or application the component runs as — in the kernel, or on record for a unit that is not running at the moment — and nothing of it was left untied; otherwise permitted, not enforced, not known, or "not its matter" (radio and link level). The word is about the component's own services and programs; what the user starts from an application that holds a permission is that application's traffic, and the detail says so. And the "Restrict this component" switch works: the system part through `/usr/lib/privacy-os/privacy-os-harden` under `pkexec` (an administrator's password every time, component names only, its own file-creation mask), the per-user part by the page; "Restrict a set" and "Put everything back" likewise. The page plans from root's record of changes, which is for everyone to read since this version. Driven in the isolated session against a scratch tree (51 checks run in three scenarios) and, for the helper and its polkit rule, in the rehearsal container with a real polkit and a real `pkexec` (as root; as an account that cannot answer for an administrator it is refused). **Not yet used in a real session; the password dialog has never been seen for it.** A component whose program is started by the *system* bus without a unit is never called blocked (it cannot be tied to a cgroup before it runs). Restricting components also works from the installer (`--privacy`). Bus names that start a program directly, shell extensions and enabled `wg-quick@` instances are listed in every plan as "not automated". Holding snap refreshes and switching off autoconnect of saved connections are built, but their commands have only been seen through a recorder, never run. Running per-user units of users other than the one behind sudo stop at their next login. |
| Network Activity | Live sockets with cgroup attribution, and the service's record of blocked attempts. Permitted connections are not recorded (they are visible as live sockets); there are no per-entry firewall actions. Previously: needs the backend (Phase 6). |
| VPN Management | The page lists the tunnels the service keeps and imports, connects, disconnects and removes them. A chosen file goes to the service as an open handle; the page never reads it, and nothing it shows or sends contains a private key. Removal asks first; buttons that cannot work say why. 16 logic tests; the real page driven in the headless session against a test double that uses the real parser (17 checks). **Not yet used against the real service** — it has tunnels since the upgrade of 2026-12-11, and none is stored. For the connected tunnel the page and `privacy-os-netctl vpn list` show when the other side last answered (read with real WireGuard in the namespace: a time after an answer, none when nobody answers); an answer older than three minutes is shown as "no traffic since, or no answer", never as a working tunnel. Other profiles found on the system are listed but not managed. Still true of the service: endpoints given as names are refused; a tunnel that no longer answers is shown as such after three minutes but nothing acts on it (in VPN Only its traffic simply stops; in other modes nothing switches over); connecting is not on trial, so a tunnel for all traffic that does not work leaves the machine without internet until it is disconnected (the page's Disconnect button, or `privacy-os-netctl vpn disconnect`). |
| MAC Randomization | **Works from the page and the command line since 0.4.0-alpha.7**, through the service: the policy for Wi-Fi and Ethernet (one address per saved network; the same, new after every start; a new one at every connection; off) and for scanning, and a new address for one interface on request ("Regenerate address", also on the Network Interfaces page; `privacy-os-netctl mac`). The service writes one file among NetworkManager's additional configuration and has NetworkManager read it; nothing is reconnected except the one interface a new address is asked for. Both need an administrator's password. Refused, with the reason: an interface NetworkManager does not manage (an adapter in monitor mode) or that something else configured, an adapter its configuration exempts from address changes, a saved connection that sets its own address, a kind of interface whose policy is off, a file changed by hand. A connection only its user can make is left to that user to reconnect. The service does what it is asked when it is asked, and nothing later by itself: the address in use is what the kernel says, and the table on the page shows that. Three independent reads found defects in and around this part — the second in what the first rework had added, the third in the installer's component — and they are fixed (`CHANGELOG.md`). Run against a real NetworkManager 1.54.3 under the service's real unit in the rehearsal container (48 checks, with a virtual Ethernet pair as the adapter). **Never run on real Wi-Fi or Ethernet hardware.** "Strict" is real since 0.4.0-alpha.9: a connection that comes up on the adapter's own address where the policy has that kind randomised is disconnected by the service; the page shows whether it is on and is not a control for it. Per-boot and per-connection can be chosen per kind of interface, not per saved network. |
| Settings | Appearance works; network policy values are shown read-only; import, permission reset and wizard are disabled. |
| `privacy-os-check` | System, privacy and desktop sections measure real state. Enforcement checks report NOT SUPPORTED / NOT TESTED until Phases 4–6. |
| Lock screen | Uses the wallpaper; keeps stock styling (extension runs in the `user` session mode only). |
| Application icons | Yaru (sage variant) is selected; no custom application icon theme. |

## Not implemented

- Contained launch (root-owned cgroups) as the strong attribution tier
- Permissions for containers; inbound connections to local services
- Wi-Fi network controls; other identifiers a network sees
  (the hostname sent with DHCP, the DHCP client identifier) are shown on the
  MAC Randomization page and not changed by anything here
- OpenVPN; tunnels whose endpoint is a name; transfer figures per tunnel; acting on a tunnel that stopped answering
- Running updates inside the maintenance slice
- Keeping approved local networks across a restart of the computer. Those
  approved at run time (the first-run assistant, `approve-subnets`) are gone
  after it, like permissions by default; only `network.approved_local_subnets`
  in the configuration is there from the start. Whether an approval should
  outlast a restart is not decided: on a laptop the same private range is
  another network elsewhere
- "Saved permission preferences" in the specification's sense — remembering
  what was allowed without making it active. With keeping off, nothing is
  written, so nothing can be offered again after a restart
- Debian packaging; installing optional drivers from the first-run assistant
- Building an image and anything specific to Penguins' Eggs (not installed here)
- Carrying out the hardware checklist (`docs/HARDWARE_CHECKLIST.md`) and the
  independent silence verification (`docs/VERIFICATION.md`) on any machine:
  both are written, neither has been done

## Unsupported

| Item | Reason |
|---|---|
| Ubuntu releases other than 26.04, GNOME Shell other than 50 | Out of scope; the installer refuses. |
| Theming of Qt applications | No supported common mechanism. |
| Full theming inside snaps and Flatpaks | Depends on what each sandbox exposes. |

## Known issues

1. **The panel appears only after logging out and back in.** GNOME Shell on
   Wayland discovers new extensions at session start. The control application
   works immediately.
2. **GNOME's own Wi-Fi and Bluetooth toggles remain in the system menu.** They
   act on NetworkManager directly. In later phases the backend's polkit rules
   decide whether they stay usable in restrictive modes.
3. **Hiding the system menu's network icons relies on two private fields** of
   the shell (`_network`, `_bluetooth`). It is guarded and optional
   (`hide-native-network-icons`); if a shell update renames them, the stock
   icons simply reappear.
4. **Windows had the close button alone** up to 0.4.0-alpha.7. They have
   minimise, maximise and close now, at their owner's request before the
   first full test; an earlier installation gets them with `./update.sh`.
   `gnome.button_layout` in `config/theme.yaml`.
5. **Super+1…9 are rebound** from "launch dock application n" to "switch to
   workspace n". Restored on rollback; disable with
   `desktop.shortcuts.workspace_keys: false`.
6. **Applications started outside a recognised scope** (for example from a
   shell that is not in a terminal-tab scope) are listed under their unit name
   rather than an application.
6a. **Versions up to 0.4.0-alpha.2 cannot authorise a GNOME Terminal tab**, and
   give a permission for GNOME Terminal itself to every tab in it (fixed in
   alpha.3; found on this machine on 2026-12-11, whose installed service is
   still alpha.1). Until the service is updated: use Ptyxis for a terminal
   that needs a permission, and do not authorise "org.gnome.Terminal".
7. **`shellcheck` is not installed here**, so shell scripts were checked with
   `bash -n` and by execution only.

Limits of the network backend (also in `SECURITY_MODEL.md`):

8. **A socket keeps the permission of the cgroup it was created in.** Moving a
   process does not re-label its sockets, and an authorised application can
   hand an open socket to another process.
9. **Application identity is the name of the systemd scope** the desktop
   created. Software that deliberately asks systemd for a scope with another
   application's name is treated as that application. The stronger tier
   (contained launch) is not built yet.
10. **Commands in a terminal are blocked** in every enforced mode until that
    tab is authorised (`privacy-os-netctl grant-this-terminal internet`). This
    includes package managers, git and AI coding tools.
11. **No inbound connections.** A local server is reachable over loopback only.
12. **Containers have no network** while a mode is enforced (traffic between
    containers on one bridge is allowed). System services are blocked unless
    authorised by unit name; they are not listed until then. That includes
    time synchronisation. Seen in this machine's boot log (2026-12-11): the
    clock started five hours behind and was corrected at the first
    synchronisation, a minute later — the pattern of a hardware clock left in
    local time, as Windows, which is also installed here, leaves it. No mode
    was enforced at that boot. Had one been, the clock would have stayed
    wrong until `systemd-timesyncd.service` was authorised.
13. **The first packets of a freshly started application can be dropped** for
    up to a second, until the service has seen its new scope.
14. **Leaving Radio Silence does not switch interfaces or radios back on.**
15. **Permissions last until the next reboot** (they survive a restart of the
    service, not of the computer) unless an administrator switches
    `network.permissions_persist_across_reboot` on in
    `/etc/privacy-os/local.yaml`. Seen on this machine on 2026-12-11, with the
    default: after the restart no permission was on record and, in the
    development profile, no mode enforced. With keeping on, a terminal tab
    still has to be authorised after every restart: its name is new each time.
    A soft reboot (`systemctl soft-reboot`) keeps the kernel and `/run`: for
    this purpose it is a restart of the service, not of the computer — rules
    stay loaded, and timed and "until restart" permissions survive it (from
    systemd's documentation; not tried).
16. **Accounts created from the skeleton of a system-wide installation** get
    the stylesheet import in its short form (`@import url("privacy-os.css")`),
    because no home directory is known when the skeleton is written. For
    those accounts, GTK applications packaged as snaps log one "Failed to
    import" line at start and do not take the Privacy OS stylesheet. An
    installation for one account (`./install.sh --desktop`, `./update.sh`)
    writes the full address and does not have this. To be solved with a step
    at first login when the image is built.

## Pending decisions

See "Decisions needed from you" in `IMPLEMENTATION_PLAN.md`: appearance after
evaluation, product name, treatment of Docker/Tailscale/xrdp during host tests,
snap policy, and gate E (installing the backend on this machine and trying a
mode under the timed rollback).

## Findings worth your attention

- **A fourth review, of the last fixes, read with the alpha steps in mind
  (2026-12-10, night).** Nothing that damages a machine or cuts its owner
  off. What it found was honesty: the installer, run over the service that
  enforces Controlled Internet on this machine — the first alpha step —
  would have announced that it loads no firewall rule and closed with
  "enforces NOTHING yet … Your connection is unchanged" while the new
  service took the mode up again; the panel showed the number of authorised
  applications in green with nothing enforced; one refusal of a list lasted
  until the application was closed. About thirty items in all, each
  reproduced by a test before it was fixed (`CHANGELOG.md`). It also found
  that two of the test scripts would have changed a real desktop session if
  started in an unintended way; they now check where they are.
  A fifth read, of those fixes, found eleven more of the same kind — and
  that the desktop test scripts, started with sudo, would have run the
  installer's rollback against the real system; they refuse root now. The
  installer no longer asks the installed command for the service's state
  (an older one waits five minutes and, run by root, leaves cache files)
  but the service itself.
  A sixth, narrow read of the installer found nothing wrong in this
  machine's state and five things in others (another profile's VPN Only, a
  dry run without root, an unreadable per-user record); fixed.
  Known and left: the panel gives the service five seconds to answer its
  ten-second question, so a service that is busy longer shows `NO BACKEND`
  and a greyed-out emergency button until the next answer; a menu row that
  becomes usable while no row is highlighted takes the keyboard focus.

- **Two more independent reviews (2026-12-10, evening).** One read the code
  that runs in your desktop session, which until then had only run in an
  empty private home; one read the fixes made after the first review. Both
  found defects, all reproduced by a test before being fixed. The ones that
  would have mattered most on this machine: `sudo ./update.sh` would have
  installed the whole desktop into your session unasked; the panel could say
  "Blocked" in green with nothing enforced; desktop rollback would have
  overwritten settings you changed yourself afterwards; and an unconfirmed
  Radio Silence would have left a connected tunnel without its routes, so
  that authorised traffic went direct. Also found, about this session
  itself: extensions are switched off here as a whole
  (`disable-user-extensions` is true), so installing the desktop switches
  them back on — the installer now says so and asks.
  Not fixed, by decision: the Settings page's "Apply wallpaper" rewrites
  your `theme.yaml` without its comments; relative `XDG_*` paths are
  accepted as they are.

- **An independent review of everything that runs as root (2026-12-10) found
  defects that tests in scratch directories and the namespace had not.** The
  two worst: the system-wide desktop installation would have set every
  directory below `/usr` and `/etc` to mode 0755 with no way back, and an
  unconfirmed Radio Silence could end with the firewall removed. Neither was
  ever run on this machine. Twenty findings in all; each one that was a
  defect was reproduced by a test before it was fixed, and they are listed
  under "Fixed" in `CHANGELOG.md`. Three are accepted and described in
  `SECURITY_MODEL.md` (any local process can tighten; permissions are per
  application name, not per user; the service can be slowed by a flood of
  requests). Of the four things the reviewer could not settle without root,
  two are settled: all 71 system-wide desktop defaults have the type their
  key expects (now a test), and both units are ordered after
  `nftables.service`, whose stock configuration empties every table (it is
  disabled on this machine). Two remain open: whether NetworkManager brings a
  link up again that Radio Silence took down, and what `snap refresh --time`
  prints for an indefinite hold. A third I raised myself: the service's unit
  denies its own cgroup all IP traffic, and a tunnel's socket is created by a
  command the service runs. By the kernel's rule for when that filter applies
  (only to a packet's own socket, which for tunnelled traffic is the
  application's) this should not touch the tunnel — but a tunnel has never
  been connected by the service under its real unit. `privacy-os-netctl vpn
  list` shows the handshake time; "nothing has come back" after connecting
  would be the sign. **The lesson for
  what remains untested on real hardware is that more of this kind should be
  expected.**

- **The root audit of 2026-12-10 12:30 described root's session, not yours.**
  Three running per-user components were missing from it. Fixed; the stored
  baseline from that run is superseded automatically the next time
  `sudo ./install.sh --audit` runs.

- `/etc/wireguard` on this machine is owned by the desktop user rather than
  root. The configuration file inside was not read. If it holds a private key,
  `sudo chown -R root:root /etc/wireguard && sudo chmod 700 /etc/wireguard &&
  sudo chmod 600 /etc/wireguard/*.conf` is the conventional setup.
- All 14 saved Wi-Fi networks are set to auto-connect, and both active
  adapters use their hardware MAC address. Neither is changed by the preview.
