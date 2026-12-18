# Security model

## Status of this document

What is described here is **implemented, and tested in a network namespace
against a real kernel** — firewall, modes, per-application permissions,
emergency disconnect, timed rollback, the record of blocked connections,
tunnels, boot-time default deny. On a real system only one part has run: the
service in the development profile with Controlled Internet enforced. The
stronger attribution tier ("contained launch") is still design. A statement
in this document is a tested property only where `docs/STATUS.md` lists the
test, and "tested" there says where.

**The preview profile protects nothing.** It changes no firewall rule, service,
interface or update setting. The panel says `PREVIEW` in amber for exactly that
reason. Do not rely on a machine running only the preview profile for privacy.

## What the system is for

Preventing network communication that the user did not ask for, from:

- operating-system components (telemetry, update checks, discovery, time sync),
- installed applications and their background helpers,
- anything newly installed, which starts with no network access.

## Security boundary

The boundary is between **ordinary, non-privileged software** and the network.

| In scope | Out of scope |
|---|---|
| Desktop applications, including ones that phone home by design | Software running as root or with `CAP_NET_ADMIN` / `CAP_SYS_ADMIN` |
| Background services and timers of the distribution | A compromised kernel or kernel module |
| Processes started from a terminal | Malicious firmware (network card, Bluetooth, modem, BIOS/UEFI, BMC) |
| Newly installed packages, snaps, Flatpaks, AppImages | Hardware implants, baseband processors |
| Accidental exposure: auto-connect, discovery, fallback DNS | Traffic analysis of authorised connections |
| | An attacker with physical access to an unlocked session |

An administrator with root access can change or remove the policy. That is by
design — the machine belongs to its user — and it means Privacy OS is not a
defence against root-level malware.

## Guarantees targeted per mode

What each mode is built to guarantee. What has been verified, and where, is
in `docs/STATUS.md`: all of them in the test namespace, and on real hardware
so far only Controlled Internet.

| Mode | Intended guarantee |
|---|---|
| Radio Silence | The operating system sends nothing on any interface; radios are software-blocked. The service keeps it so: a link or radio that comes on later — an adapter plugged in, the desktop's own Wi-Fi switch — is switched off again at its next pass, about a second later. What it cannot switch off is reported and the mode is not shown as enforced. |
| Local Network Only | Nothing leaves for a destination outside the approved local subnets. |
| Controlled Internet | Only processes in explicitly authorised application scopes reach the internet. |
| VPN Only | Authorised applications reach the network only through the selected tunnel; if the tunnel drops, their traffic stops. |
| Maintenance | For a bounded time, package-management units reach their repositories; nothing else gains access; the previous mode returns automatically. |

"Sends nothing" is a claim about the operating system's network stack. In
the second before the service has seen a newly attached adapter, IP traffic
is already dropped (those rules are not tied to interface names), but a
program writing raw frames to that adapter is not yet stopped; and a radio
switched on behind the service can transmit until it is blocked again. Radio
firmware can transmit on its own (regulatory scans, Bluetooth LE, cellular
registration). A software block is not a hardware switch, and the interface
labels them differently.

## Fail-closed events

How the design keeps each event from opening the network:

| Event | Mechanism |
|---|---|
| GNOME Shell or the control application crashes | They hold no enforcement state; rules live in the kernel. |
| Policy service crashes | Rules and sets stay loaded. Temporary grants are set elements with kernel timeouts and still expire. The panel shows `NO BACKEND`. |
| Logout, user switching | Grants belong to scopes of the session that ended; the scopes disappear and their set elements are removed. |
| NetworkManager restart | The firewall does not depend on NetworkManager. |
| Suspend / resume | Kernel state persists; the service re-verifies on resume. |
| Firewall reload | One atomic transaction, validated first; on failure the previous ruleset stays. |
| USB network adapter inserted | Default-deny applies to every interface, known or not. |
| VPN drops | Authorised traffic is bound to the tunnel interface; without it there is no permitted path and no fallback route. |
| Reboot | A unit ordered before `network-pre.target` loads default-deny before any interface is configured. Grants are not restored — unless `network.permissions_persist_across_reboot` was switched on by an administrator. Then the permissions given without an end to an application or a system service are taken up again from a file only root can write, each checked like a request from outside, before a mode is enforced. The file can only grant, so anything wrong with it (not root's, writable by others, a link, damaged, one entry the service would not have written) means no permission at all; and when a change cannot be saved the older file is removed rather than left to grant what was taken back. |
| Invalid configuration | Rejected by `nft -c`; the last valid policy remains. |

Each row needs a test before it can be called a guarantee. They are listed in
`docs/STATUS.md` as untested until then.

**The one thing that deliberately opens the network** is root asking for it:
`privacy-os-netctl off`, and the recovery tool
(`sudo /usr/lib/privacy-os/privacy-os-rollback`). The tool removes the rules
and leaves word for the service — a file in the service's directory under
`/run`, which only root can write — that nothing is to be enforced when it
starts, whatever is configured for start-up. It lasts until a mode is chosen
or the computer restarts. It is no way around the policy for anyone who is
not already root: the service honours it only as an ordinary file owned by
its own user, in a directory of root's, and only while the kernel holds no
rules of ours; rules that are loaded are taken over as at any start, and
never reported as "nothing enforced".

## Known limits

Electron applications can split a desktop launch between its original GNOME
scope and a scope named `app-org.chromium.Chromium-PID.scope`. Both receive the
application's permission only while they share the same user subtree and launch
PID, the leader still belongs to the Chromium scope, and a live descendant is
present in the original scope. Missing or ambiguous evidence is not an alias.
This never grants every Chromium scope access; the session-scope boundary and
its same-user impersonation limitation below still apply.

Importing a system WireGuard configuration accepts a validated name under
`/etc/wireguard`, never a caller-supplied path. Directory and file symlinks,
non-regular files and files over 64 KiB are refused. The existing VPN polkit
authorization is required, private keys stay in the backend, and shell hooks
are discarded just as for a file-handle import. The original is not modified
and import alone changes neither routes nor firewall rules.
When the directory is private to the desktop user, that user opens the checked
file and passes its descriptor through the existing import method. The backend
keeps its existing capability limit; it gains no permission to bypass arbitrary
filesystem ownership.

The optional **Disable IPv6 entirely** setting is independent of firewall
modes and remains in effect when protection is turned off. It appends the
kernel parameter `ipv6.disable=1` through a GRUB drop-in; a full restart is
required. The kernel then disallows IPv6 sockets, including loopback and VPN
interfaces. This deliberately removes IPv6 connectivity, including networks
and tunnel profiles that depend on it. The UI reads
`/sys/module/ipv6/parameters/disable` for the actual running state and does not
call a pending configuration disabled. See [IPv6 control](docs/IPV6.md) and the
[kernel parameter documentation](https://docs.kernel.org/5.19/networking/ipv6.html).

The helper runs only after administrator authentication (not cached), from
root-owned installed code with Python isolated mode, a fixed executable path,
two allowed actions, and a sanitized subprocess environment. It does not add
permissions to the network daemon. It writes only its own drop-in and a
validated GRUB menu; it does not change NetworkManager, VPN profiles, DNS,
current interfaces, `/etc/default/grub`, or other administrator drop-ins.
Modified drop-ins and symbolic links are refused. The generated Linux entries
must all carry the disable option before disablement can be committed.

These are properties of the approach, stated so that nobody has to discover
them.

1. **Confused deputy.** An application with internet permission can be driven
   by another process of the same user: open a URL in the authorised browser,
   script it, or use any proxy it offers. No per-application firewall prevents
   this.

2. **Cgroup membership inside the user's subtree.** Desktop, snap and Flatpak
   applications run in scopes that the user's own systemd instance owns.
   A process of the same user can move itself into such a scope and inherit
   its permission, or ask systemd for a new scope carrying another
   application's name. The "contained launch" tier (root-owned cgroup) is
   designed to close this for applications that can be started that way; it is
   not built yet, and snaps and Flatpaks cannot use it. **Today every
   application is on the weaker tier**: the permission system stops software
   that does not actively impersonate another application, and unknown
   software by default, but not a determined process running as the same user.

2a. **A socket carries the permission of the cgroup it was created in**
   (measured in the test lab). Moving a process to another cgroup does not
   re-label its open sockets, and a socket can be inherited by a child or
   passed to another process. An authorised application can therefore give a
   connection to a blocked one. Revoking the application's permission still
   cuts such sockets at once.

2b. **Rules that match no application.** DHCP (ports 67/68, 546/547),
   neighbour discovery and, in VPN Only, UDP to the tunnel endpoint are
   allowed by address and port: the kernel's WireGuard socket and DHCP's
   packet sockets belong to no application. Any local process that may bind
   those ports (the DHCP ports need root) can send such packets.

2c. **No inbound connections.** The handshake reply of a listening socket
   carries no application identity, so connections from outside are not
   accepted in any enforced mode. Loopback is unaffected.

2d. **A just-started application** that holds a permission is not in the
   rules until the service has seen its new scope: it looks four times a
   second (once a second before 0.4.0-alpha.10). Until then its packets are
   dropped, which a connection survives by sending again — and its name
   lookups are refused, which a program takes for an answer. One that asks
   within its first quarter of a second or so can report that a name could
   not be resolved, once. Slower to be seen: a package service that starts
   while a maintenance window is open (within a second), and a permitted
   service that restarts under the same name (within three seconds: the
   kernel knows a cgroup by its number, and the restarted one is new). This
   fails closed.

3. **Shared DNS resolver.** While any application is authorised,
   systemd-resolved can reach its upstream — and it asks on behalf of whoever
   asked it. Since 0.4.0-alpha.10 a question put to the resolver's own
   addresses on this computer (127.0.0.53 and 127.0.0.54, port 53: where the C
   library sends every lookup on Ubuntu) is let through only from a cgroup
   that holds a permission which reaches something in the current mode;
   everyone else's question is dropped — the kernel tells the sender at
   once — and the attempt is on record. Before
   that, the lookups of blocked programs left the computer (the record of a
   real machine showed NetworkManager's blocked connectivity check going to
   addresses it could only have got from a lookup). **What remains:** resolved
   also answers over D-Bus and its Varlink socket, which the packet filter
   cannot attribute. A blocked process that asks that way — `resolvectl
   query`, or a program written to — still causes a query while any
   application is authorised. This is a low-bandwidth channel (the name asked
   for leaves the machine). A system whose `nsswitch.conf` puts `resolve`
   before `dns` sends every lookup that way; Ubuntu's does not.

3a. **Group membership reports.** A service that listens for multicast (Avahi
   for mDNS) makes the kernel report the group it joined to the local link
   (MLD for IPv6 is accepted, as address configuration needs it; IGMP for
   IPv4 is dropped). The report names the group, not the computer's name or
   what it offers — but it tells the link that something here listens for
   mDNS. Restricting the component (Privacy Services) ends it.

4. **Trusted local hosts.** In Local Network Only, an approved host can itself
   forward traffic: a router, a proxy, a DNS forwarder, another machine's
   SOCKS port. Approving a subnet means trusting what is on it. No private
   address range is approved by default.

5. **Shared browser processes and helpers.** One browser process serves all
   tabs and extensions; a permission is for the browser as a whole. D-Bus
   services that fetch on behalf of applications (portals, GVFS, online
   accounts) are separate units with their own permission.

6. **Attribution gaps.** Scripts share an interpreter binary; AppImages and
   standalone executables started from a file manager may land in a generic
   scope. Where attribution is not reliable the application is listed as
   "launcher required" and gets no permission.

7. **MAC randomisation is not anonymity.** It changes one identifier. Radio
   fingerprints, probe behaviour, DHCP options, hostnames, IPv6 identifiers
   and traffic patterns remain. Some drivers cannot change the address at all;
   strict mode refuses the connection rather than falling back silently.

8. **Other firewall managers.** Docker, Tailscale, ufw and libvirt write their
   own rules. A drop in the Privacy OS table still applies, but software that
   runs as root can also remove that table.

9. **What "verified" means in the privacy audit.** It means every known way to
   start the component is closed and its configuration checks pass. It does
   not mean traffic was captured. Network silence is only claimed after
   independent capture on separate hardware (Phase 8).

## Interface honesty

- A protective state is displayed only when the backend is reachable and
  reports that the kernel ruleset for that mode was verified
  (`ARCHITECTURE.md`, section 3). Otherwise the label is `PREVIEW`,
  `UNENFORCED`, `POLICY ERROR` or `NO BACKEND`.
- Controls without a working backend operation are disabled and say why.
- Switches follow the state reported by the system after an action; they are
  never flipped optimistically.
- Values that could not be determined are shown as unknown.
- The status indicator runs with the user's privileges. Software running as
  the same user could draw a fake indicator or disable the extension; the
  indicator is information for the user, not a security boundary.
  `privacy-os-check` and the kernel ruleset are the ground truth.

## Privilege separation

| Component | Runs as | May do |
|---|---|---|
| Shell extension, control application | desktop user | read world-readable system state; call the backend |
| Installer, desktop parts | desktop user | write to the user's XDG directories and GSettings; refuses to run as root |
| Installer, system parts | root | install units, policy files, firewall rules; every change recorded for rollback |
| Policy service | root, minimal capabilities | a fixed set of validated operations; no arbitrary command execution. It writes below its own directories (`/run/privacy-os`, `/var/lib/privacy-os`) and in exactly one place outside them: NetworkManager's directory for additional configuration, where it keeps one file of its own (see below). The record of the privacy hardening, which lies below its state directory, is hidden from it |
| Helper of the "Restrict this component" switch (`/usr/lib/privacy-os/privacy-os-harden`) | root, unconfined, through `pkexec` | restrict or restore components of the installed catalogue, named on its command line; nothing else (see below) |

The D-Bus interface exposes named operations with typed arguments. Interface
names are checked against the kernel's list, application ids against known
units, durations against configured limits. Authorisation is by polkit action
per operation; reducing connectivity (emergency disconnect) needs no password,
increasing it does.

**The helper behind the "Restrict this component" switch.** Switching a
component off at the source — masking units, changing settings files — is
root's work, and it is not the policy service's: that service is confined to
what the firewall needs. The page, which runs as the user, starts one program
through `pkexec` under a polkit action of its own.

- *Who may:* an administrator, with the password, every single time
  (`auth_admin`; nothing is kept). Software running as the user cannot switch
  parts of the system off or on by itself. What it can do is start the dialog;
  the dialog names the action.
- *What it takes:* `apply` or `revert`, and names of components. Each name is
  checked against a pattern and then against the catalogue installed with the
  program, which is root's; there is no option, no other directory tree, no
  other catalogue and no "everything". One name that is not known, and nothing
  is changed.
- *What it runs with:* its own file-creation mask and file-size limit, set
  before anything else — `pkexec` hands over those of the program that started
  it, and nothing resets them for root. The interpreter is started isolated
  from the caller's environment; `pkexec` has reduced that environment already.
- *What it does:* what `sudo ./install.sh --privacy --only NAME` does, by the
  same code. Every change is recorded, with what was there before, and
  `revert` undoes exactly what is on record. The record
  (`/var/lib/privacy-os/privacy`) is for everyone to read and for root alone
  to write; the copies of changed files are root's.
- *Limits:* the helper obeys that record when it puts a component back, so
  whoever can write the record can make root write files below the few
  directories the hardening may touch. Only root can write it; the policy
  service, which is root in a confinement, cannot see it
  (`InaccessiblePaths=`) — from its next start, where the directory did not
  exist when it started. Before 0.4.0-alpha.10 that place lay within the
  service's reach. A link standing there is refused; a plain record that a
  service which had been taken over might have left there cannot be told
  from a real one, and the update adopts it. (On a machine where no hardening
  was ever applied the directory does not exist, and the update makes it.) And the helper trusts the catalogue and the modules
  it is installed with: whoever can write `/usr/lib/privacy-os` is root
  already.
- The per-user part of a component (desktop settings, entries started at
  login, recorded consent) is never done by root: the page does it, as the
  user, after the privileged part succeeded.

**Radios at the start of the computer.** Where the configuration asks for it,
the service switches every radio off when the computer has just started —
the kernel's kill switches, and NetworkManager's own switches for Wi-Fi and
mobile broadband — and for a few seconds switches off again what the system
puts back. It is a soft switch: it does not protect against software running
as root, which can switch a radio on, and it says nothing about what an
adapter's firmware does. The service starts next to NetworkManager, not
before it: that nothing at all is sent between the start of NetworkManager
and the first switch-off is not claimed.

**Strict mode for MAC addresses** disconnects a connection that came up with
the adapter's own address where the policy has that kind of adapter
randomised. It acts after the fact — the network has seen the address by
then (on Wi-Fi in the frames that join it) — and it sees what the kernel
reports as the interface's address, not what an adapter puts on the air.
Addresses used while scanning are NetworkManager's and the driver's affair
alone: an adapter that cannot randomise them scans with its own. It does not
depend on the mode — with no mode enforced it still disconnects — except
after the recovery tool, for as long as that tool's "nothing is enforced"
stands. A start of the service in a running session leaves alone what is up
at that moment; so does a restart of NetworkManager in such a session, for
what is up when the service next looks (within fifteen seconds).

**MAC address randomisation** is NetworkManager's work; the service only
writes down the policy — `/etc/NetworkManager/conf.d/99-privacy-os-mac.conf`,
replaced as a whole, never through a link. What goes into that file: two
words out of four and a yes or no (the policy); for each interface that was
given a new address, its name — checked against the interfaces that exist
and a pattern without any character that means something in that file — and
sixteen hexadecimal digits drawn by the service; and the exceptions other
configuration files of NetworkManager make for adapters that cannot change
their address, repeated ahead of the policy so that they hold, each part
checked against a pattern, and the policy not written at all where one
cannot be repeated. The service asks NetworkManager over the system bus to
read its configuration again, to say what an interface is, and to connect
again what is connected on one interface — each request bounded to a second
and a half, and all the requests of one operation together to four. It does
this when it is asked and does nothing about it later by itself. It never
starts NetworkManager, brings nothing up that is down, and does not touch an
interface NetworkManager does not manage (an adapter in monitor mode) or
that something else configured; a connection only its user can make — its
password is kept by that user's session, or the connection is that user's
alone — it leaves to that user to reconnect.
Both operations need an administrator's password (`…netpolicy.manage-mac`):
they rewrite NetworkManager's configuration and change what a network takes
this computer for. What this costs: the unit that runs the service may write
that one directory, so a service that was taken over could change how
NetworkManager is configured — on top of the firewall it controls anyway.
What it does not give: anonymity. The address is one of the things a network
sees; the hostname sent with DHCP, radio characteristics and traffic patterns
are others, and nothing here changes them.

What "reducing" means is defined narrowly, after a review found three calls
that were free and did not only reduce:

- A change of mode is free only if nothing can reach more afterwards than
  before. Leaving VPN Only for Local Network Only is not (applications get
  the local network outside the tunnel).
- Switching off is free for radios and for hardware interfaces. Switching
  off a tunnel or another virtual interface is not: it can send traffic back
  to the physical link.
- The bare status can be read by every account. Blocked connections,
  application permissions and tunnels are for the active local session;
  erasing the record of blocked connections needs an administrator.

Consequences that remain, by design:

- **Any process in a local session can make the machine more restricted**
  without a password — up to Radio Silence — and confirm that change. That is
  a way to deny the user their network until an administrator relaxes the
  mode; it is not a way to open anything. The emergency control has to work
  instantly, which is why this is accepted.
- **Permissions are per application name, not per user.** A permission given
  by one user also applies to a scope of the same name in another user's
  session. On a single-user machine this makes no difference.
- **Where permissions are kept across a restart, a name is trusted for
  longer.** A kept permission is for an application's name or a service's
  unit name, and after the restart it applies to whatever carries that name
  (limit 1 above, now without the natural end a restart used to be). Giving
  a permission takes the user's own password; switching keeping on takes an
  administrator. "Until the computer restarts" gives a permission that is
  not kept. Names made up at start — a scope, a `systemd-run` service — are
  never kept.
- **A service name is the system's first.** `unit:NAME.service` means the
  system service of that name wherever the system has one — running, also
  in a slice of its own, or defined in one of the directories systemd reads
  system units from, also as an instance of a template; a unit called the
  same in a user's session does not get its permission, and cannot be
  authorised by that name at all. A service only a user's session has is
  still found by its name, and that name is the session's to give — for
  every user's session alike, since permissions are not per user.
- **Some instance names are made up and still count as lasting**
  (`app-org.kde.konsole@<random>.service`). A kept permission for such a
  name is a dead entry after the restart, not a way in: nothing is called
  that again.
- The service answers one request at a time and reading the status runs
  `nft`. A local process that floods it with requests can make it slow.

## Data handling

- **No telemetry.** Nothing in this project transmits diagnostics, reports or
  usage data. Reports and exports are files the user chooses to write.
- **No lookups.** No reverse DNS, geolocation, reputation or update checks are
  performed by any component.
- **Secrets.** WireGuard private keys are never displayed and, in the preview
  profile, never read: only file names in `/etc/wireguard` are listed. Wi-Fi
  passwords are never requested from NetworkManager. An imported tunnel is
  handed to the service as an open file handle (the service does not open
  files on a caller's say-so), stored in `/var/lib/privacy-os/vpn` readable
  by root only, and no method returns a private or pre-shared key again.
  Error messages never quote a value from the file. Keys reach the `wg` tool
  on standard input, not on a command line. Hook lines of a configuration
  (`PostUp` and the like) are dropped; nothing from the file is executed.
- **Logs** stay local with retention and size limits. The record of blocked
  connection attempts (`/var/lib/privacy-os/activity.db`, readable by root
  only) holds time, direction, protocol, addresses, ports, interface, the
  socket owner's user id and — if the kernel still listed the socket when the
  packet was reported — the cgroup, unit and application. It holds no packet
  content: the kernel is asked for the first 64 bytes of a packet, the
  headers are read from them and the bytes are discarded. No host names are
  looked up. An attempt whose socket was already closed is recorded without
  an application rather than under a guessed one. `monitoring.enabled: false`
  switches the record off entirely.
- **Kept permissions.** By default nothing about permissions is written to
  disk. With `network.permissions_persist_across_reboot` switched on, the
  names and levels of the lasting ones — which applications and services
  the owner allowed what — are in `/var/lib/privacy-os/permissions.json`,
  readable by root only, as is a copy the service put aside because it
  could not use it. Switching the setting off removes both at the service's
  next start; uninstalling removes them; the image check fails on them.
- **Reports** (`--inspect`, audit, diagnostics) mask MAC and IP addresses and
  profile names unless `--full` is given. Backups and reports are stored with
  mode 0600/0700 outside the repository.

## Verification

Claims in this document become guarantees only through:

1. controlled local tests shipped with the backend (network namespaces, test
   destinations) — Phases 4–6;
2. the physical hardware checklist — Phase 8;
3. independent capture with a separate machine, mirror port or TAP, and a
   controlled access point — Phase 8.

Until then `privacy-os-check` reports the corresponding items as
`NOT SUPPORTED` or `NOT TESTED`, never `PASS`.


## Separate browser compartments (alpha.18)

The Web and VPN & Local browsers have separate persistent profiles, filesystem
views and empty external network namespaces. Their only network path is a
bounded TCP broker checking every resolved destination. Web accepts public
unicast addresses; VPN & Local accepts RFC1918, shared Tailscale space and IPv6
unique-local addresses. Mixed DNS answers and cross-class redirects fail closed.
No host D-Bus or ordinary home files are exposed; native LibreWolf sandboxing stays
on. The Wayland display and deliberate clipboard transfers remain shared.

This is a browser-specific compartment, not the proposed root-owned attribution
tier. Brokers use the existing session-scope permissions. Private address
filtering does not pin a connection to a VPN: select VPN Only when that is
required. DNS uses the host resolver and can disclose names externally. An
allowed server can forward traffic on its own behalf. The private browser's
range defaults do not approve those ranges system-wide. See [BROWSERS.md](docs/BROWSERS.md)
for exact ranges, installation, data paths and test coverage.
