# Architecture

Privacy OS turns a clean Ubuntu 26.04 Desktop (amd64) into a workstation that
makes no unsolicited network connections and gives the user explicit control
over which applications may use the network.

This document separates two things clearly:

- **Implemented** — desktop, policy service, firewall, permissions, WireGuard,
  MAC policy, and reversible privacy restrictions. Installation depends on the
  selected profile; a preview installs only the desktop.
- **Design and validation history** — section 8 records the network design and
  how it evolved. Some proposals there remain unimplemented. Implementation
  alone does not establish that a feature has been verified on real hardware.

`docs/STATUS.md` is the authoritative list of what works today.

## 1. Components

```
 unprivileged (desktop user)                      privileged (root)
┌──────────────────────────────┐
│ GNOME Shell extension        │   D-Bus (system bus)   ┌──────────────────────────┐
│  launcher · workspaces       │ ─────────────────────▶ │ network policy service   │
│  status indicator · menu     │  org.privacyos.        │  validates every request │
├──────────────────────────────┤  NetPolicy1            │  polkit authorisation    │
│ Privacy OS Control (GTK4)    │ ─────────────────────▶ │  owns: nftables table,   │
│  9 pages, read-only probes   │ ◀───────────────────── │  NM policy, rfkill, VPN, │
├──────────────────────────────┤  GetStatus /           │  privacy drop-ins, log   │
│ privacy-os-check, installer  │  StatusChanged         └────────────┬─────────────┘
└──────────────┬───────────────┘                                     │
               │ read-only                                           ▼
               ▼                                        kernel: nftables · cgroup v2
   sysfs · procfs · NetworkManager · systemd            rfkill · WireGuard · conntrack
```

Three rules hold across the whole system:

1. **Enforcement is independent of the desktop.** The firewall lives in the
   kernel and is loaded by a systemd unit before networking starts. The shell
   extension, the control application and even the policy service can crash
   without opening the network.
2. **The front ends never hold privilege.** They read system state directly
   (everything they read is world-readable) and ask the backend for changes
   through a small, typed D-Bus interface. There is no "run this command"
   method.
3. **The interface reports only what has been confirmed.** See section 3.

## 2. Repository layout

```
install.sh · uninstall.sh · update.sh     entry points (bash)
modules/        lib, preflight, dependencies, backup, rollback, desktop
config/         defaults + profile overlays, theme, privacy catalogue, app kinds
lib/privacyos/  shared Python: config, theme, status rule, probes, check, report,
                desktop apply/restore, backend client
frontend/       privacyos_control (GTK4/libadwaita application)
gnome-extension/ GNOME Shell 50 extension (ES modules)
backend/dbus/   D-Bus contract of the policy service (XML)
themes/         stylesheet templates (*.in)
icons/ wallpapers/  generators (render.py) — no binary assets are committed
packaging/      dependency manifest
tests/          unit tests, headless GNOME Shell harness
tools/          build.py, desktop-apply.py, privacy-os-check, privacy-os-control
docs/           status, preview guide, inspection, recovery, troubleshooting
systemd/ polkit/ firewall/   service units, authorization policies, firewall documentation
```

Separation of concerns, as required by the specification:

| Concern | Where | Depends on |
|---|---|---|
| Installation | `install.sh`, `modules/` | everything below, nothing above |
| Privacy configuration | `config/services.yaml`, `probe/services.py`, `report.py` | systemd, D-Bus, config files |
| Network enforcement | `lib/privacyos/policy/` (model, ruleset, firewall driver, engine), `backend/dbus/` contract | kernel only |
| Privileged backend | `backend/privacyos_netpolicyd/` (service, authorisation, ports to the system), `backend/privacy-os-rollback` | the engine; nothing from the desktop |
| Graphical interfaces | `frontend/`, `gnome-extension/` | the D-Bus contract and read-only probes |
| Desktop styling | `config/theme.yaml`, `themes/`, `tools/build.py` | nothing in networking |
| Testing | `tests/` | — |

Changing the appearance touches `config/theme.yaml` (or a personal override)
and nothing else. Changing enforcement will touch the backend and nothing in
`themes/`.

## 3. The status rule

Implemented twice with the same truth table — `lib/privacyos/status.py` and
`gnome-extension/lib/policy.js` — and covered by `tests/test_status.py`, which
also checks that both agree on the labels.

| Backend on the bus | Reported state | Label | Colour |
|---|---|---|---|
| no | preview profile | `PREVIEW` | amber |
| no | anything else | `NO BACKEND` | red |
| yes | `error` set, or firewall `error` | `POLICY ERROR` | red |
| yes | mode `none` | `UNENFORCED` | amber |
| yes | mode set, but `enforced` false or firewall not `active` | `POLICY ERROR` | red |
| yes | mode set, `enforced` true, firewall `active` | `SILENT` / `LOCAL ONLY` / `CONTROLLED` / `VPN ONLY` | green |
| yes | maintenance, enforced | `MAINTENANCE mm:ss` | amber |

A green label is reachable only through the last-but-one row. Nothing is
inferred from configuration files or remembered from an earlier state.

**Capability gating.** The backend's status carries a `capabilities` list. A
control is enabled only if the running backend lists the matching capability;
otherwise it is disabled and shows the reason ("Unavailable in the preview
profile", "service not running", "not supported by the installed backend").
This is how the preview profile keeps every control visible for evaluation
without any of them pretending to work — and it stays in force later, so a
partially implemented backend can never present an unimplemented control.

## 4. Desktop

### 4.1 Theme pipeline

```
config/theme.yaml (+ ~/.config/privacy-os/theme.yaml override)
        │  tools/build.py   — unknown token = build error
        ├── themes/gnome-shell.css.in  → extension stylesheet.css
        ├── themes/gtk4.css.in         → ~/.config/gtk-4.0/privacy-os.css
        ├── themes/gtk3.css.in         → ~/.config/gtk-3.0/privacy-os.css
        ├── themes/control-app.css.in  → rendered in memory by the application
        ├── themes/ptyxis.palette.in   → terminal palette
        ├── icons/render.py            → 21 symbolic icons + application icon (SVG)
        └── wallpapers/render.py       → PNG rendered with cairo
```

Colours, fonts, sizes, panel height, radii, spacing, animation and wallpaper
are tokens in one file. Templates use `{{ token }}` with three filters
(`alpha`, `mix`, `rgb`). GNOME Shell's St toolkit has no CSS variables, which
is why values are substituted at build time rather than referenced at runtime.

Only supported mechanisms are used:

- **GNOME Shell**: the extension's own stylesheet, loaded on top of the session
  theme. No shell file is replaced and no theme resource is patched.
- **libadwaita**: its documented colour interface (CSS variables from 1.6 and
  the older named colours) through `~/.config/gtk-4.0/gtk.css`. Widget metrics
  are not overridden globally; libadwaita applications keep their own layout.
- **GTK3**: named colours and a small set of base selectors on top of Yaru-dark.
- **Fonts**: Ubuntu Sans and Ubuntu Sans Mono, shipped with Ubuntu. Nothing is
  downloaded.

Limits: snaps and Flatpaks see the theme only as far as their sandbox exposes
the user's GTK configuration; Qt applications are not themed; the lock screen
uses the wallpaper but keeps the stock shell styling because the extension is
enabled for the `user` session mode only.

### 4.2 Panel extension

Verified against the JavaScript shipped in the installed `libshell-18.so`
(GNOME Shell 50.1), not against documentation for older releases.

| Area | Item | Mechanism |
|---|---|---|
| left | launcher | `PanelMenu.Button`, toggles the application grid |
| left | numbered workspaces | one button per workspace; active, occupied and empty states; scroll to switch |
| left | focused application | `Shell.WindowTracker`, optional |
| centre | clock | stock `dateMenu`, restyled |
| right | policy status | `PanelMenu.Button` with the quick network menu |
| right | audio, battery, power | stock system menu, restyled |

Added with `Main.panel.addToStatusArea`. Two optional tweaks touch stock items
and are reverted on `disable()`: the Activities button is hidden, and the
system menu button's own network and Bluetooth icons are hidden so the panel
does not show two network indicators. The second uses two private fields
(`_network`, `_bluetooth`) through optional chaining; if a future shell renames
them the tweak silently does nothing. Both can be turned off in the
extension's settings.

`metadata.json` declares `shell-version: ["50"]` only. The installer refuses to
install on another major version; the compatibility check is never bypassed.

The extension reads NetworkManager through libnm and the Bluetooth kill switch
through gnome-settings-daemon. It changes nothing itself: every control calls
the backend.

### 4.3 Control application

GTK4 + libadwaita, Python, one process, no privilege. Pages: Overview, Network
Interfaces, Applications, Network Activity, Privacy Services, VPN Management,
MAC Randomization, Settings, Diagnostics.

- Blocking probes run in worker threads; results are delivered on the main loop.
- Tables are `Gtk.ColumnView` with in-place row updates, so live counters do
  not reset scrolling or selection.
- The sidebar collapses below 860 px; toolbars wrap; every page scrolls. The
  minimum window is 720×480.
- Stylesheets are rendered from the theme at start-up, so the application
  looks the same from the source tree and from an installed copy.

### 4.4 Per-user installation and rollback

`./install.sh --preview` and `--desktop` run as the desktop user and refuse to
run as root. They install to XDG directories only:

| What | Where |
|---|---|
| application tree | `~/.local/share/privacy-os/` |
| commands | `~/.local/bin/privacy-os-control`, `privacy-os-check` |
| launcher entry, icon | `~/.local/share/applications/`, `~/.local/share/icons/hicolor/` |
| extension | `~/.local/share/gnome-shell/extensions/<uuid>/` |
| theme files | `~/.config/gtk-{3,4}.0/privacy-os.css` (+ one `@import` line in `gtk.css`) |
| wallpaper, palette | `~/.local/share/backgrounds/privacy-os/`, Ptyxis palettes |
| profile marker | `~/.config/privacy-os/profile` |
| state | `~/.local/state/privacy-os/` (manifest, backups, logs, reports) |

Rollback is exact rather than approximate. Before changing a GSettings key,
`desktop_apply.py` records whether the user had set it and to what. Restore
then either writes the old value back or *resets* the key, so a key the user
never touched returns to its default instead of being pinned. List-valued keys
(enabled extensions, key bindings) record only the items added, so anything
the user adds later survives an uninstall. A second, independent safety net is
a plain `dconf dump` of the affected subtrees plus copies of the touched files,
written to `~/.local/state/privacy-os/backups/<timestamp>/`.

Installation is idempotent: a second run keeps the first run's records
(tested).

## 5. Read-only detection

Everything the preview shows is read from the live system by
`lib/privacyos/probe/`:

| Probe | Sources |
|---|---|
| interfaces | `ip -json -details address`, `/sys/class/net`, libnm |
| radios | `/sys/class/rfkill` (software vs hardware block), BlueZ properties |
| Wi-Fi | NetworkManager's cached scan list and saved connections (no scan is triggered, no secrets requested) |
| MAC | kernel address vs permanent address; `NetworkManager --print-config`; `iw phy` capabilities |
| applications | `Gio.AppInfo`; running state from each process's cgroup |
| sockets | `/proc/net/{tcp,tcp6,udp,udp6}`, socket inode → PID where permitted |
| privacy services | `systemctl show`, D-Bus service files, autostart entries, shell extensions, config checks |
| VPN | NetworkManager profiles, names in `/etc/wireguard` (files are never opened) |
| hardware | sysfs PCI, `lspci` names, EFI variables, DRM connectors |

**Attribution by cgroup.** A process belongs to the application whose systemd
unit its cgroup is in (`app-gnome-<id>-<pid>.scope`, `snap.<snap>.<app>-<uuid>.scope`,
`app-flatpak-<id>-<pid>.scope`, `ptyxis-spawn-<uuid>.scope` for a terminal
tab, …). Process names and executable paths are displayed but never used to
decide ownership. This is deliberately the same attribution the enforcement
design uses, so what the interface lists is what the firewall will act on.
Sockets of other users are listed with their owner and no application: an
unprivileged process cannot map them, and nothing is guessed.

**Privacy audit.** A component is *Disabled* only when every activation path
that exists is closed — service, timer, socket, path unit, D-Bus activation,
desktop autostart, shell extension — and every configuration check passes. A
disabled service with an armed timer is reported as *Enabled*. Anything that
could not be read is *Configuration unknown*, never assumed.

## 6. Validation and tests

- `privacy-os-check` uses five result categories and reports `PASS` only for
  something it measured. Enforcement checks are `NOT SUPPORTED` (preview) or
  `NOT TESTED` until the controlled tests of Phases 4–6 exist.
- Unit tests (`tests/run.sh`): status rule, theme renderer, configuration
  validation, cgroup parsing, socket-table decoding, activation-path logic,
  catalogue consistency, and that the front ends call only methods declared in
  the D-Bus contract.
- Desktop cycle (`tests/run.sh --desktop`): a headless GNOME Shell with its own
  D-Bus session, HOME and XDG directories. It installs the preview profile,
  checks that the extension is active and shows `PREVIEW`, installs again,
  uninstalls, and verifies that every setting and file is back. The real
  session is not involved.

## 7. Findings on the development machine

Details are in `docs/INSPECTION.md` (identifiers removed). What matters for the
design:

| Finding | Consequence |
|---|---|
| Docker with five bridge networks | Container traffic passes the *forward* hook, not *output*. The firewall needs a forward chain with its own policy. Docker also writes its own nftables/iptables rules; ours live in a separate table and never flush others. |
| Tailscale running, `tailscale0` unmanaged by NetworkManager | Treated as an externally managed tunnel: shown, never presented as protected, never reconfigured. |
| ufw installed, rules not enabled; `nftables.service` disabled | No active conflicting manager. Interoperability rule: own table, no global flush. |
| `wifi.scan-rand-mac-address=no` in `NetworkManager.conf` | Production must override with a later-sorted drop-in in `/etc/NetworkManager/conf.d/`. |
| `disable-user-extensions=true` | The desktop profile sets it to false (recorded for rollback). Only the Ubuntu session-mode extensions were running, so no other extension starts as a side effect. |
| Interfaces named `eth0` / `wlan0` | Nothing may assume predictable interface names. |
| Hybrid Intel + NVIDIA graphics, NVIDIA driver 580 loaded | Headless test shell and the extension work on this configuration. |
| Firefox is a snap; cloud-init, xrdp, podman timers present | Reflected in the privacy catalogue. |
| Penguins' Eggs not installed | Its telemetry settings and commands must be verified against the installed version before Phase 7; nothing is assumed. |
| `/etc/wireguard` owned by the desktop user | Reported by the VPN page and `--inspect`. The file inside was not read. |

## 8. Network enforcement design (Phases 3–7)

This section is the plan of record. The firewall, the modes, per-application
permissions, emergency disconnect and timed rollback of 8.1, 8.2, 8.4 and 8.6
are **implemented** (`lib/privacyos/policy/`, `backend/privacyos_netpolicyd/`)
and tested in a network namespace; §8.7 records what those tests established
and where the implementation differs from the text below. Everything else
here is still design. Items marked **[validate]** were open questions when
this section was written; §8.7 says which are settled.

### 8.1 Firewall

- One table, `table inet privacyos`, plus `table netdev privacyos` where
  per-device hooks are needed. Other tables (Docker, ufw, Tailscale) are never
  flushed or edited. A packet must pass every base chain on a hook, so a drop
  in our table is final regardless of what other tables accept.
- **Fail-closed boot.** `privacy-os-firewall.service`: `DefaultDependencies=no`,
  `Before=network-pre.target`, `Wants=network-pre.target`. It loads a static
  default-deny ruleset from `/etc/privacy-os/firewall/`. This does not depend
  on the policy service, D-Bus or the desktop.
- **Atomic changes.** Every update is one `nft -f` transaction
  (`table …; delete table …; table … { }`), preceded by `nft -c -f` on the same
  file. If validation fails the running ruleset is untouched.
- **Dynamic state in sets**, not in rule text: authorised cgroups, approved
  local subnets, VPN endpoint. Mode changes swap a verdict map; permission
  changes add or remove set elements.
- **Timed rollback** for every change on a development machine: a systemd
  timer restores the saved ruleset unless the change is confirmed. It runs
  without the desktop and can be triggered from a TTY.

Chains (output, input, forward) evaluate in this order: loopback →
emergency/silent drop → mode verdict map → per-application sets → log + drop.
IPv4 and IPv6 share the `inet` table, so there is no separate IPv6 policy to
forget. QUIC, DoH and DoT need no special handling in a default-deny design:
they are UDP/TCP to an address the application is or is not allowed to reach.

### 8.2 Per-application enforcement

Selected: **cgroup v2 membership matched by nftables**
(`socket cgroupv2 level N`, documented in the installed nft 1.1.6 manual), with
systemd as the cgroup manager.

- Applications already run in their own scopes under GNOME, snapd and Flatpak
  (confirmed in section 5).
- Authorised scopes are elements of an nft set. **Temporary permissions are
  set elements with a kernel timeout**, so they expire even if the policy
  service is dead.
- Packets are matched per packet, with no blanket `ct state established`
  accept. Removing the element stops an existing connection's outgoing
  packets at once; inbound packets of that flow are dropped by the same socket
  lookup on the input hook, and the service additionally deletes the flow's
  conntrack entries. **[validate]** `socket cgroupv2` on the input hook for
  established TCP and UDP flows, and behaviour for sockets created before a
  process changed cgroup.
- Unknown cgroups match nothing and are dropped. New applications are denied
  without any rule being written for them.
- A terminal tab is its own scope, so a command run in a terminal does not
  inherit the terminal emulator's permission.

Two attribution strengths, shown per application in the interface:

| | How | Limit |
|---|---|---|
| **Contained launch** | The backend starts the application in a root-owned cgroup. Unprivileged processes cannot move into it. | Needs a restart through the launcher. Snap and Flatpak move their processes into a user-owned scope on start, so they fall back to the next row. **[validate]** |
| **Session scope** | The scope GNOME/snapd/Flatpak created under the user's delegated cgroup subtree is authorised. Works without restart. | The subtree belongs to the user: another process of the same user can move itself into an authorised scope. This is documented as a limit, not hidden. |

Alternatives considered:

| Option | Why not the primary mechanism |
|---|---|
| OpenSnitch | Decisions are made by a userspace daemon in the packet path; identity is the executable path, which the specification rules out as the sole boundary and which cannot tell two Python scripts apart; it brings its own rule store and interface that would compete with the mode logic. |
| systemd `IPAddressDeny=` / `RestrictNetworkInterfaces=` (cgroup BPF) | Kernel-enforced and per packet, and a strong candidate for the contained-launch tier and for VPN-only binding. Not sufficient alone: no logging, no "local vs internet" set shared with the mode logic. Kept as a second layer. **[validate]** |
| Network namespace per application | Strongest isolation and the natural fit for VPN-only, but it breaks desktop integration (portals, D-Bus-activated helpers, local IPC over the network stack) for ordinary applications. Reserved for the VPN-only contained launch. |
| AppArmor network rules | Path-based profiles; one profile per binary; no temporary grants. |
| Disconnecting a snap's `network` plug | Kernel-enforced and tied to the snap identity. All-or-nothing and only for snaps. Used as an optional second layer for blocked snaps. |
| BPF LSM | Not enabled in Ubuntu's default LSM list; would need a kernel command-line change. |

### 8.3 Shared services

The resolver is the main shared path. Applications use the systemd-resolved
stub on 127.0.0.53; resolved sends the upstream query from its own cgroup.
Design: loopback access to the stub is filtered by the caller's cgroup
(built in 0.4.0-alpha.10: `network.resolver_stubs`, the `resolver` chain of
`policy/ruleset.py`), and resolved's upstream access exists only while at
least one grant is active.
Residual risk, documented in `SECURITY_MODEL.md`: resolved also answers over
D-Bus and its varlink socket, which the packet filter cannot attribute, so a
blocked process can still cause DNS queries while any application is
authorised.

### 8.4 Modes

| Mode | Radios / interfaces | Firewall |
|---|---|---|
| Radio Silence | rfkill block all, links down, NetworkManager networking off | drop everything except loopback |
| Local Network Only | explicitly enabled interfaces | DHCP, ARP/ND, approved subnets; no default "all private ranges" |
| Controlled Internet | as enabled | local rules plus per-application sets |
| VPN Only | as enabled | only the tunnel's endpoint outside the tunnel; authorised applications bound to the WireGuard interface; no fallback route |
| Maintenance | as enabled | time-limited set for the package-management units only; restores the previous mode from a kernel timeout |

Emergency disconnect loads the drop-all ruleset first, then disables
interfaces. It is also a standalone command and a systemd unit, so it works
with the desktop and the policy service both gone.

### 8.5 MAC randomisation, privacy hardening, monitoring

- **MAC**: NetworkManager's own mechanisms (`wifi.cloned-mac-address`,
  `ethernet.cloned-mac-address`, `wifi.scan-rand-mac-address`) through a drop-in
  that sorts after the existing configuration (`lib/privacyos/macpolicy.py`).
  Built (0.4.0-alpha.7): the policy service writes that file on request
  (`SetMacPolicy`) and has NetworkManager read it over the bus; a new address
  for one interface (`RegenerateMac`) is, where addresses are derived, a
  section of its own for that interface that adds a token, drawn at random
  each time, to NetworkManager's stable-id, followed by connecting the
  interface again (the service does nothing about it afterwards by itself) —
  tried against NetworkManager 1.54.3: a section that matches one interface
  and sets only the stable-id changes that interface's address and no
  other's. Not built: strict mode (refusing to complete an activation while
  the active address equals the permanent one).
  **[validate]** on the Intel adapters present and on USB adapters; adapters
  in monitor mode are never touched.
- **Privacy hardening** (Phase 3): per component, the smallest supported
  change — configuration drop-ins and policy files first, `disable`, then
  `mask` where a unit is D-Bus- or socket-activated. Every change is recorded
  the same way the desktop manifest records GSettings, and the audit decides
  whether the result counts as restricted.
- **Monitoring** (Phase 6): nftables log group → a reader in the policy
  service → SQLite with retention, size and rate limits. No payloads, no
  reverse DNS, no external lookups.

### 8.6 Backend service

Python 3 using GLib/Gio for D-Bus (already a dependency of the desktop, so no
extra packages), running as root under systemd hardening with only the
capabilities it needs. Every method validates its arguments against the live
system (interface names against the kernel's list, application ids against
known units) and checks a polkit action. Emergency disconnect is allowed for
the active local session without a password because it can only reduce
connectivity. The contract is `backend/dbus/org.privacyos.NetPolicy1.xml`.

### 8.7 What the namespace tests established

Method: `tests/netns/` loads the generated rules into the running kernel
inside a private user + network namespace (rootless through podman, or with
sudo) and observes real packets between two namespaces. Kernel 7.0, nftables
1.1.6.

Settled:

- `socket cgroupv2 level N @set` matches on **both** the output and the input
  hook, for TCP and UDP, IPv4 and IPv6. On input it is the receiving socket's
  cgroup. No conntrack rule is needed for replies.
- **A set element with a timeout expires in the kernel**; no process has to be
  alive for a temporary permission to end.
- **Removing an element stops an established connection at once**, in both
  directions, because every packet is matched again. Re-adding it lets the
  same connection continue.
- `level N` matches the ancestor at depth N: **child cgroups share the
  entry**, shallower cgroups do not match.
- **A socket is labelled with the cgroup of its creator at creation time.**
  Moving the process changes nothing for that socket, in either direction.
- A failed `nft -f` leaves the running ruleset untouched; replacing our table
  leaves other tables untouched and does not interrupt permitted connections.
- IPv6 needs neighbour discovery to be allowed explicitly; with it dropped,
  IPv6 stops as soon as the neighbour cache empties.
- A link-layer `netdev egress` drop plus an `arp` table stops every frame on
  the listed devices, including frames from packet sockets.

Consequences for the design:

- **Every change is a full, atomic re-render** of the table from the policy
  object, rather than incremental set edits. Elements of removed cgroups
  cannot be deleted one by one (nft cannot resolve them any more); a re-render
  drops them. Remaining seconds of temporary permissions are recomputed at
  each render.
- **Inbound connections are not supported**: a listener's SYN-ACK is sent on
  behalf of a request socket, which carries no cgroup.
- The time-wait state does not break connection teardown (measured).
- Unit names with systemd escapes (`\x2d`) work unquoted inside the quoted
  path; everything else is rejected by `policy/model.py` before rendering.
- The contained-launch tier must not rely on `User=` system units: systemd
  lets a user's manager move that user's processes between units of the same
  uid. A cgroup created and owned by the root service is needed. **Not built.**
- Maintenance is not a separate ruleset: it is a set of kernel-timed elements
  on top of the base mode, so it ends even if the service is gone.

Still open: forwarded (container) traffic, behaviour of real snap and Flatpak
launches, the DNS stub path of §8.3 (applications reach `127.0.0.53` over
loopback, which is currently open to every local process), NetworkManager's
reaction to links being taken down, and everything in 8.5.


### Browser compartments (alpha.18)

`lib/privacyos/browser/launcher.py` creates an ordinary application scope for
one mode's broker and its sandboxed children. `network.py` implements a bounded
SOCKS5 TCP CONNECT broker over a private Unix socket. The browser's own network
namespace contains only loopback and a relay to that socket. DNS answers are
validated before numeric-address connection; no proxy setting can restore a
host network interface. `librewolf.py` launches the native LibreWolf package with
its own process sandbox enabled, a separate explicit profile and read-only merged
policies. `--no-remote` and `--new-instance` prevent reuse of an ordinary browser.
Profiles, downloads, cookies and history are separate; LibreWolf's retention
defaults apply. Neither native package policies nor personal profiles are edited.
The installer provides an AppArmor namespace allowance for a checked copy of
distribution bubblewrap so native nested LibreWolf sandboxing can run on Ubuntu.
See `docs/BROWSERS.md`; this does not implement general root-owned application
attribution or change VPN, resolver or firewall policy.
