# Implementation plan

Eight phases, in the order given by the specification. Each phase ends with
something that can be run and checked; nothing is reported complete on the
strength of a design. Current state is tracked in `docs/STATUS.md`.

| Phase | Scope | State |
|---|---|---|
| 1 | Inspection and architecture | **Done** |
| 2 | Desktop preview | Built and tested in an isolated session — **not installed on your real session yet** |
| 3 | Privacy management | Audit run for real. Hardening built, tested in scratch trees, reviewed — **never applied to a real system** |
| 4 | Network backend | Built. **Controlled Internet run and confirmed on this machine** (service 0.2.1); other modes only in the namespace |
| 5 | Application permissions | Built on scope names; one real terminal authorised. Contained-launch tier not built |
| 6 | VPN and monitoring | Built; real WireGuard and real kernel logging in the namespace — **not on a real system** |
| 7 | Production configuration | Built (profile, system-wide desktop, first-run assistant, image audit) — **never run**; no image built |
| 8 | Final validation | Procedures written (`docs/VERIFICATION.md`, `docs/HARDWARE_CHECKLIST.md`), `privacy-os-check --probe` built — **nothing carried out** |

An independent review of the root-run code (2026-12-10) found twenty defects
the tests had missed; a second review of the fixes and a third of the code
that runs in the user's session found more (`CHANGELOG.md`, "Fixed").
"Built and tested" above therefore means: every test written for it passes
and it has been read by someone other than its author — not that it has
worked on a real system.

## Authorisation gates

Nothing that could disturb the development machine happens without an explicit
go-ahead. The gates, in the order they will come up:

| Gate | What it allows | Risk on this machine |
|---|---|---|
| **A. Install the preview** | `./install.sh --preview` on your session, then a logout/login for the panel | Desktop appearance changes; fully reversible. No network effect. |
| **B. Root read access** | `sudo ./install.sh --inspect` and `--audit` | None: read-only. **Audit run by you on 2026-12-10**; it exposed a bug (root's session was audited instead of yours), now fixed — please run it once more. `--inspect` under sudo is still open (it shows the existing nftables ruleset). |
| **C. Isolated firewall tests** | nftables + cgroup matching inside a throw-away network namespace | **Done without root**, through rootless podman's user namespace: `tests/run.sh --netns`. Running the same suite once with `sudo tests/netns/run.sh` would confirm it as real root; no effect on the host network either way. |
| **D. Individual privacy changes** | Apply single hardening items (one component at a time) | Each is reversible; some stop update checks or printing discovery. |
| **E1. Install the backend** | `sudo ./install.sh --network` (or `--development`) | **Done on 2026-12-10** (third attempt; the first two exposed and fixed a start-up crash and a re-install bug). Installs and starts the policy service with **no mode active**: no firewall rule is loaded, no interface touched. First real run of the unit, its sandboxing and the D-Bus/polkit files. Removable with `sudo ./install.sh --rollback`. |
| **E2. Host firewall tests** | You switch a mode on (`privacy-os-netctl mode controlled`) under the timed rollback. **Controlled Internet done and confirmed on 2026-12-10.** | Blocks everything that holds no permission — including terminals and this AI session unless `grant-this-terminal` was run first — until you confirm, revert, or 60 s pass. |
| **F. Mode and interface tests** | Radio Silence, emergency disconnect, MAC changes | Disconnects the machine by definition. |

## Phase 1 — Inspection and architecture (done)

- Read-only inspection of the machine: `./install.sh --inspect`,
  `docs/INSPECTION.md`.
- GNOME Shell 50 extension interfaces verified against the JavaScript shipped
  in the installed shell library.
- Evaluation of application-firewall options and the decision recorded in
  `ARCHITECTURE.md` §8.2.
- Repository structure, `ARCHITECTURE.md`, `SECURITY_MODEL.md`, this plan.
- Backup and rollback for everything the desktop profile changes.

## Phase 2 — Desktop preview (done)

- Central theme file and build pipeline; generated wallpapers and icons.
- Panel extension: launcher, numbered workspaces, focused application, policy
  status, quick network menu.
- Control application with all nine pages on real data.
- `privacy-os-check`, read-only privacy audit and report.
- `install.sh --preview / --desktop / --rollback / --dry-run`, `uninstall.sh`,
  `update.sh`.
- Automated tests, including a full install → verify → uninstall cycle in an
  isolated headless GNOME Shell.

**Exit criterion still open:** your evaluation of the appearance on the real
session (gate A). Requested changes are made in `config/theme.yaml` and the
templates; nothing in later phases depends on the outcome.

## Phase 3 — Privacy management

1. ✔ Run the audit as root (gate B). ☐ Close the "configuration unknown" items.
2. ◐ For each catalogue component, `restrict` and `restore` as the smallest
   supported change. Built (`lib/privacyos/harden.py`, `--privacy`): masking
   of system and per-user units including units started over the bus, single
   keys in settings files, package-manager settings, marker files,
   NetworkManager connectivity check, resolver settings; and, as the desktop
   user, desktop settings, autostart entries and recorded Insights consent.
   Also built, but run only against a recorder: holding snap refreshes and
   switching off autoconnect of saved connections. Not built: bus names that
   start a program directly, shell extensions, `wg-quick@` instances; each
   appears in the plan as "not automated", never silently. Where masking
   every listed unit would stop the thing itself (snapd, CUPS, the firmware
   daemon) the catalogue names the units hardening may mask and the plan
   shows the rest as kept.
3. ✔ Every change is recorded with what was there before; `--privacy --revert`
   and `--rollback` restore it.
4. ◐ Firefox: enterprise policy merged into
   `/etc/firefox/policies/policies.json` (`--privacy --only firefox-policy`,
   part of the standard level; the set is `config/firefox.yaml`): telemetry,
   studies, sponsored and recommended content, search suggestions,
   prefetching and speculative connections, captive-portal and connectivity
   probes. Nothing is locked. Safe Browsing, certificate checks and updates
   are not touched, and no "strict" variant that would touch them is built:
   switching malicious-site protection off is not something this tool does on
   its own. Names follow Mozilla's policy-templates page; not yet checked in
   `about:policies` of a running Firefox.
5. ◐ Snap: snapd is kept (Firefox depends on it) and never masked; refreshes
   are held by `--privacy --only snapd`. The optional removal path is not
   documented yet.
6. ☐ Wire `SetPrivacyService` into the backend contract and the Privacy Services
   page; individual items with confirmation for disruptive ones.

State: tested against scratch directory trees with the real `systemctl
--root`. **Not applied on any real system** (gate D: you apply components by
name, one or several at a time).

Exit: on a test system every catalogue component is either *Disabled*
(verified) or explained; a 60-minute idle capture shows which components still
talk (input to Phase 8).

## Phase 4 — Network backend

1. ✔ Validation (gate C): cgroup matching on output and input, set timeouts,
   behaviour across cgroup moves. Results in `ARCHITECTURE.md` §8.7.
   Open: forward-hook traffic test for containers.
2. ◐ `privacy-os-firewall.service` and the static default-deny ruleset before
   `network-pre.target`: built, installed with the backend, enabled only
   where the profile enforces a mode at boot (never in the development
   profile, and never started by the installer). The ruleset is tested
   against a real kernel; the unit has not run at a real boot.
3. ✔ Policy service: D-Bus interface, polkit actions, argument validation,
   `GetStatus` with self-verification against the kernel.
4. ◐ Modes ✔, interface and radio control ✔ (lab only, NetworkManager
   interplay untested), MAC randomisation ◐ (configuration written through
   `--privacy --only mac-randomization`; never applied to a running
   NetworkManager; strict mode ☐).
5. ◐ Emergency disconnect as service method ✔ and CLI ✔; standalone unit ☐.
6. ◐ Maintenance window with kernel-timed expiry ✔; running updates inside
   the maintenance slice ☐; audit record ☐.
7. ✔ Timed automatic rollback, independent timer, TTY recovery tool
   (the timer itself has only run as a recorder).
8. ◐ `install.sh --network`: run on the development machine, service up
   under its real sandbox with no mode enforced. `--development` (which adds
   the desktop part through the invoking user) has not been run.
9. ✔ "Keep / Revert now" control in the panel and the application (seen
   against a test double of the service, not yet against the real one).

Exit: the failure tests of specification §23 pass in a namespace test bed
(✔ for what is built) and, after gate E, on the host with rollback armed.

## Phase 5 — Application permissions

1. Scope tracking: authorise and revoke by unit; set elements with timeouts.
2. Contained launcher for the strong tier; "restart required" and "launcher
   required" states in the interface.
3. Terminal tabs as separate subjects.
4. Resolver handling (loopback filtering by cgroup; upstream only while a
   grant is active).
5. Revocation of live connections; tests with long-running transfers.
6. `ListAppPermissions` / `SetAppPermission`; Applications page and quick menu.

Exit: specification §23 "network enforcement tests" pass, including child
processes, revocation during an active connection and reboot reset.

## Phase 6 — VPN and monitoring

1. ✔ WireGuard import that stores keys root-only and never returns them. The
   configuration arrives as an open file handle; hook lines are dropped and
   never executed; the endpoint must be an address.
2. ◐ VPN Only mode with a real tunnel: brought up by fixed `ip`/`wg` steps
   (never `wg-quick`), endpoint exception, interface binding, no fallback
   when the tunnel disappears — tested with real WireGuard between two
   namespaces. Open: IPv6-only and DNS leak tests against a real resolver
   (the resolver step ran as a recorder), tunnel-failure detection (a tunnel
   that is up but dead is not noticed), a connection on trial, and all of it
   on a real system.
3. ✔ nftables log group → SQLite with retention, size and rate limits; the
   application is named from the cgroup of the socket while the kernel still
   lists it, otherwise not at all. Export from the Network Activity page.
   Tested against a real kernel in the namespace; not yet on a real system.
4. ◐ Activity page on backend data ✔ (seen against a test double of the
   service). VPN page ✔ (import, connect, disconnect, remove; seen in the test session
   only).

## Phase 7 — Production configuration

1. ◐ First-run assistant: hardware found, state as the service reports it,
   offer to approve the connected network, audit summary, completion marker
   ✔ (seen in the test session, not at a real first login). Optional drivers
   are explained, not installed ☐.
2. ◐ Production boot defaults ✔ (`sudo ./install.sh --production`: see
   `docs/PRODUCTION.md`; composed from tested parts, never run for real).
   System-wide dconf defaults and `/etc/skel` provisioning so new users get
   the desktop ✔ (`--desktop --system`; staged and read back as a new user
   in tests, never installed for real).
3. ◐ System-wide installation of the application and extension ✔ (same
   step). Debian packages ☐.
4. ◐ Sanitisation audit ✔ (machine id, SSH host keys, saved networks
   including netplan files, NetworkManager's identity key, VPN keys, Tailscale
   and Bluetooth state, crash reports, logs, home directories) and a
   sanitiser that only works on a staging tree ✔. Penguins' Eggs: verify the
   installed version's commands and telemetry settings ☐ (not installed
   here); building an image ☐. `docs/ISO.md`.
5. ✔ `privacy-os-check --iso-ready`.

## Phase 8 — Final validation

1. Automated tests ✔ (unit, namespace, headless desktop). Physical hardware
   checklist: written (`docs/HARDWARE_CHECKLIST.md`), not carried out ☐.
2. Independent capture: separate machine, mirror port or TAP, controlled
   access point; boot, login, idle, application launch, radio activation, VPN,
   suspend/resume, shutdown, permission changes. Procedure written
   (`docs/VERIFICATION.md`), not carried out ☐ — until it is, no claim of
   network silence is made for any machine.
3. ISO tests in live mode and after installation; UEFI and Secure Boot.
4. Review of limits; installation, recovery and troubleshooting documents.

## Decisions needed from you

1. **Appearance** after installing the preview: palette, panel density, dock
   behaviour (auto-hide / fixed / hidden), window buttons (minimise, maximise and close since
   0.4.0-alpha.8; close alone before), desktop icons (currently hidden), wallpaper variant, shortcuts.
2. **Product name and identifiers.** "Privacy OS" and the `org.privacyos`
   namespace are working names set in `config/defaults.yaml`.
3. **Development machine specifics.** How Docker, Tailscale and xrdp should be
   treated during host tests: left alone, or brought under policy.
4. **Snap.** Keep and restrict (planned default), or offer removal.
5. **Upgrade the service on this machine** (`sudo ./install.sh --network`):
   it is still version 0.2.1, from before the record of blocked connections,
   tunnels and the fixes from the review. Afterwards
   `tools/privacy-os-check --network --probe` tests enforcement for real.
6. **Re-run `sudo ./install.sh --audit`** so the stored baseline describes
   your session rather than root's.
7. **Gate A and gate D** are still open: installing the desktop on your real
   session, and applying a first hardening component.
