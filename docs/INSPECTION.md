# Development machine inspection

Recorded 2026-12-10 with read-only commands, as an ordinary user. Reproduce
with `./install.sh --inspect` (add `--full` to show addresses and names;
`sudo` additionally lists the existing nftables tables).

Network names, addresses, MAC addresses, the hostname and VPN profile names
are deliberately left out of this file.

## Software

| Item | Found |
|---|---|
| Ubuntu | 26.04.1 LTS (Resolute Raccoon), amd64 |
| Kernel | 7.0.0-48-generic |
| GNOME Shell | 50.1 (Mutter 50.1, libshell 18) |
| GTK 4 | 4.22.4 |
| libadwaita | 1.9.1 |
| systemd | 259.9 |
| NetworkManager | 1.54.3 |
| nftables | 1.1.6 (`iptables` alternative is `iptables-nft`) |
| Python | 3.14 |
| snapd | 2.78 |
| Session | GNOME on Wayland, Ubuntu session mode, GDM 50 |
| Penguins' Eggs | not installed |

Target check: Ubuntu 26.04 amd64 — supported. GNOME Shell 50 — the version the
extension is written and tested for.

## Hardware

| Item | Found |
|---|---|
| CPU | Intel, 13th generation mobile, 28 logical CPUs |
| Graphics | Intel integrated (driver `i915`, boot display) + NVIDIA discrete (proprietary driver 580, loaded) |
| Display | one internal panel, 1920×1200, scale 1 |
| Secure Boot | disabled (UEFI system) |
| Wi-Fi | Intel CNVi, driver `iwlwifi`; scan MAC randomisation supported by the driver |
| Ethernet | Intel I219, driver `e1000e`, no cable |
| Bluetooth | present, software-blocked (controller powered down) |
| Cellular | none |

## Network state

- NetworkManager manages Wi-Fi and Ethernet; Wi-Fi is connected.
- Interfaces use kernel names (`eth0`, `wlan0`), not predictable names.
- Docker: default bridge plus four user-defined bridge networks, all without
  carrier.
- Tailscale: `tailscale0` is up and not managed by NetworkManager.
- 14 saved Wi-Fi networks, all set to auto-connect.
- MAC: both physical adapters use their hardware address. NetworkManager
  defaults are `preserve` for Wi-Fi and Ethernet, and Wi-Fi scan randomisation
  is switched **off** in `/etc/NetworkManager/NetworkManager.conf`.
- Connectivity checking is enabled (Ubuntu's connectivity-check URL).
- systemd-resolved: LLMNR off, multicast DNS off, no fallback DNS servers.

## Firewall

| Manager | State |
|---|---|
| nftables ruleset | not readable without root |
| ufw | installed, rules not enabled |
| `nftables.service` | disabled, inactive |
| Docker | enabled, active (programs its own rules) |
| Tailscale | enabled, active (programs its own rules) |
| Podman / netavark | installed, inactive |
| firewalld, OpenSnitch | not installed |

## VPN

- One wg-quick configuration in `/etc/wireguard`. The directory is owned by
  the desktop user instead of root; the file was not opened.
- No NetworkManager VPN or WireGuard profiles.
- OpenVPN is installed and `openvpn.service` is enabled.

## GNOME Shell extensions

All from the Ubuntu session mode, all active: desktop icons (DING), Ubuntu
Dock, Tiling Assistant, AppIndicators, snapd prompting, snapd search provider,
web search provider. No user-installed extensions.
`org.gnome.shell disable-user-extensions` is `true`.

Desktop settings in use: Yaru olive dark, Ubuntu Sans 11, dynamic workspaces,
dock fixed at the bottom.

## Services relevant to privacy

Audit of the 37 catalogue components (`./install.sh --audit`):

| State | Count |
|---|---|
| Running | 15 |
| Enabled (can start by itself) | 17 |
| Disabled, verified | 3 (LLMNR/mDNS in resolved, DNS fallback, proxy auto-discovery) |
| Not installed | 2 (Flatpak, Penguins' Eggs) |

Armed timers with network activity: Ubuntu Insights (collect, upload), Ubuntu
Pro, MOTD news, update-notifier, APT daily, snap repair, firmware refresh,
firmware notifier, podman auto-update. Ubuntu Insights consent is recorded as
withheld for this user. cloud-init units are enabled but cloud-init itself is
disabled by its marker file.

Other security-related software present: AppArmor (active), Kismet, Wireshark,
VeraCrypt, xrdp (enabled).

## Compatibility findings

| # | Finding | Handling |
|---|---|---|
| 1 | Docker forwards container traffic and owns netfilter rules | Separate table, never flush others; forward-hook policy for containers (Phase 4). |
| 2 | Tailscale tunnel outside NetworkManager | Shown as an externally managed tunnel; never reconfigured or shown as protected. |
| 3 | Scan MAC randomisation disabled in the main NetworkManager file | Production adds a drop-in in `conf.d/`, which is read after the main file. The existing file is not edited. |
| 4 | User extensions disabled | The desktop profile enables them; recorded and restored on rollback. |
| 5 | Kernel interface names | No code depends on interface naming. |
| 6 | Hybrid graphics with the proprietary NVIDIA driver | Extension and application verified on it (headless shell). First-run wizard must not offer NVIDIA drivers on machines without NVIDIA hardware. |
| 7 | Firefox, Thunderbird, App Center are snaps | snapd is restricted, not removed. |
| 8 | Monitoring tools (Kismet, Wireshark) in use | Adapters in monitor mode are detected and left alone. |
| 9 | No root access was available during this phase | Kernel-dependent design decisions are marked `[validate]` in `ARCHITECTURE.md` and gated in the plan. |
