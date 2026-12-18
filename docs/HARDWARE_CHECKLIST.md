# Checklist for a physical machine

Fill this in on the machine Privacy OS is installed on for good. Nothing is
pre-filled as passed: support for hardware is only claimed where someone has
gone through the item on that hardware.

**Verified so far, on the one development machine:** the preview desktop and
the control application start (Intel + NVIDIA hybrid graphics with NVIDIA's
driver loaded, Wayland; in an isolated test session, not installed into the
real one), the
policy service runs under its systemd sandbox, and Controlled Internet blocks
unauthorised software while an authorised terminal keeps working. Everything
below is otherwise untested.

Use PASS / FAIL / NOT TESTED. Commands are examples; `sudo privacy-os-check`
covers several of them in one go.

## Before installing

| Item | How | Result |
|---|---|---|
| Firmware: remote management (for example Intel AMT), Wake-on-LAN and network boot are off unless you need them | firmware setup; Privacy OS does not change firmware settings | |
| Secure Boot state noted | `mokutil --sb-state`; the installer does not change it | |
| Ubuntu 26.04 LTS amd64 with GNOME 50 | `./install.sh --inspect` | |

## Network adapters

| Item | How | Result |
|---|---|---|
| Wired adapter is found and named | Interfaces page, or `privacy-os-netctl status` and `ip -br link` | |
| Wired address is not the permanent one after a connection (MAC randomisation applied) | `ip link show DEV` against `ethtool -P DEV` | |
| Wired address differs after a reboot (per-boot policy) | same, across a reboot | |
| Wi-Fi adapter is found; radio is off after boot (production) | `rfkill list`; panel | |
| Wi-Fi can be switched on from the panel and connects | panel; a password prompt may appear | |
| Wi-Fi address is not the permanent one while connected | `ip link show DEV` against `ethtool -P DEV` | |
| Scans do not use the permanent address | needs a monitor-mode capture: `docs/VERIFICATION.md` row 15 | |
| A network that filters by hardware address, or a captive portal, still works or its failure is understood | connect to it | |
| Bluetooth is off after boot; can be switched on and off | `rfkill list`; panel | |
| A hardware radio switch or Fn key is shown as a hardware block, not as "off by policy" | toggle it; Interfaces page | |
| Cellular modem, if present, is listed and off | Interfaces page | |
| An adapter in monitor mode keeps working through changes between Local Network Only, Controlled Internet and VPN Only (its link is never switched) | put a spare adapter in monitor mode first | |
| Radio Silence and emergency disconnect block every Wi-Fi radio, a monitor-mode adapter's included — that is what the mode is for | same adapter; `rfkill list` | |
| A USB network adapter or tethered phone plugged in during Radio Silence is switched off within about a second and sends nothing | plug it in; `ip -br link`; capture | |
| Wi-Fi switched on from GNOME's own menu during Radio Silence goes off again within about a second | quick settings; `rfkill list` | |

## Modes on this hardware

| Item | How | Result |
|---|---|---|
| Local Network Only after boot (production), with the panel saying so | panel; `privacy-os-netctl status` | |
| Approving your subnet makes local resources reachable for an application with a local permission | first-run assistant or `privacy-os-netctl approve-subnets …` | |
| Controlled Internet: an authorised browser works, an unauthorised program does not | try both | |
| Withdrawing the permission stops a running download | Applications page | |
| Radio Silence: links down, radios blocked; nothing can be switched on until the mode is left | panel | |
| Emergency disconnect works from the panel and from a text console | panel; `sudo privacy-os-netctl emergency` on Ctrl+Alt+F3 | |
| Recovery from a text console restores the network | `sudo /usr/lib/privacy-os/privacy-os-rollback` (removes the rules) | |
| The mode survives suspend and resume | suspend, resume, `privacy-os-netctl status` | |
| The boot-time default deny is active before the network (production) | `systemctl status privacy-os-firewall.service` after boot | |

## Graphics and desktop

| Item | How | Result |
|---|---|---|
| The session is Wayland and the panel extension is active | `privacy-os-check --desktop` | |
| Intel graphics | log in; panel and application render | |
| AMD graphics | same | |
| NVIDIA on NVIDIA's own driver | same; plus suspend and resume | |
| NVIDIA on nouveau or without a driver | same; the first-run assistant says so and explains how to get the driver | |
| Hybrid graphics | same | |
| 1080p, 1440p, 4K, and a fractional scale | Settings > Displays; look at panel and application | |
| Two monitors | panel on the primary; workspaces | |
| A second user account gets the desktop at first login | create one; log in | |

## Privacy configuration

| Item | How | Result |
|---|---|---|
| The audit lists every restricted component as verified, and explains the rest | `sudo ./install.sh --audit` | |
| Firefox shows the policies without errors | `about:policies` in Firefox | |
| Updates work inside a maintenance window and not outside one | `privacy-os-netctl maintenance 15`, `sudo apt update`; then again after it ended | |
| After 60 idle minutes nothing unexpected was sent | `docs/VERIFICATION.md` row 14 | |

## Not changed by Privacy OS

The installer does not modify firmware settings, Secure Boot, disk
partitions, GRUB, the kernel or the initramfs. If any of these differ after
installation, that is a defect to report.
