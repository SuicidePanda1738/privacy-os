# Privacy OS 1.0

Privacy OS adds network controls, a privacy control panel, and two isolated
LibreWolf browsers to Ubuntu 26.04 Desktop. Choose which applications can use
the network, which destinations they can reach, and when a VPN is required.

## Install

Use **Ubuntu 26.04 Desktop (amd64)** with **GNOME Shell 50 on Wayland**, a working
internet connection, and an account with sudo access.

### Download the version 1.0 installer

**[Download Privacy OS 1.0.1](https://github.com/SuicidePanda1738/privacy-os/releases/download/v1.0.1/privacy-os-1.0.1.run)**

Save the installer in your Downloads folder, then run this command in a desktop
terminal as your normal user:

```bash
bash ~/Downloads/privacy-os-1.0.1.run
```

The installer includes the project source and downloads the required dependencies
and LibreWolf. It asks for your administrator password when needed. No repository
clone is required. During setup, choose whether to disable IPv6. After a successful
installation, setup offers to reboot; both optional prompts default to no.

[Release notes and checksum instructions](https://github.com/SuicidePanda1738/privacy-os/releases/tag/v1.0.1)
· [Download SHA-256 checksum](https://github.com/SuicidePanda1738/privacy-os/releases/download/v1.0.1/privacy-os-1.0.1.run.sha256)

### Install from GitHub

Alternatively, run this single command in a desktop terminal as your normal user:

```bash
sudo apt-get update && sudo apt-get install -y git ca-certificates && git clone https://github.com/SuicidePanda1738/privacy-os.git "$HOME/privacy-os" && "$HOME/privacy-os/setup.sh"
```

The command downloads Privacy OS into `~/privacy-os` and runs setup. Setup
installs the Ubuntu dependencies, native LibreWolf from its maintained
repository, the Privacy OS system service, desktop theme and panel, control
application, and both browser launchers. It asks for your administrator password
when needed.

### After installation

**Protection is enabled at boot by default.** After either installation method:

1. Reboot when the installer asks, or restart later after saving your work.
2. Open **Privacy OS Control** from the application menu. New setups start in
   **Controlled Internet**; applications are blocked until approved.
3. Open **Applications** and approve the programs and browsers you want to use.
4. To change startup behavior, open **Settings → Startup protection → Enable
   protection at startup**. Authenticate to turn it on or off for the next boot.

Setup preserves an explicit startup preference saved by you or your administrator.
Installing 1.0.1 over 1.0.0 enables boot protection if no explicit preference exists.
The current protection mode is unchanged by the startup setting; the panel’s
protection button controls enforcement in the current session.

Keep the source directory for updates. The downloadable installer saves it
under `~/PrivacyOS/` and prints its exact location; the GitHub command uses
`~/privacy-os`. If setup stops after cloning, fix the reported problem and rerun
`~/privacy-os/setup.sh`. See the [setup guide](docs/SETUP.md) for details.

## How it works

A background system service applies network rules through the Linux kernel's
nftables firewall. The desktop panel and control application display the current
state and let you change modes and application permissions. Firewall enforcement
continues if the control window is closed.

While protection is active, applications need permission appropriate to the
selected mode. Applications without permission are blocked. With the default
setup, mode changes have a Keep/Revert countdown so an unconfirmed change can
roll back automatically. By default, setup enables default-deny rules before the
network starts, followed by Controlled Internet when the policy service starts.
Application permissions still expire at reboot unless persistence is configured.
See [startup protection](docs/STARTUP.md) for the switch, permission persistence
and recovery, or the [production profile guide](docs/PRODUCTION.md) for additional
hardening.

| Mode | What it does |
|---|---|
| **Radio Silence — SILENT** | Blocks external network traffic and switches off supported network interfaces and radios. |
| **Local Network Only — LOCAL** | Limits approved applications to the local subnets you explicitly approve. |
| **Controlled Internet — CTRL** | Allows network access for approved applications. |
| **VPN Only — VPN** | Restricts approved application traffic to the selected managed WireGuard tunnel; traffic stops if that tunnel drops. |
| **Maintenance — MAINT** | Temporarily permits supported system update services, then returns to the previous mode. |

The panel's **Privacy OS protection** button turns firewall enforcement off or
restores the previous mode. VPN connections, MAC settings and individual service
restrictions have separate controls. Hover over a mode card for an explanation.

## Two separate browsers

Open either browser from the application menu:

| Browser | Use it for |
|---|---|
| **LibreWolf Web** | Public websites. Private network destinations are blocked. |
| **LibreWolf VPN & Local** | Private services on your LAN or VPN. Public destinations are blocked. |

The VPN/local browser allows these ranges by default: `10.0.0.0/8`,
`172.16.0.0/12`, `192.168.0.0/16`, `100.64.0.0/10` (including Tailscale), and
`fc00::/7` for IPv6 private addresses. Enter a private service's address directly.
It uses your existing LAN or VPN route; opening it does not connect a VPN.

Each browser has its own isolated profile and download folder. Bookmarks,
cookies, settings and saved credentials belong to that browser's profile.
Your ordinary LibreWolf profile stays separate. Browser connections pass through
a destination filter, and these address restrictions apply even when the system
firewall is off.

When protection is on, approve each browser in **Control → Applications**.
In Controlled Internet, give it Internet permission; its browser destination
filter still applies. Local permissions also require approved local subnets.
Choose VPN Only when connections must use the managed tunnel. Public websites
accessed through a VPN still belong in LibreWolf Web.

See [browser setup and boundaries](docs/BROWSERS.md) for downloads, certificates,
profiles and sandbox behavior.

## Other privacy controls

- **VPN Management:** import a WireGuard configuration from `/etc/wireguard` or
  a configuration file, choose the profile, and connect or disconnect from the
  control application or panel. Configurations currently need an IP address for
  the VPN endpoint. A connected indicator does not verify internet connectivity.
- **MAC Randomization:** configure address randomization and view the current
  MAC address for each adapter.
- **Privacy Services:** inspect and restrict selected background services and
  operating-system features, with their current status shown in the control panel.
- **IPv6:** open **Network Interfaces → IPv6 → Disable IPv6 entirely** to turn
  off the IPv6 stack. This requires administrator authentication and a full
  restart. Networks or VPNs that require IPv6 will not work while it is disabled.

## Update or remove

For an installation cloned from GitHub, close both Privacy OS browsers and
update with:

```bash
git -C "$HOME/privacy-os" pull --ff-only && sudo "$HOME/privacy-os/update.sh"
```

Log out and back in after desktop updates. The updater uses the installed
profile and its configured startup behavior; preview changes with
`sudo ~/privacy-os/update.sh --dry-run` when needed.

To uninstall the Privacy OS components and restore the settings it manages:

```bash
sudo "$HOME/privacy-os/uninstall.sh"
```

If you used the downloadable installer, download a newer release's installer
to update. To uninstall, use `uninstall.sh` from the source directory printed
during installation under `~/PrivacyOS/`, instead of `~/privacy-os` in the
uninstall command above. See the [setup guide](docs/SETUP.md) for details.

Uninstalling preserves browser data and does not remove Ubuntu dependencies or
the LibreWolf package and repository. See [recovery](docs/RECOVERY.md) for
restoring connectivity or desktop settings.

## Learn more

Privacy OS controls network access; it does not make a computer anonymous.
Root-level software and hostile processes running as the same user are outside
parts of its protection boundary. Read the [security model](SECURITY_MODEL.md)
for the assumptions and limits.

- [Setup guide](docs/SETUP.md)
- [Browser guide](docs/BROWSERS.md)
- [IPv6 settings and recovery](docs/IPV6.md)
- [Fresh Ubuntu VM test results](docs/FRESH_INSTALL_TEST.md)
- [Troubleshooting](docs/TROUBLESHOOTING.md)
