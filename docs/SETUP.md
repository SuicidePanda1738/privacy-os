# Single-command setup on a fresh desktop

Requirements: Ubuntu 26.04 Desktop **amd64**, GNOME Shell 50 on **Wayland**, a
working internet connection and a desktop account with sudo access.

## Install from GitHub

Run as your normal user in a desktop terminal:

```bash
sudo apt-get update && sudo apt-get install -y git ca-certificates && git clone https://github.com/SuicidePanda1738/privacy-os.git "$HOME/privacy-os" && "$HOME/privacy-os/setup.sh"
```

This keeps the source checkout at `~/privacy-os`. If setup stops after cloning,
correct the reported problem and rerun `~/privacy-os/setup.sh`. For later updates,
run `git -C "$HOME/privacy-os" pull --ff-only`, then
`sudo "$HOME/privacy-os/update.sh"`.

## Portable installer

With a built portable installer copied into Downloads, run this command from a
terminal in that desktop session:

```bash
bash ~/Downloads/privacy-os-1.0.1.run
```

Run it as your ordinary desktop user. It requests administrator authentication
through sudo for the system operations. The file already contains the project
source; Git, a repository clone and manual extraction are not needed. A checksum
inside the file detects payload corruption before extraction. This detects
accidental damage; it is not a publisher signature.

If you already have the source directory, the equivalent command from its root
is `./setup.sh`. To preview the operations, append `--dry-run` to either command.
The portable dry run extracts into a temporary directory and removes that copy
on exit; it does not install packages or change repositories/settings.

## What it installs

1. Package setup tools, including PyYAML, certificates and extrepo.
2. All packages in `packaging/dependencies.yaml` under preview, network, vpn and
   optional, including WireGuard tools, bubblewrap, AppArmor and pkexec.
3. Native LibreWolf from its maintained repository, following the official
   [extrepo installation procedure](https://librewolf.net/installation/debian/).
4. The Privacy OS system backend and browser helper, then the desktop, panel,
   control application and separate LibreWolf Web / LibreWolf VPN & Local entries.

APT retains signature verification and is not allowed to remove packages to
resolve dependencies. Errors stop setup and report the failing stage; a desktop
installation failure is not reported as overall success. Packages/repository
changes already completed are kept, so rerun the command after correcting a
network or package error. This is not an all-or-nothing package transaction.

The desktop step runs as the invoking user, not root, and accepts the normal
Privacy OS desktop changes, including enabling user extensions. The backend
step uses the development profile on a new machine. Existing production or
unknown system profiles are refused before package changes; use their normal
updater instead. Retrying a development installation preserves an explicit
startup preference and does not turn off active enforcement.

## After setup

Setup enables **protection at startup** by default after installing and checking
the service and both browsers. At the next boot, default-deny rules load before
the network starts, then the service enters **Controlled Internet**. Open Privacy
OS Control and approve applications to allow them online. Permissions still expire
at reboot by default; see [startup protection](STARTUP.md) for persistence.

An explicit startup preference in the installer overlay or administrator's
`local.yaml` is preserved, including a choice to start with protection off.
An existing 1.0.0 setup with no explicit preference gets the new enabled default.
Plain `sudo ./update.sh` preserves startup settings; after an update, use
**Control → Settings → Startup protection → Enable protection at startup** to
change them. The switch requires administrator authentication. It does not
restart the service or change the mode currently in force.

At the start, setup asks **“Disable IPv6 entirely after restarting?”** Answer yes
to apply the existing IPv6 startup restriction after the installation checks.
Answer no or press Enter to keep the current IPv6 setting. IPv6-only networks,
services and VPNs will not work with IPv6 disabled. You can change this later
under **Network Interfaces → IPv6**.

After every installation step succeeds, setup asks **“Reboot now?”** Save your
work before answering yes. No or Enter postpones the reboot. Without an
interactive terminal both optional choices are skipped, and dry runs only show
the prompts. Failures stop setup without offering or initiating a reboot.

VPN configurations and browser data are not imported by setup. VPN & Local's
private destination ranges are already enabled, but application permissions
still apply when protection is on.

For an extracted portable installer, the source is kept in a new directory under
`~/PrivacyOS/`; the exact path and update command are printed on completion.
Keep that directory for `sudo /that/path/update.sh`, or unpack a newer release.
Re-running the portable file creates a new source directory without overwriting
an existing checkout. An interrupted installation can also be resumed by running
`./setup.sh` from the printed source directory.

Privacy OS rollback/uninstall restores the settings it manages. It does not
uninstall Ubuntu dependencies or remove the LibreWolf package/repository added
by setup. LibreWolf's documentation describes removing its repository separately.

## Building a transferable installer

From the development Git checkout:

```bash
python3 tools/build-installer.py --out dist/privacy-os-1.0.1.run
```

This includes current tracked and untracked source files, including uncommitted
changes, while respecting Git's ignore rules. It refuses private-key filenames,
local configuration, links and paths escaping the source tree. It does not copy
`.git`, `/etc/wireguard`, browser profiles or installed machine settings. A
companion `.sha256` file records the complete installer checksum.

## Validation

`tests/test_setup.py` checks OS/session guards, package/repository failures,
backend/desktop failure propagation, native-browser validation, package-name
validation, dry runs without mutation, and the embedded archive's integrity,
extraction permissions, paths with spaces, cleanup and refusal to package keys.
The full existing installer and browser tests cover the components called by
setup. The alpha.19 portable installer also passed a fresh Ubuntu 26.04 Desktop
VM installation, a reboot, both native browser launchers, Controlled Internet
permission changes, 23 native browser checks and 25 browser unit tests.
See [fresh installation results and scope](FRESH_INSTALL_TEST.md).
