# The production profile

`sudo ./install.sh --production` switches a computer to the configuration
Privacy OS is meant to run with. It is the one installer mode that activates
restrictions by itself. **It is for the machine you install Privacy OS on for
good, not for a development machine.** It has not been run on any real system
yet; every part of it is tested on its own (see `docs/STATUS.md`).

Look first, without root and without changing anything:

```bash
./install.sh --production --dry-run
```

## What it does, in this order

1. Checks the system and that every needed package is already installed.
   Nothing is downloaded.
2. Shows the summary and the full hardening plan, and asks you to type
   `PRODUCTION`. `--yes` does not answer that question.
3. **Privacy hardening** of the components the configuration asks for:
   the `privacy.level` set, MAC address randomisation, no autoconnect for
   saved Wi-Fi and VPN connections, and — because `network.automatic_updates`
   is off — APT's periodic jobs, unattended upgrades and a hold on snap
   refreshes. Per-user settings are done for the user who ran `sudo`.
4. **Network backend** with the production profile. From the moment the
   policy service is restarted the computer is in **Local Network Only**:
   the internet is blocked for everything. No local subnet is approved by
   default, so until you approve one only DHCP works.
5. **Default-deny before the network starts**, from the next boot on.
6. **Radios off at every start of the computer** — every radio the kernel
   has a kill switch for; not at installation, which leaves the radios in use
   as they are. They are switched on again from the system menu, the panel or
   with `privacy-os-netctl radio wifi on`.
7. **Desktop** (panel, application, theme) for the user who ran `sudo`, and
   system-wide as the default for every account that logs in afterwards:
   files under `/usr`, a system dconf database that is read after each
   user's own settings, and the stylesheet import in `/etc/skel`. On its own
   this step is `sudo ./install.sh --desktop --system`.

8. **First-run assistant** at each user's first login (five pages: what the
   system is for and what the service reports right now, the hardware found,
   the network this computer is on with the option to approve it as local,
   the privacy audit in one line, how to check). It changes nothing unless
   you click "Approve", and it does not appear again for that user.
   `./install.sh --first-run` opens it at any time.

Changes of mode are final in this profile: there is no automatic undo.

## After it

```bash
privacy-os-netctl status
privacy-os-netctl radio wifi on                      # if you use Wi-Fi
privacy-os-netctl approve-subnets 192.168.1.0/24     # your own network
privacy-os-netctl mode controlled                    # when you want applications online
privacy-os-netctl grant <application> internet
sudo privacy-os-check
```

Updates are no longer fetched in the background. Open a maintenance window
when you want them: `privacy-os-netctl maintenance 30`.

**After a restart** the computer is in Local Network Only again, and every
permission has ended: that is the default. An approved subnet given with
`approve-subnets` is gone too; put your own network into
`network.approved_local_subnets` in `/etc/privacy-os/local.yaml` to have it
from the start. To keep the permissions you gave without an end to
applications and system services (time synchronisation, for one, which is
blocked like everything else), add this to the same file and restart the
service:

```yaml
network:
  permissions_persist_across_reboot: true
```

What is kept and what never is: `docs/ALPHA.md`, step 6.

## The way back

`sudo ./install.sh --rollback` reverts the hardening exactly, removes the
firewall tables and then the backend. If the computer does not get that far,
`docs/RECOVERY.md` has the steps from a text console and from the boot menu.

## Not part of it yet

- building the image (see `docs/ISO.md`)
- installing optional drivers from the assistant (it explains how; it installs
  nothing)
- terminal colours for new accounts (terminal profiles belong to one user;
  `./install.sh --desktop` as that user sets them)

`network.strict_boot: true` makes the computer start in Radio Silence instead
of Local Network Only.
