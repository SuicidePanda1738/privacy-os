# Protection at startup

Open **Privacy OS Control → Settings → Startup protection → Enable protection
at startup**. Changes require administrator authentication and affect startup
configuration. They do not restart services, change the current mode, disconnect
the VPN or switch radios off.

When enabled on a new setup, the early firewall blocks traffic before the network
starts. The policy service then enters **Controlled Internet**, where applications
need approval. Turning the option off disables the early firewall for the next
boot and configures the policy service to start without enforcement. The service
stays enabled so the panel and application can still control protection manually.
Use the panel's protection button to change enforcement in the current session.

The displayed state is read from the system configuration and systemd enablement,
not a personal desktop override. If those disagree, the control says boot
protection is unverified; selecting the preference again can repair enablement.
Masked or missing services are reported rather than silently unmasked.

## Installer defaults and updates

Since 1.0.1, `setup.sh` and the portable `.run` installer enable startup protection
after installing and checking the backend and desktop. This also applies over a
1.0.0 installation that has no explicit preference. Repeating setup preserves a
preference already saved in `/etc/privacy-os/installer.yaml` or explicitly set by
the administrator in `/etc/privacy-os/local.yaml`. An ordinary `update.sh` keeps
startup behavior; use the switch after updating to change it.

The helper changes only Privacy OS's installer overlay and its two systemd units.
Other overlay settings are kept. `local.yaml` takes precedence and is never edited
by the control; a conflicting administrator setting is reported. Failed changes
restore the previous overlay and unit enablement or report any recovery failure.
Enabling after disabling restores the previously configured startup mode, including
a stricter Local Network Only or Radio Silence mode.

Setup asks separately about disabling IPv6 and rebooting. Both optional prompts
default to no. Selecting IPv6 disablement uses the existing [IPv6 helper](IPV6.md)
after installation checks; reboot is offered only after every step succeeds.

## Application permissions after a reboot

Startup enforcement and permission persistence are separate. By default, all
application permissions expire at reboot; approve applications again in Control.
To retain permissions without an expiration, an administrator can set:

```yaml
network:
  permissions_persist_across_reboot: true
```

in `/etc/privacy-os/local.yaml`, then restart the policy service. Temporary grants
still expire. See the [production guide](PRODUCTION.md) for additional hardening.

## Recovery

From a local terminal, administrators can change the next-boot preference with:

```bash
sudo /usr/lib/privacy-os/privacy-os-boot disable
sudo /usr/lib/privacy-os/privacy-os-boot enable
```

To stop current enforcement, use the panel button or `privacy-os-netctl off`.
If the service cannot answer, follow [network recovery](RECOVERY.md).

The early firewall uses systemd's [network-pre.target](https://www.freedesktop.org/software/systemd/man/latest/systemd.special.html#network-pre.target).
The helper uses [systemctl enable/disable](https://www.freedesktop.org/software/systemd/man/latest/systemctl.html#enable%20UNIT%E2%80%A6)
without `--now`, so changing a startup preference does not start or stop a unit.
