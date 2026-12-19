# IPv6 startup control

Open **Network Interfaces → IPv6** in Privacy OS Control. Switch on
**Disable IPv6 entirely**, authenticate as an administrator, and restart when
ready. The current session continues unchanged. A logout/login is not enough.
Installing Privacy OS or updating it does not select this option for you.

The option requires the alpha.15 system helper. Update both the system and
desktop with `sudo ./update.sh`, then reopen the Control application.

## What it disables

The setting uses the kernel parameter `ipv6.disable=1`. After a restart, IPv6
addresses and sockets are unavailable, including on loopback and VPN
interfaces. IPv4 is unchanged by this setting. IPv6-only networks and VPNs
that require IPv6 will not work. This is independent of the Privacy OS
firewall's on/off control and operating mode.

Unlike per-interface settings that network managers can change, the kernel
parameter disables the IPv6 stack for the boot. See the
[Linux kernel documentation](https://docs.kernel.org/5.19/networking/ipv6.html).

## What the page reports

The switch shows whether Privacy OS has requested disablement at startup.
The text below it reads the running kernel separately:

- Switch on, kernel enabled: restart required; IPv6 is still available now.
- Switch on, kernel disabled: the restriction is active.
- Switch off, kernel disabled: restart after removing the restriction;
  another administrator's settings might also disable IPv6.
- Unknown: the kernel parameter could not be read; no disabled claim is made.

An administrator can verify the running kernel directly:

```bash
cat /sys/module/ipv6/parameters/disable
```

`1` means the stack is disabled; `0` means the stack is enabled (individual
interfaces may still have IPv6 disabled separately).

## Implementation and recovery

Supported setup: an installed GRUB Linux boot menu with `grub-mkconfig` and
`grub-script-check`, as on the target Ubuntu system. Other bootloaders are
reported as unsupported. Custom Linux boot entries that do not inherit the
parameter cause validation to fail rather than being silently left enabled.

The separate administrator helper accepts only `disable` or `restore`. It
adds `/etc/default/grub.d/99-privacy-os-ipv6.cfg`, generates a candidate menu
under `/boot/grub`, checks its kernel arguments and GRUB syntax, then replaces
`/boot/grub/grub.cfg` atomically. Other GRUB settings are preserved. Generation
or validation failures restore the previous drop-in and keep the working
menu. An administrator's concurrent menu change is not overwritten.

To undo, switch the option off and restart, or run:

```bash
sudo /usr/lib/privacy-os/privacy-os-ipv6 restore
```

System uninstallation removes an unmodified Privacy OS drop-in and rebuilds
the menu before removing the helper. A modified file is kept with an explicit
message. If rebuilding fails, the helper remains installed for recovery.
The control-panel switch never reboots automatically. Setup also offers this
IPv6 choice and asks separately whether to reboot after installation; it only
reboots after an explicit yes.

If the helper is unavailable, inspect the drop-in above and remove only the
Privacy OS setting, then run `sudo update-grub`. Restart to apply. A separate
`ipv6.disable=1` elsewhere must be handled by its administrator; the helper
reports it and leaves it intact.

Validation uses scratch configuration trees, the real GRUB syntax checker
when available, staged installation tests, and the actual GTK control in an
isolated desktop. It does not change or reboot the development host.


Alpha.17 corrects validation of Ubuntu's Memtest86+ menu entries. GRUB loads
these standalone memory testers with its `linux` command, but they do not take
Linux IPv6 options. See the [Memtest86+ boot protocol documentation](https://memtest.org/readme). Only known memory-test images in the generated
`20_memtest86+` section are exempted; actual Linux entries, unknown images and
conflicting IPv6 options still cause validation to fail and preserve the old
boot menu. A menu with no verified Linux entries is also refused.
