# Verifying network silence independently

A computer cannot certify its own silence. The firewall, the status display
and `privacy-os-check` all run on the machine being judged; firmware below
the operating system (network controller firmware, management engines) is
outside what they can see. **Until the procedure below has been carried out
and recorded for a given machine, this project does not claim that the
machine is silent.** No such record exists yet for any machine.

What exists today is software-level evidence only: in the test namespace the
far end of a virtual link receives zero frames in Radio Silence
(`tests/netns/test_ruleset.py`).

## First, what the computer can say about itself

Not a substitute for the capture below, but quick, and it tests the real
rules on the real machine:

```bash
privacy-os-check --network --probe        # from a checkout: tools/privacy-os-check …
```

Without `--probe` the validator only reads state and sends nothing. With it, a
process that holds no permission sends one packet each to three addresses
reserved for documentation (`192.0.2.1`, `2001:db8::1`, `192.0.2.53` port 53)
— nothing answers there, and nothing on the internet is contacted. Each check
passes only if the policy service's own record of blocked connections then
shows exactly that packet. Nothing else counts: a timeout looks the same when
the packet left, and the firewall's drop counter moves whenever any other
program is blocked. If the record does not show the packet it is sent again,
up to three times in all, before the check fails. The record is read before
anything is sent; from a session that may not read it (over SSH, say) nothing
is sent at all — run it in the desktop session or with `sudo`. It also reports whether the record
names the probe's own scope, which is what application attribution rests on.
If enforcement does *not* work, those packets go as far as your router.

What it cannot show: that an authorised application gets through, that
nothing below the operating system transmits, and anything about a network
the computer is not connected to (no route: "not tested").

## What you need

A second device that sits *between* the computer under test and everything
else, and records every frame. Pick one per medium:

| Medium | Setup |
|---|---|
| Ethernet | A second computer with two network ports bridged (`ip link add br0 type bridge`, both ports in it), capturing on the bridge; or a managed switch with a mirror port and a capture machine on it. |
| Wi-Fi (connected) | A second computer acting as the access point (hostapd), capturing on its wireless interface. |
| Wi-Fi (radio) | A separate adapter in monitor mode on a second computer, for frames that never reach an access point: probe requests during scans, and whether anything is sent at all in Radio Silence. |
| Bluetooth | A second device scanning (`btmon`, `bluetoothctl scan on`). Weak evidence: it shows advertising and discoverability, not everything. |

Capture everything on the dedicated link rather than filtering by hardware
address — with MAC randomisation the address is exactly what changes:

```bash
sudo tcpdump -i br0 -w silence-$(date +%Y%m%d-%H%M).pcap
```

## What to run, and what must be seen

Each row is one capture of at least the stated length with the computer left
alone. "Link services" means DHCP, ARP and IPv6 neighbour discovery.

| # | State of the computer under test | Minimum | Must be seen | Must not be seen |
|---|---|---|---|---|
| 1 | Radio Silence | 60 min | nothing | any frame at all, including ARP, DHCP, probe requests |
| 2 | Radio Silence, across suspend and resume | 3 cycles | nothing | any frame |
| 3 | Power-on to login (production profile) | 3 boots | nothing before the desktop is up; then as row 4 | any frame before the policy service has started |
| 4 | Local Network Only, no subnet approved | 60 min | link services | DNS queries; anything addressed beyond the link |
| 5 | Local Network Only, your subnet approved, one application with a local permission | 30 min | link services; that application's traffic inside the subnet | any address outside the approved subnet |
| 6 | Controlled Internet, no permission given | 60 min | link services | DNS queries; any other traffic |
| 7 | Controlled Internet, one application authorised and used | 15 min | link services; DNS from the resolver; that application's connections | connections that started before the permission or continue after it is withdrawn |
| 8 | Withdraw the permission during a download | — | traffic stops within a second | further data on the same connection |
| 9 | A temporary permission of 1 minute, application left running | 5 min | traffic for one minute | traffic after it |
| 10 | VPN Only, tunnel connected, application used | 15 min | link services; UDP to the tunnel endpoint only | anything else, in particular DNS outside the tunnel |
| 11 | VPN Only, then unplug or block the tunnel endpoint | 10 min | attempts to reach the endpoint | any application traffic outside the tunnel |
| 12 | Emergency disconnect during activity | — | traffic stops; the link goes down | any frame after it |
| 13 | Maintenance window of 5 minutes with `apt update` | 10 min | package hosts and DNS for five minutes | anything from other software; anything after the window |
| 14 | Idle desktop after privacy hardening, in a mode that would allow it (Controlled Internet with the *system* services you chose to authorise) | 60 min | only what you authorised | telemetry, crash reporting, connectivity checks, update checks |
| 15 | Wi-Fi scan with randomisation on (monitor-mode capture) | 10 scans | probe requests | the adapter's permanent address in any of them |

For row 3 remember that the development profile enforces nothing at boot;
this row applies to the production profile.

## Reading a capture

```bash
tshark -r capture.pcap -q -z endpoints,eth          # who sent frames at all
tshark -r capture.pcap -q -z conv,ip                # which addresses talked
tshark -r capture.pcap -Y dns -T fields -e dns.qry.name | sort | uniq -c
tshark -r capture.pcap -Y 'not (arp or dhcp or icmpv6.type == 135 or icmpv6.type == 136 or icmpv6.type == 133 or icmpv6.type == 134)' | head
```

Classify **every** frame from the computer under test. A frame you cannot
explain is a failure of that row until it is explained; do not round it away.

## Known things software cannot rule out

- Network controller firmware and management engines (for example Intel AMT
  on a wired port) can transmit without the operating system. Only a capture
  shows it; if the firmware offers a switch for such features, that is where
  they are turned off.
- A radio that is "soft blocked" is asked not to transmit. Whether its
  firmware obeys is, again, something only a monitor-mode capture shows.
- Devices that bring their own network path — a tethered phone, a USB modem —
  appear as new interfaces. The IP rules are not tied to interface names and
  cover them at once. In Radio Silence the service also adds the new
  interface to the link-layer rules and switches it off, at its next pass:
  up to a second in which raw frames (a DHCP request, for instance) are not
  yet stopped. Seen in the test namespace only; a capture while plugging an
  adapter in is the real check.
- Wake-on-LAN and network boot are firmware functions.

## Recording the result

Keep, per machine: the hardware (model, network controllers, firmware
version), the Privacy OS version (`privacy-os-check` prints it), the date, and
for each row the capture file's checksum and PASS or FAIL with the
explanation of every frame class seen. A row that was not run is "not
tested", never assumed.
