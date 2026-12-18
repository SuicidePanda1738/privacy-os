# Separate LibreWolf browsers

Privacy OS provides **LibreWolf Web** and **LibreWolf VPN & Local** in the application
menu. Commands remain `privacy-os-web` and `privacy-os-private`. Both use the
installed native LibreWolf engine, its normal browser interface, separate fresh
profiles, and a colored Web or VPN & Local label above the tabs. Ordinary
LibreWolf and its profile are separate. Neither launcher becomes the default browser.

Install the native LibreWolf package using its [official installation instructions](https://librewolf.net/installation/).
Snap and Flatpak launchers are not supported by these wrappers. The explicit
`./setup.sh` command installs dependencies and adds the LibreWolf repository
using extrepo. Ordinary `install.sh` and `update.sh` do not fetch packages. Keep
LibreWolf updated through its package repository. The control desktop can be
installed without LibreWolf; the browser launchers explain a missing dependency.

Close both browser windows, then install the system and desktop components with
`sudo ./update.sh` from this checkout. Ubuntu dependencies include `bubblewrap`,
`apparmor` and `gir1.2-gtk-3.0`. A Wayland desktop session is required.

| Browser | Allowed page connections |
|---|---|
| LibreWolf Web | Globally routable public unicast addresses |
| LibreWolf VPN & Local | `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `100.64.0.0/10` (including Tailscale), `fc00::/7` |

Both reject loopback, link-local, multicast, unspecified, reserved and IPv6
transition addresses. IPv4-mapped IPv6 addresses are checked as IPv4. All private
ranges above are enabled by default in the private browser's destination filter.
This does not approve subnets system-wide. The browser uses existing LAN/VPN
routes; it does not connect a VPN or change DNS. IPv6 destinations still require
IPv6 to be enabled on the computer.

## Network permissions

Open **Privacy OS Control → Applications**, select the browser, and approve its
access. In Controlled Internet, an Internet permission lets its broker connect,
subject to its destination filter. A Local permission additionally requires
approved system-wide local subnets. A VPN permission requires the managed VPN.
In VPN Only, Internet/VPN permissions can use only that tunnel. Radio Silence
permits no external traffic. Browser installation never grants a permission or
changes modes. Address restrictions remain active when enforcement is off.
The existing application IDs are retained, so normal permission expiry and
restart rules still apply after upgrading.

VPN & Local is for private addresses reached through LAN or VPN. Select VPN Only
if traffic must stop when the managed VPN drops. Public websites reached through
a VPN belong in Web. A public login provider, CDN or search engine cannot load
in VPN & Local. Enter the private service address directly in its address bar.

DNS uses the computer's configured resolver and may disclose names externally.
A hostname must resolve entirely to the browser's allowed address class. Every
connection is checked again and uses only a validated numeric address. Redirects
cannot cross the boundary. An allowed server can itself proxy requests elsewhere;
address filtering cannot prevent that.

## Profiles, files and certificates

New homes are `$XDG_DATA_HOME/privacy-os-browsers/librewolf/{web,private}`,
normally under `~/.local/share/`. LibreWolf's profile is the `profile` directory
inside each home. Downloads are in `~/Downloads/LibreWolf Web` and
`~/Downloads/LibreWolf VPN and Local`. Copy files into the appropriate download
folder to upload them. Neither browser sees your ordinary home files or the
other browser's profile/downloads. Files exposed inside the sandbox can be opened
with the native file picker or file URLs. There is no host keyring or portal.

Bookmarks, settings and any saved credentials belong to that browser's profile.
LibreWolf's normal cookie/history retention settings apply, including clearing
selected data on close. WebKit profiles from earlier versions are kept in their
old locations and are not imported. Updates and uninstall preserve all browser
data; close the browsers before deleting a profile to reset it.

The installed LibreWolf distribution policies are preserved and merged with
read-only Privacy OS rules for each launch. Proxy settings, remote proxy DNS,
no direct fallback, disabled DoH, WebRTC, camera, microphone and geolocation are
locked. Ordinary LibreWolf's policies are not modified. Extension downloads and
updates also obey the address filter: VPN & Local cannot fetch public add-ons
or uBlock updates. LibreWolf's default uBlock installation may therefore remain
unavailable there. Extensions are not imported from your ordinary browser.

TLS verification and LibreWolf's HTTPS-only default remain enabled. Web refuses
invalid-certificate exceptions. VPN & Local offers LibreWolf's explicit native
certificate-exception flow for private services; an accepted exception can be
saved in that profile. Verify the certificate with the service administrator
before accepting it. No system trust store is changed.

External URL handoff, host D-Bus, audio devices and hardware acceleration are
unavailable. A file handler launched from a download prompt remains inside the
same sandbox. Wayland and deliberate clipboard transfers remain shared. Downloads
use the separate folder and normal LibreWolf safety prompts.

## Isolation and validation

The outer bubblewrap sandbox has separate network, mount, PID, IPC, UTS, user and
cgroup namespaces. Its network has loopback only. A local SOCKS relay reaches one
mounted Unix socket to a host-side TCP CONNECT broker. The broker has bounded
connections/buffers, no UDP/BIND support and no browsing logs. Changing browser
preferences cannot create a host network interface. LibreWolf's native process
sandbox stays enabled; no sandbox-disabling flag or environment variable is used.

The system installer copies Ubuntu's `/usr/bin/bwrap` to the root-owned,
non-setuid `/usr/lib/privacy-os/privacy-os-browser-bwrap` and loads its dedicated
AppArmor user-namespace allowance. This permits native nested sandbox setup
without changing AppArmor globally. The launcher refuses a missing, unsafe or
outdated copy. After a bubblewrap package upgrade, run `sudo ./update.sh` to
refresh it. System uninstall removes the copy and its AppArmor profile.

The broker uses existing session-scope application attribution. This is not the
proposed root-owned application identity tier. Root/host compromise, malicious
same-user host processes, display-server compromise and deliberately moving
secrets between profiles remain outside this boundary.

`tests/test_browsers.py` checks address ranges, rebinding, mixed DNS, numeric
pinning, SOCKS errors, stream forwarding, policy merging and launch boundaries.
`tests/headless/check-browsers.py` runs real LibreWolf against synthetic public
and private IPv4 servers in disposable desktop/network namespaces. It checks
allowed/blocked connections, inaccessible host files/buses, actual content-process
seccomp, profiles across process restarts, native downloads and explicit
certificate-exception handling. Automation is enabled only
in this test driver, never in production launchers. IPv6 classification is unit
tested; fixture traffic uses IPv4. No host network configuration is changed.

Implementation references: [Mozilla proxy policy](https://mozilla.github.io/enterprise-admin-reference/reference/policies/proxy/),
[LibreWolf settings](https://librewolf.net/docs/settings/),
[bubblewrap isolation model](https://github.com/containers/bubblewrap/blob/main/README.md).
