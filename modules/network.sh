# shellcheck shell=bash
# The network policy backend: files, activation, removal.
#
# network_stage_files copies files only and can be pointed at any directory,
# which is how the tests (and later image building) use it. Nothing in this
# module loads a firewall rule: after activation the service runs with
# whatever network.boot_mode says — "none" in the development profile.

POS_SYSTEM_LIST=/var/lib/privacy-os/system-files.list
POS_SERVICE=privacy-os-netpolicy.service
POS_BOOT_UNIT=privacy-os-firewall.service

# The mode the service enters when it starts: for the profile named, or without a name for
# the one that is installed. Prints nothing (and fails) where that cannot be determined —
# before a first installation there is no installed profile to ask about.
network_boot_mode() {     # [PROFILE]
    pos_python -c 'import sys
from privacyos import config
from privacyos_netpolicyd import settings
print(settings.boot_mode(config.load_config(sys.argv[1] if len(sys.argv) > 1 else None)))' "$@" 2>/dev/null
}

# For how many seconds a change of mode is on trial under a profile; 0: it is not.
network_trial_seconds() {     # PROFILE
    pos_python -c 'import sys
from privacyos import config
from privacyos_netpolicyd import settings
print(settings.from_config(config.load_config(sys.argv[1]))["rollback"]["confirm_timeout_seconds"])' "$@" 2>/dev/null
}

# What the running service itself reports, as two words: MODE ENFORCED ("controlled yes",
# "none no"). Nothing at all when no service answers within ten seconds. Asked, never
# assumed: an installer that describes the state of the firewall has to have looked.
#
# Asked over the bus by this tree's own code, not through the installed command: an older
# one waits five minutes for an answer, and run by root it leaves cache files next to
# its modules — in a dry run, and before anyone has agreed to anything.
network_running_state() {
    POS_STATUS_TIMEOUT_MS=${POS_STATUS_TIMEOUT_MS:-10000} pos_python - <<'PY' 2>/dev/null || true
import os, re
try:
    import gi
    gi.require_version("Gio", "2.0")
    from gi.repository import Gio, GLib
    from privacyos import backend_client, config
    try:
        limit = int(os.environ.get("POS_STATUS_TIMEOUT_MS", ""))
    except ValueError:
        limit = 10000
    limit = min(max(limit, 500), 30000)        # never "for ever", whatever was inherited
    branding = config.load_config("preview")["branding"]
    name, path = branding["dbus_name"], branding["dbus_path"]
    # Root always asks the system bus; the other one exists for the automated tests.
    kind = Gio.BusType.SYSTEM if os.geteuid() == 0 else backend_client.bus_type()
    reply = Gio.bus_get_sync(kind, None).call_sync(
        name, path, name, "GetStatus", None, GLib.VariantType("(a{sv})"),
        Gio.DBusCallFlags.NO_AUTO_START, limit, None)
    status = reply.unpack()[0]
    mode = str(status.get("mode") or "")
    if re.fullmatch(r"[a-z][a-z-]{0,30}", mode):       # two words go out, or none
        print(mode, "yes" if status.get("enforced") else "no")
except Exception:
    pass
PY
}

# Whether Privacy OS firewall tables are loaded in the kernel. Status 0: they are; 1: they
# are not; 2: it could not be found out (listing the tables needs root).
network_rules_loaded() {
    local tables
    command -v nft >/dev/null 2>&1 || return 2
    tables=$(nft list tables 2>/dev/null) || return 2
    grep -q ' privacyos$' <<< "$tables"
}

# What an earlier service has left that a new one takes up when it starts, with no service
# running now: its rules in the kernel ("rules"), its saved decisions ("state"), nothing —
# or "unknown" where the kernel's tables cannot be listed and nothing else gives it away.
POS_NETWORK_STATE=/run/privacy-os/state.json
POS_NETWORK_KEPT=/var/lib/privacy-os/permissions.json
POS_NETWORK_INSTALLER_CONFIG=/etc/privacy-os/installer.yaml   # written and removed only by --enforce-from-boot / --start-open
POS_NETCTL=/usr/bin/privacy-os-netctl
POS_MAC_POLICY=/etc/NetworkManager/conf.d/99-privacy-os-mac.conf   # the one file the service writes there
POS_SELF_CGROUP=${POS_SELF_CGROUP:-/proc/self/cgroup}   # which unit the installer runs in
# Set by the installer itself, never taken from the environment (sudo -E):
POS_OFFLINE_OK=0            # --even-if-offline
POS_KEEP_OPEN_TABS=0        # --keep-open-tabs
POS_BOOT_MODE_WILL_BE=''    # in a dry run: the start mode a real run would have written by now
POS_NETWORK_PROFILE_FILE=/etc/privacy-os/profile
network_leftover() {
    local seen=0
    network_rules_loaded || seen=$?
    if [ "$seen" -eq 0 ]; then echo rules
    elif [ -e "$POS_NETWORK_STATE" ]; then echo state
    elif [ "$seen" -eq 2 ]; then echo unknown
    fi
}

# The mode a service of a profile starts in when it finds the rules of a mode loaded and
# has no saved decisions it may use: never looser than those rules, and Radio Silence where
# they cannot be taken over at start.
network_start_mode() {     # PROFILE MODE_OF_THE_LOADED_RULES
    pos_python -c 'import sys
from privacyos import config
from privacyos_netpolicyd import settings
configured = settings.boot_mode(config.load_config(sys.argv[1]))
print(settings.startup_mode(configured, {"present": True, "mode": sys.argv[2]}))' "$@" 2>/dev/null
}

_network_intro_fresh() {     # PROFILE BOOT_MODE
    if [ "$2" = none ]; then
        info "It loads NO firewall rule and changes NO interface: the '$1' profile starts with"
        info "no mode enforced. Your current connections are not touched."
    elif [ -z "$2" ]; then
        info "What the '$1' profile enforces when the service starts could not be determined"
        info "from here. Look at 'privacy-os-netctl status' once it is installed."
    else
        info "The '$1' profile enforces a mode as soon as the service starts: $2."
        info "From that moment, whatever has no permission is blocked."
    fi
}

# What installing the backend will do to the network — which depends on what is there now.
POS_NETWORK_MODE_BEFORE=''
network_intro() {     # $1 = profile
    local mode _enforced boot installed='' left start
    read -r mode _enforced <<< "$(network_running_state)" || true
    POS_NETWORK_MODE_BEFORE=$mode                # the closing text compares with it
    boot=$(network_boot_mode "$1" || true)       # of the profile being installed, not of what is there
    if [ -r "$POS_NETWORK_PROFILE_FILE" ]; then  # as the service reads it: surrounding space is not part of the name
        installed=$(tr -d '[:space:]' < "$POS_NETWORK_PROFILE_FILE" || true)
    fi
    info "Installs the network policy service (root-owned copy under /usr/lib/privacy-os),"
    info "its systemd unit, D-Bus policy and polkit actions, and starts it."
    case "$mode" in
        none)
            _network_intro_fresh "$1" "$boot" ;;
        '')
            # Nobody answers. That is not the same as nothing being in force.
            left=$(network_leftover)
            case "$left" in
                rules) info "No Privacy OS service answers, but the firewall rules of an earlier one are loaded." ;;
                state) info "No Privacy OS service answers, but an earlier one has left its saved decisions." ;;
            esac
            case "$left" in
                rules|state)
                    info "The new service takes up what it finds: a mode can be in force from the moment it"
                    info "starts — at the strictest Radio Silence, with every adapter and radio switched off."
                    info "Afterwards 'privacy-os-netctl status' says which." ;;
                unknown)
                    info "No Privacy OS service answers, and whether an earlier one has left firewall rules"
                    info "loaded could not be read (listing them needs root: run this with sudo to know)."
                    info "If rules are loaded, the new service takes them up and a mode is in force from the"
                    info "moment it starts. If none are loaded:"
                    _network_intro_fresh "$1" "$boot" ;;
                *)
                    _network_intro_fresh "$1" "$boot" ;;
            esac ;;
        *)
            if [ -n "$installed" ] && [ "$installed" != "$1" ]; then
                info "A mode is in force now: $mode, under the '$installed' profile. Decisions made under"
                info "one profile are not carried into another: permissions and approved networks given"
                info "so far are dropped."
                start=$(network_start_mode "$1" "$mode" || true)
                case "$start" in
                    silent)
                        info "Over these rules the new service starts in Radio Silence: every network adapter"
                        info "and radio is switched off until you choose a mode." ;;
                    '')
                        info "In which mode the new service starts over these rules could not be determined"
                        info "from here. Afterwards 'privacy-os-netctl status' says which." ;;
                    *)
                        info "Over these rules the new service starts in the mode: $start." ;;
                esac
            else
                info "A mode is in force now: $mode. The running service is replaced by the new one,"
                info "which takes up what the old one saved: the same mode, the same permissions."
                info "The firewall rules stay loaded while it restarts."
            fi ;;
    esac
}

# network_stage_files DESTDIR PROFILE      DESTDIR "" = the running system
network_stage_files() {
    local dest=${1%/} profile=$2 lib list relative source target
    lib="$dest/usr/lib/privacy-os"
    list="$dest$POS_SYSTEM_LIST"
    POS_CURRENT_STEP='installing backend files'
    local previous_umask; previous_umask=$(umask); umask 022     # root-owned, not group-writable
    step "Installing the network policy backend${dest:+ into $dest}"
    network_forget_kept_of_an_earlier_installation "$dest"      # before the list of this one exists

    _stage() {      # _stage MODE SOURCE TARGET(absolute, without DESTDIR)
        if [ "$POS_DRY_RUN" = 1 ]; then info "[dry-run] install $3"; return 0; fi
        install -D -m "$1" -- "$2" "$dest$3"
        printf '%s\n' "$3" >> "$list.new"
    }

    if [ "$POS_DRY_RUN" != 1 ]; then
        install -d -m 0755 "$(dirname "$list")"
        : > "$list.new"
    fi

    # Code and data: root-owned copies, never run from the (user-writable) source tree.
    while IFS= read -r -d '' source; do
        relative=${source#"$POS_ROOT"/}
        _stage 0644 "$source" "/usr/lib/privacy-os/$relative"
    done < <(find "$POS_ROOT/lib/privacyos" "$POS_ROOT/backend/privacyos_netpolicyd" \
                  -type f -name '*.py' -print0 | sort -z)
    for source in "$POS_ROOT"/config/*.yaml; do
        _stage 0644 "$source" "/usr/lib/privacy-os/config/$(basename "$source")"
    done
    _stage 0644 "$POS_ROOT/backend/dbus/org.privacyos.NetPolicy1.xml" \
                /usr/lib/privacy-os/backend/dbus/org.privacyos.NetPolicy1.xml
    for source in RECOVERY.md TROUBLESHOOTING.md IPV6.md BROWSERS.md STARTUP.md; do
        _stage 0644 "$POS_ROOT/docs/$source" "/usr/lib/privacy-os/docs/$source"
    done
    _stage 0755 "$POS_ROOT/packaging/launchers/privacy-os-netpolicyd" /usr/lib/privacy-os/privacy-os-netpolicyd
    _stage 0755 "$POS_ROOT/backend/privacy-os-rollback"               /usr/lib/privacy-os/privacy-os-rollback
    # What the Privacy Services page runs through pkexec for its "Restrict" switch.
    _stage 0755 "$POS_ROOT/packaging/launchers/privacy-os-harden"     /usr/lib/privacy-os/privacy-os-harden
    _stage 0755 "$POS_ROOT/packaging/launchers/privacy-os-ipv6"       /usr/lib/privacy-os/privacy-os-ipv6
    _stage 0755 "$POS_ROOT/packaging/launchers/privacy-os-boot"       /usr/lib/privacy-os/privacy-os-boot
    # Use the distribution binary, with a dedicated AppArmor attachment for nested
    # LibreWolf sandboxes. The launcher refuses an outdated copy after package upgrades.
    _stage 0755 /usr/bin/bwrap /usr/lib/privacy-os/privacy-os-browser-bwrap
    _stage 0644 "$POS_ROOT/packaging/apparmor/privacy-os-browser" /etc/apparmor.d/privacy-os-browser
    _stage 0755 "$POS_ROOT/packaging/launchers/privacy-os-netctl"     /usr/bin/privacy-os-netctl
    _stage 0644 "$POS_ROOT/systemd/$POS_SERVICE"                      "/usr/lib/systemd/system/$POS_SERVICE"
    _stage 0644 "$POS_ROOT/systemd/$POS_BOOT_UNIT"                    "/usr/lib/systemd/system/$POS_BOOT_UNIT"
    # The ruleset loaded before the network starts, generated from the same code
    # the service uses. Only used by profiles that enforce a mode at boot.
    if [ "$POS_DRY_RUN" = 1 ]; then
        info "[dry-run] install /usr/lib/privacy-os/firewall/boot.nft"
    else
        install -d -m 0755 "$lib/firewall"
        pos_python -c 'from privacyos.policy import ruleset; print(ruleset.render_boot(), end="")' \
            > "$lib/firewall/boot.nft"
        chmod 0644 "$lib/firewall/boot.nft"
        printf '%s\n' /usr/lib/privacy-os/firewall/boot.nft >> "$list.new"
    fi
    _stage 0644 "$POS_ROOT/backend/dbus/org.privacyos.NetPolicy1.conf" \
                /usr/share/dbus-1/system.d/org.privacyos.NetPolicy1.conf
    _stage 0644 "$POS_ROOT/polkit/org.privacyos.netpolicy.policy" \
                /usr/share/polkit-1/actions/org.privacyos.netpolicy.policy
    _stage 0644 "$POS_ROOT/polkit/org.privacyos.harden.policy" \
                /usr/share/polkit-1/actions/org.privacyos.harden.policy
    _stage 0644 "$POS_ROOT/polkit/org.privacyos.ipv6.policy" \
                /usr/share/polkit-1/actions/org.privacyos.ipv6.policy
    _stage 0644 "$POS_ROOT/polkit/org.privacyos.boot.policy" \
                /usr/share/polkit-1/actions/org.privacyos.boot.policy

    if [ "$POS_DRY_RUN" = 1 ]; then
        info "[dry-run] write /etc/privacy-os/profile ($profile)"
        umask "$previous_umask"
        return 0
    fi
    install -d -m 0755 "$dest/etc/privacy-os"
    printf '%s\n' "$profile" > "$dest/etc/privacy-os/profile"
    chmod 0644 "$dest/etc/privacy-os/profile"
    printf '%s\n' /etc/privacy-os/profile >> "$list.new"

    # Files of an earlier version that are no longer installed are removed —
    # only below our own paths, whatever the old list says. Byte order (LC_ALL=C)
    # for sort and comm alike: they disagree about "sorted" in other locales.
    LC_ALL=C sort -u "$list.new" > "$list.sorted"
    if [ -f "$list" ]; then
        LC_ALL=C sort -u "$list" > "$list.old"
        LC_ALL=C comm -23 "$list.old" "$list.sorted" | while IFS= read -r target; do
            case "$target" in
                /usr/lib/privacy-os/*|/usr/bin/privacy-os-*|/usr/lib/systemd/system/privacy-os-*|\
                /usr/share/dbus-1/system.d/org.privacyos.*|/usr/share/polkit-1/actions/org.privacyos.*)
                    rm -f -- "$dest$target" ;;
            esac
        done
    fi
    # Cache files an older version's commands wrote next to the modules when root ran them:
    # in no list, and not to be left under the new files.
    find "$dest/usr/lib/privacy-os" -depth -type d -name __pycache__ -exec rm -rf -- {} + 2>/dev/null || true
    mv -f "$list.sorted" "$list"
    rm -f "$list.new" "$list.old"
    chmod 0644 "$list"
    network_open_privacy_record "$dest"
    umask "$previous_umask"
    info "$(wc -l < "$list") files installed"
}

# The record of what privacy hardening changed (lib/privacyos/harden.py) lies below the
# service's state directory. It is for everyone to read and for root alone to write: the
# Privacy Services page plans from it as the user. The copies of what was there before
# stay root's. Two things are done here, before the service is (re)started:
#   - the directory is made, so that the unit can keep it out of the service's reach from
#     the service's first moment (InaccessiblePaths= hides only what exists);
#   - a record a version before 0.4.0-alpha.10 left for root only is opened for reading.
# Nothing is changed through a link: whatever stands there under these names that is not
# a plain directory or file of the expected kind is left exactly as it is.
network_open_privacy_record() {     # network_open_privacy_record DESTDIR
    local dir=${1%/}/var/lib/privacy-os/privacy
    if [ -L "$dir" ] || { [ -e "$dir" ] && [ ! -d "$dir" ]; }; then
        warn "$dir is not a directory of its own (a link?): left as it is. The Privacy Services page will not be able to tell what is restricted"
        return 0
    fi
    install -d -m 0755 "$dir"
    chmod 0755 "$dir"
    if [ -f "$dir/manifest.json" ] && [ ! -L "$dir/manifest.json" ]; then chmod 0644 "$dir/manifest.json"; fi
    if [ -d "$dir/backups" ] && [ ! -L "$dir/backups" ]; then chmod 0700 "$dir/backups"; fi
    return 0
}

# Make systemd, D-Bus and polkit see the new files and start the service.
# Loads no firewall rule by itself.
# A first installation — nothing of one is on record — does not begin with permissions an
# earlier installation kept for after a restart. This version's removal deletes them; an
# earlier version's does not know the file, and /etc/privacy-os/local.yaml, which may ask
# for keeping, is the administrator's and is never removed. Called before the list of
# installed files is written.
network_forget_kept_of_an_earlier_installation() {     # [DESTDIR]
    local dest=${1:-} kept found=0
    [ -e "$dest$POS_SYSTEM_LIST" ] && return 0
    for kept in "$dest$POS_NETWORK_KEPT" "$dest$POS_NETWORK_KEPT.new" "$dest$POS_NETWORK_KEPT.unreadable"; do
        if [ -e "$kept" ] || [ -L "$kept" ]; then
            run rm -f -- "$kept"
            found=1
        fi
    done
    [ "$found" = 0 ] || info "Permissions an earlier installation had kept for after a restart are not taken over."
}

network_activate() {     # [PROFILE]  the one being installed; in a dry run it is not written anywhere
    POS_CURRENT_STEP='starting the network policy service'
    step "Starting the network policy service"
    if [ -d /sys/kernel/security/apparmor ]; then
        run apparmor_parser -r /etc/apparmor.d/privacy-os-browser \
            || warn "The browser AppArmor profile could not be loaded; browsers may refuse to open until it is loaded."
    fi
    run systemctl daemon-reload
    # dbus-daemon and polkit notice new policy files on their own; the explicit
    # reload only shortens the wait. It does not restart the bus.
    run systemctl reload dbus.service || warn "could not reload the D-Bus configuration"
    run systemctl enable "$POS_SERVICE"
    # Default-deny before the network starts: only where a mode is enforced at
    # boot, and only from the next boot on — it is never started here, so it
    # cannot cut the running system off.
    # POS_BOOT_MODE_WILL_BE: in a dry run, the setting a real run would have written by now.
    if [ "${POS_BOOT_MODE_WILL_BE:-$(network_boot_mode ${1:+"$1"} || echo none)}" = none ]; then
        run systemctl disable "$POS_BOOT_UNIT"
    else
        run systemctl enable "$POS_BOOT_UNIT"
        info "From the next boot, everything is blocked until the policy service has loaded the boot mode."
    fi
    if [ "$POS_DRY_RUN" = 1 ]; then
        run systemctl restart "$POS_SERVICE"
        return 0
    fi
    _log_raw "+ systemctl restart $POS_SERVICE"
    systemctl reset-failed "$POS_SERVICE" 2>/dev/null || true
    # "restart" returns once the service owns its bus name, or has failed.
    if systemctl restart "$POS_SERVICE" && sleep 2 && systemctl is-active --quiet "$POS_SERVICE"; then
        info "$POS_SERVICE is running"
        return 0
    fi
    local loaded=0
    network_rules_loaded || loaded=$?
    if [ "$loaded" -eq 2 ]; then
        error "$POS_SERVICE did not start. Whether firewall rules of an earlier service are loaded"
        error "could not be read (sudo nft list tables shows them: look for 'privacyos')."
        info  "Reason:        journalctl -u $POS_SERVICE -b -n 30 --no-pager"
        info  "Rules away:    sudo /usr/lib/privacy-os/privacy-os-rollback"
        info  "Everything:    sudo ./install.sh --rollback"
        return 1
    fi
    if [ "$loaded" -eq 0 ]; then
        # Installed over a service that was enforcing: its rules are in the kernel, and now
        # nothing stands behind them.
        error "$POS_SERVICE did not start. The firewall rules of the previous service are still loaded:"
        error "what they block stays blocked, and no permission can be changed until a service runs."
        info  "Reason:        journalctl -u $POS_SERVICE -b -n 30 --no-pager"
        info  "Rules away:    sudo /usr/lib/privacy-os/privacy-os-rollback"
        info  "Everything:    sudo ./install.sh --rollback"
        return 1
    fi
    error "$POS_SERVICE did not start. Nothing is enforced and no firewall rule was loaded."
    info  "Reason:  journalctl -u $POS_SERVICE -b -n 30 --no-pager"
    info  "Remove:  sudo ./install.sh --rollback"
    return 1
}

network_installed() { [ -f "$POS_SYSTEM_LIST" ]; }

# Stop enforcing and remove every backend file. The firewall tables go first,
# so removal can never leave the machine cut off.
network_remove() {
    local target
    POS_CURRENT_STEP='removing the network policy backend'
    step "Removing the network policy backend"
    run systemctl stop privacy-os-rollback.timer 2>/dev/null || true
    run systemctl disable --now "$POS_SERVICE" 2>/dev/null || true
    run systemctl disable "$POS_BOOT_UNIT" 2>/dev/null || true
    if [ "$POS_DRY_RUN" = 1 ]; then
        info "[dry-run] remove the Privacy OS firewall tables"
        info "[dry-run] remove the files listed in $POS_SYSTEM_LIST"
        network_remove_ipv6_policy || return 1
        return 0
    fi
    if command -v nft >/dev/null 2>&1; then
        if printf '%s\n' 'table inet privacyos' 'delete table inet privacyos' \
                         'table arp privacyos' 'delete table arp privacyos' \
                         'table netdev privacyos' 'delete table netdev privacyos' | nft -f -; then
            info "firewall tables removed"
        else
            # Stop here: with the rules still loaded, deleting the service and the recovery
            # tool would leave them with nothing that can take them away.
            error "the firewall tables could not be removed. The service was stopped and disabled; no file was removed"
            info  "The rules stay as they are. The recovery tool is still there: sudo /usr/lib/privacy-os/privacy-os-rollback"
            info  "The service again:  sudo systemctl enable --now $POS_SERVICE"
            return 1
        fi
    fi
    # Keep the authenticated recovery helper if removing its boot setting fails.
    network_remove_ipv6_policy || return 1
    if [ -f /etc/apparmor.d/privacy-os-browser ] && [ -d /sys/kernel/security/apparmor ]; then
        apparmor_parser -R /etc/apparmor.d/privacy-os-browser \
            || warn "The browser AppArmor profile could not be unloaded; it will disappear after restart."
    fi
    while IFS= read -r target; do
        case "$target" in
            /usr/lib/privacy-os/*|/usr/bin/privacy-os-*|/usr/lib/systemd/system/privacy-os-*|\
            /usr/share/dbus-1/system.d/org.privacyos.*|/usr/share/polkit-1/actions/org.privacyos.*|\
            /etc/privacy-os/profile|/etc/apparmor.d/privacy-os-browser)
                rm -f -- "$target" ;;
            *)  warn "not removing unexpected path from the file list: $target" ;;
        esac
    done < "$POS_SYSTEM_LIST"
    # Cache files Python may have written next to the modules when root ran a command (the
    # commands no longer write them): nobody listed those, and they would keep the directory.
    find /usr/lib/privacy-os -depth -type d -name __pycache__ -exec rm -rf -- {} + 2>/dev/null || true
    find /usr/lib/privacy-os -depth -type d -empty -delete 2>/dev/null || true
    rmdir /etc/privacy-os 2>/dev/null || true
    # Also what the service would resume: a later installation in the same boot must
    # start with nothing in force, not with the mode this one was left in.
    rm -f -- "$POS_SYSTEM_LIST" /run/privacy-os/restore.json /run/privacy-os/state.json \
             /run/privacy-os/state.json.new
    # And what it would take up after a restart of the computer, if keeping permissions
    # was switched on: a later installation must not begin with this one's permissions.
    rm -f -- /var/lib/privacy-os/permissions.json /var/lib/privacy-os/permissions.json.new \
             /var/lib/privacy-os/permissions.json.unreadable
    # And the setting --enforce-from-boot wrote: it is ours, unlike the administrator's
    # local.yaml next to it, which stays.
    rm -f -- /etc/privacy-os/installer.yaml /etc/privacy-os/installer.yaml.new
    rmdir /run/privacy-os 2>/dev/null || true
    systemctl daemon-reload
    info "backend removed; audit reports in /var/lib/privacy-os/audit are kept"
}

# Remove only the boot restriction this option wrote. No reboot is performed.
network_remove_ipv6_policy() {
    local file=/etc/default/grub.d/99-privacy-os-ipv6.cfg
    [ -e "$file" ] || [ -L "$file" ] || return 0
    if [ "$POS_DRY_RUN" = 1 ]; then
        info "[dry-run] remove the Privacy OS IPv6 startup restriction and regenerate the GRUB menu; restart needed"
        return 0
    fi
    if ! pos_python -c 'import sys
from privacyos.ipv6 import read_state
sys.exit(0 if read_state().requested is True else 1)'; then
        warn "$file was changed outside Privacy OS or cannot be read; it stays. Review it manually if IPv6 should be restored."
        return 0
    fi
    if ! pos_python -m privacyos.ipv6 restore; then
        error "the IPv6 startup restriction could not be removed; the backend files and recovery helper were kept"
        return 1
    fi
}

# The MAC address policy where the service wrote it, at somebody's request from the
# application or the command line. (Where the hardening wrote it, the hardening's own
# record takes it back and puts back what was there before — which may be a policy set
# from the application: so this runs after that.) A file that is not as we write it is
# somebody's work and stays.
network_remove_mac_policy() {
    [ -e "$POS_MAC_POLICY" ] || [ -L "$POS_MAC_POLICY" ] || return 0
    if [ "$POS_DRY_RUN" = 1 ]; then
        info "[dry-run] remove $POS_MAC_POLICY if it is as Privacy OS wrote it, and have NetworkManager read its configuration again"
        return 0
    fi
    if [ -L "$POS_MAC_POLICY" ] || [ ! -f "$POS_MAC_POLICY" ] || ! pos_python -c 'import sys
from privacyos import macpolicy
with open(sys.argv[1], encoding="utf-8") as handle:
    macpolicy.parse(handle.read(65536))' "$POS_MAC_POLICY" 2>/dev/null; then
        warn "$POS_MAC_POLICY is not as Privacy OS writes it (changed by hand?): it stays. Remove it yourself if it is not wanted"
        return 0
    fi
    # Said step by step: this is called as "( … ) || …", in which the shell does not stop at
    # a command that fails.
    if ! rm -f -- "$POS_MAC_POLICY" 2>/dev/null || [ -e "$POS_MAC_POLICY" ]; then
        error "$POS_MAC_POLICY could not be removed: NetworkManager keeps randomising addresses by it. Remove it by hand, then: sudo nmcli general reload conf"
        return 1
    fi
    if systemctl is-active --quiet NetworkManager.service 2>/dev/null; then
        nmcli general reload conf >/dev/null 2>&1 \
            || warn "NetworkManager could not be told; it reads its configuration again at its next start"
    fi
    info "MAC address policy removed: an interface uses its own address again the next time it connects"
}

# ── a computer that starts with everything blocked ───────────────────────────────────────
# Its owner, after a restart that left the internet open: "on restart everything should be
# blocked until explicitly given permission". The development profile starts with nothing
# enforced. These functions make it start in Controlled Internet — the mode in which a
# permission keeps something online; in the stricter ones none does — and take the steps
# around that in the one order that does not cut off the terminal they are started from:
# the permission first, then the setting, then the single restart that enforces it. That
# change has no trial.

# What PROFILE would start in if the installer's setting said MODE — or, with MODE empty,
# were not there. The administrator's local.yaml is read after it and wins. Prints nothing
# if the configuration is not valid.
network_boot_mode_with() {     # MODE PROFILE
    pos_python -c 'import sys
from privacyos import config
from privacyos_netpolicyd import settings
mode, profile = sys.argv[1], sys.argv[2]
print(settings.boot_mode(config.load_config(profile, installer={"network": {"boot_mode": mode}} if mode else {})))' "$1" "$2" 2>/dev/null
}

# The setting is a file of its own, read before the administrator's local.yaml (which wins,
# and which nothing here writes). Ends the installer, with things as they were, unless the
# profile then really starts in MODE.
network_write_start_mode() {     # MODE PROFILE
    local mode=$1 profile=$2 file=$POS_NETWORK_INSTALLER_CONFIG previous='' had=0 now
    if [ "$POS_DRY_RUN" = 1 ]; then
        info "[dry-run] write $file (network.boot_mode: $mode; network.radios_at_boot: all off)"
        return 0
    fi
    [ ! -L "$file" ] || die "$file is a link: not written through. The setting was not written."
    if [ -e "$file" ]; then previous=$(cat "$file"); had=1; fi
    _log_raw "+ write $file (network.boot_mode: $mode; network.radios_at_boot: all off)"
    install -d -m 0755 "$(dirname "$file")"            # a machine nothing was installed on yet
    rm -f -- "$file.new"
    ( umask 022
      printf '%s\n' "# Written by ./install.sh --enforce-from-boot; removed by ./install.sh --start-open." \
                    "# Your own settings belong in local.yaml, which is read after this file and wins." \
                    "network:" "  boot_mode: $mode" \
                    "  # Every radio the kernel has a kill switch for is switched off when the computer" \
                    "  # starts and stays off until it is switched on. To leave one out, in local.yaml:" \
                    "  #   network: {radios_at_boot: {bluetooth: on}}     (a keyboard on Bluetooth)" \
                    "  radios_at_boot:" "    all: off" > "$file.new" )
    mv -f -- "$file.new" "$file"
    now=$(network_boot_mode "$profile" || true)
    if [ "$now" != "$mode" ]; then
        if [ "$had" = 1 ]; then printf '%s\n' "$previous" > "$file"; else rm -f -- "$file"; fi
        die "With this setting the '$profile' profile would not start in '$mode' (${now:+it would start in '$now'}${now:-its configuration is not valid}). Your own $(dirname "$file")/local.yaml is read after it and wins: look at network.boot_mode and network.strict_boot there. The setting was not written."
    fi
}

# With everything blocked from the start goes that no network is joined with the adapter's
# own address. The policy is the configuration's (mac_randomization). It is asked of the
# service, as the window asks it, and only where no policy is set: one somebody chose
# stays. Nothing is reconnected by it, and a service that refuses does not undo the set-up.
network_mac_policy_at_setup() {     # PROFILE
    local wanted wifi ethernet scan
    wanted=$(pos_python -c 'import sys
from privacyos import config
mac = config.load_config(sys.argv[1]).get("mac_randomization", {})
print(mac.get("wifi", "off"), mac.get("ethernet", "off"), "on" if mac.get("scan") else "off")' "$1" 2>/dev/null) || wanted=''
    read -r wifi ethernet scan <<< "$wanted" || true
    step "MAC addresses"
    if [ -z "$wifi" ] || [ -z "$ethernet" ] || [ -z "$scan" ]; then
        warn "The configuration could not be read for the MAC address policy: none was set. In the window: MAC Randomization"
        return 0
    fi
    if [ "$wifi" = off ] && [ "$ethernet" = off ]; then
        info "The configuration (local.yaml: mac_randomization) asks for no randomising: no policy was set."
        return 0
    fi
    if [ "$POS_DRY_RUN" = 1 ]; then
        info "[dry-run] unless a policy is set already: privacy-os-netctl mac set --wifi $wifi --ethernet $ethernet --scan $scan"
        return 0
    fi
    if [ -e "$POS_MAC_POLICY" ] || [ -L "$POS_MAC_POLICY" ]; then
        local has kind
        info "A policy is set already ($POS_MAC_POLICY): it stays as it is."
        has=$(pos_python -c 'import sys
from privacyos import macpolicy
with open(sys.argv[1], encoding="utf-8") as handle:
    found = macpolicy.parse(handle.read(65536))
print(found["wifi"], found["ethernet"])' "$POS_MAC_POLICY" 2>/dev/null) || has=''
        if [ -z "$has" ]; then
            warn "It is not as Privacy OS writes it: what it does about addresses is not known here. Look at:  privacy-os-netctl mac"
            return 0
        fi
        read -r wifi ethernet <<< "$has" || true
        for kind in "Wi-Fi:$wifi:--wifi per-connection" "Ethernet:$ethernet:--ethernet per-boot"; do
            if [ "$(printf '%s' "$kind" | cut -d: -f2)" = off ]; then
                warn "Under it $(printf '%s' "$kind" | cut -d: -f1) is NOT randomised: networks are joined with the adapter's own address. To change that:  privacy-os-netctl mac set $(printf '%s' "$kind" | cut -d: -f3)"
            fi
        done
        return 0
    fi
    if "$POS_NETCTL" mac set --wifi "$wifi" --ethernet "$ethernet" --scan "$scan" >/dev/null 2>&1; then
        info "Networks are joined with a randomised address from now on (Wi-Fi: $wifi, Ethernet: $ethernet, scanning: $scan)."
        info "A connection that is up now keeps the address it has until it is next connected."
        info "One that comes up with the adapter's own address all the same is disconnected (strict mode)."
    else
        warn "The MAC address policy could not be set through the service. By hand:  privacy-os-netctl mac set --wifi $wifi --ethernet $ethernet --scan $scan   (or the window: MAC Randomization)"
    fi
}

network_remove_start_mode() {
    run rm -f -- "$POS_NETWORK_INSTALLER_CONFIG"
}

# The unit this runs in, if a permission can name it: a terminal tab is a scope of its own.
network_invoking_unit() {
    local unit
    unit=$(awk -F/ '/^0::/ { print $NF; exit }' "$POS_SELF_CGROUP" 2>/dev/null) || return 0
    case "$unit" in *.scope|*.service) printf '%s' "$unit" ;; esac
}

# Can the service find that unit — a tab of a desktop terminal — or is it something no
# permission can keep online (a text console, a remote login)? Asked of this version's own
# look-up, not of the running service: that may be an older one.
network_unit_findable() {     # UNIT
    pos_python -c 'import sys
from privacyos_netpolicyd.ports import ScopeApps
sys.exit(0 if ScopeApps().cgroups("unit:" + sys.argv[1]) else 1)' "$1" 2>/dev/null
}

# Through the service, like anybody else's request; root is always authorised.
network_grant() {     # APP LEVEL
    "$POS_NETCTL" grant "$1" "$2" >/dev/null
}

# Is that unit on the service's record with that level? (Whether the service finds it
# running is another matter: an older one does not find the tab of a GNOME Terminal.)
network_permission_on_record() {     # UNIT LEVEL
    local name listing
    name=$(printf '%s' "$1" | sed 's/[][\.*^$\\]/\\&/g')
    listing=$("$POS_NETCTL" apps 2>/dev/null) || return 1
    grep -Eq "^$2 +unit:$name +(not )?running" <<< "$listing"
}

# 0: a change is on trial; 1: none is; 2: the service could not be asked.
network_change_on_trial() {
    local status
    status=$("$POS_NETCTL" status 2>/dev/null) || return 2
    [ -n "$status" ] || return 2
    if grep -q 'UNCONFIRMED' <<< "$status"; then return 0; fi
    return 1
}

# The terminal tabs of the user behind sudo that are open now, other than UNIT: one unit
# name per line. Whoever works in one tab types `sudo` in another.
network_other_tabs() {     # UNIT
    pos_python -c 'import sys
from privacyos_netpolicyd.ports import ScopeApps
uid = int(sys.argv[2]) if sys.argv[2].isdigit() else None
for unit in ScopeApps().terminal_tabs(uid):
    if unit != sys.argv[1]:
        print(unit)' "$1" "${SUDO_UID:-$(id -u)}" 2>/dev/null || true
}

network_unit_in_rules() {     # UNIT — is its control group in the sets the kernel holds?
    local rules
    rules=$(nft list table inet privacyos 2>/dev/null) || return 1
    grep -qF -- "$1" <<< "$rules"
}

# What the profile's configuration says about permissions after a restart of the computer.
network_keeps_permissions() {     # PROFILE
    [ "$(pos_python -c 'import sys
from privacyos import config
from privacyos_netpolicyd import settings
print("yes" if settings.from_config(config.load_config(sys.argv[1]), dns_source=list)["keep_permissions"] else "no")' "$1" 2>/dev/null)" = yes ]
}

# Called as a plain statement (never as "f || …", inside which the shell ignores a failing
# step). A refusal ends the installer with its own sentence; a step that fails ends it
# through the ERR trap, which then says what this function left behind.
network_enforce_from_boot() {     # PROFILE
    local profile=$1 mode=controlled unit before _enforced after enforced findable=0 after_restart would
    local others=() units=() missing=() tab trial given=0
    POS_CURRENT_STEP='looking at what is in force'
    [ "$profile" != production ] \
        || die "The production profile already enforces from the start of the computer; this is for the development profile. Nothing was changed." "$POS_E_USAGE"
    read -r before _enforced <<< "$(network_running_state)" || true       # empty: no service answers
    case "$before" in
        ''|none|controlled) ;;
        *)  die "Mode '$before' is in force. This sets the computer up for Controlled Internet: switch to it (privacy-os-netctl mode controlled) or switch enforcement off (privacy-os-netctl off) first. Nothing was changed." ;;
    esac
    if [ -n "$before" ]; then
        if network_change_on_trial; then trial=0; else trial=$?; fi
        case "$trial" in
            0)  die "A change of mode is on trial: keep it or undo it first (privacy-os-netctl confirm / revert). Nothing was changed." ;;
            1)  ;;
            *)  die "The service could not be asked whether a change of mode is on trial (privacy-os-netctl status gave no answer). Nothing was changed." ;;
        esac
    fi
    # Rules of ours in the kernel with no mode in force were left by an earlier run. The
    # service takes such rules over when it starts, in the stricter of what they are and
    # what is configured: not what this command says it sets up.
    if [ "$before" != controlled ] && network_rules_loaded; then
        die "Firewall rules named 'privacyos' are loaded although no mode is in force: left by an earlier run. The service would take them over when it starts, possibly in a stricter mode than this sets up. Remove them first: sudo /usr/lib/privacy-os/privacy-os-rollback   Nothing was changed."
    fi
    would=$(network_boot_mode_with "$mode" "$profile" || true)
    if [ "$would" != "$mode" ]; then
        die "The '$profile' profile would not start in Controlled Internet with this setting (${would:+it would start in '$would'}${would:-its configuration is not valid}). Your own $(dirname "$POS_NETWORK_INSTALLER_CONFIG")/local.yaml is read after the installer's setting and wins: look at network.boot_mode and network.strict_boot there. Nothing was changed."
    fi
    unit=$(network_invoking_unit)
    if [ -n "$unit" ] && network_unit_findable "$unit"; then findable=1; units+=("$unit"); fi
    # Whoever works in one tab types `sudo` in another: the other tabs open now.
    while IFS= read -r tab; do
        if [ -n "$tab" ]; then others+=("$tab"); fi
    done < <(network_other_tabs "$unit")
    if [ "$POS_KEEP_OPEN_TABS" = 1 ] && [ "${#others[@]}" -gt 0 ]; then units+=("${others[@]}"); fi
    if network_keeps_permissions "$profile"; then
        after_restart="permissions given without an end are on record again (permissions_persist_across_reboot is on in your configuration); everything else is blocked until you give it one"
    else
        after_restart="no permission is on record: whatever has none is blocked until you give it one"
    fi

    step "What this does"
    info "Makes this computer start with everything blocked. Controlled Internet is enforced as soon"
    info "as the policy service starts: in a moment, and at every start of the computer, before the"
    info "network comes up. After a restart $after_restart."
    info "At every start of the computer every radio is switched off as well (Wi-Fi, Bluetooth, mobile"
    info "broadband and any other with a kill switch) and stays off until you switch it on. Not now:"
    info "the radios you are using stay as they are."
    info "And, unless a MAC address policy is set already, networks are joined with a randomised MAC"
    info "address from now on, not the adapter's own."
    if [ "$findable" = 1 ] && [ -n "$before" ]; then
        info "First the terminal you are in is given internet access ($unit),"
        info "then the service is brought up to date and restarted once: the terminal keeps its connection."
    elif [ "$findable" = 1 ]; then
        info "No policy service is running yet. It is installed and started, and then the terminal you"
        info "are in is given internet access ($unit): it is offline for a moment in between."
    else
        warn "What this was started from is not a terminal tab the service can find (a text console, a remote login, a script): once Controlled Internet is enforced it will be offline. Local commands keep working, and so does: sudo privacy-os-netctl off"
        if [ "$POS_ASSUME_YES" = 1 ] && [ "$POS_OFFLINE_OK" != 1 ]; then
            die "Not done on the strength of --yes. Start it from a terminal tab on the desktop, or say --even-if-offline. Nothing was changed."
        fi
    fi
    if [ "${#others[@]}" -gt 0 ]; then
        if [ "$POS_KEEP_OPEN_TABS" = 1 ]; then
            info "The other terminal tabs open now are given internet access as well (--keep-open-tabs):"
        else
            warn "${#others[@]} other terminal tab(s) are open now and will be OFFLINE once this is enforced, with whatever runs in them:"
        fi
        for tab in "${others[@]}"; do info "    $tab"; done
        if [ "$POS_KEEP_OPEN_TABS" != 1 ]; then
            info "To keep them online as well, start this again with --keep-open-tabs. Afterwards a tab gets"
            info "its permission from inside it: privacy-os-netctl grant-this-terminal internet"
        fi
    fi
    info "There is no trial for this change: it stays until you change it."
    info "The way back:  sudo ./install.sh --start-open   and, for the mode in force:  privacy-os-netctl off"
    confirm "Enforce Controlled Internet now and at every start of this computer?" \
        || { info "Cancelled; nothing was changed."; exit 0; }

    # 1. The permissions, where a service is there to take them — before anything else changes.
    POS_CURRENT_STEP='giving the terminal its permission'
    if [ "${#units[@]}" -gt 0 ] && [ -n "$before" ]; then
        for tab in "${units[@]}"; do
            if [ "$POS_DRY_RUN" = 1 ]; then
                info "[dry-run] give unit:$tab internet access"
            elif network_grant "unit:$tab" internet && network_permission_on_record "$tab" internet; then
                if [ "$tab" = "$unit" ]; then
                    info "This terminal has internet access on record: unit:$tab"
                else
                    info "Also on record with internet access: unit:$tab"
                fi
                given=$((given + 1))
            elif [ "$given" -gt 0 ]; then
                die "unit:$tab could not be given a permission by the running service. The $given given before it stay on record (privacy-os-netctl apps). Nothing else was changed."
            else
                die "The terminal you are in could not be given a permission by the running service. Nothing else was changed."
            fi
        done
    fi

    # 2. The setting, 3. this version's files and the one restart.
    step "Starting in Controlled Internet from now on"
    POS_CURRENT_STEP='writing the start mode'
    network_write_start_mode "$mode" "$profile"
    if [ "$POS_DRY_RUN" != 1 ]; then
        POS_FAILURE_NOTE="The setting is written ($POS_NETWORK_INSTALLER_CONFIG). If this version's files were put in place, the service enforces Controlled Internet the next time it starts, and the default deny before the network comes up may already be enabled for the next start of the computer. To take both back: sudo ./install.sh --start-open   To stop enforcing now, if the service answers: sudo privacy-os-netctl off"
    fi
    POS_CURRENT_STEP='bringing the service up to date'
    network_stage_files "" "$profile"
    if [ "$POS_DRY_RUN" = 1 ]; then
        POS_BOOT_MODE_WILL_BE=$mode
        network_activate "$profile"
        POS_BOOT_MODE_WILL_BE=''
        info "[dry-run] the service then enforces Controlled Internet at once, and at every start of the computer"
        network_mac_policy_at_setup "$profile"
        return 0
    fi
    POS_CURRENT_STEP='restarting the service'
    network_activate "$profile"
    POS_CURRENT_STEP='looking at what the service enforces'
    if [ "${#units[@]}" -gt 0 ] && [ -z "$before" ]; then
        for tab in "${units[@]}"; do
            network_grant "unit:$tab" internet \
                || warn "unit:$tab could not be given a permission: it is offline now. From inside it: privacy-os-netctl grant-this-terminal internet"
        done
    fi

    read -r after enforced <<< "$(network_running_state)" || true
    if [ "$after" != "$mode" ] || [ "$enforced" != yes ]; then
        error "The service does not report Controlled Internet as enforced (mode: ${after:-no answer}, enforced: ${enforced:-unknown})."
        info  "The setting is written: the service enforces it the next time it starts. Meanwhile it may"
        info  "hold a stricter set of rules than asked for: this terminal may be offline."
        info  "Look at:               privacy-os-netctl status"
        info  "Stop enforcing now:    sudo privacy-os-netctl off"
        info  "Take the setting back: sudo ./install.sh --start-open"
        exit 1
    fi
    POS_FAILURE_NOTE=''
    printf '\n    The service is running and enforces: mode %s, enforced: %s.\n' "$after" "$enforced"
    if [ "${#units[@]}" -gt 0 ]; then
        for tab in "${units[@]}"; do
            if ! network_unit_in_rules "$tab"; then
                # Its permission did not come through the restart (the earlier service's state
                # was not taken over): given again, by the one who can.
                network_grant "unit:$tab" internet || true
            fi
            if ! network_unit_in_rules "$tab"; then missing+=("$tab"); fi
        done
        if [ "${#missing[@]}" -eq 0 ] && [ "${#units[@]}" -eq 1 ] && [ "$findable" = 1 ]; then
            info "This terminal is in the rules the kernel holds: it stays online."
        elif [ "${#missing[@]}" -eq 0 ]; then
            info "${#units[@]} terminal tabs are in the rules the kernel holds: they stay online."
        elif [ "${#units[@]}" -eq 1 ] && [ "$findable" = 1 ]; then
            warn "This terminal is NOT in the rules the kernel holds. If it is offline:  privacy-os-netctl grant-this-terminal internet   or:  sudo privacy-os-netctl off"
        else
            warn "NOT in the rules the kernel holds: ${missing[*]}. From inside such a tab:  privacy-os-netctl grant-this-terminal internet   or, for everything:  sudo privacy-os-netctl off"
        fi
    fi
    if [ "$findable" != 1 ]; then
        info "What this was started from has no permission: it is offline now."
    fi
    if [ "${#others[@]}" -gt 0 ] && [ "$POS_KEEP_OPEN_TABS" != 1 ]; then
        info "The other open terminal tabs have none either. From inside one: privacy-os-netctl grant-this-terminal internet"
    fi
    POS_CURRENT_STEP='setting the MAC address policy'
    network_mac_policy_at_setup "$profile"
    cat <<TEXT

    From now on, and after every start of this computer:
      - after a restart $after_restart
      - radios:          all are off after a restart, like airplane mode; switch on what you need
                         (the system menu, the panel, or  privacy-os-netctl radio wifi on)
      - MAC addresses:   what the policy is:  privacy-os-netctl mac   (or the MAC Randomization page)
      - a terminal:      privacy-os-netctl grant-this-terminal internet
      - an application:  the Applications page, or  privacy-os-netctl grant NAME internet
      - who has one:     privacy-os-netctl apps
      - updates:         privacy-os-netctl maintenance 30

    The way back:  sudo ./install.sh --start-open      (start open again)
                   privacy-os-netctl off               (stop enforcing now; the next start of the
                                                        service or the computer enforces again)
    If nothing answers:  sudo /usr/lib/privacy-os/privacy-os-rollback   (works from a text console:
                         nothing is blocked or enforced any more until a mode is chosen or the
                         computer restarts; it says which radio is off and how to switch it on)
TEXT
}

# The last word of the whole command, after the desktop part of the user behind sudo has
# said its own (which ends, truthfully for that part alone, with "no firewall rule was changed").
network_enforce_from_boot_closing() {
    step "Done"
    info "The system part: Controlled Internet is enforced now and at every start of this computer"
    info "(what was said above, before the desktop part, stands)."
    info "The desktop part of ${SUDO_USER:-this user} was brought up to date; its closing line is about that part alone."
}

# The way back: start with nothing enforced again. Only the start changes: the service is
# not restarted and the mode in force stays until it is switched off.
#
# It has to work on a machine that is not in good order — a configuration that is not
# valid is the very state in which the service does not start and nothing lifts the rules
# loaded before the network. So it asks for little: the list of installed files, and the
# two things it changes.
network_start_open() {     # PROFILE
    local profile=$1 without
    POS_CURRENT_STEP='opening the start of the computer'
    [ "$profile" != production ] \
        || die "The production profile always enforces from the start of the computer. To leave it: sudo ./install.sh --rollback. Nothing was changed." "$POS_E_USAGE"
    [ -e "$POS_SYSTEM_LIST" ] || die "The network backend is not installed: there is nothing to change."
    without=$(network_boot_mode_with '' "$profile" || true)      # the start without the installer's setting
    step "What this does"
    case "$without" in
        none)
            info "From the next start of this computer nothing is enforced until you choose a mode, as the"
            info "'$profile' profile is shipped: no rule is loaded before the network comes up." ;;
        '')
            warn "Your own $(dirname "$POS_NETWORK_INSTALLER_CONFIG")/local.yaml is not a valid configuration: the policy service does not start on it, and nothing would lift the rules loaded before the network comes up."
            info "Those rules are no longer loaded at the start of the computer, and the installer's setting is"
            info "removed. Once your file is in order the '$profile' profile starts as that file says." ;;
        *)
            warn "Your own $(dirname "$POS_NETWORK_INSTALLER_CONFIG")/local.yaml asks for '$without' at start: that is yours and stays."
            info "Only the installer's setting is removed: the computer keeps starting in '$without', with the"
            info "default deny before the network, until you take network.boot_mode (or strict_boot) out of that file." ;;
    esac
    info "The service is not restarted: the mode in force now stays until you switch it off"
    info "(privacy-os-netctl off)."
    confirm "Go on?" || { info "Cancelled; nothing was changed."; exit 0; }
    step "Removing the installer's start setting"
    # The early ruleset first: if it cannot be switched off, the setting stays, and the
    # computer starts as it did — never with those rules loaded and no mode configured
    # to take their place.
    case "$without" in
        none|'')
            run systemctl disable "$POS_BOOT_UNIT" \
                || die "$POS_BOOT_UNIT could not be disabled. Nothing was changed: this computer still starts in Controlled Internet." ;;
    esac
    network_remove_start_mode
    if [ "$POS_DRY_RUN" = 1 ]; then return 0; fi
    case "$without" in
        none)
            cat <<'TEXT'

    This computer starts open again: no rule is loaded before the network comes up, and the
    service enforces nothing at its start.
    The mode in force right now stays until you switch it off:

        privacy-os-netctl status
        privacy-os-netctl off
TEXT
            ;;
        '')
            info "Done. Whether a mode is in force right now: privacy-os-netctl status   Switch it off: sudo privacy-os-netctl off" ;;
        *)
            info "Done. This computer keeps starting in '$without', as your own file asks." ;;
    esac
}

network_next_steps() {     # [PROFILE]
    local mode enforced seconds trial undo keep before=${POS_NETWORK_MODE_BEFORE:-}
    read -r mode enforced <<< "$(network_running_state)" || true
    seconds=$(network_trial_seconds ${1:+"$1"} || true)
    case "$seconds" in
        0)  trial="takes effect at once"
            keep=''
            undo="In this profile a change of mode takes effect at once and stays until you
    change it again: nothing undoes it by itself." ;;
        ''|*[!0-9]*)
            trial="see: privacy-os-netctl status"
            keep=$'\n        privacy-os-netctl confirm                         # if it is on trial: keep it …\n        privacy-os-netctl revert                          # … or undo it at once'
            undo="Whether a change of mode is on trial, and for how long, is shown by
    privacy-os-netctl status." ;;
        *)  trial="on trial for $seconds seconds"
            keep=$'\n        privacy-os-netctl confirm                         # keep it …\n        privacy-os-netctl revert                          # … or undo it at once'
            undo="A change of mode is on trial for $seconds seconds and undoes itself without
    \"privacy-os-netctl confirm\"." ;;
    esac
    case "$mode" in
        none)
            cat <<TEXT

    The service is running and enforces NOTHING yet (mode: none).
    Your connection is unchanged.

    When you want to try a mode — you, not the installer, decide when:

        privacy-os-netctl status
        privacy-os-netctl grant-this-terminal internet    # keep this terminal online first
        privacy-os-netctl mode controlled                 # $trial$keep

    $undo
TEXT
            ;;
        '')
            cat <<'TEXT'

    The service was started, but does not answer yet. What it enforces is
    not known to this installer; ask it:

        privacy-os-netctl status
TEXT
            ;;
        *)
            if [ "$mode" = "$before" ]; then
                printf '\n    The service is running and has taken up what was in force before:\n    mode %s, enforced: %s.\n' "$mode" "${enforced:-unknown}"
            else
                printf '\n    The service is running and enforces: mode %s, enforced: %s.\n' "$mode" "${enforced:-unknown}"
            fi
            [ "$enforced" = yes ] || cat <<'TEXT'
    The service has NOT confirmed that this mode is enforced. Look at
    "privacy-os-netctl status" before relying on it.
TEXT
            cat <<TEXT

        privacy-os-netctl status          # the mode in force
        privacy-os-netctl apps            # who holds a permission

    $undo
TEXT
            ;;
    esac
    cat <<'TEXT'

    If anything goes wrong, from any terminal or TTY (Ctrl+Alt+F3):

        sudo /usr/lib/privacy-os/privacy-os-rollback

    Details: docs/RECOVERY.md
TEXT
}
