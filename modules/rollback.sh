# shellcheck shell=bash
# Rollback: put configuration back to what it was before installation.
# Software files stay in place; ./uninstall.sh removes them as well.

rollback_desktop() {
    POS_CURRENT_STEP='desktop rollback'
    if [ ! -f "$POS_USER_STATE/desktop/manifest.json" ]; then
        info "No desktop changes are recorded for this user; nothing to roll back."
        return 0
    fi
    step "Restoring desktop settings"
    local tool="$POS_ROOT/tools/desktop-apply.py" args=(restore)
    [ "$POS_DRY_RUN" = 1 ] && args+=(--dry-run)
    # Use the installed copy when the source tree is gone or moved.
    [ -x "$tool" ] || tool="$POS_USER_DATA/tools/desktop-apply.py"
    if python3 "$tool" "${args[@]}" | sed 's/^/    /'; then
        info "Backups are kept in $POS_USER_STATE/backups for manual recovery."
        if [ "$POS_DRY_RUN" != 1 ]; then rm -f "$POS_USER_STATE/backups/original"; fi
    else
        if [ -e "$POS_USER_STATE/backups/original" ]; then
            die "desktop rollback failed; restore manually from $POS_USER_STATE/backups/original — the desktop as it was before Privacy OS (see README.txt there)"
        fi
        die "desktop rollback failed; snapshots of the desktop are in $POS_USER_STATE/backups, one per installation — the oldest is the nearest to the desktop before Privacy OS (see README.txt there)"
    fi
}

# Removing the system part takes the firewall away. Say what goes, and ask
# (--yes answers for a script; a dry run does not ask).
confirm_system_removal() {
    local parts=() list
    if network_installed; then parts+=("the network policy service and its firewall rules"); fi
    if privacy_applied; then parts+=("privacy hardening"); fi
    if desktop_system_installed; then parts+=("the system-wide desktop defaults"); fi
    if [ "${#parts[@]}" -eq 0 ]; then return 0; fi
    list=$(printf '%s, ' "${parts[@]}")
    confirm "This removes ${list%, } from this computer. (To put back only your own desktop settings: ./install.sh --rollback without sudo.) Continue?"
}

# The firewall and the service go first: whatever else goes wrong afterwards, the
# network is back. Each part is attempted even if another one failed, and a failure
# is reported at the end instead of stopping the rest.
rollback_system() {
    local failed=()
    if network_installed; then
        ( network_remove ) || failed+=("the network policy backend")
    elif [ -e /etc/privacy-os/profile ]; then
        warn "a system profile marker exists but no backend file list; nothing was removed."
    elif ! privacy_applied && ! desktop_system_installed; then
        info "No system-level Privacy OS configuration is installed; nothing to roll back."
    fi
    if privacy_applied; then
        ( privacy_revert ) || failed+=("privacy hardening")
    fi
    # After the hardening took back its own: what the service wrote at somebody's request.
    ( network_remove_mac_policy ) || failed+=("the MAC address policy")
    if desktop_system_installed; then
        ( desktop_system_remove ) || failed+=("the system-wide desktop")
    fi
    if [ "${#failed[@]}" -gt 0 ]; then
        local list
        list=$(printf '%s, ' "${failed[@]}")
        die "not everything could be rolled back: ${list%, }. See the messages above; docs/RECOVERY.md has the manual steps."
    fi
}
