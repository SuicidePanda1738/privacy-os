#!/usr/bin/env bash
# Privacy OS — uninstall.
#
#   ./uninstall.sh            remove the preview/desktop installation of the current user
#   sudo ./uninstall.sh       remove system components, then the invoking user's desktop
#
# Options: --dry-run, --yes, --purge (also delete backups, logs and audit reports), --help
#
# Order: desktop settings are restored from the manifest first, then installed
# files are removed. Backups are kept unless --purge is given.

# Also when started through a link; and without its library a script must not run on.
POS_ROOT=$(cd "$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")" && pwd)
# shellcheck source=modules/lib.sh
. "$POS_ROOT/modules/lib.sh" || { echo "$0: cannot load $POS_ROOT/modules/lib.sh" >&2; exit 1; }
for module in rollback desktop network privacy; do
    # shellcheck source=/dev/null
    . "$POS_ROOT/modules/$module.sh"
done

PURGE=0
while [ $# -gt 0 ]; do
    case "$1" in
        --dry-run) POS_DRY_RUN=1 ;;
        --yes|-y)  POS_ASSUME_YES=1 ;;
        --purge)   PURGE=1 ;;
        --help|-h) sed -n '2,11p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; exit 0 ;;
        *) die "unknown option: $1" "$POS_E_USAGE" ;;
    esac
    shift
done

pos_user_paths
pos_trap

if [ "$(id -u)" -eq 0 ]; then
    pos_lock
    confirm_system_removal || { info "Cancelled; nothing was changed."; exit 0; }
    pos_start_log uninstall
    rollback_system
    if [ -n "${SUDO_USER:-}" ]; then
        step "Uninstalling the desktop components of $SUDO_USER"
        args=()
        [ "$POS_DRY_RUN" = 1 ] && args+=(--dry-run)
        [ "$PURGE" = 1 ] && args+=(--purge)
        as_invoking_user "$POS_ROOT/uninstall.sh" --yes "${args[@]}" \
            || die "could not uninstall for $SUDO_USER; run ./uninstall.sh as that user"
    else
        info "Desktop components are per user: run ./uninstall.sh as the desktop user."
    fi
    exit 0
fi

if [ ! -f "$POS_FILE_LIST" ] && [ ! -f "$POS_USER_STATE/desktop/manifest.json" ] && ! privacy_user_applied; then
    info "Privacy OS is not installed for this user; nothing to do."
    exit 0
fi

had_desktop=0
if [ -f "$POS_FILE_LIST" ] || [ -f "$POS_USER_STATE/desktop/manifest.json" ]; then had_desktop=1; fi

confirm "Remove Privacy OS desktop components and restore previous desktop settings?" \
    || { info "Cancelled."; exit 0; }

pos_lock
pos_start_log uninstall
# Before anything of its record can be purged: the per-user privacy settings go back. If
# that fails the rest is still removed — and the record stays, whatever --purge says:
# it is the only description of what is still changed.
revert_failed=0
privacy_user_revert || revert_failed=$?
rollback_desktop
desktop_remove_files

if [ "$PURGE" = 1 ] && [ "$revert_failed" != 0 ]; then
    warn "not purged: $POS_USER_STATE still holds the record of privacy settings that could not be reverted"
elif [ "$PURGE" = 1 ]; then
    step "Purging backups, logs and reports"
    if [ "$POS_DRY_RUN" = 1 ]; then
        info "[dry-run] remove $POS_USER_STATE"
    else
        POS_LOG_FILE=''
        rm -rf -- "$POS_USER_STATE"
        rm -f -- "$POS_USER_CONFIG/theme.yaml" "$POS_USER_CONFIG/local.yaml"
        rmdir "$POS_USER_CONFIG" 2>/dev/null || true
    fi
else
    info "Backups, logs and reports are kept in $POS_USER_STATE (remove with --purge)."
fi

if [ "$POS_DRY_RUN" = 1 ]; then
    step "Dry run complete: nothing was changed."
elif [ "$had_desktop" = 1 ]; then
    step "Privacy OS desktop components removed."
    info "The panel extension stays loaded in the running shell until you log out;"
    info "it is already disabled and will not load again."
elif [ "$revert_failed" = 0 ]; then
    step "Done: your per-user privacy settings were the only thing installed for you."
fi
case "$revert_failed" in
    0)  ;;
    2)  die "the record of your per-user privacy settings cannot be read: nothing was reverted from it, and it was not removed. It has to be dealt with by hand (see above): $POS_USER_STATE/privacy" ;;
    *)  die "your per-user privacy settings were not fully reverted (see above); try again: ./install.sh --privacy --user-part --revert" ;;
esac
