#!/usr/bin/env bash
# Privacy OS — update an existing installation from this source tree.
#
#   sudo ./update.sh          update system components, then the invoking user's desktop
#   ./update.sh               update the desktop components of the current user
#
# Options: --dry-run, --yes (answer the installer's questions with yes), --help
#
# Re-runs the installer for the profile that is already installed. Installation
# is idempotent: the pre-install state recorded for rollback is kept, so an
# update never overwrites what a later rollback should restore.

# Also when started through a link; and without its library a script must not run on.
POS_ROOT=$(cd "$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")" && pwd)
# shellcheck source=modules/lib.sh
. "$POS_ROOT/modules/lib.sh" || { echo "$0: cannot load $POS_ROOT/modules/lib.sh" >&2; exit 1; }

ARGS=()
while [ $# -gt 0 ]; do
    case "$1" in
        --dry-run) POS_DRY_RUN=1; ARGS+=(--dry-run) ;;
        --yes|-y)  POS_ASSUME_YES=1; ARGS+=(--yes) ;;
        --help|-h) sed -n '2,12p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; exit 0 ;;
        *) die "unknown option: $1" "$POS_E_USAGE" ;;
    esac
    shift
done

pos_user_paths

if [ "$(id -u)" -eq 0 ]; then
    if [ -e /etc/privacy-os/profile ]; then
        installed=$(cat /etc/privacy-os/profile)
        mode=$(update_system_mode "$installed") \
            || die "unknown system profile '$installed' in /etc/privacy-os/profile"
        step "Updating the '$installed' system installation to version $POS_VERSION"
        "$POS_ROOT/install.sh" "$mode" "${ARGS[@]}"
        if [ -n "${SUDO_USER:-}" ] && [ "${SUDO_UID:-0}" != 0 ] && [ "$mode" != --production ]; then
            as_invoking_user "$POS_ROOT/update.sh" "${ARGS[@]}" \
                || info "No desktop components were updated for $SUDO_USER."
        fi
        exit 0
    fi
    info "No system profile is installed; updating the desktop components only."
    [ -n "${SUDO_USER:-}" ] || die "run ./update.sh as the desktop user" "$POS_E_PRIVILEGE"
    as_invoking_user "$POS_ROOT/update.sh" "${ARGS[@]}"
    exit $?
fi

# This user's own desktop installation — not the machine's system profile, which says
# nothing about it. Updating never installs the desktop for someone who did not have it.
if ! pos_python -c 'import sys; from privacyos import paths; sys.exit(0 if paths.user_desktop_installed() else 1)'; then
    if pos_python -c 'import sys; from privacyos import paths; sys.exit(0 if paths.user_files_installed() else 1)'; then
        # Settings rolled back, files still there. Updating would apply the desktop again,
        # which is not what a rollback asked for: said, not done.
        die "The desktop settings of this user were rolled back; the application and extension files are still installed. To apply the desktop again with this version: ./install.sh --desktop   To remove the files: ./uninstall.sh"
    fi
    die "The Privacy OS desktop is not installed for this user; nothing to update. Install it with ./install.sh --desktop"
fi
profile=$(pos_python -c 'from privacyos import paths; print(paths.current_profile() or "preview")')

step "Updating the '$profile' installation to version $POS_VERSION"
exec "$POS_ROOT/install.sh" --desktop "${ARGS[@]}"
