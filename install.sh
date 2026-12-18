#!/usr/bin/env bash
# Privacy OS — master installer.
#
#   ./install.sh --inspect            read-only report about this machine
#   ./install.sh --preview            desktop, panel and control app for the current user
#   ./install.sh --desktop            (re)build and apply the desktop only
#   sudo ./install.sh --desktop --system   the desktop as default for every user
#   sudo ./install.sh --audit         read-only privacy audit report
#   ./install.sh --rollback           put your own desktop settings back, and your own privacy
#                                     settings if --privacy changed any; nothing of the system
#   sudo ./install.sh --rollback      also remove the network backend with its firewall rules,
#                                     privacy hardening and the system-wide desktop; asks first
#
#   sudo ./install.sh --development   desktop + network backend; enforces nothing by itself
#   sudo ./install.sh --network       network backend only; enforces nothing by itself
#   sudo ./install.sh --production    backend enforcing from boot + hardening; asks for a typed word
#   sudo ./install.sh --privacy       privacy hardening of chosen components (see below)
#   sudo ./install.sh --enforce-from-boot   development profile: start with everything blocked.
#                                     Gives the terminal you are in a permission, updates the
#                                     service, then enforces Controlled Internet at once and at
#                                     every start of the computer, before the network comes up
#                                     (--keep-open-tabs: the other terminal tabs open now get
#                                     a permission too, so that what runs in them stays online;
#                                     --even-if-offline: also from a text console or a remote
#                                     login, which no permission can keep online)
#   sudo ./install.sh --start-open    the way back: start with nothing enforced again (the mode
#                                     in force stays until: privacy-os-netctl off). Needs
#                                     nothing but itself: it also works on a machine whose
#                                     configuration is not valid
#   ./install.sh --first-run          show the first-run assistant for the current user
#
# Options: --dry-run (show what would happen, change nothing), --yes, --full, --help,
# --keep-open-tabs and --even-if-offline (with --enforce-from-boot)
# With --privacy: --only a,b | --level standard|strict | --revert. Without one of
# them --privacy only lists what could be restricted. --user-part (no sudo) does
# just the per-user settings; a sudo run does it for the invoking user itself.
#
# Desktop configuration always runs as the desktop user, never as root. The
# network backend is installed with no mode active: restrictive modes are
# switched on later, by you, and undo themselves unless confirmed.
# --production is the exception: it enforces from the moment it is installed,
# and its changes of mode are final.

# Also when started through a link; and without its library a script must not run on.
POS_ROOT=$(cd "$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")" && pwd)
# shellcheck source=modules/lib.sh
. "$POS_ROOT/modules/lib.sh" || { echo "$0: cannot load $POS_ROOT/modules/lib.sh" >&2; exit 1; }
for module in preflight dependencies backup rollback desktop network privacy production; do
    # shellcheck source=/dev/null
    . "$POS_ROOT/modules/$module.sh"
done

# The comment block at the top of this file, however long it is.
usage() { awk 'NR > 1 && /^#/ { sub(/^# ?/, ""); print; next } NR > 1 { exit }' "${BASH_SOURCE[0]}"; }

MODE=''
INSPECT_FULL=0
PRIVACY_ONLY='' PRIVACY_LEVEL='' PRIVACY_REVERT=0 PRIVACY_USER=0
DESKTOP_SYSTEM=0
set_mode() {
    [ -z "$MODE" ] || die "choose one mode: --$MODE and --$1 were both given" "$POS_E_USAGE"
    MODE=$1
}
while [ $# -gt 0 ]; do
    case "$1" in
        --inspect|--preview|--desktop|--development|--production|--privacy|--network|--first-run|--audit|--rollback|--enforce-from-boot|--start-open)
            set_mode "${1#--}" ;;
        --even-if-offline) POS_OFFLINE_OK=1 ;;      # with --enforce-from-boot (see above)
        --keep-open-tabs)  POS_KEEP_OPEN_TABS=1 ;;  # with --enforce-from-boot (see above)
        --dry-run) POS_DRY_RUN=1 ;;
        --yes|-y)  POS_ASSUME_YES=1 ;;
        --full)    INSPECT_FULL=1 ;;
        --only)    [ $# -ge 2 ] || die "--only needs a list of component ids" "$POS_E_USAGE"
                   PRIVACY_ONLY=$2; shift ;;
        --level)   [ $# -ge 2 ] || die "--level needs standard or strict" "$POS_E_USAGE"
                   PRIVACY_LEVEL=$2; shift ;;
        --revert)  PRIVACY_REVERT=1 ;;
        --user-part) PRIVACY_USER=1 ;;
        --system)  DESKTOP_SYSTEM=1 ;;
        --help|-h) usage; exit 0 ;;
        *) usage >&2; die "unknown option: $1" "$POS_E_USAGE" ;;
    esac
    shift
done

# "--dry-run" on its own previews the profile that is installed, or the
# preview profile when nothing is installed yet.
if [ -z "$MODE" ]; then
    [ "$POS_DRY_RUN" = 1 ] || { usage >&2; exit "$POS_E_USAGE"; }
    MODE=$(pos_python -c 'from privacyos import paths; print(paths.current_profile() or "preview")')
    info "No mode given: showing a dry run of the '$MODE' profile."
fi

pos_user_paths
pos_trap

install_desktop() {     # $1 = profile recorded for the user
    require_user "--$MODE"
    pos_lock
    pos_start_log install "--$MODE"
    preflight "$MODE"
    check_dependencies preview
    desktop_check_extensions_switch || { info "Cancelled; nothing was changed."; exit 0; }
    backup_desktop
    desktop_build
    desktop_install_files
    desktop_set_profile "$1"
    desktop_apply_settings
    if [ "$POS_DRY_RUN" = 1 ]; then
        step "Dry run complete: nothing was changed."
    else
        step "Verifying"
        "$POS_ROOT/tools/privacy-os-check" --desktop | sed 's/^/    /' || true
        desktop_next_steps
        [ -n "$POS_LOG_FILE" ] && info "Log: $POS_LOG_FILE"
    fi
}

install_network() {     # $1 = profile written to /etc/privacy-os/profile
    [ "$POS_DRY_RUN" = 1 ] || require_root "--$MODE"      # a dry run changes nothing and needs no root
    pos_lock
    pos_start_log install "--$MODE"
    preflight "$MODE"
    check_dependencies network
    step "What this does"
    network_intro "$1"
    confirm "Install the network policy backend?" || { info "Cancelled; nothing was changed."; exit 0; }
    network_stage_files "" "$1"
    network_activate "$1"                      # a plain statement: inside "f || exit" a failing step is ignored
    if [ "$POS_DRY_RUN" = 1 ]; then
        step "Dry run complete: nothing was changed."
    else
        network_next_steps "$1"
        [ -n "$POS_LOG_FILE" ] && info "Log: $POS_LOG_FILE"
    fi
}

# In a dry run under sudo the desktop part is shown through the invoking user.
desktop_dry_run_from_root() {
    if [ "$(id -u)" -eq 0 ]; then
        info "Desktop configuration runs as the desktop user; showing that part as ${SUDO_USER:-the user}:"
        as_invoking_user "$POS_ROOT/install.sh" "--$MODE" --dry-run \
            || warn "cannot reach the invoking user's session; run ./install.sh --$MODE --dry-run without sudo."
        exit 0
    fi
}

case "$MODE" in
    inspect)
        args=()
        [ "$INSPECT_FULL" = 1 ] && args+=(--full)
        pos_python -m privacyos.inspect_report "${args[@]}"
        ;;

    preview)
        [ "$POS_DRY_RUN" = 1 ] && desktop_dry_run_from_root
        install_desktop preview
        ;;

    desktop)
        if [ "$DESKTOP_SYSTEM" = 1 ]; then
            # The desktop for every user of the computer (files under /usr, system defaults).
            [ "$POS_DRY_RUN" = 1 ] || require_root "--desktop --system"
            pos_lock
            pos_start_log install "--desktop --system"
            preflight desktop
            [ "$POS_DRY_RUN" = 1 ] || confirm "Install the desktop as the default for every user of this computer?" \
                || { info "Cancelled; nothing was changed."; exit 0; }
            desktop_system_install
            exit 0
        fi
        [ "$POS_DRY_RUN" = 1 ] && desktop_dry_run_from_root
        current=$(pos_python -c 'from privacyos import paths; print(paths.current_profile() or "preview")')
        install_desktop "$current"
        ;;

    audit)
        # Read-only. As root more settings are readable, so fewer are "unverified".
        if [ "$POS_DRY_RUN" = 1 ]; then
            step "Privacy audit (dry run)"
            info "[dry-run] read the system's settings and write the audit report and baseline"
            exit 0
        fi
        pos_start_log audit
        step "Running the privacy audit (read-only)"
        pos_python - <<'PY'
from privacyos import report
from privacyos.probe import services
markdown, data, result = report.write_report()
counts = {}
for component in result["components"]:
    counts[component["state"]] = counts.get(component["state"], 0) + 1
for state, count in sorted(counts.items()):
    print(f"    {services.STATE_TEXT[state]:<24}{count}")
if result["unclassified_timers"]:
    print("    Unclassified timers: " + ", ".join(t["unit"] for t in result["unclassified_timers"]))
session = result["session"]
print("    Session:  " + (f"desktop session of {session['user']}" if session["audited"]
                          else f"NOT AUDITED ({session['reason']}); per-user items are unknown"))
print(f"    Report:   {markdown}")
print(f"    Data:     {data}")
print(f"    Baseline: recorded {result['baseline_generated']}")
PY
        if [ "$(id -u)" -ne 0 ]; then
            info "Run with sudo to also verify settings that only root can read."
        fi
        ;;

    rollback)
        pos_start_log rollback
        if [ "$(id -u)" -eq 0 ]; then
            pos_lock
            confirm_system_removal || { info "Cancelled; nothing was changed."; exit 0; }
            # A system part that fails does not keep the user's own desktop from being put back.
            system_failed=0
            ( rollback_system ) || system_failed=1
            if [ -n "${SUDO_USER:-}" ]; then
                step "Rolling back the desktop of $SUDO_USER"
                args=(--rollback)
                [ "$POS_DRY_RUN" = 1 ] && args+=(--dry-run)
                as_invoking_user "$POS_ROOT/install.sh" "${args[@]}" \
                    || die "desktop rollback for $SUDO_USER failed; run ./install.sh --rollback as that user"
            else
                info "Desktop settings are per user: run ./install.sh --rollback as the desktop user."
            fi
            if [ "$system_failed" = 1 ]; then
                die "the system part was not rolled back completely; see the messages above"
            fi
        else
            pos_lock
            had_manifest=0
            [ -f "$POS_USER_STATE/desktop/manifest.json" ] && had_manifest=1
            rollback_desktop
            privacy_user_revert || warn "your per-user privacy settings were not fully reverted"
            if [ "$had_manifest" = 1 ] && [ "$POS_DRY_RUN" != 1 ]; then
                info "The application and extension files stay installed until ./uninstall.sh is run."
            fi
        fi
        ;;

    network)
        # Keeps the installed profile; a first installation is a development one.
        current=$(pos_python -c 'from privacyos import paths; p = paths.current_profile(); print(p if p in ("development", "production") else "development")')
        install_network "$current"
        ;;

    enforce-from-boot|start-open)
        [ "$POS_DRY_RUN" = 1 ] || require_root "--$MODE"      # a dry run changes nothing and needs no root
        pos_lock
        pos_start_log install "--$MODE"
        # Keeps the installed profile; where nothing is installed yet it is a development one.
        current=$(pos_python -c 'from privacyos import paths; p = paths.current_profile(); print(p if p in ("development", "production") else "development")')
        # Both are called as plain statements: inside "f || exit" the shell would ignore a
        # step that fails. They end the installer themselves where they refuse or fail.
        if [ "$MODE" = start-open ]; then
            # The way back asks for nothing first: no preflight, no dependency check. It has
            # to work on a machine that is not in good order (see network_start_open).
            network_start_open "$current"
            if [ "$POS_DRY_RUN" = 1 ]; then step "Dry run complete: nothing was changed."; fi
            exit 0
        fi
        preflight network
        check_dependencies network
        network_enforce_from_boot "$current"
        if [ "$POS_DRY_RUN" = 1 ]; then
            step "Dry run complete: nothing was changed."
        else
            if [ -n "$POS_LOG_FILE" ]; then info "Log: $POS_LOG_FILE"; fi
            # The desktop part of the user behind sudo, as an update does: the service and
            # what talks to it are then the same version.
            if [ -n "${SUDO_USER:-}" ] && [ "${SUDO_UID:-0}" != 0 ]; then
                POS_CURRENT_STEP="the desktop part of $SUDO_USER"
                POS_FAILURE_NOTE="The system part is done: Controlled Internet is enforced now and at every start of this computer. Only the desktop part of $SUDO_USER was not finished; again, as that user: ./update.sh   The way back for the system part: sudo ./install.sh --start-open"
                step "The system part is done. Now the desktop part of $SUDO_USER"
                args=()
                if [ "$POS_ASSUME_YES" = 1 ]; then args+=(--yes); fi
                as_invoking_user "$POS_ROOT/update.sh" "${args[@]}" \
                    || info "No desktop components were updated for $SUDO_USER."
                POS_FAILURE_NOTE=''
                network_enforce_from_boot_closing
            fi
        fi
        ;;

    development)
        install_network development
        if [ -n "${SUDO_USER:-}" ] && [ "${SUDO_UID:-0}" != 0 ]; then
            step "Desktop components for $SUDO_USER"
            # No --yes on the user's behalf: whether extensions are switched back on as a
            # whole is theirs to answer (unless they said --yes themselves).
            args=(--desktop)
            [ "$POS_ASSUME_YES" = 1 ] && args+=(--yes)
            [ "$POS_DRY_RUN" = 1 ] && args+=(--dry-run)
            as_invoking_user "$POS_ROOT/install.sh" "${args[@]}" \
                || warn "the desktop part did not complete; run ./install.sh --desktop as $SUDO_USER"
        else
            info "Desktop components are per user: run ./install.sh --desktop as the desktop user."
        fi
        ;;

    production)  install_production ;;
    privacy)
        mapfile -t selection < <(privacy_selection "$PRIVACY_ONLY" "$PRIVACY_LEVEL")
        [ -z "$PRIVACY_ONLY$PRIVACY_LEVEL" ] || [ ${#selection[@]} -gt 0 ] || exit "$POS_E_USAGE"
        if [ "$PRIVACY_USER" = 1 ]; then
            require_user "--privacy --user-part"
            if [ "$PRIVACY_REVERT" = 1 ]; then
                step "Reverting per-user privacy settings"
                [ "$POS_DRY_RUN" = 1 ] && { info "[dry-run] revert ${PRIVACY_ONLY:-everything}"; exit 0; }
                privacy_user revert "${selection[@]}" || exit 1
            elif [ ${#selection[@]} -eq 0 ]; then
                die "--user-part needs --only a,b or --level standard|strict" "$POS_E_USAGE"
            elif [ "$POS_DRY_RUN" = 1 ]; then
                step "Per-user privacy settings: plan (dry run)"
                privacy_user plan "${selection[@]}" || exit "$POS_E_USAGE"
            else
                step "Per-user privacy settings"
                privacy_user plan "${selection[@]}" || exit "$POS_E_USAGE"
                confirm "Apply these settings for $(id -un)? They can be reverted." \
                    || { info "Cancelled; nothing was changed."; exit 0; }
                privacy_user apply "${selection[@]}" || exit 1
                info "Undo: ./install.sh --privacy --user-part --revert"
            fi
        elif [ "$PRIVACY_REVERT" = 1 ]; then
            [ "$POS_DRY_RUN" = 1 ] || require_root "--privacy --revert"
            pos_lock
            pos_start_log privacy-revert
            confirm "Revert privacy hardening (${PRIVACY_ONLY:-everything that was applied})?" \
                || { info "Cancelled; nothing was changed."; exit 0; }
            privacy_revert "${selection[@]}"
            privacy_user_handoff revert "${selection[@]}"
        elif [ ${#selection[@]} -eq 0 ]; then
            privacy_overview
        elif [ "$POS_DRY_RUN" = 1 ]; then
            privacy_plan "${selection[@]}" || exit "$POS_E_USAGE"
        else
            require_root "--privacy"
            pos_lock
            pos_start_log privacy "${selection[*]}"
            privacy_apply "${selection[@]}"
            privacy_user_handoff apply "${selection[@]}"
            [ -n "$POS_LOG_FILE" ] && info "Log: $POS_LOG_FILE"
        fi
        ;;
    first-run)
        # The assistant runs in a user's session. Under sudo it is handed to that user.
        if [ "$(id -u)" -eq 0 ]; then
            as_invoking_user "$POS_ROOT/install.sh" --first-run \
                || die "there is no desktop session to show it in; run ./install.sh --first-run as the desktop user"
            exit 0
        fi
        step "First-run assistant"
        if [ "$POS_DRY_RUN" = 1 ]; then
            info "[dry-run] open the assistant for $(id -un); it changes nothing by itself"
        else
            info "Opening the assistant. It changes nothing by itself."
            "$POS_ROOT/tools/privacy-os-control" --first-run --force >/dev/null 2>&1 &
            assistant=$!
            sleep 2
            if ! kill -0 "$assistant" 2>/dev/null && ! wait "$assistant"; then
                die "the assistant did not start; run $POS_ROOT/tools/privacy-os-control --first-run --force to see why"
            fi
        fi
        ;;
esac
