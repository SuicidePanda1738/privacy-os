# shellcheck shell=bash
# Privacy hardening: single components of config/services.yaml, with an exact
# way back. The work is done by lib/privacyos/harden.py; this module is the
# installer's front for it. Nothing is applied unless components are named
# (--only) or a level is asked for (--level).

POS_PRIVACY_MANIFEST=/var/lib/privacy-os/privacy/manifest.json

privacy_applied() { [ -s "$POS_PRIVACY_MANIFEST" ] && grep -q '"actions"' "$POS_PRIVACY_MANIFEST"; }

# privacy_selection ONLY LEVEL  -> prints the arguments for the hardening tool
privacy_selection() {
    [ -n "$1" ] && [ -n "$2" ] && die "use either --only or --level, not both" "$POS_E_USAGE"
    case "$2" in ''|standard|strict) ;; *) die "unknown level: $2 (standard or strict)" "$POS_E_USAGE" ;; esac
    [ -n "$1" ] && printf '%s\n' --only "$1"
    [ -n "$2" ] && printf '%s\n' --level "$2"
    return 0
}

privacy_overview() {
    step "Privacy hardening: what can be restricted"
    pos_python -m privacyos.harden list | sed 's/^/    /'
    cat <<'TEXT'

    Nothing is applied until you choose. Look first, then apply by name:

        ./install.sh --privacy --dry-run --only motd-news,ubuntu-insights
        sudo ./install.sh --privacy --only motd-news,ubuntu-insights
        sudo ./install.sh --privacy --revert --only motd-news      # or --revert alone: everything

    A level applies a whole set: --level standard (telemetry and unsolicited
    callouts) or --level strict (additionally update checks, discovery, sync).
    What each component does and loses: sudo ./install.sh --audit
TEXT
}

# The per-user part: desktop settings, autostart entries, recorded consent.
# Runs as the desktop user, never as root.
privacy_user() {        # privacy_user plan|apply|revert [selection…]
    local action=$1; shift
    if [ "$action" = revert ] && [ $# -eq 0 ]; then set -- --all; fi
    pos_python -m privacyos.harden --user "$action" "$@" 2>&1 | sed 's/^/    /'
    return "${PIPESTATUS[0]}"
}

# What this user's record says: "none" (no record, or one that lists nothing — the file
# outlives a complete revert), "applied", or "unreadable".
privacy_user_record() {
    local manifest="$POS_USER_STATE/privacy/manifest.json"
    if [ ! -s "$manifest" ]; then echo none; return 0; fi
    python3 -I - "$manifest" <<'PY' || echo unreadable
import json, sys
try:
    with open(sys.argv[1], encoding="utf-8") as handle:
        components = json.load(handle).get("components")
except (OSError, ValueError, AttributeError):
    components = None
if not isinstance(components, dict):
    print("unreadable")
elif any(isinstance(entry, dict) and entry.get("actions") for entry in components.values()):
    print("applied")
else:
    print("none")
PY
}

# Whether there is anything on record to take back — or a record nobody can read, which is
# not "nothing".
privacy_user_applied() { [ "$(privacy_user_record)" != none ]; }

# Take this user's own hardening back (GSettings, autostart overrides, recorded consent),
# if any was applied. Used by the user's rollback, and by the uninstaller before it removes
# the record of it.
privacy_user_revert() {     # status 0: done · 1: not all of it, try again · 2: the record cannot be read
    local record; record=$(privacy_user_record)
    [ "$record" != none ] || return 0
    step "Reverting your per-user privacy settings"
    if [ "$record" = unreadable ]; then
        # The tool would find nothing in it, revert nothing and report success — every time.
        warn "the record in $POS_USER_STATE/privacy cannot be read, so nothing can be reverted from it."
        info "It is kept as it is. What has to be done by hand: files of yours that were changed have"
        info "copies in $POS_USER_STATE/privacy/backups (put back the ones you want); settings that were"
        info "changed are listed by ./install.sh --privacy (the lines marked for your user). When you"
        info "are done, remove $POS_USER_STATE/privacy to finish."
        return 2
    fi
    if [ "$POS_DRY_RUN" = 1 ]; then
        info "[dry-run] python3 -m privacyos.harden --user revert --all"
        return 0
    fi
    local status=0
    pos_python -m privacyos.harden --user revert --all 2>&1 | sed 's/^/    /' || status=$?
    if [ "$status" -ne 0 ]; then
        warn "not everything could be reverted; the record is kept in $POS_USER_STATE/privacy"
    elif privacy_user_applied; then
        # The tool was content, and the record still lists changes.
        warn "the record in $POS_USER_STATE/privacy still lists changes that were not reverted; it is kept, with its backups"
        status=1
    fi
    return "$status"
}

# From a root run: do the per-user part for the user who called sudo.
privacy_user_handoff() {   # privacy_user_handoff apply|revert [installer arguments…]
    local action=$1; shift
    local extra=()
    [ "$action" = revert ] && extra+=(--revert)
    [ "$POS_DRY_RUN" = 1 ] && extra+=(--dry-run)
    if [ -n "${SUDO_USER:-}" ] && [ "${SUDO_UID:-0}" != 0 ]; then
        step "Per-user part for $SUDO_USER"
        as_invoking_user "$POS_ROOT/install.sh" --privacy --user-part --yes "${extra[@]}" "$@" \
            || warn "the per-user part did not complete; run ./install.sh --privacy --user-part … as $SUDO_USER"
    else
        info "Per-user items (marked >) are applied per user: ./install.sh --privacy --user-part …"
    fi
}

privacy_plan() {        # arguments: selection
    step "Privacy hardening: plan (dry run)"
    pos_python -m privacyos.harden plan "$@" | sed 's/^/    /'
    return "${PIPESTATUS[0]}"
}

privacy_apply() {       # arguments: selection
    local status
    POS_CURRENT_STEP='privacy hardening'
    step "Privacy hardening: plan"
    pos_python -m privacyos.harden plan "$@" | sed 's/^/    /'
    [ "${PIPESTATUS[0]}" -eq 0 ] || exit "$POS_E_USAGE"
    info "+ changes   > done afterwards for the invoking user   ~ not done by this tool"
    confirm "Apply these changes? Each one is recorded and can be reverted." \
        || { info "Cancelled; nothing was changed."; exit 0; }
    step "Applying"
    status=0
    pos_python -m privacyos.harden apply "$@" 2>&1 | tee -a "${POS_LOG_FILE:-/dev/null}" | sed 's/^/    /' \
        || status=1
    [ "${PIPESTATUS[0]}" -eq 0 ] || status=1
    if [ "$status" -ne 0 ]; then
        error "hardening stopped with an error; what was changed is recorded."
        info  "Undo: sudo ./install.sh --privacy --revert"
        exit 1
    fi
    info "Undo at any time: sudo ./install.sh --privacy --revert"
    info "Per-user items (marked ~) and the state the audit now sees: sudo ./install.sh --audit"
}

privacy_revert() {      # arguments: selection, or none for everything
    POS_CURRENT_STEP='reverting privacy hardening'
    step "Reverting privacy hardening"
    if [ $# -eq 0 ]; then set -- --all; fi
    if [ "$POS_DRY_RUN" = 1 ]; then
        info "[dry-run] python3 -m privacyos.harden revert $*"
        return 0
    fi
    pos_python -m privacyos.harden revert "$@" 2>&1 | tee -a "${POS_LOG_FILE:-/dev/null}" | sed 's/^/    /'
    [ "${PIPESTATUS[0]}" -eq 0 ] || die "reverting did not complete; see the messages above"
}
