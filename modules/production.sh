# shellcheck shell=bash
# The production profile: the tested parts, switched on together.
#
# Unlike every other mode this one activates restrictions by itself: from the
# moment the policy service is restarted the computer is in Local Network Only,
# and from the next boot everything is blocked until that service has started.
# It is meant for the machine Privacy OS is installed on for good, not for a
# development machine — hence the typed confirmation.

production_components() { pos_python -m privacyos.production components; }

production_summary() {
    local components
    components=$(printf '%s' "${1//,/, }" | fold -s -w 60 | sed '2,$s/^/              /')
    step "What the production profile does"
    cat <<TEXT
    Network   The policy service enforces Local Network Only as soon as it is
              (re)started: the internet is blocked for everything until you
              authorise applications or choose another mode. No local subnet
              is approved yet, so nothing but DHCP works until you approve one.
              From the next boot a default-deny ruleset is loaded before the
              network starts. Every radio is switched off at every start
              of the computer (not now). Changes are final: no automatic undo.
    Privacy   These components are restricted (plan below):
              $components
    Desktop   Panel, application and theme for the user who ran sudo, and as
              the default for every account that logs in afterwards. Each
              user sees the first-run assistant once, at the first login.

    No installation image is built by this. What an image must not carry,
    and how to check it, is in docs/ISO.md.

    Way back: sudo ./install.sh --rollback   (docs/RECOVERY.md has the rest)
TEXT
}

production_harden() {      # production_harden COMPONENTS(comma-separated)
    POS_CURRENT_STEP='privacy hardening (production)'
    step "Privacy hardening"
    pos_python -m privacyos.harden apply --only "$1" 2>&1 | tee -a "${POS_LOG_FILE:-/dev/null}" | sed 's/^/    /'
    [ "${PIPESTATUS[0]}" -eq 0 ] || die "hardening stopped with an error; undo with: sudo ./install.sh --rollback"
    privacy_user_handoff apply --only "$1"
}

production_desktop() {
    if [ -n "${SUDO_USER:-}" ] && [ "${SUDO_UID:-0}" != 0 ]; then
        step "Desktop components for $SUDO_USER"
        as_invoking_user "$POS_ROOT/install.sh" --desktop --yes \
            || warn "the desktop part did not complete; run ./install.sh --desktop as $SUDO_USER"
    else
        info "Desktop components are per user: run ./install.sh --desktop as the desktop user."
    fi
}

install_production() {
    local components
    [ "$POS_DRY_RUN" = 1 ] || require_root "--production"
    pos_lock
    pos_start_log install "--production"
    preflight production
    check_dependencies network
    components=$(production_components) || die "the production configuration could not be read"
    production_summary "$components"

    if [ "$POS_DRY_RUN" = 1 ]; then
        step "Privacy hardening: plan (dry run)"
        pos_python -m privacyos.harden plan --only "$components" | sed 's/^/    /'
        network_stage_files "" production
        if [ "${POS_SKIP_DESKTOP:-0}" = 1 ]; then
            info "[dry-run] the desktop part is left out: no GNOME Shell 50 here"
        else
            desktop_system_install
        fi
        info "[dry-run] start the policy service: Local Network Only is enforced from that moment"
        info "[dry-run] enable the default-deny ruleset before the network starts, from the next boot"
        step "Dry run complete: nothing was changed."
        return 0
    fi

    if [ -e /etc/privacy-os/profile ] && [ "$(cat /etc/privacy-os/profile)" = development ]; then
        warn "this computer has the DEVELOPMENT profile: production will cut its internet access now."
    fi
    if ! confirm_typed PRODUCTION "Type PRODUCTION to switch this computer to the production profile"; then
        info "Not confirmed; nothing was changed."
        return 0
    fi

    # Everything that needs nothing from the network comes before the moment it closes.
    production_harden "$components"
    network_stage_files "" production
    network_activate production || die "the policy service did not start; see the message above"
    if [ "${POS_SKIP_DESKTOP:-0}" = 1 ]; then
        info "The desktop part was left out: no GNOME Shell 50 on this machine."
    else
        production_desktop
        desktop_system_install
    fi
    step "Production profile installed"
    info "The computer is in Local Network Only. See: privacy-os-netctl status"
    info "Approve your network:  privacy-os-netctl approve-subnets <your subnet>"
    info "Undo everything:       sudo ./install.sh --rollback"
}
