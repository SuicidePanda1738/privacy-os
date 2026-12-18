# shellcheck shell=bash
# Preflight checks. Read-only: fails early instead of installing onto a system
# the project does not support.

preflight() {
    local profile=$1 ok=1
    POS_CURRENT_STEP='preflight'
    step "Preflight checks ($profile)"

    # shellcheck disable=SC1091
    . /etc/os-release
    if [ "${ID:-}" = ubuntu ] && [ "${VERSION_ID:-}" = 26.04 ] && [ "$(dpkg --print-architecture)" = amd64 ]; then
        info "Ubuntu ${VERSION:-26.04} amd64"
    else
        error "unsupported system: ${PRETTY_NAME:-unknown} $(dpkg --print-architecture). Privacy OS targets Ubuntu 26.04 amd64."
        ok=0
    fi

    # GNOME Shell is what the desktop needs. The network backend and the hardening are
    # not the desktop: they install without it. The production profile installs the
    # rest and leaves the desktop part out, saying so.
    local shell_version shell_major
    shell_version=$(gnome-shell --version 2>/dev/null | grep -oE '[0-9]+(\.[0-9]+)+' | head -1 || true)
    shell_major=${shell_version%%.*}
    POS_SKIP_DESKTOP=0
    if [ "$shell_major" = 50 ]; then
        info "GNOME Shell $shell_version"
    else
        case "$profile" in
            network|development|privacy)
                info "GNOME Shell ${shell_version:-not found} (not needed for this part)" ;;
            production)
                warn "GNOME Shell ${shell_version:-not found}: the desktop part is left out (the panel supports GNOME Shell 50 only)."
                POS_SKIP_DESKTOP=1 ;;
            *)
                # The extension declares shell-version 50; it is never forced onto another release.
                error "GNOME Shell ${shell_version:-not found}: the panel extension supports GNOME Shell 50 only."
                ok=0 ;;
        esac
    fi

    if [ "$(id -u)" -ne 0 ]; then          # the system part has no session of its own to look at
        case "${XDG_SESSION_TYPE:-}" in
            wayland|x11) info "Session: ${XDG_SESSION_TYPE} (${XDG_CURRENT_DESKTOP:-unknown desktop})" ;;
            *) warn "no graphical session detected (XDG_SESSION_TYPE=${XDG_SESSION_TYPE:-unset}); desktop settings need one." ;;
        esac
        case "${XDG_CURRENT_DESKTOP:-}" in
            *GNOME*) ;;
            *) warn "the current desktop is not GNOME; the desktop profile is designed for GNOME on Ubuntu." ;;
        esac
    fi

    local problem
    if problem=$(pos_python -c 'from privacyos import config; config.load_config(); config.load_theme(); config.load_services(); config.load_applications()' 2>&1); then
        info "Configuration files are valid"
    else
        error "configuration is invalid: $problem"
        ok=0
    fi

    if problem=$(pos_python "$POS_ROOT/tools/build.py" --check 2>&1 >/dev/null); then
        info "Theme templates render cleanly"
    else
        error "theme does not build: $problem"
        ok=0
    fi

    [ "$ok" = 1 ] || die "preflight failed; nothing was changed" "$POS_E_PREFLIGHT"
}
