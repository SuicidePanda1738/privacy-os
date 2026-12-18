# Sourced by the scripts that change desktop settings or run the installer, and that are
# meant to do so only inside tests/headless/run.sh.
#
# POS_TEST_DIR being set proves nothing — it is a variable. What these scripts write goes to
# $HOME, to the XDG directories and, through dconf, to whatever session bus they are
# connected to. So the question is where those point: all of them inside the test directory,
# and a bus that is not a login session's.
#
# And never as root. For root, too, home and the session would be private — but the
# installer these scripts run acts on the SYSTEM when root runs it: with --yes its
# rollback removes the network backend and goes on to the desktop of the user behind sudo.
pos_private_session() {
    local dir=${POS_TEST_DIR:-} value
    [ "$(id -u)" -ne 0 ] || return 1
    [ -n "$dir" ] && [ -d "$dir" ] || return 1
    # The directory the wrapper made, not just any directory that happens to hold a home.
    [ -f "$dir/.privacy-os-headless-session" ] || return 1
    for value in "${HOME:-}" "${XDG_CONFIG_HOME:-}" "${XDG_DATA_HOME:-}" "${XDG_STATE_HOME:-}" "${XDG_RUNTIME_DIR:-}"; do
        case "$value" in */../*|*/..) return 1 ;; esac          # inside, and not out again
        case "$value" in "$dir"/*) ;; *) return 1 ;; esac
    done
    # dbus-run-session gives its bus an address of its own; a login session's bus lives in
    # /run/user/UID, and with no address at all the libraries would go looking for that one.
    case "${DBUS_SESSION_BUS_ADDRESS:-}" in ''|*/run/user/*) return 1 ;; esac
    return 0
}

pos_require_private_session() {
    pos_private_session && return 0
    echo "${0##*/}: this is not the private session of tests/headless/run.sh — nothing was done." >&2
    echo "    (It changes desktop settings and runs the installer; start it through the wrapper.)" >&2
    exit 2
}
