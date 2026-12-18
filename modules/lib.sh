# shellcheck shell=bash
# Shared helpers for install.sh, uninstall.sh and update.sh. Sourced, not run.

set -o errexit -o nounset -o pipefail

POS_ROOT=${POS_ROOT:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}
POS_VERSION=$(sed -n 's/^__version__ = "\(.*\)"$/\1/p' "$POS_ROOT/lib/privacyos/__init__.py")
POS_DRY_RUN=${POS_DRY_RUN:-0}
POS_ASSUME_YES=${POS_ASSUME_YES:-0}

# Exit codes
readonly POS_E_USAGE=2 POS_E_PREFLIGHT=4 POS_E_PRIVILEGE=5

# ── per-user locations (XDG) ───────────────────────────────────────────────
pos_user_paths() {
    # Started by a service manager, from cron or with a cleared environment there is no
    # HOME: take it from the account, as a login would.
    if [ -z "${HOME:-}" ]; then
        # "|| true": an account without an entry makes getent fail, and under pipefail that
        # would end the script here, silently, before the fallback below.
        HOME=$(getent passwd "$(id -u)" 2>/dev/null | cut -d: -f6) || true
        export HOME=${HOME:-/}
    fi
    POS_CONFIG_HOME=${XDG_CONFIG_HOME:-$HOME/.config}
    POS_DATA_HOME=${XDG_DATA_HOME:-$HOME/.local/share}
    POS_STATE_HOME=${XDG_STATE_HOME:-$HOME/.local/state}
    POS_USER_STATE="$POS_STATE_HOME/privacy-os"
    POS_USER_DATA="$POS_DATA_HOME/privacy-os"
    POS_USER_CONFIG="$POS_CONFIG_HOME/privacy-os"
    POS_USER_BIN="$HOME/.local/bin"
    POS_FILE_LIST="$POS_USER_STATE/installed-files.list"
}

# ── logging ────────────────────────────────────────────────────────────────
if [ -t 1 ]; then
    _c_dim=$'\033[2m' _c_red=$'\033[31m' _c_yellow=$'\033[33m' _c_green=$'\033[32m' _c_off=$'\033[0m'
else
    _c_dim='' _c_red='' _c_yellow='' _c_green='' _c_off=''
fi
POS_LOG_FILE=''

pos_start_log() {
    local dir
    if [ "$(id -u)" -eq 0 ]; then dir=/var/log/privacy-os; else dir="$POS_USER_STATE/logs"; fi
    [ "$POS_DRY_RUN" = 1 ] && return 0
    mkdir -p "$dir" && chmod 700 "$dir"
    POS_LOG_FILE="$dir/$1-$(date +%Y%m%d-%H%M%S).log"
    : > "$POS_LOG_FILE"
    chmod 600 "$POS_LOG_FILE"
    _log_raw "Privacy OS $POS_VERSION — $1 — $(date -Is) — args: ${*:2}"
}

_log_raw() { [ -n "$POS_LOG_FILE" ] && printf '%s\n' "$*" >> "$POS_LOG_FILE" || true; }
step()  { printf '%s==>%s %s\n' "$_c_green" "$_c_off" "$*"; _log_raw "==> $*"; }
info()  { printf '    %s\n' "$*"; _log_raw "    $*"; }
warn()  { printf '%swarning:%s %s\n' "$_c_yellow" "$_c_off" "$*" >&2; _log_raw "warning: $*"; }
error() { printf '%serror:%s %s\n' "$_c_red" "$_c_off" "$*" >&2; _log_raw "error: $*"; }
die()   { error "$1"; exit "${2:-1}"; }

# Run a command, or only print it in a dry run. Output goes to the log too.
run() {
    if [ "$POS_DRY_RUN" = 1 ]; then
        printf '    %s[dry-run]%s %s\n' "$_c_dim" "$_c_off" "$*"
        return 0
    fi
    _log_raw "+ $*"
    if [ -n "$POS_LOG_FILE" ]; then
        "$@" 2>&1 | tee -a "$POS_LOG_FILE" | sed 's/^/    /'
    else
        "$@"
    fi
}

# ── privilege rules ────────────────────────────────────────────────────────
require_user() {
    [ "$(id -u)" -ne 0 ] || die "$1 configures the desktop of the current user and must not run as root. Run it without sudo." "$POS_E_PRIVILEGE"
}

require_root() {
    [ "$(id -u)" -eq 0 ] || die "$1 changes system configuration and needs root. Run it with sudo." "$POS_E_PRIVILEGE"
}

# Run a command as the desktop user who invoked sudo, inside their session.
as_invoking_user() {
    local user=${SUDO_USER:-} uid=${SUDO_UID:-} home
    [ -n "$user" ] && [ -n "$uid" ] && [ "$uid" != 0 ] || return 1
    home=$(getent passwd "$user" | cut -d: -f6)
    [ -n "$home" ] || return 1
    # The user's own home and session, whatever root's environment says: desktop
    # settings and state live there, never under /root.
    runuser -u "$user" -- env \
        -u XDG_CONFIG_HOME -u XDG_STATE_HOME -u XDG_DATA_HOME -u XDG_CACHE_HOME \
        HOME="$home" \
        XDG_RUNTIME_DIR="/run/user/$uid" \
        DBUS_SESSION_BUS_ADDRESS="unix:path=/run/user/$uid/bus" \
        POS_DRY_RUN="$POS_DRY_RUN" POS_ASSUME_YES="$POS_ASSUME_YES" "$@"
}

confirm() {
    [ "$POS_ASSUME_YES" = 1 ] && return 0
    [ "$POS_DRY_RUN" = 1 ] && return 0
    [ -t 0 ] || die "confirmation needed but no terminal is attached; re-run with --yes" "$POS_E_USAGE"
    local answer
    read -r -p "$1 [y/N] " answer
    [[ $answer =~ ^[Yy]([Ee][Ss])?$ ]]
}

# For steps that are meant to be hard to do by accident: the exact word has to
# be typed. --yes does not answer this question; a dry run does not ask it.
confirm_typed() {      # confirm_typed WORD PROMPT
    local answer=''
    [ "$POS_DRY_RUN" = 1 ] && return 0
    printf '%s: ' "$2" >&2
    IFS= read -r answer || true
    [ "$answer" = "$1" ]
}

# ── single instance and interruption ───────────────────────────────────────
pos_lock() {
    local file
    [ "$POS_DRY_RUN" = 1 ] && return 0        # a dry run writes nothing, not even a lock
    if [ "$(id -u)" -eq 0 ]; then file=/run/privacy-os-install.lock; else
        mkdir -p "$POS_USER_STATE"; file="$POS_USER_STATE/install.lock"; fi
    exec 9>"$file"
    flock -n 9 || die "another Privacy OS installer is already running"
}

POS_CURRENT_STEP='start-up'
POS_FAILURE_NOTE=''
pos_interrupted() {
    trap - INT TERM
    error "interrupted during: $POS_CURRENT_STEP"
    if [ -n "$POS_FAILURE_NOTE" ]; then
        info "$POS_FAILURE_NOTE"            # what this step left behind, and the way back from that
    else
        info "Every change made so far is recorded and can be undone with: ./install.sh --rollback"
    fi
    exit 130
}
# A command that fails outside a tested context ends the script (errexit).
# Say where, instead of ending in silence.
pos_failed() {
    local status=$?
    [ "$BASHPID" = "$$" ] || return "$status"       # subshells report through their parent
    trap - ERR
    error "failed during: $POS_CURRENT_STEP (exit status $status)"
    if [ -n "$POS_FAILURE_NOTE" ]; then        # the step that failed knows what it left, and the way back from it
        info "$POS_FAILURE_NOTE"
    else
        info "Every change made so far is recorded and can be undone with: ./install.sh --rollback"
    fi
    exit "$status"
}
pos_trap() { trap pos_interrupted INT TERM; trap pos_failed ERR; set -o errtrace; }

# Record an installed path so uninstall removes exactly what was installed.
track() {
    [ "$POS_DRY_RUN" = 1 ] && return 0
    mkdir -p "$(dirname "$POS_FILE_LIST")"
    grep -qxF "$1" "$POS_FILE_LIST" 2>/dev/null || printf '%s\n' "$1" >> "$POS_FILE_LIST"
}

# No bytecode is written: under sudo that would leave root-owned files in the source tree.
# -P: nothing is imported from the current directory, wherever the installer was started
# (python -m, -c and - otherwise put it first). As root, a PYTHONPATH from the
# environment is not used either.
pos_python() {
    local inherited=""
    [ "$(id -u)" -eq 0 ] || inherited="${PYTHONPATH:+:$PYTHONPATH}"
    PYTHONDONTWRITEBYTECODE=1 PYTHONPATH="$POS_ROOT/lib:$POS_ROOT/backend$inherited" python3 -P "$@"
}

# The installer mode that refreshes an installed system profile (for update.sh).
update_system_mode() {
    case "$1" in
        development) echo --network ;;
        production)  echo --production ;;
        *)           return 1 ;;
    esac
}

