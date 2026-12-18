#!/usr/bin/env bash
# Run a command inside an isolated, headless GNOME Shell.
#
# Nothing here touches the real desktop session: the shell gets its own D-Bus
# session bus, its own Wayland socket and private XDG directories (dconf
# database, extensions, caches), all below a temporary directory.
#
#   tests/headless/run.sh [--size WxH] [--keep] -- <command> [args…]
#
# Inside the command:
#   WAYLAND_DISPLAY        the headless compositor
#   POS_TEST_DIR           the temporary directory (screenshots go to $POS_TEST_DIR/shots)
#   helper <Method> [args] call the test helper extension (Screenshot, OpenMenu, Describe…)
set -euo pipefail

if [ "$(id -u)" -eq 0 ]; then
    # What runs in here installs and removes things "for the current user". For root that
    # is the system: an installer run with --yes would remove the real network backend.
    echo "tests/headless: run it as yourself, not as root." >&2
    exit 2
fi

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
SIZE=1920x1080
KEEP=0
EXTRA_EXTENSIONS=()
while [ $# -gt 0 ]; do
    case "$1" in
        --size) SIZE=$2; shift 2 ;;
        --keep) KEEP=1; shift ;;
        --extension) EXTRA_EXTENSIONS+=("$2"); shift 2 ;;
        --) shift; break ;;
        *) echo "unknown option: $1" >&2; exit 2 ;;
    esac
done
[ $# -gt 0 ] || { echo "usage: $0 [--size WxH] [--keep] [--extension DIR] -- command…" >&2; exit 2; }

BASE=${POS_TEST_BASE:-${TMPDIR:-/tmp}}
WORK=$(mktemp -d "$BASE/pos-headless.XXXXXX")
mkdir -p "$WORK"/{home,run,config,data,cache,state,shots}
chmod 700 "$WORK/run"
# What the scripts that change settings look for before they do (guard.sh).
echo "made by tests/headless/run.sh, pid $$" > "$WORK/.privacy-os-headless-session"

cleanup() {
    if [ "$KEEP" = 1 ]; then echo "kept: $WORK" >&2; return; fi
    # Runs after the private bus has gone, so its helpers have exited. Release
    # any FUSE mount left in the runtime directory, then remove everything.
    for _ in 1 2 3 4 5 6; do
        { grep -F "$WORK" /proc/mounts || true; } | awk '{print $2}' | while read -r mount; do
            fusermount3 -u "$mount" 2>/dev/null || true
        done
        rm -rf "$WORK" 2>/dev/null && return
        sleep 0.5
    done
    echo "warning: could not remove $WORK" >&2
}
trap cleanup EXIT

# The helper extension plus any extension under test go into the private data dir.
EXT_DIR="$WORK/data/gnome-shell/extensions"
mkdir -p "$EXT_DIR"
cp -r "$ROOT/tests/headless/helper-extension" "$EXT_DIR/pos-test-helper@privacyos.local"
ENABLED="'pos-test-helper@privacyos.local'"
for dir in "${EXTRA_EXTENSIONS[@]}"; do
    uuid=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["uuid"])' "$dir/metadata.json")
    cp -r "$dir" "$EXT_DIR/$uuid"
    ENABLED="$ENABLED, '$uuid'"
done

# Bus-activated helpers that a bare test session does not need. Overriding
# their service files in the private data dir stops them from starting (and
# from creating FUSE mounts inside the temporary runtime directory).
mkdir -p "$WORK/data/dbus-1/services"
for name in org.freedesktop.portal.Desktop org.freedesktop.portal.Documents \
            org.freedesktop.impl.portal.desktop.gtk org.freedesktop.impl.portal.desktop.gnome \
            org.gtk.vfs.Daemon org.gtk.vfs.Metadata org.gtk.vfs.UDisks2VolumeMonitor \
            org.gtk.vfs.AfcVolumeMonitor org.gtk.vfs.GoaVolumeMonitor \
            org.gtk.vfs.GPhoto2VolumeMonitor org.gtk.vfs.MTPVolumeMonitor \
            org.freedesktop.Tracker3.Miner.Files org.freedesktop.LocalSearch3 \
            org.freedesktop.secrets org.gnome.keyring org.gnome.OnlineAccounts \
            org.gnome.evolution.dataserver.Sources5 org.gnome.evolution.dataserver.Calendar8 \
            org.gnome.evolution.dataserver.AddressBook10 org.gnome.Nautilus \
            org.freedesktop.FileManager1 org.gnome.Identity; do
    printf '[D-BUS Service]\nName=%s\nExec=/bin/false\n' "$name" \
        > "$WORK/data/dbus-1/services/$name.service"
done

export POS_TEST_DIR="$WORK" POS_TEST_SIZE="$SIZE" POS_TEST_ENABLED="$ENABLED" POS_ROOT="$ROOT"
# HOME is private too, so nothing a test installs can land in the real home.
export HOME="$WORK/home"
export XDG_RUNTIME_DIR="$WORK/run" XDG_CONFIG_HOME="$WORK/config" XDG_DATA_HOME="$WORK/data"
export XDG_CACHE_HOME="$WORK/cache" XDG_STATE_HOME="$WORK/state"
export XDG_SESSION_TYPE=wayland XDG_CURRENT_DESKTOP=ubuntu:GNOME
export PRIVACY_OS_TEST_BUS=session
unset WAYLAND_DISPLAY DISPLAY DBUS_SESSION_BUS_ADDRESS GNOME_SETUP_DISPLAY

dbus-run-session -- bash -c '
    exec 2> >(grep -v -E "^dbus-daemon\\[|^\\*\\* Message|discover_other_daemon" >&2)
    set -euo pipefail
    trap '"'"'[ -n "${SHELL_PID:-}" ] && kill "$SHELL_PID" 2>/dev/null; wait 2>/dev/null || true'"'"' EXIT
    helper() {
        local method=$1; shift
        gdbus call --session --dest org.privacyos.TestHelper \
            --object-path /org/privacyos/TestHelper \
            --method "org.privacyos.TestHelper.$method" "$@"
    }
    export -f helper

    gsettings set org.gnome.shell disable-user-extensions false
    gsettings set org.gnome.shell enabled-extensions "[$POS_TEST_ENABLED]"
    # Keep the Ubuntu session look, minus extensions that need a full session.
    gsettings set org.gnome.shell disabled-extensions \
        "['"'"'ding@rastersoft.com'"'"', '"'"'snapd-prompting@canonical.com'"'"', '"'"'snapd-search-provider@canonical.com'"'"', '"'"'ubuntu-appindicators@ubuntu.com'"'"']"
    gsettings set org.gnome.shell welcome-dialog-last-shown-version "999"
    # No search providers: keeps the file indexer and other helpers from starting.
    gsettings set org.gnome.desktop.search-providers disable-external true
    if [ -n "${POS_TEST_PRE:-}" ]; then eval "$POS_TEST_PRE"; fi

    gnome-shell --headless --wayland-display pos-test-0 --no-x11 --mode=ubuntu \
        --virtual-monitor "$POS_TEST_SIZE" >"$POS_TEST_DIR/shell.log" 2>&1 &
    SHELL_PID=$!
    export WAYLAND_DISPLAY=pos-test-0
    for _ in $(seq 1 100); do
        if gdbus call --session --dest org.privacyos.TestHelper \
            --object-path /org/privacyos/TestHelper \
            --method org.privacyos.TestHelper.Roles >/dev/null 2>&1; then break; fi
        kill -0 "$SHELL_PID" 2>/dev/null || { echo "gnome-shell exited early:" >&2; tail -30 "$POS_TEST_DIR/shell.log" >&2; exit 1; }
        sleep 0.2
    done
    helper Roles >/dev/null || { echo "test helper did not come up:" >&2; tail -30 "$POS_TEST_DIR/shell.log" >&2; exit 1; }
    helper Overview false >/dev/null 2>&1 || true
    "$@"
' bash "$@"
