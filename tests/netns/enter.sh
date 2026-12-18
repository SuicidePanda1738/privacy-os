#!/usr/bin/env bash
# Run a command inside a throw-away network namespace.
#
#   tests/netns/enter.sh COMMAND [ARG…]
#
# The command sees an empty network stack (only a loopback device, down) in
# which it holds CAP_NET_ADMIN, and a cgroup subtree it may create children in.
# nftables rules, interfaces and routes created there exist only in that
# namespace and vanish with it. The host's firewall, interfaces, routes and
# connections cannot be reached from inside: the kernel ties them to the
# initial namespace.
#
# Two ways in:
#   as a normal user  rootless, through podman's user namespace (no sudo). The command is
#                     root only inside that namespace: it cannot reach the host's systemd.
#   as root           a plain network namespace — only with POS_NETNS_AS_ROOT=1. The network
#                     and the files below are private there too, but real root still reaches
#                     the host's systemd through its private socket: a test that called
#                     systemctl or systemd-run would act on the HOST. None does today; that
#                     is a property of the tests, not a wall.
#
# Exit status 77 means "cannot create a namespace here" (callers treat it as
# NOT TESTED, never as a pass).
set -euo pipefail

[ $# -gt 0 ] || { echo "usage: $0 COMMAND [ARG…]" >&2; exit 2; }
unit="pos-netns-$$"
# The network is private in here, but the host's system bus socket is still a
# file anyone can open: a tool that talks to systemd-resolved, NetworkManager
# or logind over it would act on the HOST. Point every such tool at nothing.
NO_SYSTEM_BUS="unix:path=/nonexistent/privacy-os-tests-have-no-system-bus"

# The network is not the only thing a test could reach. In a private mount
# namespace as well:
#   - /dev/rfkill is not per namespace, and the desktop user may write it: hidden, so
#     nothing started in here can switch the machine's own radios;
#   - the host's own Privacy OS files (profile, record of blocked connections, stored
#     tunnels, saved state) are replaced by empty private directories.
# shellcheck disable=SC2016
PRIVATE_FILES='
for d in /etc/privacy-os /var/lib/privacy-os /run/privacy-os; do
    if [ -d "$d" ]; then mount -t tmpfs -o mode=0755 tmpfs "$d" || exit 77; fi
done
if [ -e /dev/rfkill ]; then mount --bind /dev/null /dev/rfkill || exit 77; fi
exec "$@"'

if [ "$(id -u)" -eq 0 ]; then
    if [ "${POS_NETNS_AS_ROOT:-}" != 1 ]; then
        echo "tests/netns: not run as root. Run it as yourself (rootless, through podman)." >&2
        echo "    As real root the namespace does not keep systemctl and systemd-run from the host's" >&2
        echo "    systemd. If there is no other way and you accept that: POS_NETNS_AS_ROOT=1" >&2
        exit 77
    fi
    command -v unshare >/dev/null || { echo "unshare is missing" >&2; exit 77; }
    status=0
    systemd-run --scope --quiet --collect -p Delegate=yes --unit "$unit" \
        unshare --net --mount -- sh -c "$PRIVATE_FILES" sh \
        env POS_NETNS=root DBUS_SYSTEM_BUS_ADDRESS="$NO_SYSTEM_BUS" "$@" || status=$?
    systemctl stop "$unit.scope" 2>/dev/null || true     # anything the command left behind
    exit "$status"
fi

for tool in podman systemd-run unshare; do
    command -v "$tool" >/dev/null || { echo "rootless namespaces need $tool" >&2; exit 77; }
done

work=$(mktemp -d "${TMPDIR:-/tmp}/pos-netns.XXXXXX")
cleanup() {
    # Whatever the command left running lives in our scope, and only there.
    systemctl --user stop "$unit.scope" 2>/dev/null || true
    # podman leaves a pause process holding the user namespace; stop ours only.
    local pidfile pid
    for pidfile in "$work"/run/libpod/tmp/pause.pid; do
        [ -r "$pidfile" ] || continue
        pid=$(cat "$pidfile")
        [ -n "$pid" ] && kill "$pid" 2>/dev/null || true
    done
    rm -rf "$work" 2>/dev/null || true
}
trap cleanup EXIT
mkdir -p "$work/run" "$work/data" "$work/config"
chmod 700 "$work/run"

# Private state directories keep the user's own podman storage untouched.
status=0
systemd-run --user --scope --quiet --collect -p Delegate=yes --unit "$unit" \
    env XDG_RUNTIME_DIR="$work/run" XDG_DATA_HOME="$work/data" XDG_CONFIG_HOME="$work/config" \
    podman unshare unshare --net --mount -- sh -c "$PRIVATE_FILES" sh \
    env POS_NETNS=rootless DBUS_SYSTEM_BUS_ADDRESS="$NO_SYSTEM_BUS" "$@" \
    || status=$?
exit "$status"
