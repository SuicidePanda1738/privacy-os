#!/usr/bin/env bash
# Rehearsal of everything that runs as root, on a real system that is not yours.
#
#   tests/container/run.sh [PHASE…]        phases: development production enforcing desktop upgrade addresses (default: all)
#
# "upgrade" installs an earlier revision of this repository first (POS_UPGRADE_FROM,
# default: the 0.2.1 that ran on the development machine), switches a mode on with it,
# and then installs the current tree over the running service.
#   tests/container/run.sh --shell         a root shell in a fresh container, for looking around
#
# A rootless container runs a real Ubuntu 26.04: systemd as init, the system bus,
# polkit, NetworkManager, nftables. Inside it the real installers run as that
# container's root, and the real service is started by the real unit. The unit
# tests replace systemctl, and the namespace tests have no systemd at all; this
# is where "sudo ./install.sh …" is actually typed.
#
# What it cannot show: radios and hardware interfaces (there are none in a
# container), the desktop itself, and the unit's IPAddressDeny (systemd cannot
# install that filter without real root). Those need the real machine.
#
# Isolation. The container has its own network, process, mount and cgroup
# namespaces and no device nodes of the host: in particular no /dev/rfkill, and
# the host's radio switches are hidden from it. The source tree is mounted
# read-only and copied inside. The container's root is your own user outside.
# It has no route to the internet while your machine enforces a mode (its
# packets belong to no authorised application) and needs none.
#
# Storage: POS_CONTAINER_STORAGE, default ~/.cache/privacy-os-tests/containers.
# Your own podman storage is not used. Building the image the first time
# downloads Ubuntu packages (about 300 MB) and needs internet for the terminal
# it is run in. Exit status 77: podman is missing or the container cannot start.
set -uo pipefail
ROOT=$(cd "$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")/../.." && pwd)
HERE="$ROOT/tests/container"
STORE=${POS_CONTAINER_STORAGE:-${XDG_CACHE_HOME:-$HOME/.cache}/privacy-os-tests/containers}
IMAGE="privacy-os-rehearsal:26.04-$(sha256sum "$HERE/Containerfile" | cut -c1-12)"
command -v podman >/dev/null || { echo "podman is not installed" >&2; exit 77; }
mkdir -p "$STORE/root" "$STORE/run"
pod() { podman --root "$STORE/root" --runroot "$STORE/run" "$@"; }

if ! pod image exists "$IMAGE"; then
    echo "== building the rehearsal image (downloads Ubuntu packages; once)"
    # chroot isolation keeps the build in this terminal's own cgroup, so that it has the
    # network access this terminal has.
    pod build --isolation chroot --network host -t "$IMAGE" "$HERE" >"$STORE/build.log" 2>&1 \
        || { echo "the image could not be built; see $STORE/build.log" >&2; exit 77; }
fi

booted() {      # booted NAME -> waits until its systemd has finished starting up
    local waited=0 state
    while :; do
        # "degraded" is a finished boot too (a unit of the image failed), and is-system-running
        # then exits non-zero: the word is what counts, not the status.
        state=$(pod exec "$1" systemctl is-system-running 2>/dev/null || true)
        case "$state" in running|degraded) return 0 ;; esac
        waited=$((waited + 1))
        [ "$waited" -lt 60 ] || return 1
        sleep 1
    done
}

start() {       # start NAME -> a booted container with the source tree copied to /opt/privacy-os
    local name=$1
    pod rm -f "$name" >/dev/null 2>&1
    # No --privileged: that would hand in the host's device nodes. The capabilities are
    # those the service and systemd's sandboxing use; they hold inside the container only.
    pod run -d --name "$name" --hostname rehearsal --systemd=always \
        --cap-add NET_ADMIN --cap-add NET_RAW --cap-add SYS_ADMIN \
        --tmpfs /sys/class/rfkill \
        -v "$ROOT:/src:ro" "$IMAGE" >/dev/null || return 77
    booted "$name" || { echo "the container did not finish booting" >&2; return 77; }
    # A copy the installers may treat as a checkout (not .git, not caches).
    pod exec "$name" sh -c 'mkdir -p /opt/privacy-os && cd /src && tar -c --exclude=.git --exclude=__pycache__ --exclude=build . | tar -x -C /opt/privacy-os'
}

# The rehearsal runs as a unit of the container's own systemd, the way a root shell on a
# real system is inside its service manager's tree. (A process that podman puts into the
# container from outside is not, and cannot start scopes.)
inside() {      # inside NAME PHASE STEP
    pod exec "$1" systemd-run --quiet --wait --pipe --collect --unit "pos-rehearsal-$3" \
        bash /opt/privacy-os/tests/container/rehearsal.sh "$2" "$3"
}

if [ "${1:-}" = --shell ]; then
    start pos-rehearsal-shell || exit 77
    pod exec -it pos-rehearsal-shell bash
    pod rm -f pos-rehearsal-shell >/dev/null 2>&1
    exit 0
fi

[ $# -gt 0 ] || set -- development production enforcing desktop upgrade addresses
UPGRADE_FROM=${POS_UPGRADE_FROM:-e396ad5}
status=0
for phase in "$@"; do
    name="pos-rehearsal-$phase"
    echo "== rehearsal: $phase (a fresh container)"
    start "$name" || exit 77
    if [ "$phase" = upgrade ]; then
        if ! git -C "$ROOT" cat-file -e "$UPGRADE_FROM^{commit}" 2>/dev/null; then
            echo "   NOT TESTED: revision $UPGRADE_FROM is not in this repository"; pod rm -f "$name" >/dev/null 2>&1; continue
        fi
        pod exec "$name" mkdir -p /opt/privacy-os-old
        git -C "$ROOT" archive "$UPGRADE_FROM" | pod exec -i "$name" tar -x -C /opt/privacy-os-old
    fi
    inside "$name" "$phase" prepare
    rc=$?
    if [ "$rc" -eq 0 ] && { [ "$phase" = production ] || [ "$phase" = enforcing ]; }; then
        # A real boot with a profile that enforces from boot: the default deny has to be
        # there before the network, and the service has to enforce without anyone asking.
        pod restart "$name" >/dev/null
        booted "$name" || echo "the container did not come back after the restart" >&2
        inside "$name" "$phase" after-boot
        rc=$?
    fi
    [ "$rc" -eq 0 ] || status=1
    if [ "$rc" -ne 0 ] && [ -n "${POS_REHEARSAL_KEEP:-}" ]; then
        echo "   (container $name kept: podman --root $STORE/root --runroot $STORE/run exec -it $name bash)"
    else
        pod rm -f "$name" >/dev/null 2>&1
    fi
done
[ "$status" -eq 0 ] && echo "REHEARSAL PASSED" || echo "REHEARSAL FAILED"
exit "$status"
