#!/usr/bin/env bash
# The Privacy Services page against the test double of the service: what it says the
# firewall does to each component, and the "Restrict this component" switch (on a scratch
# directory tree, with the helper's own code in place of pkexec).
#   tests/headless/run.sh -- tests/headless/shoot-privacy.sh [OUTDIR]
set -euo pipefail
CALLS="$POS_TEST_DIR/calls.log"
status=0
STUB=
trap '[ -z "$STUB" ] || kill $STUB 2>/dev/null || true' EXIT

scenario() {        # scenario NAME [VAR=value …]   — a fresh double for each
    local name=$1; shift
    : > "$CALLS"
    env "$@" python3 "$POS_ROOT/tests/headless/stub-backend.py" "$CALLS" 0 &
    STUB=$!
    sleep 2
    echo "-- $name"
    python3 "$POS_ROOT/tests/headless/check-privacy.py" "$CALLS" "$name" 2>&1 \
        | grep -E "^(PASS|FAIL|all checks|[0-9]+ check)|Traceback|Error" || status=1
    [ "${PIPESTATUS[0]}" -eq 0 ] || status=1
    kill $STUB 2>/dev/null || true
    wait $STUB 2>/dev/null || true
    STUB=
}

scenario enforced   POS_STUB_PERMITTED=system.slice/tailscaled.service
scenario unenforced POS_STUB_MODE=none
scenario old        POS_STUB_OLD=1

if [ -n "${1:-}" ]; then            # optional: a picture of the page as the application shows it
    mkdir -p "$1"
    : > "$CALLS"
    python3 "$POS_ROOT/tests/headless/stub-backend.py" "$CALLS" 0 &
    STUB=$!
    sleep 2
    "$POS_ROOT/tools/privacy-os-control" --page privacy >/dev/null 2>&1 &
    APP=$!
    sleep 8
    helper Screenshot "$POS_TEST_DIR/shots/privacy.png" >/dev/null
    cp "$POS_TEST_DIR/shots/privacy.png" "$1/"
    kill $APP 2>/dev/null || true
fi
exit "$status"
