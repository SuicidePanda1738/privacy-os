#!/usr/bin/env bash
# The permission controls of the Applications page and the blocked-attempts log of
# the Network Activity page, against the test double of the service.
#   tests/headless/run.sh -- tests/headless/shoot-permissions.sh [OUTDIR]
set -euo pipefail
CALLS="$POS_TEST_DIR/calls.log"
: > "$CALLS"
python3 "$POS_ROOT/tests/headless/stub-backend.py" "$CALLS" 0 &
STUB=$!
trap 'kill $STUB 2>/dev/null || true' EXIT
sleep 2
status=0
python3 "$POS_ROOT/tests/headless/check-permissions.py" "$CALLS" 2>&1 \
    | grep -E "^(PASS|FAIL|all checks|[0-9]+ check)|Traceback|Error" || status=1
python3 "$POS_ROOT/tests/headless/check-activity.py" "$CALLS" 2>&1 \
    | grep -E "^(PASS|FAIL|all checks|[0-9]+ check)|Traceback|Error" || status=1
if [ -n "${1:-}" ]; then            # optional: a picture of the page as the application shows it
    mkdir -p "$1"
    "$POS_ROOT/tools/privacy-os-control" --page applications >/dev/null 2>&1 &
    APP=$!
    sleep 6
    helper Screenshot "$POS_TEST_DIR/shots/permissions.png" >/dev/null
    cp "$POS_TEST_DIR/shots/permissions.png" "$1/"
    kill $APP 2>/dev/null || true
fi
exit "$status"
