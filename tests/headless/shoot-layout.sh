#!/usr/bin/env bash
# No page may make the toolkit complain, however long the texts it has to show.
#   tests/headless/run.sh -- tests/headless/shoot-layout.sh
set -euo pipefail
CALLS="$POS_TEST_DIR/calls.log"
: > "$CALLS"
python3 "$POS_ROOT/tests/headless/stub-backend.py" "$CALLS" 0 &
STUB=$!
trap 'kill $STUB 2>/dev/null || true' EXIT
sleep 2
status=0
python3 "$POS_ROOT/tests/headless/check-layout.py" 2>&1 \
    | grep -E "^(PASS|FAIL|        |all checks|[0-9]+ check)|Traceback|Error" || status=1
exit "$status"
