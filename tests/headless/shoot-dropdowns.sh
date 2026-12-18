#!/usr/bin/env bash
# Every drop-down of the real window, opened and chosen from, against the test double.
#   tests/headless/run.sh -- tests/headless/shoot-dropdowns.sh
set -euo pipefail
CALLS="$POS_TEST_DIR/calls.log"
: > "$CALLS"
python3 "$POS_ROOT/tests/headless/stub-backend.py" "$CALLS" 0 &
STUB=$!
trap 'kill $STUB 2>/dev/null || true' EXIT
sleep 2
status=0
python3 "$POS_ROOT/tests/headless/check-dropdowns.py" 2>&1 \
    | grep -E "^(PASS|FAIL|all checks|[0-9]+ (check|drop))|Traceback" || status=1
[ "${PIPESTATUS[0]}" -eq 0 ] || status=1
exit "$status"
