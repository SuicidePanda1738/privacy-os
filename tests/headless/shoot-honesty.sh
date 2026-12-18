#!/usr/bin/env bash
# The application's pages when nothing is enforced, and when the service refuses a list.
#   tests/headless/run.sh -- tests/headless/shoot-honesty.sh
set -euo pipefail
CALLS="$POS_TEST_DIR/calls.log"
status=0
for case in unenforced refused; do
    : > "$CALLS"
    if [ "$case" = unenforced ]; then extra=(POS_STUB_MODE=none); else extra=(POS_STUB_DENY=ListAppPermissions,GetActivity); fi
    env "${extra[@]}" python3 "$POS_ROOT/tests/headless/stub-backend.py" "$CALLS" 0 &
    STUB=$!
    sleep 2
    python3 "$POS_ROOT/tests/headless/check-honesty.py" "$case" "$CALLS" 2>&1 \
        | grep -E "^(PASS|FAIL|all checks|[0-9]+ check)|Traceback|Error" || status=1
    kill "$STUB" 2>/dev/null || true
    wait "$STUB" 2>/dev/null || true
    sleep 1
done
exit "$status"
