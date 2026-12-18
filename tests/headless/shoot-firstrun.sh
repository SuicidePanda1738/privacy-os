#!/usr/bin/env bash
# The first-run assistant against the test double of the service.
#   tests/headless/run.sh -- tests/headless/shoot-firstrun.sh [OUTDIR]
set -euo pipefail
CALLS="$POS_TEST_DIR/calls.log"
: > "$CALLS"
python3 "$POS_ROOT/tests/headless/stub-backend.py" "$CALLS" 0 &
STUB=$!
trap 'kill $STUB 2>/dev/null || true' EXIT
sleep 2
PAUSE=""
if [ -n "${1:-}" ]; then
    mkdir -p "$1"
    PAUSE="$POS_TEST_DIR/pause"
    ( for _ in $(seq 1 100); do
          if [ -e "$PAUSE" ]; then
              sleep 1
              helper Screenshot "$POS_TEST_DIR/shots/firstrun.png" >/dev/null
              cp "$POS_TEST_DIR/shots/firstrun.png" "$1/"
              rm -f "$PAUSE"
              break
          fi
          sleep 0.2
      done ) &
fi
status=0
python3 "$POS_ROOT/tests/headless/check-firstrun.py" "$CALLS" $PAUSE 2>&1 \
    | grep -E "^(PASS|FAIL|SKIP|all checks|[0-9]+ check)|Traceback|Error" || status=1
if [ -n "${1:-}" ]; then            # and as the application itself shows it (theme applied)
    "$POS_ROOT/tools/privacy-os-control" --first-run --force >/dev/null 2>&1 &
    APP=$!
    sleep 6
    helper Screenshot "$POS_TEST_DIR/shots/firstrun-app.png" >/dev/null
    cp "$POS_TEST_DIR/shots/firstrun-app.png" "$1/"
    kill $APP 2>/dev/null || true
fi
exit "$status"
