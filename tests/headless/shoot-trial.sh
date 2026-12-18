#!/usr/bin/env bash
# The "change on trial" control in the panel menu and in the application,
# driven by a test double of the service (tests/headless/stub-backend.py).
#
#   PRIVACY_OS_TEST_BUS=session tests/headless/run.sh --extension build/extension/<uuid> \
#       -- tests/headless/shoot-trial.sh OUTDIR
set -euo pipefail
OUT=${1:?output directory}
mkdir -p "$OUT"
CALLS="$POS_TEST_DIR/calls.log"
: > "$CALLS"
python3 "$POS_ROOT/tests/headless/stub-backend.py" "$CALLS" 45 &
STUB=$!
"$POS_ROOT/tools/privacy-os-control" --page overview >"$POS_TEST_DIR/app.log" 2>&1 &
APP=$!
trap 'kill $STUB $APP 2>/dev/null || true' EXIT
sleep 5
helper Screenshot "$POS_TEST_DIR/shots/trial-app.png" >/dev/null
helper OpenMenu pos-status >/dev/null
sleep 1.5
helper Screenshot "$POS_TEST_DIR/shots/trial-menu.png" >/dev/null
echo "panel label while on trial: $(helper Describe pos-status | grep -o 'CONTROLLED[^"\\]*' | head -1)"
echo "Keep pressed: $(helper ClickButton pos-status Keep)"
sleep 1.5
helper Screenshot "$POS_TEST_DIR/shots/trial-kept.png" >/dev/null
echo "panel label after Keep: $(helper Describe pos-status | grep -o 'CONTROLLED[^"\\]*' | head -1)"
echo "calls received by the test double (state-changing only):"
grep -v "^GetStatus\|^ListAppPermissions" "$CALLS" || echo "  none"
cp "$POS_TEST_DIR"/shots/trial-*.png "$OUT"/
echo "--- shell log"
grep -iE "JS ERROR|TypeError|ReferenceError|SyntaxError" "$POS_TEST_DIR/shell.log" | grep -v "tiling\|ubuntu-dock\|dash-to-dock" | head -10 || true
if [ -s "$POS_TEST_DIR/app.log" ]; then echo "--- application output:"; grep -v "PyGI\|getattr(proxy" "$POS_TEST_DIR/app.log" | head -10; fi
