#!/usr/bin/env bash
# Screenshot every page of Privacy OS Control inside the headless shell.
# Usage (through run.sh):  tests/headless/run.sh -- tests/headless/shoot-app.sh OUTDIR [--maximized]
set -euo pipefail
OUT=${1:?output directory}
shift || true
mkdir -p "$OUT"
"$POS_ROOT/tools/privacy-os-control" "$@" >"$POS_TEST_DIR/app.log" 2>&1 &
APP=$!
trap 'kill $APP 2>/dev/null || true' EXIT
sleep 5
for page in overview interfaces applications activity privacy vpn mac settings diagnostics; do
    "$POS_ROOT/tools/privacy-os-control" --page "$page" >/dev/null 2>&1 || true
    sleep 2.5
    helper Screenshot "$POS_TEST_DIR/shots/app-$page.png" >/dev/null
    cp "$POS_TEST_DIR/shots/app-$page.png" "$OUT/app-$page.png"
done
if [ -s "$POS_TEST_DIR/app.log" ]; then
    echo "--- application stderr/stdout:"
    cat "$POS_TEST_DIR/app.log"
fi
echo "screenshots written to $OUT"
