#!/usr/bin/env bash
# Screenshot the panel and the quick network menu; print extension state.
# Usage (through run.sh): tests/headless/run.sh --extension build/extension/<uuid> -- tests/headless/shoot-panel.sh OUTDIR
set -euo pipefail
OUT=${1:?output directory}
UUID=privacy-os-panel@privacyos.local
mkdir -p "$OUT"
sleep 3
echo "extension: $(helper ExtensionErrors "$UUID")"
echo "roles: $(helper Roles)"
helper Screenshot "$POS_TEST_DIR/shots/panel.png" >/dev/null
helper OpenMenu pos-status >/dev/null
sleep 1.5
helper Screenshot "$POS_TEST_DIR/shots/menu.png" >/dev/null
helper Describe pos-status > "$POS_TEST_DIR/shots/describe.json"
helper CloseMenus >/dev/null
helper ActivateWorkspace 2 >/dev/null
sleep 0.7
helper Screenshot "$POS_TEST_DIR/shots/workspace3.png" >/dev/null
helper OpenMenu quickSettings >/dev/null
sleep 1.2
helper Screenshot "$POS_TEST_DIR/shots/quicksettings.png" >/dev/null
helper CloseMenus >/dev/null
cp "$POS_TEST_DIR"/shots/* "$OUT"/
echo "--- shell log: extension messages"
grep -iE "privacy|pos-|JS ERROR|JS WARNING|Extension|SyntaxError|TypeError|ReferenceError" "$POS_TEST_DIR/shell.log" | grep -v "tiling\|ubuntu-dock\|dash-to-dock" | head -30 || true
