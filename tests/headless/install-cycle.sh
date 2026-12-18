#!/usr/bin/env bash
# End-to-end test of the preview profile in a throw-away session:
#   install → shell loads the extension → status is PREVIEW → uninstall →
#   every desktop setting and file is back to where it started.
#
# Run from the repository root:   tests/headless/install-cycle.sh [SHOTS_DIR]
# Everything happens under a temporary HOME with a private D-Bus session; the
# real desktop is not touched.
set -euo pipefail
ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
SHOTS=${1:-}

# shellcheck source=tests/headless/guard.sh
. "$ROOT/tests/headless/guard.sh"
if [ -z "${POS_TEST_DIR:-}" ]; then
    # Outer invocation: install before the shell starts, then re-enter inside it.
    export POS_TEST_PRE='
        python3 "$POS_ROOT/tools/desktop-apply.py" apply --dry-run > "$POS_TEST_DIR/plan-before.txt" 2>&1
        "$POS_ROOT/install.sh" --preview --yes > "$POS_TEST_DIR/install.log" 2>&1 || { cat "$POS_TEST_DIR/install.log"; exit 1; }'
    exec "$ROOT/tests/headless/run.sh" -- "$ROOT/tests/headless/install-cycle.sh" "$SHOTS"
fi
pos_require_private_session       # the variable alone is not the wrapper

UUID=privacy-os-panel@privacyos.local
failures=0
check() {   # check "description" command…
    local description=$1; shift
    if "$@" >/dev/null 2>&1; then echo "PASS  $description"; else echo "FAIL  $description"; failures=$((failures + 1)); fi
}
contains() { grep -qF -- "$2" <<<"$1"; }

sleep 3
state=$(helper ExtensionErrors "$UUID")
describe=$(helper Describe pos-status)
roles=$(helper Roles)

check "installer finished without error"             grep -q "Desktop components are installed" "$POS_TEST_DIR/install.log"
check "extension is loaded and active"               contains "$state" '"state":1'
# The isolated session never reaches a real policy service (private bus). What
# the panel must then say depends on the host: PREVIEW where only the preview
# exists, NO BACKEND where a system profile is installed (its service is out of
# reach from in here). Never a protective label.
if [ -e /etc/privacy-os/profile ]; then SYSTEM_PROFILE=1 LABEL="NO BACKEND"; else SYSTEM_PROFILE=0 LABEL="PREVIEW"; fi
check "extension reports no error"                   contains "$state" '"error":""'
check "launcher is in the panel"                     contains "$roles" "pos-launcher"
check "workspace indicator is in the panel"          contains "$roles" "pos-workspaces"
check "status indicator is in the panel"             contains "$roles" "pos-status"
check "stock Activities button is hidden"            bash -c "! grep -qF \"'activities'\" <<<\"$roles\""
check "status label is $LABEL (no backend reachable)" contains "$describe" "\"text\":\"$LABEL\""
# The indicator in the panel: its dot and its label. Not the menu behind it, whose rows
# about this machine's adapters (a randomised address in use) are green when that is so —
# as they were on the machine this runs on from the day its Wi-Fi was randomised.
indicator=$(python3 -I -c 'import ast, json, sys; print(json.dumps(json.loads(ast.literal_eval(sys.stdin.read())[0])["panel"]))' <<<"$describe" 2>/dev/null) || indicator=unreadable
check "the indicator's own description can be read"  bash -c '[ "$1" != unreadable ] && grep -qF pos-mode-label <<<"$1"' _ "$indicator"
check "status is not styled as secure"               bash -c '! grep -qF pos-secure <<<"$1"' _ "$indicator"
# Only the panel's actual status label: mode buttons and their tooltips name
# available modes even when none is being enforced.
check "no protective label is shown"                 bash -c "! grep -qE 'SILENT|LOCAL ONLY|CONTROLLED|VPN ONLY' <<<'$indicator'"
check "six workspace buttons exist"                  test "$(helper Describe pos-workspaces | grep -o 'pos-ws' | wc -l)" -ge 6
check "windows have minimise, maximise and close"    test "$(gsettings get org.gnome.desktop.wm.preferences button-layout)" = "':minimize,maximize,close'"
check "control command is installed"                 test -x "$HOME/.local/bin/privacy-os-control"
for mode in web private; do
    check "$mode browser command is installed" test -x "$HOME/.local/bin/privacy-os-$mode"
done
for app in WebBrowser PrivateBrowser; do
    check "$app menu entry is valid" desktop-file-validate "$XDG_DATA_HOME/applications/org.privacyos.$app.desktop"
done
check "desktop entry is installed"                   test -f "$XDG_DATA_HOME/applications/org.privacyos.Control.desktop"
check "GTK4 theme import is present"                 grep -qF 'privacy-os.css' "$XDG_CONFIG_HOME/gtk-4.0/gtk.css"
check "wallpaper is set"                             bash -c "gsettings get org.gnome.desktop.background picture-uri-dark | grep -q privacy-os"
if [ "$SYSTEM_PROFILE" = 1 ]; then
    check "no per-user marker next to a system profile"  bash -c "! test -e '$XDG_CONFIG_HOME/privacy-os/profile'"
else
    check "profile marker says preview"                  grep -qx preview "$XDG_CONFIG_HOME/privacy-os/profile"
fi

report=$("$HOME/.local/bin/privacy-os-check" --desktop 2>&1 || true)
check "privacy-os-check: extension PASS"             bash -c "grep -E 'PASS +GNOME extension' <<<'$report'"
check "privacy-os-check: theme PASS"                 bash -c "grep -E 'PASS +Theme' <<<'$report'"

if [ -n "$SHOTS" ]; then
    mkdir -p "$SHOTS"
    helper Screenshot "$POS_TEST_DIR/shots/desktop.png" >/dev/null
    helper OpenMenu pos-status >/dev/null; sleep 1.2
    helper Screenshot "$POS_TEST_DIR/shots/menu.png" >/dev/null
    helper CloseMenus >/dev/null
    "$HOME/.local/bin/privacy-os-control" >/dev/null 2>&1 &
    app=$!
    sleep 6
    helper Screenshot "$POS_TEST_DIR/shots/app.png" >/dev/null
    for page in applications activity mac settings diagnostics vpn; do
        "$HOME/.local/bin/privacy-os-control" --page "$page" >/dev/null 2>&1 || true
        sleep 2.5
        helper Screenshot "$POS_TEST_DIR/shots/app-$page.png" >/dev/null
    done
    kill "$app" 2>/dev/null || true
    cp "$POS_TEST_DIR"/shots/*.png "$SHOTS"/
fi

# Disable/enable cycle. The extension is disabled every time the screen locks
# and enabled again on unlock, so this path has to be clean.
gnome-extensions disable "$UUID"; sleep 1.5
roles_off=$(helper Roles)
check "disable removes the Privacy OS panel items"   bash -c "! grep -q 'pos-' <<<\"$roles_off\""
check "disable restores the Activities button"       contains "$roles_off" "'activities'"
gnome-extensions enable "$UUID"; sleep 2
roles_on=$(helper Roles)
check "re-enable brings the panel items back"        contains "$roles_on" "pos-status"
check "re-enable hides Activities again"             bash -c "! grep -qF \"'activities'\" <<<\"$roles_on\""
check "status is still $LABEL after re-enable"       contains "$(helper Describe pos-status)" "\"text\":\"$LABEL\""
check "extension has no error after the cycle"       contains "$(helper ExtensionErrors "$UUID")" '"error":""'
check "shell log has no error from the extension"    bash -c "! grep -E 'JS ERROR|TypeError|ReferenceError' '$POS_TEST_DIR/shell.log' | grep -q 'privacy-os-panel'"

"$POS_ROOT/update.sh" > "$POS_TEST_DIR/update.log" 2>&1 || true
check "update.sh re-installs the current profile"    grep -q "Desktop components are installed" "$POS_TEST_DIR/update.log"

# Idempotence: a second install must keep the original pre-install record.
cp "$XDG_STATE_HOME/privacy-os/desktop/manifest.json" "$POS_TEST_DIR/manifest-1.json"
"$POS_ROOT/install.sh" --preview --yes > "$POS_TEST_DIR/install-2.log" 2>&1 || true
check "second install succeeds (idempotent)"         grep -q "Desktop components are installed" "$POS_TEST_DIR/install-2.log"
check "second install keeps the rollback record"     cmp -s "$POS_TEST_DIR/manifest-1.json" "$XDG_STATE_HOME/privacy-os/desktop/manifest.json"

# A configuration change that is later withdrawn must be undone by re-applying.
dock_disabled() { gsettings get org.gnome.shell disabled-extensions | grep -q ubuntu-dock; }
mkdir -p "$XDG_CONFIG_HOME/privacy-os"
printf 'dock:\n  mode: hidden\n' > "$XDG_CONFIG_HOME/privacy-os/theme.yaml"
"$POS_ROOT/install.sh" --desktop --yes > "$POS_TEST_DIR/install-3.log" 2>&1 || true
check "theme override is applied (dock hidden)"      dock_disabled
rm -f "$XDG_CONFIG_HOME/privacy-os/theme.yaml"
"$POS_ROOT/install.sh" --desktop --yes > "$POS_TEST_DIR/install-4.log" 2>&1 || true
check "withdrawn override is undone on re-apply"     bash -c "! gsettings get org.gnome.shell disabled-extensions | grep -q ubuntu-dock"

mkdir -p "$XDG_DATA_HOME/privacy-os-browsers/web" "$XDG_DATA_HOME/privacy-os-browsers/librewolf/web/profile"
printf 'retained browser data\n' > "$XDG_DATA_HOME/privacy-os-browsers/web/test-retained"
printf 'retained LibreWolf data\n' > "$XDG_DATA_HOME/privacy-os-browsers/librewolf/web/profile/test-retained"
"$POS_ROOT/uninstall.sh" --yes > "$POS_TEST_DIR/uninstall.log" 2>&1 || { cat "$POS_TEST_DIR/uninstall.log"; }
python3 "$POS_ROOT/tools/desktop-apply.py" apply --dry-run > "$POS_TEST_DIR/plan-after.txt" 2>&1 || true
check "uninstall finished"                           grep -q "desktop components removed" "$POS_TEST_DIR/uninstall.log"
check "all desktop settings are back to their previous values" cmp -s "$POS_TEST_DIR/plan-before.txt" "$POS_TEST_DIR/plan-after.txt"
check "browser data is kept after uninstall" test -f "$XDG_DATA_HOME/privacy-os-browsers/web/test-retained"
check "LibreWolf data is kept after uninstall" test -f "$XDG_DATA_HOME/privacy-os-browsers/librewolf/web/profile/test-retained"
for app in WebBrowser PrivateBrowser; do
    check "$app entry is removed" test ! -f "$XDG_DATA_HOME/applications/org.privacyos.$app.desktop"
done
check "application files are removed"                bash -c "! test -e '$XDG_DATA_HOME/privacy-os'"
check "extension directory is removed"               bash -c "! test -e '$XDG_DATA_HOME/gnome-shell/extensions/$UUID'"
check "commands are removed"                         bash -c "! test -e '$HOME/.local/bin/privacy-os-control'"
check "GTK4 import line is removed"                  bash -c "! grep -qsF 'privacy-os.css' '$XDG_CONFIG_HOME/gtk-4.0/gtk.css'"
check "profile marker is removed"                    bash -c "! test -e '$XDG_CONFIG_HOME/privacy-os/profile'"
check "backup is kept after uninstall"               test -d "$XDG_STATE_HOME/privacy-os/backups/latest/dconf"

if [ "$failures" -gt 0 ]; then
    echo "--- plan diff (before vs after uninstall):"
    diff "$POS_TEST_DIR/plan-before.txt" "$POS_TEST_DIR/plan-after.txt" | head -20 || true
    echo "--- install log tail:"; tail -15 "$POS_TEST_DIR/install.log"
    echo "--- uninstall log tail:"; tail -15 "$POS_TEST_DIR/uninstall.log"
    echo "$failures check(s) failed"
    exit 1
fi
echo "all checks passed"
