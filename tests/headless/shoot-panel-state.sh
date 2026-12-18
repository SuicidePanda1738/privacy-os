#!/usr/bin/env bash
# What the panel menu claims when nothing is enforced, when the list of permissions
# cannot be read, and whether its radio rows can be clicked.
#   PRIVACY_OS_TEST_BUS=session tests/headless/run.sh --extension build/extension/<uuid> \
#       -- tests/headless/shoot-panel-state.sh
set -euo pipefail
CALLS="$POS_TEST_DIR/calls.log"

menu_text() {     # every text in the open menu, one per line
    helper Describe pos-status | python3 -c '
import json, sys
raw = sys.stdin.read().strip()
data = json.loads(eval(raw)[0]) if raw.startswith("(") else json.loads(raw)
def walk(node):
    if isinstance(node, dict):
        if node.get("text"):
            print(node["text"])
        for child in node.get("children", []):
            walk(child)
walk((data or {}).get("menu", {}))'
}

labels() {        # "text<TAB>style classes" for every label in the open menu, in order
    helper Describe pos-status | python3 -c '
import json, sys
raw = sys.stdin.read().strip()
data = json.loads(eval(raw)[0]) if raw.startswith("(") else json.loads(raw)
def walk(node):
    if isinstance(node, dict):
        if node.get("text"):
            print(node["text"] + "\t" + node.get("classes", ""))
        for child in node.get("children", []):
            walk(child)
walk((data or {}).get("menu", {}))'
}
value_of() {      # the label that follows the one with this text: a row's value, with its classes
    labels | awk -F'\t' -v name="$1" 'found { print; exit } $1 == name { found = 1 }'
}

run_stub() {      # run_stub ENV… ; starts the test double with that environment
    : > "$CALLS"
    env "$@" python3 "$POS_ROOT/tests/headless/stub-backend.py" "$CALLS" 0 &
    STUB=$!
    sleep 3
    helper OpenMenu pos-status >/dev/null
    sleep 1.5
}
stop_stub() { helper CloseMenus >/dev/null || true; kill "$STUB" 2>/dev/null || true; wait "$STUB" 2>/dev/null || true; sleep 1.5; }
verdict() { if "$2"; then echo "PASS  $1"; else echo "FAIL  $1"; fi; }

# 1. A service that enforces nothing (a fresh development installation).
run_stub POS_STUB_MODE=none
TEXT=$(menu_text)
no_blocked() { ! grep -qx "Blocked" <<<"$TEXT"; }
says_unenforced() { grep -q "not enforced" <<<"$TEXT"; }
verdict "with no mode enforced the menu does not say any application is Blocked" no_blocked
verdict "it says that nothing is enforced" says_unenforced
COUNT=$(value_of "Authorised applications")
count_shown() { [ -n "$COUNT" ]; }
count_not_secure() { [[ "$COUNT" != *pos-secure* ]]; }
verdict "the row with the number of authorised applications is there (${COUNT//$'\t'/ | })" count_shown
verdict "with no mode enforced that number is not shown in the colour of a secure state" count_not_secure
stop_stub

# 2. The list of permissions cannot be read.
run_stub POS_STUB_DENY=ListAppPermissions
TEXT=$(menu_text)
says_unknown() { grep -qi "unknown" <<<"$TEXT"; }
verdict "when the permissions cannot be read the menu does not say Blocked" no_blocked
verdict "it says the state is unknown" says_unknown
stop_stub

# 2b. The list of permissions has not been read yet (the answer is late).
run_stub POS_STUB_DELAY=ListAppPermissions=6
TEXT=$(menu_text)
says_reading() { grep -qi "reading" <<<"$TEXT"; }
verdict "before the list has arrived the menu does not say Blocked" no_blocked
verdict "it says that the list is being read" says_reading
sleep 8
TEXT=$(menu_text)
now_blocked() { grep -qx "Blocked" <<<"$TEXT"; }
verdict "once it has arrived (mode enforced) the rest is called Blocked" now_blocked
stop_stub

# 2c. A radio whose state is not known is not a switch: a click must not ask for anything.
run_stub POS_STUB_X=1
UNKNOWN=$(labels | awk -F'\t' '$1 == "state not available" || $1 == "NetworkManager not reachable" { n++ } END { print n + 0 }')
if [ "$UNKNOWN" -gt 0 ]; then
    for name in Wi-Fi Ethernet Bluetooth; do
        if [ "$(value_of "$name" | cut -f1)" = "state not available" ] || [ "$(value_of "$name" | cut -f1)" = "NetworkManager not reachable" ]; then
            RESULT=$(helper ActivateRow pos-status "$name"); sleep 1
            not_clickable() { [[ "$RESULT" != *activated* ]]; }
            nothing_asked() { ! grep -q "^SetRadioEnabled" "$CALLS"; }
            verdict "$name with unknown state cannot be clicked (result: $RESULT)" not_clickable
            verdict "and nothing was asked of the service" nothing_asked
        fi
    done
else
    echo "SKIP  every radio's state is known in this session: the unknown case was not exercised"
fi
stop_stub

# 3. A radio row can be clicked, and the click reaches the service.
run_stub POS_STUB_X=1
ROW=$(helper ActivateRow pos-status Wi-Fi)
sleep 1.5
if [[ "$ROW" == *activated* ]]; then
    echo "PASS  the Wi-Fi row is a control, not a label (result: $ROW)"
    reached() { grep -q "^SetRadioEnabled (.wifi." "$CALLS"; }
    verdict "clicking it asks the service to switch the radio" reached
    # Its owner, after the first restart: "everytime i select an option in the drop down
    # it closes the window". A row of a GNOME Shell menu closes its menu when clicked.
    still_open() { [ "$(helper MenuOpen pos-status)" = "(true,)" ]; }
    verdict "the drop-down is still open after the click on the row" still_open
elif [[ "$ROW" == *"not clickable"* ]]; then
    echo "FAIL  the Wi-Fi row is a label, not a control (result: $ROW)"
else
    # No Wi-Fi here, or its state is not known: nothing was shown either way.
    echo "SKIP  no controllable Wi-Fi radio in this session (result: $ROW): the click was not exercised"
fi
stop_stub

# 4. A request that needs a password: the shell closes every menu for its dialog. The
#    drop-down is back when the request is over — whatever came of it. Closed by its
#    user while a request is on its way, it stays closed: nothing modal was up.
run_stub POS_STUB_DELAY=SetMode=3
is_open() { [ "$(helper MenuOpen pos-status)" = "(true,)" ]; }
is_closed() { [ "$(helper MenuOpen pos-status)" = "(false,)" ]; }
verdict "the helper can tell an open drop-down" is_open
helper ClickButton pos-status LOCAL >/dev/null
sleep 0.3
helper Modal true >/dev/null                       # the password dialog comes up…
helper CloseMenus >/dev/null                       # …and the drop-down goes
verdict "the drop-down is gone while the request is being authorised" is_closed
sleep 1.2
helper Modal false >/dev/null                      # the password was typed
sleep 3
asked() { grep -q "^SetMode (.local." "$CALLS"; }
verdict "the request reached the service" asked
verdict "the drop-down is back when the request is over" is_open
# Found by an independent read: closed by its user during a request (Escape, a click
# elsewhere), it came back by itself and took the keyboard.
helper ClickButton pos-status SILENT >/dev/null
sleep 0.3
helper CloseMenus >/dev/null                       # by hand: nothing modal is up
sleep 4.5
verdict "closed by its user while a request is on its way, it stays closed" is_closed
helper OpenMenu pos-status >/dev/null; sleep 0.5
helper CloseMenus >/dev/null
sleep 2
verdict "closed by hand with no request pending, it stays closed" is_closed
stop_stub

echo "--- shell log"
grep -iE "JS ERROR|TypeError|ReferenceError|SyntaxError" "$POS_TEST_DIR/shell.log" | grep -v "tiling\|ubuntu-dock\|dash-to-dock" | head -10 || true
