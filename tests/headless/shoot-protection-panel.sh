#!/usr/bin/env bash
# Protection on/off controls against a private session-bus test double only.
set -euo pipefail
CALLS="$POS_TEST_DIR/power-calls.log"
STUB=''
trap 'if [ -n "$STUB" ]; then kill "$STUB" 2>/dev/null || true; fi' EXIT
start_stub() {
    : > "$CALLS"
    env POS_STUB_POWER=1 "$@" python3 "$POS_ROOT/tests/headless/stub-backend.py" "$CALLS" 0 &
    STUB=$!
    sleep 2
    helper OpenMenu pos-status >/dev/null
    sleep 1
}
stop_stub() {
    kill "$STUB"; wait "$STUB" 2>/dev/null || true
    STUB=''
    sleep 1
}
ask() {
    gdbus call --session --dest org.privacyos.NetPolicy1 --object-path /org/privacyos/NetPolicy1 \
        --method "org.privacyos.NetPolicy1.$1" "${@:2}" >/dev/null
}
click() { helper ClickButton pos-status "$1"; sleep 1; }
contains() {
    local description
    description=$(helper Describe pos-status)
    [[ "$description" == *"$1"* ]]
}
expect_mode() {
    gdbus call --session --dest org.privacyos.NetPolicy1 --object-path /org/privacyos/NetPolicy1 \
        --method org.privacyos.NetPolicy1.GetStatus | grep -q "'mode': <'$1'>"
}

start_stub
contains 'Privacy OS protection'
ask SetMode local
sleep 1
click 'Turn off' >/dev/null
expect_mode none
grep -q '^Deactivate' "$CALLS"
contains 'Turn on restores Local Network Only.'
click 'Turn on' >/dev/null
expect_mode local
contains 'Turn off'
! grep -q '^ConfirmChange' "$CALLS"
echo 'PASS  Off removes enforcement and On restores the previous mode without auto-confirming'
ask StartMaintenance 10
sleep 1
click 'Turn off' >/dev/null
click 'Turn on' >/dev/null
expect_mode local
echo 'PASS  maintenance resumes its base mode without reopening the maintenance window'
ask ImportSystemTunnel office
ask ConnectTunnel office
ask SetMode vpn
sleep 1
click 'Turn off' >/dev/null
click 'Turn on' >/dev/null
expect_mode vpn
echo 'PASS  a connected VPN stays selected across protection Off and On'
click 'Turn off' >/dev/null
ask DisconnectTunnel
sleep 1
contains 'Connect a VPN or choose another network mode'
: > "$CALLS"
helper ClickButton pos-status 'Turn on' >/dev/null
sleep 1
! grep -q '^SetMode' "$CALLS"
echo 'PASS  a missing VPN cannot silently resume direct internet access'
stop_stub

start_stub POS_STUB_MODE=none
contains 'Turn on restores Controlled Internet.'
click 'Turn on' >/dev/null
expect_mode controlled
echo 'PASS  the first enable starts Controlled Internet'
stop_stub

start_stub POS_STUB_DENY=Deactivate
click 'Turn off' >/dev/null
expect_mode controlled
contains 'Turn off'
echo 'PASS  a refused deactivation leaves the button and actual state On'
stop_stub

start_stub POS_STUB_MODE=none POS_STUB_DENY=SetMode
click 'Turn on' >/dev/null
expect_mode none
contains 'Turn on'
echo 'PASS  a refused activation leaves the button and actual state Off'
stop_stub

start_stub POS_STUB_DELAY=Deactivate=3
helper ClickButton pos-status 'Turn off' >/dev/null
sleep .2
contains 'Working'
helper ClickButton pos-status 'Working…' >/dev/null
sleep 4
[ "$(grep -c '^Deactivate' "$CALLS")" -eq 1 ]
expect_mode none
echo 'PASS  repeated clicks cannot submit another request during authentication'
if [ -n "${1:-}" ]; then
    mkdir -p "$1"
    helper OpenMenu pos-status >/dev/null
    sleep 1
    helper Screenshot "$POS_TEST_DIR/shots/protection-off.png" >/dev/null
    cp "$POS_TEST_DIR/shots/protection-off.png" "$1/"
    click 'Turn on' >/dev/null
    helper Screenshot "$POS_TEST_DIR/shots/protection-on.png" >/dev/null
    cp "$POS_TEST_DIR/shots/protection-on.png" "$1/"
fi
stop_stub
helper OpenMenu pos-status >/dev/null
sleep 1
contains 'Unavailable'
: > "$CALLS"
helper ClickButton pos-status 'Turn off' >/dev/null
! grep -q '^Deactivate' "$CALLS"
echo 'PASS  an unavailable service disables the control instead of claiming protection is Off'
if grep -qE 'JS ERROR|TypeError|ReferenceError|SyntaxError' "$POS_TEST_DIR/shell.log"; then
    echo 'FAIL  the shell logged a JavaScript error'; exit 1
fi
echo 'all checks passed'
