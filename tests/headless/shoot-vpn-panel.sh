#!/usr/bin/env bash
# Panel VPN controls and the actual MAC address, inside tests/headless/run.sh only.
set -euo pipefail
CALLS="$POS_TEST_DIR/panel-vpn-calls.log"
python3 "$POS_ROOT/tests/headless/stub-backend.py" "$CALLS" 0 &
STUB=$!
trap 'kill "$STUB" 2>/dev/null || true' EXIT
sleep 2
ask() {
    gdbus call --session --dest org.privacyos.NetPolicy1 --object-path /org/privacyos/NetPolicy1 \
        --method "org.privacyos.NetPolicy1.$1" "${@:2}" >/dev/null
}
# Record the external/NetworkManager indication before a managed tunnel exists.
# This also covers Tailscale when its unmanaged TUN is present on the host.
vpn_icon() {
    helper Describe pos-status > "$POS_TEST_DIR/vpn-icon.json"
    python3 - "$POS_TEST_DIR/vpn-icon.json" <<'PYCODE'
import ast, json, sys
from pathlib import Path
data = json.loads(ast.literal_eval(Path(sys.argv[1]).read_text())[0])
icons = []
def walk(node):
    if node.get('visible') and Path(node.get('icon', '')).name in (
            'pos-vpn-symbolic.svg', 'pos-vpn-off-symbolic.svg'):
        icons.append((Path(node['icon']).name, node.get('classes', '')))
    for child in node.get('children', []):
        walk(child)
walk(data['panel'])
assert len(icons) == 1, f'Expected one visible VPN key, got {icons}'
print(*icons[0])
PYCODE
}
connected_icon() {
    local state
    state=$(vpn_icon)
    if [[ "$state" != 'pos-vpn-symbolic.svg pos-iface-icon on' ]]; then
        echo "FAIL  expected a connected VPN key, got: $state"; return 1
    fi
}
BASELINE=$(vpn_icon)
ask ImportSystemTunnel office
helper OpenMenu pos-status >/dev/null
sleep 2
helper ActivateRow pos-status WireGuard >/dev/null
sleep 2
grep -q "^ConnectTunnel ('office',)" "$CALLS"
echo 'PASS  the panel connects the available WireGuard configuration'
connected_icon
echo 'PASS  the VPN key shows the managed connection instead of an external tunnel warning'
# Changes made elsewhere must update the top-bar icon even with its menu closed.
helper CloseMenus >/dev/null
ask DisconnectTunnel
sleep 1
[ "$(vpn_icon)" = "$BASELINE" ]
echo 'PASS  disconnecting restores the external or disconnected indication with the menu closed'
ask ConnectTunnel office
sleep 1
connected_icon
echo 'PASS  connecting elsewhere updates the top-bar key with the menu closed'
helper OpenMenu pos-status >/dev/null
sleep 1
helper ActivateRow pos-status WireGuard >/dev/null
sleep 2
grep -q '^DisconnectTunnel' "$CALLS"
echo 'PASS  the panel disconnects the managed tunnel'
[ "$(vpn_icon)" = "$BASELINE" ]
ask ImportSystemTunnel travel
sleep 2
helper ActivateRow pos-status WireGuard >/dev/null
sleep 1
helper ActivateRow pos-status 'travel · connect' >/dev/null
sleep 2
grep -q "^ConnectTunnel ('travel',)" "$CALLS"
echo 'PASS  with several configurations the selected tunnel is connected'
connected_icon
helper Describe pos-status > "$POS_TEST_DIR/panel-vpn.json"
python3 - "$POS_TEST_DIR/panel-vpn.json" <<'PY'
import ast, json, sys
import gi
gi.require_version('NM', '1.0')
from gi.repository import NM
data = json.loads(ast.literal_eval(open(sys.argv[1]).read())[0])
labels = []
def walk(node):
    if node.get('text'):
        labels.append(node['text'])
    for child in node.get('children', []):
        walk(child)
walk(data.get('menu', {}))
shown = '\n'.join(labels)
client = NM.Client.new(None)
active = [d for d in client.get_devices() if d.get_device_type() in (NM.DeviceType.WIFI, NM.DeviceType.ETHERNET)
          and d.get_state() == NM.DeviceState.ACTIVATED]
for device in active:
    address = device.get_hw_address()
    assert address and address.lower() in shown.lower(), 'The panel omitted an active MAC address'
    assert device.get_iface() in shown, 'The MAC address has no interface label'
print('PASS  every active adapter has its current MAC address on the panel card' if active else
      'SKIP  no physical adapter is active for the MAC display check')
PY
if [ -n "${1:-}" ]; then
    mkdir -p "$1"
    helper Screenshot "$POS_TEST_DIR/shots/vpn-panel.png" >/dev/null
    cp "$POS_TEST_DIR/shots/vpn-panel.png" "$1/"
fi
kill "$STUB"
wait "$STUB" 2>/dev/null || true
trap - EXIT
sleep 1
[ "$(vpn_icon)" = "$BASELINE" ]
echo 'PASS  loss of the backend does not leave a stale managed-connection icon'
if grep -qE 'JS ERROR|TypeError|ReferenceError|SyntaxError' "$POS_TEST_DIR/shell.log"; then
    echo 'FAIL  the shell logged a JavaScript error'
    exit 1
fi
echo 'all checks passed'
