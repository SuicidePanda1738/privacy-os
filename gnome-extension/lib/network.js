// Read-only view of interfaces and radios for the panel.
//
// Sources: NetworkManager (libnm) for devices and connections, and
// gnome-settings-daemon's rfkill service for the Bluetooth kill switch.
// Nothing here changes network state; controls go through the backend.

import Gio from 'gi://Gio';
import GLib from 'gi://GLib';
import NM from 'gi://NM';

import {EventEmitter} from 'resource:///org/gnome/shell/misc/signals.js';

Gio._promisify(NM.Client, 'new_async');

const RFKILL_NAME = 'org.gnome.SettingsDaemon.Rfkill';
const RFKILL_PATH = '/org/gnome/SettingsDaemon/Rfkill';

// state: on (connected) | idle (enabled, not connected) | off | unknown | absent
function entry(key, name, state, detail, extra = {}) {
    return {key, name, state, detail, ...extra};
}

export class Network extends EventEmitter {
    constructor() {
        super();
        this._client = null;
        this._rfkill = null;
        this._cancellable = null;
        this._error = '';
    }

    start() {
        this._cancellable = new Gio.Cancellable();
        this._startClient().catch(error => {
            if (!error.matches?.(Gio.IOErrorEnum, Gio.IOErrorEnum.CANCELLED)) {
                this._error = error.message;
                this.emit('changed');
            }
        });
        this._rfkill = new Gio.DBusProxy({
            g_connection: Gio.DBus.session,
            g_name: RFKILL_NAME,
            g_object_path: RFKILL_PATH,
            g_interface_name: RFKILL_NAME,
            g_flags: Gio.DBusProxyFlags.DO_NOT_AUTO_START,
        });
        this._rfkill.connectObject(
            'g-properties-changed', () => this.emit('changed'),
            'notify::g-name-owner', () => this.emit('changed'), this);
        this._rfkill.init_async(GLib.PRIORITY_DEFAULT, this._cancellable)
            .then(() => this.emit('changed'))
            .catch(() => {});
    }

    async _startClient() {
        const client = await NM.Client.new_async(this._cancellable);
        if (!this._cancellable || this._cancellable.is_cancelled())
            return;
        this._client = client;
        const changed = () => this.emit('changed');
        client.connectObject(
            'notify::wireless-enabled', changed,
            'notify::wireless-hardware-enabled', changed,
            'notify::wwan-enabled', changed,
            'notify::wwan-hardware-enabled', changed,
            'notify::primary-connection', changed,
            'notify::active-connections', changed,
            'notify::nm-running', changed,
            'device-added', (_client, device) => {
                this._watch(device);
                changed();
            },
            'device-removed', (_client, device) => {
                device.disconnectObject(this);
                changed();
            }, this);
        for (const device of client.get_all_devices())
            this._watch(device);
        changed();
    }

    _watch(device) {
        device.connectObject(
            'state-changed', () => this.emit('changed'),
            'notify::hw-address', () => this.emit('changed'), this);
    }

    stop() {
        this._cancellable?.cancel();
        this._cancellable = null;
        if (this._client) {
            for (const device of this._client.get_all_devices())
                device.disconnectObject(this);
            this._client.disconnectObject(this);
        }
        this._client = null;
        this._rfkill?.disconnectObject(this);
        this._rfkill = null;
    }

    get ready() {
        return this._client !== null && this._client.nm_running;
    }

    get error() {
        return this._error;
    }

    _devices(type) {
        return this._client?.get_all_devices().filter(d => d.device_type === type) ?? [];
    }

    _wifi() {
        if (!this.ready)
            return entry('wifi', 'Wi-Fi', 'unknown', 'NetworkManager not reachable');
        const devices = this._devices(NM.DeviceType.WIFI);
        if (!devices.length)
            return entry('wifi', 'Wi-Fi', 'absent', 'no hardware');
        if (!this._client.wireless_hardware_enabled)
            return entry('wifi', 'Wi-Fi', 'off', 'disabled (hardware switch)', {hard: true});
        if (!this._client.wireless_enabled)
            return entry('wifi', 'Wi-Fi', 'off', 'disabled');
        const active = devices.find(d => d.state === NM.DeviceState.ACTIVATED);
        if (active) {
            const connection = active.get_active_connection();
            return entry('wifi', 'Wi-Fi', 'on', `connected · ${connection?.id ?? active.interface}`);
        }
        if (devices.every(d => d.state === NM.DeviceState.UNMANAGED)) {
            return entry('wifi', 'Wi-Fi', 'unknown', 'externally managed (e.g. monitor mode)',
                {external: true});
        }
        return entry('wifi', 'Wi-Fi', 'idle', 'enabled, not connected');
    }

    _ethernet() {
        if (!this.ready)
            return entry('ethernet', 'Ethernet', 'unknown', 'NetworkManager not reachable');
        const devices = this._devices(NM.DeviceType.ETHERNET);
        if (!devices.length)
            return entry('ethernet', 'Ethernet', 'absent', 'no hardware');
        const active = devices.find(d => d.state === NM.DeviceState.ACTIVATED);
        if (active) {
            const connection = active.get_active_connection();
            return entry('ethernet', 'Ethernet', 'on',
                `connected · ${connection?.id ?? active.interface}`);
        }
        if (devices.some(d => d.state >= NM.DeviceState.DISCONNECTED &&
                              d.state < NM.DeviceState.ACTIVATED))
            return entry('ethernet', 'Ethernet', 'idle', 'cable connected, not active');
        if (devices.every(d => d.state === NM.DeviceState.UNMANAGED))
            return entry('ethernet', 'Ethernet', 'off', 'not managed');
        return entry('ethernet', 'Ethernet', 'off', 'no carrier');
    }

    _bluetooth() {
        const proxy = this._rfkill;
        if (!proxy?.g_name_owner)
            return entry('bluetooth', 'Bluetooth', 'unknown', 'state not available');
        const read = name => proxy.get_cached_property(name)?.unpack() ?? false;
        if (!read('BluetoothHasAirplaneMode'))
            return entry('bluetooth', 'Bluetooth', 'absent', 'no hardware');
        if (read('BluetoothHardwareAirplaneMode'))
            return entry('bluetooth', 'Bluetooth', 'off', 'disabled (hardware switch)', {hard: true});
        if (read('BluetoothAirplaneMode'))
            return entry('bluetooth', 'Bluetooth', 'off', 'disabled');
        return entry('bluetooth', 'Bluetooth', 'on', 'enabled');
    }

    _cellular() {
        if (!this.ready)
            return entry('cellular', 'Cellular', 'unknown', 'NetworkManager not reachable');
        const devices = this._devices(NM.DeviceType.MODEM);
        if (!devices.length)
            return entry('cellular', 'Cellular', 'absent', 'no hardware');
        if (!this._client.wwan_hardware_enabled)
            return entry('cellular', 'Cellular', 'off', 'disabled (hardware switch)', {hard: true});
        if (!this._client.wwan_enabled)
            return entry('cellular', 'Cellular', 'off', 'disabled');
        if (devices.some(d => d.state === NM.DeviceState.ACTIVATED))
            return entry('cellular', 'Cellular', 'on', 'connected');
        return entry('cellular', 'Cellular', 'idle', 'enabled, not connected');
    }

    _vpn() {
        if (!this.ready)
            return entry('vpn', 'WireGuard', 'unknown', 'NetworkManager not reachable');
        const active = this._client.get_active_connections().find(connection =>
            (connection.vpn || connection.connection_type === 'wireguard') &&
            connection.state === NM.ActiveConnectionState.ACTIVATED);
        if (active)
            return entry('vpn', 'WireGuard', 'on', `connected · ${active.id}`);
        // Tunnels brought up by other software (wg-quick, Tailscale, …) are
        // reported but never presented as a protected state.
        const external = this._client.get_all_devices().filter(d =>
            (d.device_type === NM.DeviceType.WIREGUARD || d.device_type === NM.DeviceType.TUN) &&
            d.state === NM.DeviceState.UNMANAGED);
        if (external.length) {
            return entry('vpn', 'WireGuard', 'unknown',
                `${external.map(d => d.interface).join(', ')} (external)`, {external: true});
        }
        return entry('vpn', 'WireGuard', 'off', 'not connected');
    }

    /** @returns {object[]} one entry per interface class, in panel order */
    get interfaces() {
        return [this._wifi(), this._ethernet(), this._bluetooth(), this._cellular(), this._vpn()];
    }

    /** @returns {{state: string, text: string}} MAC randomisation of the active interfaces */
    get macRandomization() {
        if (!this.ready)
            return {state: 'unknown', text: 'unknown', addresses: []};
        const active = this._client.get_all_devices().filter(d =>
            (d.device_type === NM.DeviceType.WIFI || d.device_type === NM.DeviceType.ETHERNET) &&
            d.state === NM.DeviceState.ACTIVATED);
        if (!active.length)
            return {state: 'neutral', text: 'no active interface', addresses: []};
        const addresses = active.map(d => {
            const current = d.hw_address ?? '';
            const permanent = d.perm_hw_address ?? '';
            const kind = !current || !permanent ? 'randomisation unknown'
                : current.toLowerCase() === permanent.toLowerCase() ? 'hardware' : 'randomised';
            return `${d.interface} · ${current || 'address unavailable'} · ${kind}`;
        });
        const exposed = active.filter(d => {
            const permanent = d.perm_hw_address ?? '';
            return permanent && permanent.toLowerCase() === (d.hw_address ?? '').toLowerCase();
        });
        if (exposed.length) {
            return {
                state: 'warning',
                text: `off · hardware address on ${exposed.map(d => d.interface).join(', ')}`,
                addresses,
            };
        }
        if (active.some(d => !d.perm_hw_address || !d.hw_address))
            return {state: 'unknown', text: 'randomisation not confirmed', addresses};
        return {state: 'secure', text: 'on · randomised address in use', addresses};
    }

    /** @returns {string} primary connection and its first IPv4 address */
    get connection() {
        if (!this.ready)
            return 'unknown';
        const primary = this._client.primary_connection;
        if (!primary)
            return 'not connected';
        const address = primary.get_ip4_config()?.get_addresses()[0]?.get_address();
        return address ? `${primary.id} · ${address}` : primary.id;
    }
}
