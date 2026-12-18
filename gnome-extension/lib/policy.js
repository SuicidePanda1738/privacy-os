// Network policy state as reported by the privileged backend.
//
// The rule, identical to lib/privacyos/status.py: a protective label is shown
// only when the backend is on the bus AND says the kernel ruleset for the
// selected mode is verified. With no backend the state is PREVIEW (preview
// profile) or NO BACKEND — never a remembered or assumed mode.

import Gio from 'gi://Gio';
import GLib from 'gi://GLib';

import {EventEmitter} from 'resource:///org/gnome/shell/misc/signals.js';

import * as Config from '../config.js';

export const MODES = [
    {
        key: 'silent', label: 'SILENT', short: 'SILENT', name: 'Radio Silence',
        description: 'Blocks network traffic and switches off radios and physical network adapters. ' +
            'Only communication within this computer remains.',
    },
    {
        key: 'local', label: 'LOCAL ONLY', short: 'LOCAL', name: 'Local Network Only',
        description: 'Allows permitted apps to reach approved local networks. Internet access is blocked.',
    },
    {
        key: 'controlled', label: 'CONTROLLED', short: 'CTRL', name: 'Controlled Internet',
        description: 'Allows internet access only for apps you explicitly authorise. Other apps remain blocked.',
    },
    {
        key: 'vpn', label: 'VPN ONLY', short: 'VPN', name: 'VPN Only',
        description: 'Sends permitted app traffic through the VPN. Direct internet access is blocked. ' +
            'Connect a VPN first.',
    },
    {
        key: 'maintenance', label: 'MAINTENANCE', short: 'MAINT', name: 'Temporary Maintenance',
        description: 'Choose a duration to allow approved system-update services network access. ' +
            'The window closes automatically. Start from LOCAL, CTRL or VPN.',
    },
];

const SUMMARIES = {
    silent: 'All radios and interfaces disabled. Loopback only.',
    local: 'Approved local networks reachable. Internet blocked.',
    controlled: 'Internet for explicitly authorised applications only.',
    vpn: 'Authorised applications through the VPN tunnel only.',
    maintenance: 'Time-limited access for system updates.',
};

const CALL_TIMEOUT_MS = 5000;
// A request may make the service ask polkit, and polkit ask for a password. The
// service gives that five minutes; the answer is waited for a little longer.
const ACTION_TIMEOUT_MS = 5 * 60 * 1000 + 15 * 1000;
const HEARTBEAT_SECONDS = 10;

function busType() {
    // The session bus is used only by the automated tests.
    return GLib.getenv('PRIVACY_OS_TEST_BUS') === 'session'
        ? Gio.BusType.SESSION : Gio.BusType.SYSTEM;
}

async function readProfile() {
    const candidates = [
        '/etc/privacy-os/profile',
        GLib.build_filenamev([GLib.get_user_config_dir(), 'privacy-os', 'profile']),
    ];
    for (const path of candidates) {
        try {
            // eslint-disable-next-line no-await-in-loop
            const [contents] = await Gio.File.new_for_path(path).load_contents_async(null);
            const value = new TextDecoder().decode(contents).trim();
            if (['preview', 'development', 'production'].includes(value))
                return value;
        } catch {
            // Missing marker: try the next location.
        }
    }
    return null;
}

export class Policy extends EventEmitter {
    constructor() {
        super();
        this._status = null;
        this._profile = null;
        this._connection = null;
        this._watchId = 0;
        this._signalId = 0;
        this._cancellable = null;
        this._heartbeatId = 0;
    }

    get status() {
        return this._status;
    }

    get profile() {
        return this._profile;
    }

    get available() {
        return this._status !== null;
    }

    start() {
        this._cancellable = new Gio.Cancellable();
        this.refreshProfile();
        this._watchId = Gio.bus_watch_name(busType(), Config.BUS_NAME,
            Gio.BusNameWatcherFlags.NONE,
            (connection, _name, owner) => this._appeared(connection, owner),
            () => this._vanished());
        // The service signals changes. It cannot signal that it hangs: asking again at
        // intervals turns a silent service into NO BACKEND instead of a stale green label,
        // and one lost answer into a short gap instead of a lasting one.
        this._heartbeatId = GLib.timeout_add_seconds(GLib.PRIORITY_DEFAULT, HEARTBEAT_SECONDS, () => {
            this.refresh();
            return GLib.SOURCE_CONTINUE;
        });
    }

    stop() {
        if (this._heartbeatId)
            GLib.source_remove(this._heartbeatId);
        this._heartbeatId = 0;
        this._cancellable?.cancel();
        this._cancellable = null;
        if (this._watchId)
            Gio.bus_unwatch_name(this._watchId);
        this._watchId = 0;
        this._unsubscribe();
        this._connection = null;
        this._status = null;
    }

    refreshProfile() {
        const cancellable = this._cancellable;
        readProfile().then(profile => {
            if (cancellable?.is_cancelled() || profile === this._profile)
                return;
            this._profile = profile;
            this.emit('changed');
        }).catch(error => console.error(`privacy-os: ${error.message}`));
    }

    _unsubscribe() {
        if (this._connection && this._signalId)
            this._connection.signal_unsubscribe(this._signalId);
        this._signalId = 0;
    }

    _appeared(connection, owner) {
        this._unsubscribe();
        this._connection = connection;
        // Subscribing to the unique owner keeps other processes from
        // injecting StatusChanged for the well-known name.
        this._signalId = connection.signal_subscribe(
            owner, Config.BUS_NAME, 'StatusChanged', Config.OBJECT_PATH, null,
            Gio.DBusSignalFlags.NONE,
            (_c, _sender, _path, _iface, _signal, parameters) =>
                this._setStatus(parameters.recursiveUnpack()[0]));
        this.refresh();
    }

    _vanished() {
        this._unsubscribe();
        this._setStatus(null);
    }

    _setStatus(status) {
        this._status = status;
        this.emit('changed');
    }

    refresh() {
        if (!this._connection)
            return;
        this._connection.call(
            Config.BUS_NAME, Config.OBJECT_PATH, Config.BUS_NAME, 'GetStatus', null,
            new GLib.VariantType('(a{sv})'), Gio.DBusCallFlags.NO_AUTO_START,
            CALL_TIMEOUT_MS, this._cancellable, (connection, result) => {
                try {
                    this._setStatus(connection.call_finish(result).recursiveUnpack()[0]);
                } catch (error) {
                    if (!error.matches(Gio.IOErrorEnum, Gio.IOErrorEnum.CANCELLED))
                        this._setStatus(null);
                }
            });
    }

    /**
     * Invoke a backend method.
     *
     * @param {string} method - D-Bus method name
     * @param {GLib.Variant|null} parameters - argument tuple
     * @param {string|null} replyType - expected reply signature
     * @returns {Promise<any>} the unpacked reply
     */
    call(method, parameters = null, replyType = null) {
        return new Promise((resolve, reject) => {
            if (!this._connection || this._status === null) {
                reject(new Error('The network policy service is not running.'));
                return;
            }
            this._connection.call(
                Config.BUS_NAME, Config.OBJECT_PATH, Config.BUS_NAME, method, parameters,
                replyType ? new GLib.VariantType(replyType) : null,
                Gio.DBusCallFlags.NO_AUTO_START, ACTION_TIMEOUT_MS, this._cancellable,
                (connection, result) => {
                    try {
                        resolve(connection.call_finish(result)?.recursiveUnpack() ?? null);
                    } catch (error) {
                        Gio.DBusError.strip_remote_error(error);
                        reject(error);
                    }
                });
        });
    }

    can(capability) {
        return (this._status?.capabilities ?? []).includes(capability);
    }

    /**
     * @param {string} capability - operation name from the D-Bus contract
     * @returns {string} why a control is disabled, or '' when it is usable
     */
    whyNot(capability) {
        if (this._status === null) {
            return this._profile === 'preview'
                ? 'Unavailable in the preview profile (no backend installed).'
                : 'Unavailable: the network policy service is not running.';
        }
        return this.can(capability) ? '' : 'Not supported by the installed backend version.';
    }

    /** @returns {{key: string, label: string, severity: string, detail: string, enforced: boolean}} */
    get display() {
        const status = this._status;
        if (status === null) {
            if (this._profile === 'preview') {
                return {
                    key: 'preview', label: 'PREVIEW', severity: 'warning', enforced: false,
                    detail: 'Preview profile: no network policy is enforced on this system.',
                };
            }
            return {
                key: 'no-backend', label: 'NO BACKEND', severity: 'error', enforced: false,
                detail: this._profile === null
                    ? 'Privacy OS is not installed; network policy state is unknown.'
                    : 'The network policy service is not reachable. Enforcement state is unknown.',
            };
        }
        const error = `${status.error ?? ''}`;
        const firewall = `${status.firewall ?? ''}`;
        const mode = `${status.mode ?? ''}`;
        if (error || firewall === 'error') {
            return {
                key: 'error', label: 'POLICY ERROR', severity: 'error', enforced: false,
                detail: error || 'The firewall reported an error.',
            };
        }
        if (mode === '' || mode === 'none') {
            return {
                key: 'unenforced', label: 'UNENFORCED', severity: 'warning', enforced: false,
                detail: 'The backend is running but no restrictive network mode is active.',
            };
        }
        const known = MODES.find(m => m.key === mode);
        if (!known) {
            return {
                key: 'error', label: 'POLICY ERROR', severity: 'error', enforced: false,
                detail: `Unknown network mode '${mode}'.`,
            };
        }
        if (!status.enforced || firewall !== 'active') {
            return {
                key: 'error', label: 'POLICY ERROR', severity: 'error', enforced: false,
                detail: `${known.name} is selected but enforcement could not be verified.`,
            };
        }
        return {
            key: mode, label: known.label, enforced: true,
            severity: mode === 'maintenance' ? 'warning' : 'secure',
            detail: SUMMARIES[mode],
        };
    }
}
