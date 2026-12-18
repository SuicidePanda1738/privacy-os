// Right side of the panel: network policy status and the quick network menu.
//
// Every value comes from Policy (the backend) or Network (NetworkManager and
// rfkill). A control is reactive only when the backend advertises the
// matching capability; otherwise it is disabled and the reason is shown.

import Clutter from 'gi://Clutter';
import GLib from 'gi://GLib';
import GObject from 'gi://GObject';
import Pango from 'gi://Pango';
import Shell from 'gi://Shell';
import St from 'gi://St';

import * as Main from 'resource:///org/gnome/shell/ui/main.js';
import * as PanelMenu from 'resource:///org/gnome/shell/ui/panelMenu.js';
import * as PopupMenu from 'resource:///org/gnome/shell/ui/popupMenu.js';

import * as Config from '../config.js';
import {icon} from './leftPanel.js';
import {MODES} from './policy.js';

const SEVERITIES = ['pos-secure', 'pos-warning', 'pos-error', 'pos-neutral'];
const ICONS = {
    wifi: 'pos-wifi', ethernet: 'pos-ethernet', bluetooth: 'pos-bluetooth',
    cellular: 'pos-cellular', vpn: 'pos-vpn',
};
const RADIOS = ['wifi', 'bluetooth', 'cellular'];
const LEVELS = {blocked: 'Blocked', local: 'Local only', internet: 'Internet', vpn: 'VPN only'};
const MAX_APPS = 5;

// How long to wait for the shell's password dialog to be gone before the drop-down is
// put back, and how often to look.
const REOPEN_STEP_MS = 150;
const REOPEN_TRIES = 20;
// A drop-down that closed while a request was on its way closed for the shell's password
// dialog if something modal is up this much later; otherwise its user closed it.
const DIALOG_CHECK_MS = 300;

// A row that is a switch. A row of a shell menu tells its menu that it was activated,
// and the menu closes itself on that — right for "open this", wrong for a switch among
// other controls: choosing something here must not take the drop-down away.
const SwitchRow = GObject.registerClass({
    Signals: {'pressed': {}},
}, class PrivacyOsSwitchRow extends PopupMenu.PopupBaseMenuItem {
    activate(_event) {
        this.emit('pressed');
    }
});

function setSeverity(actor, severity) {
    for (const name of SEVERITIES)
        actor.remove_style_class_name(name);
    if (severity)
        actor.add_style_class_name(`pos-${severity}`);
}

function clock(seconds) {
    const minutes = Math.floor(seconds / 60);
    return `${`${minutes}`.padStart(2, '0')}:${`${seconds % 60}`.padStart(2, '0')}`;
}

function sectionTitle(text) {
    const item = new PopupMenu.PopupBaseMenuItem({reactive: false, can_focus: false});
    item.add_style_class_name('pos-item');
    item.add_child(new St.Label({text, style_class: 'pos-section-title', x_expand: true}));
    return item;
}

// A static "label … value" row.
function infoRow(label) {
    const item = new PopupMenu.PopupBaseMenuItem({reactive: false, can_focus: false});
    item.add_style_class_name('pos-item');
    item.add_child(new St.Label({
        text: label, style_class: 'pos-row-label', x_expand: true,
        y_align: Clutter.ActorAlign.CENTER,
    }));
    const value = new St.Label({style_class: 'pos-row-value', y_align: Clutter.ActorAlign.CENTER});
    item.add_child(value);
    return {item, value};
}

function noteRow() {
    const item = new PopupMenu.PopupBaseMenuItem({reactive: false, can_focus: false});
    item.add_style_class_name('pos-item');
    const label = new St.Label({style_class: 'pos-note', x_expand: true});
    label.clutter_text.line_wrap = true;
    item.add_child(label);
    return {item, label};
}

export const StatusIndicator = GObject.registerClass(
class PrivacyOsStatus extends PanelMenu.Button {
    _init(extensionPath, policy, network) {
        super._init(0.5, 'Network policy');
        this._path = extensionPath;
        this._policy = policy;
        this._network = network;
        // undefined: not read yet · null: could not be read · an array: what the service said.
        // Only the last is a list; neither of the others may be shown as "nobody".
        this._apps = undefined;
        this._tunnels = undefined;
        this._tunnelsLoading = false;
        this._vpnBusy = false;
        this._powerBusy = false;
        this._resumeMode = 'controlled';
        this._vpnMenuSignature = '';
        this._remaining = 0;
        this._tickId = 0;
        this._trial = 0;
        this._trialTickId = 0;

        // ── panel button ────────────────────────────────────────────────
        const box = new St.BoxLayout({style_class: 'pos-status'});
        this._dot = new St.Widget({style_class: 'pos-dot', y_align: Clutter.ActorAlign.CENTER});
        this._mode = new St.Label({
            style_class: 'pos-mode pos-mode-label', y_align: Clutter.ActorAlign.CENTER,
        });
        // The status label must never be shortened to "PREVIE…".
        this._mode.clutter_text.ellipsize = Pango.EllipsizeMode.NONE;
        this._ifaceBox = new St.BoxLayout({style_class: 'pos-ifaces'});
        this._ifaceIcons = {};
        for (const key of Object.keys(ICONS)) {
            const pair = {
                on: icon(extensionPath, ICONS[key], 'pos-iface-icon'),
                off: icon(extensionPath, `${ICONS[key]}-off`, 'pos-iface-icon off'),
            };
            this._ifaceBox.add_child(pair.on);
            this._ifaceBox.add_child(pair.off);
            this._ifaceIcons[key] = pair;
        }
        this._countBox = new St.BoxLayout({style_class: 'pos-count'});
        this._countBox.add_child(icon(extensionPath, 'pos-apps', 'pos-count-icon'));
        this._count = new St.Label({y_align: Clutter.ActorAlign.CENTER});
        this._countBox.add_child(this._count);
        box.add_child(this._dot);
        box.add_child(this._mode);
        box.add_child(this._ifaceBox);
        box.add_child(this._countBox);
        this.add_child(box);

        this.menu.actor.add_style_class_name('pos-menu');
        this._buildMenu();

        this._policy.connectObject('changed', () => this._policyChanged(), this);
        this._network.connectObject('changed', () => this._sync(), this);
        this._pending = 0;                 // requests on their way that began with the drop-down open
        this._closedForDialog = false;
        this.menu.connect('open-state-changed', (_menu, open) => {
            this._modeHint.hide();
            this._clearDialogCheck();
            if (open) {
                this._closedForDialog = false;
                this._policy.refreshProfile();
                this._policy.refresh();
                this._loadApps();
                this._loadTunnels();
            } else if (this._pending > 0 && !this._closingOnPurpose) {
                // For the password dialog, or by its user? Only the first is put back. Looked
                // at a moment later, not now: an open menu is itself modal, and still counts
                // while it closes.
                this._dialogCheckId = GLib.timeout_add(GLib.PRIORITY_DEFAULT, DIALOG_CHECK_MS, () => {
                    this._dialogCheckId = 0;
                    this._closedForDialog = this._pending > 0 && Main.modalCount > 0;
                    return GLib.SOURCE_REMOVE;
                });
            }
        });
        this._policyChanged();
    }

    // ── menu construction ───────────────────────────────────────────────
    _buildMenu() {
        const menu = this.menu;

        // A change on trial (timed rollback). Visible only while the backend counts down.
        this._trialItem = new PopupMenu.PopupBaseMenuItem({reactive: false, can_focus: false});
        this._trialItem.add_style_class_name('pos-item');
        const trialBox = new St.BoxLayout({
            style_class: 'pos-trial', orientation: Clutter.Orientation.VERTICAL, x_expand: true,
        });
        this._trialText = new St.Label({style_class: 'pos-trial-text', x_expand: true});
        this._trialText.clutter_text.line_wrap = true;
        const trialButtons = new St.BoxLayout({style_class: 'pos-buttons', x_expand: true});
        const keep = new St.Button({
            style_class: 'pos-button', label: 'Keep', x_expand: true, can_focus: true,
        });
        keep.connect('clicked', () => this._run('ConfirmChange'));
        const revert = new St.Button({
            style_class: 'pos-button', label: 'Revert now', x_expand: true, can_focus: true,
        });
        revert.connect('clicked', () => this._run('RevertChange'));
        trialButtons.add_child(keep);
        trialButtons.add_child(revert);
        trialBox.add_child(this._trialText);
        trialBox.add_child(trialButtons);
        this._trialItem.add_child(trialBox);
        this._trialItem.visible = false;
        menu.addMenuItem(this._trialItem);

        menu.addMenuItem(sectionTitle('NETWORK POLICY'));
        const protection = infoRow('Privacy OS protection');
        this._powerState = protection.value;
        this._powerButton = new St.Button({
            style_class: 'pos-button', label: 'Turn on', can_focus: true,
            accessible_name: 'Turn on Privacy OS protection',
        });
        this._powerButton.connect('clicked', () => this._toggleProtection());
        protection.item.add_child(this._powerButton);
        menu.addMenuItem(protection.item);
        this._powerNote = noteRow();
        menu.addMenuItem(this._powerNote.item);
        this._rows = {};
        for (const [key, label] of [
            ['mode', 'Operating mode'], ['firewall', 'Firewall'],
            ['internet', 'Internet access'], ['apps', 'Authorised applications'],
            ['maintenance', 'Maintenance ends in'],
        ]) {
            this._rows[key] = infoRow(label);
            menu.addMenuItem(this._rows[key].item);
        }

        // Mode selector: one segmented row.
        const modeItem = new PopupMenu.PopupBaseMenuItem({reactive: false, can_focus: false});
        modeItem.add_style_class_name('pos-item');
        const segments = new St.BoxLayout({style_class: 'pos-segments', x_expand: true});
        this._modeButtons = {};
        this._modeHintTargets = {};
        this._modeHint = new St.Label({
            style_class: 'pos-mode-tooltip', visible: false, reactive: false,
        });
        this._modeHint.clutter_text.line_wrap = true;
        this._modeHint.clutter_text.ellipsize = Pango.EllipsizeMode.NONE;
        Main.layoutManager.addTopChrome(this._modeHint);
        for (const mode of MODES) {
            const button = new St.Button({
                style_class: 'pos-seg', label: mode.short, x_expand: true, can_focus: true,
                accessible_name: `${mode.name}. ${mode.description}`,
            });
            // The wrapper can explain a mode even when its button is disabled.
            const target = new St.Widget({
                style_class: 'pos-seg-wrap', layout_manager: new Clutter.BinLayout(),
                reactive: true, track_hover: true, x_expand: true,
            });
            target.add_child(button);
            target.connect('notify::hover', () => this._syncModeHint());
            button.connect('key-focus-in', () => this._syncModeHint());
            button.connect('key-focus-out', () => this._syncModeHint());
            button.connect('clicked', () => this._modeClicked(mode.key));
            segments.add_child(target);
            this._modeButtons[mode.key] = button;
            this._modeHintTargets[mode.key] = target;
        }
        modeItem.add_child(segments);
        menu.addMenuItem(modeItem);

        // Maintenance durations, shown after choosing MAINT.
        this._durationItem = new PopupMenu.PopupBaseMenuItem({reactive: false, can_focus: false});
        this._durationItem.add_style_class_name('pos-item');
        const durations = new St.BoxLayout({style_class: 'pos-segments', x_expand: true});
        for (const minutes of Config.MAINTENANCE_PRESETS) {
            const button = new St.Button({
                style_class: 'pos-seg', label: `${minutes} min`, x_expand: true, can_focus: true,
            });
            button.connect('clicked', () => this._startMaintenance(minutes));
            durations.add_child(button);
        }
        this._stopButton = new St.Button({
            style_class: 'pos-seg', label: 'End now', x_expand: true, can_focus: true,
        });
        this._stopButton.connect('clicked', () => this._run('StopMaintenance'));
        durations.add_child(this._stopButton);
        this._durationItem.add_child(durations);
        this._durationItem.visible = false;
        menu.addMenuItem(this._durationItem);

        this._modeNote = noteRow();
        menu.addMenuItem(this._modeNote.item);

        menu.addMenuItem(new PopupMenu.PopupSeparatorMenuItem());
        menu.addMenuItem(sectionTitle('INTERFACES'));
        this._ifaceRows = {};
        for (const key of Object.keys(ICONS)) {
            // Activatable: with {activate: false} GNOME Shell never emits 'activate' for a
            // click and the row is a label, whatever is connected to it. Rows that are not
            // controls are made insensitive in _sync().
            const item = new SwitchRow();
            item.add_style_class_name('pos-item');
            const pair = {
                on: icon(this._path, ICONS[key], 'pos-row-icon'),
                off: icon(this._path, `${ICONS[key]}-off`, 'pos-row-icon'),
            };
            item.add_child(pair.on);
            item.add_child(pair.off);
            const name = new St.Label({
                style_class: 'pos-row-label', y_align: Clutter.ActorAlign.CENTER,
            });
            const state = new St.Label({
                style_class: 'pos-row-value', x_expand: true,
                x_align: Clutter.ActorAlign.END, y_align: Clutter.ActorAlign.CENTER,
            });
            const toggle = new PopupMenu.Switch(false);
            item.add_child(name);
            item.add_child(state);
            item.add_child(toggle);
            item.connect('pressed', () => this._ifaceClicked(key));
            this._ifaceRows[key] = {item, pair, name, state, toggle};
            menu.addMenuItem(item);
        }

        this._vpnProfiles = new PopupMenu.PopupSubMenuMenuItem('VPN profiles');
        menu.addMenuItem(this._vpnProfiles);

        menu.addMenuItem(new PopupMenu.PopupSeparatorMenuItem());
        menu.addMenuItem(sectionTitle('APPLICATIONS'));
        this._appSection = new PopupMenu.PopupMenuSection();
        menu.addMenuItem(this._appSection);

        menu.addMenuItem(new PopupMenu.PopupSeparatorMenuItem());
        menu.addMenuItem(sectionTitle('CONNECTION'));
        this._macRow = infoRow('MAC randomisation');
        this._macAddresses = noteRow();
        this._connectionRow = infoRow('Connection');
        menu.addMenuItem(this._macRow.item);
        menu.addMenuItem(this._macAddresses.item);
        menu.addMenuItem(this._connectionRow.item);

        const buttonItem = new PopupMenu.PopupBaseMenuItem({reactive: false, can_focus: false});
        buttonItem.add_style_class_name('pos-item');
        const buttons = new St.BoxLayout({style_class: 'pos-buttons', x_expand: true});
        const open = new St.Button({
            style_class: 'pos-button', label: 'Open Control', x_expand: true, can_focus: true,
        });
        open.connect('clicked', () => {
            this._closeOnPurpose();
            this._openApp();
        });
        this._emergency = new St.Button({
            style_class: 'pos-button pos-danger', label: 'EMERGENCY DISCONNECT',
            x_expand: true, can_focus: true,
        });
        this._emergency.connect('clicked', () => {
            this._closeOnPurpose();
            this._run('EmergencyDisconnect', null, {reopen: false});
        });
        buttons.add_child(open);
        buttons.add_child(this._emergency);
        buttonItem.add_child(buttons);
        menu.addMenuItem(buttonItem);
        this._emergencyNote = noteRow();
        menu.addMenuItem(this._emergencyNote.item);
    }

    _syncModeHint() {
        if (this._destroyed)
            return;
        const hovered = MODES.find(mode => this._modeHintTargets[mode.key].hover);
        const focused = MODES.find(mode => this._modeButtons[mode.key].has_key_focus());
        const mode = hovered ?? focused;
        const target = mode && this._modeHintTargets[mode.key];
        if (!this.menu.isOpen || !target?.mapped) {
            this._modeHint.hide();
            return;
        }
        this._modeHint.text = `${mode.name}\n${mode.description}`;
        this._modeHint.show();
        this._modeHint.ensure_style();
        this._modeHint.get_parent().set_child_above_sibling(this._modeHint, null);
        const monitor = Main.layoutManager.findMonitorForActor(target);
        const gap = 8 * St.ThemeContext.get_for_stage(global.stage).scale_factor;
        this._modeHint.set_size(-1, -1);
        const [, naturalWidth] = this._modeHint.get_preferred_width(-1);
        const width = Math.min(naturalWidth, monitor.width - 2 * gap);
        const [, height] = this._modeHint.get_preferred_height(width);
        const [x, y] = target.get_transformed_position();
        const [targetWidth, targetHeight] = target.get_transformed_size();
        const left = Math.max(monitor.x + gap,
            Math.min(x + (targetWidth - width) / 2, monitor.x + monitor.width - width - gap));
        const top = y - height - gap >= monitor.y + gap
            ? y - height - gap : y + targetHeight + gap;
        this._modeHint.set_size(width, height);
        this._modeHint.set_position(Math.round(left), Math.round(Math.max(monitor.y + gap,
            Math.min(top, monitor.y + monitor.height - height - gap))));
    }

    // ── backend actions ─────────────────────────────────────────────────
    _protectionControl() {
        const status = this._policy.status;
        const modes = MODES.filter(mode => mode.key !== 'maintenance');
        const off = status?.mode === 'none';
        const known = off || status?.mode === 'maintenance' ||
            modes.some(mode => mode.key === status?.mode);
        const saved = status?.resume_mode ?? this._resumeMode;
        const resume = modes.find(mode => mode.key === saved);
        let reason = this._policy.whyNot(off ? 'set-mode' : 'deactivate');
        if (!reason && !known)
            reason = 'The current protection state is unavailable.';
        if (!reason && off && !resume)
            reason = 'Choose a network mode to turn protection on.';
        if (!reason && off && saved === 'vpn' && !status?.vpn)
            reason = 'Connect a VPN or choose another network mode to turn protection on.';
        return {status, off, resume, reason};
    }

    _toggleProtection() {
        const {off, resume, reason} = this._protectionControl();
        if (this._powerBusy || reason)
            return;
        this._powerBusy = true;
        this._sync();
        this._run(off ? 'SetMode' : 'Deactivate',
            off ? new GLib.Variant('(s)', [resume.key]) : null).finally(() => {
            this._powerBusy = false;
            if (!this._destroyed)
                this._sync();
        });
    }

    _syncProtection() {
        const {status, off, resume, reason} = this._protectionControl();
        this._powerState.text = !status ? 'Unavailable' : off ? 'Off'
            : status.enforced ? 'On' : 'Error';
        setSeverity(this._powerState, !status || (!off && !status.enforced) ? 'error'
            : off ? 'warning' : 'secure');
        this._powerButton.label = this._powerBusy ? 'Working…' : off ? 'Turn on' : 'Turn off';
        this._powerButton.accessible_name = `${off ? 'Turn on' : 'Turn off'} Privacy OS protection`;
        const usable = !this._powerBusy && !reason;
        this._powerButton.reactive = usable;
        this._powerButton.can_focus = usable;
        if (usable)
            this._powerButton.remove_style_pseudo_class('insensitive');
        else
            this._powerButton.add_style_pseudo_class('insensitive');
        this._powerNote.label.text = reason || (off
            ? `Turn on restores ${resume.name}.`
            : 'Turn off removes Privacy OS firewall restrictions.');
    }

    _clearDialogCheck() {
        if (this._dialogCheckId)
            GLib.source_remove(this._dialogCheckId);
        this._dialogCheckId = 0;
    }

    // Closed because its user is done with it: no request still on its way puts it back.
    _closeOnPurpose() {
        this._closingOnPurpose = true;
        this.menu.close();
        this._closingOnPurpose = false;
        this._closedForDialog = false;
    }

    // A request that needs a password takes the drop-down away: the shell closes every
    // menu for its authentication dialog. It is put back when the request is over, so
    // that what was chosen — and what came of it — is in front of the person who chose.
    // Only then: a drop-down its user closed meanwhile stays closed.
    _run(method, parameters = null, {reopen = true} = {}) {
        const counted = reopen && this.menu.isOpen;
        if (counted)
            this._pending += 1;
        return this._policy.call(method, parameters)
            .catch(error => {
                if (!this._destroyed)
                    Main.notifyError(`${Config.PRODUCT_NAME}: ${method} failed`, error.message);
            })
            .finally(() => {
                if (!counted || this._destroyed)
                    return;
                this._pending -= 1;
                if (this._pending === 0 && this._closedForDialog) {
                    this._closedForDialog = false;
                    this._reopenMenu();
                }
            });
    }

    _reopenMenu(tries = REOPEN_TRIES) {
        if (this._reopenId) {
            GLib.source_remove(this._reopenId);
            this._reopenId = 0;
        }
        if (this._destroyed || this.menu.isOpen)
            return;
        // Not over a dialog that is still up, and not into the overview or a locked screen.
        if (Main.modalCount === 0 && !Main.overview.visible && !Main.sessionMode.isLocked) {
            this.menu.open();
            return;
        }
        if (tries <= 0)
            return;
        this._reopenId = GLib.timeout_add(GLib.PRIORITY_DEFAULT, REOPEN_STEP_MS, () => {
            this._reopenId = 0;
            this._reopenMenu(tries - 1);
            return GLib.SOURCE_REMOVE;
        });
    }

    _modeClicked(key) {
        this._modeHint.hide();
        if (key === 'maintenance') {
            if (this._policy.can('maintenance'))
                this._durationItem.visible = !this._durationItem.visible;
            return;
        }
        if (this._policy.can('set-mode'))
            this._run('SetMode', new GLib.Variant('(s)', [key]));
    }

    _startMaintenance(minutes) {
        this._durationItem.visible = false;
        this._run('StartMaintenance', new GLib.Variant('(u)', [minutes]));
    }

    _ifaceClicked(key) {
        if (key === 'vpn') {
            if (!this._policy.can('vpn') || this._vpnBusy)
                return;
            if (this._policy.status?.vpn) {
                this._vpnRequest('DisconnectTunnel');
                return;
            }
            const usable = (this._tunnels ?? []).filter(t => t.usable);
            if (usable.length === 1) {
                this._vpnRequest('ConnectTunnel', usable[0].name);
            } else if (usable.length > 1) {
                this._vpnProfiles.menu.open();
            } else {
                this._closeOnPurpose();
                this._openApp('vpn');
            }
            return;
        }
        const row = this._ifaceRows[key];
        if (!RADIOS.includes(key) || !this._policy.can('radios'))
            return;
        // Without a known state there is no "other" state to ask for: the switch is drawn
        // off for want of knowledge, and a click would always have asked to switch on.
        if (!row.known)
            return;
        // The switch is not flipped here: it follows the state that
        // NetworkManager/rfkill report once the backend has acted.
        this._run('SetRadioEnabled', new GLib.Variant('(sb)', [key, !row.toggle.state]));
    }

    _openApp(page = '') {
        if (page === 'vpn') {
            try {
                GLib.spawn_command_line_async('privacy-os-control --page vpn');
            } catch (error) {
                Main.notifyError(`${Config.PRODUCT_NAME} Control is not installed`, error.message);
            }
            return;
        }
        const app = Shell.AppSystem.get_default().lookup_app(`${Config.APP_ID}.desktop`);
        if (app) {
            app.activate();
            return;
        }
        try {
            GLib.spawn_command_line_async('privacy-os-control');
        } catch (error) {
            Main.notifyError(`${Config.PRODUCT_NAME} Control is not installed`, error.message);
        }
    }

    _loadApps() {
        if (!this._policy.can('app-permissions')) {
            this._apps = undefined;
            this._syncApps();
            return;
        }
        // While the answer is on its way the previous list stays (or "reading", if there
        // is none yet): an answer can take as long as a password dialog is open.
        this._policy.call('ListAppPermissions', null, '(aa{sv})').then(reply => {
            this._apps = reply?.[0] ?? null;
            this._syncApps();
        }).catch(() => {
            // A list that could not be read is not an empty list: nothing may be
            // called "Blocked" on the strength of it.
            this._apps = null;
            this._syncApps();
        });
    }

    _vpnRequest(method, name = '') {
        if (this._vpnBusy)
            return;
        this._vpnBusy = true;
        this._sync();
        this._run(method, name ? new GLib.Variant('(s)', [name]) : null).finally(() => {
            this._vpnBusy = false;
            if (!this._destroyed) {
                this._loadTunnels();
                this._sync();
            }
        });
    }

    _loadTunnels() {
        if (!this._policy.can('vpn')) {
            this._tunnels = undefined;
            return;
        }
        if (this._tunnelsLoading)
            return;
        this._tunnelsLoading = true;
        this._policy.call('ListTunnels', null, '(aa{sv})').then(reply => {
            this._tunnels = reply?.[0] ?? null;
        }).catch(() => {
            this._tunnels = null;
        }).finally(() => {
            this._tunnelsLoading = false;
            if (!this._destroyed)
                this._sync();
        });
    }

    _syncVpn() {
        const status = this._policy.status;
        const active = status?.vpn ?? '';
        const usable = (this._tunnels ?? []).filter(t => t.usable);
        const available = this._policy.can('vpn');
        const mode = status?.mode === 'maintenance' ? status.previous_mode : status?.mode;
        const locked = active && mode === 'vpn';
        const row = this._ifaceRows.vpn;
        row.name.text = 'WireGuard';
        row.state.text = !available ? this._policy.whyNot('vpn')
            : this._vpnBusy ? 'working…'
            : active ? `${active} · ${locked ? 'VPN Only — change mode to disconnect' : 'connected'}`
            : this._tunnels === undefined ? 'reading configurations…'
            : this._tunnels === null ? 'configurations unavailable — open VPN page'
            : usable.length === 1 ? `${usable[0].name} · click to connect`
            : usable.length > 1 ? 'choose a VPN profile' : 'set up from /etc/wireguard…';
        row.toggle.state = Boolean(active);
        row.toggle.visible = Boolean(active) || usable.length === 1;
        row.toggle.opacity = locked || this._vpnBusy ? 110 : 255;
        row.item.setSensitive(available && !this._vpnBusy && !locked);
        row.pair.on.visible = Boolean(active);
        row.pair.off.visible = !active;
        setSeverity(row.state, null);

        const signature = JSON.stringify([available, active, Boolean(locked), this._vpnBusy,
            usable.map(t => t.name)]);
        if (signature === this._vpnMenuSignature)
            return;
        this._vpnMenuSignature = signature;
        this._vpnProfiles.menu.removeAll();
        this._vpnProfiles.visible = available;
        for (const tunnel of usable) {
            const item = new SwitchRow();
            item.add_child(new St.Label({text: tunnel.name === active
                ? `${tunnel.name} · disconnect` : `${tunnel.name} · connect`}));
            item.setSensitive(!this._vpnBusy && (tunnel.name === active ? !locked : !active));
            item.connect('pressed', () => this._vpnRequest(tunnel.name === active
                ? 'DisconnectTunnel' : 'ConnectTunnel', tunnel.name === active ? '' : tunnel.name));
            this._vpnProfiles.menu.addMenuItem(item);
        }
        const manage = new PopupMenu.PopupMenuItem('Manage VPN configurations…');
        manage.connect('activate', () => {
            this._closeOnPurpose();
            this._openApp('vpn');
        });
        this._vpnProfiles.menu.addMenuItem(manage);
    }

    // ── state → widgets ─────────────────────────────────────────────────
    _policyChanged() {
        // Older backends have no resume_mode; remember the last observed base mode.
        const status = this._policy.status;
        const mode = status?.mode === 'maintenance' ? status.previous_mode : status?.mode;
        if (MODES.some(item => item.key === mode && item.key !== 'maintenance'))
            this._resumeMode = mode;
        // What an earlier service said about permissions says nothing about the next one.
        if (this._policy.status === null) {
            this._apps = undefined;
            this._tunnels = undefined;
        }
        const remaining = Number(this._policy.status?.maintenance_remaining ?? 0);
        this._remaining = remaining;
        if (remaining > 0 && !this._tickId) {
            this._tickId = GLib.timeout_add_seconds(GLib.PRIORITY_DEFAULT, 1, () => {
                this._remaining = Math.max(0, this._remaining - 1);
                this._sync();
                if (this._remaining > 0)
                    return GLib.SOURCE_CONTINUE;
                this._tickId = 0;
                this._policy.refresh();
                return GLib.SOURCE_REMOVE;
            });
        } else if (remaining === 0 && this._tickId) {
            GLib.source_remove(this._tickId);
            this._tickId = 0;
        }
        const trial = Math.max(0, Number(this._policy.status?.rollback_remaining ?? 0)) || 0;
        this._trial = trial;
        if (trial > 0 && !this._trialTickId) {
            this._trialTickId = GLib.timeout_add_seconds(GLib.PRIORITY_DEFAULT, 1, () => {
                this._trial = Math.max(0, this._trial - 1);
                this._sync();
                if (this._trial > 0)
                    return GLib.SOURCE_CONTINUE;
                this._trialTickId = 0;
                this._policy.refresh();
                return GLib.SOURCE_REMOVE;
            });
        } else if (trial === 0 && this._trialTickId) {
            GLib.source_remove(this._trialTickId);
            this._trialTickId = 0;
        }
        if (this.menu.isOpen) {
            this._loadApps();
            this._loadTunnels();
        }
        this._sync();
    }

    _sync() {
        const policy = this._policy;
        const status = policy.status;
        const display = policy.display;

        // Panel
        let label = display.label;
        if (display.key === 'maintenance' && this._remaining > 0)
            label = `${label} ${clock(this._remaining)}`;
        // An unconfirmed change is about to be undone: say so where it is always visible.
        const onTrial = this._trial > 0;
        if (onTrial)
            label = `${label} · CONFIRM ${this._trial}s`;
        this._mode.text = label;
        setSeverity(this._mode, onTrial ? 'warning' : display.severity);
        setSeverity(this._dot, onTrial ? 'warning' : display.severity);
        this._trialItem.visible = onTrial;
        if (onTrial) {
            this._trialText.text =
                `This change is on trial. It is undone in ${this._trial} s unless you keep it.`;
        }
        this.accessible_name = `Network policy: ${display.label}`;

        // Our tunnels are created outside NetworkManager, which may label them (or
        // a separate Tailscale interface) as unmanaged. The policy service owns the
        // managed tunnel's state; use it for the key as well as the WireGuard row.
        const interfaces = this._network.interfaces.map(info =>
            info.key === 'vpn' && status?.vpn
                ? {...info, state: 'on', detail: `connected · ${status.vpn}`, external: false}
                : info);
        for (const info of interfaces) {
            const pair = this._ifaceIcons[info.key];
            const present = info.state !== 'absent';
            const off = info.state === 'off';
            pair.on.visible = present && !off;
            pair.off.visible = present && off;
            for (const name of ['on', 'idle', 'unknown', 'off', 'absent'])
                pair.on.remove_style_class_name(name);
            pair.on.add_style_class_name(info.state);
        }
        this._countBox.visible = status !== null;
        this._count.text = `${Number(status?.authorized_apps ?? 0)}`;

        this._syncProtection();

        // Policy rows
        const rows = this._rows;
        rows.mode.value.text = display.label;
        setSeverity(rows.mode.value, display.severity);
        if (status === null) {
            const preview = policy.profile === 'preview';
            rows.firewall.value.text = preview ? 'not enforced' : 'unknown';
            rows.internet.value.text = preview ? 'unrestricted' : 'unknown';
            rows.apps.value.text = 'not enforced';
            for (const key of ['firewall', 'internet', 'apps'])
                setSeverity(rows[key].value, preview ? 'warning' : 'error');
        } else {
            const firewall = `${status.firewall ?? 'unknown'}`;
            rows.firewall.value.text = firewall;
            setSeverity(rows.firewall.value,
                firewall === 'active' && display.enforced ? 'secure' : 'error');
            const internet = `${status.internet ?? 'unknown'}`;
            rows.internet.value.text = internet;
            setSeverity(rows.internet.value,
                ['blocked', 'controlled', 'vpn'].includes(internet) && display.enforced
                    ? 'secure' : 'warning');
            // The same rule as the application (status.authorised_view): "nobody is
            // authorised" is a good state only where something is enforced.
            const count = Number(status.authorized_apps ?? 0);
            rows.apps.value.text = `${count}`;
            setSeverity(rows.apps.value,
                display.key === 'unenforced' ? 'warning'
                    : !display.enforced ? 'error'
                        : count > 0 ? 'warning' : 'secure');
        }
        rows.maintenance.item.visible = this._remaining > 0;
        rows.maintenance.value.text = clock(this._remaining);
        setSeverity(rows.maintenance.value, 'warning');

        // Mode selector
        const canMode = policy.can('set-mode');
        const canMaintenance = policy.can('maintenance');
        for (const mode of MODES) {
            const button = this._modeButtons[mode.key];
            const usable = mode.key === 'maintenance' ? canMaintenance : canMode;
            button.reactive = usable;
            button.can_focus = usable;
            button.remove_style_class_name('selected');
            button.remove_style_class_name('pos-seg-warning');
            if (display.enforced && display.key === mode.key) {
                button.add_style_class_name('selected');
                if (mode.key === 'maintenance')
                    button.add_style_class_name('pos-seg-warning');
            }
            if (usable)
                button.remove_style_pseudo_class('insensitive');
            else
                button.add_style_pseudo_class('insensitive');
        }
        if (!canMaintenance)
            this._durationItem.visible = false;
        this._stopButton.visible = this._remaining > 0;
        const modeReason = policy.whyNot('set-mode');
        // Something the service wants known (what did not come back after an undo), or
        // why the mode cannot be switched.
        const notice = `${status?.notice ?? ''}`;
        this._modeNote.item.visible = modeReason !== '' || notice !== '';
        this._modeNote.label.text = notice || (modeReason ? `Mode switching: ${modeReason}` : '');

        // Interface rows
        const canRadios = policy.can('radios');
        for (const info of interfaces) {
            const row = this._ifaceRows[info.key];
            const off = info.state === 'off' || info.state === 'absent';
            row.pair.on.visible = !off;
            row.pair.off.visible = off;
            row.name.text = info.name;
            row.state.text = info.detail;
            setSeverity(row.state, info.state === 'unknown' ? 'warning'
                : info.state === 'on' ? null : 'neutral');
            row.toggle.state = info.state === 'on' || info.state === 'idle';
            row.known = ['on', 'idle', 'off'].includes(info.state);
            const controllable = canRadios && RADIOS.includes(info.key) &&
                row.known && !info.hard && !info.external;
            row.item.setSensitive(controllable);
            row.toggle.visible = info.state !== 'absent';
            row.toggle.reactive = false;      // the row is the control
            row.toggle.opacity = controllable ? 255 : 110;
        }

        this._syncApps();
        this._syncVpn();

        const mac = this._network.macRandomization;
        this._macRow.value.text = mac.text;
        setSeverity(this._macRow.value, mac.state === 'unknown' ? 'neutral' : mac.state);
        this._macAddresses.label.text = (mac.addresses ?? []).join('\n');
        this._macAddresses.item.visible = Boolean(mac.addresses?.length);
        this._connectionRow.value.text = this._network.connection;

        const canEmergency = policy.can('emergency');
        this._emergency.reactive = canEmergency;
        this._emergency.can_focus = canEmergency;
        if (canEmergency)
            this._emergency.remove_style_pseudo_class('insensitive');
        else
            this._emergency.add_style_pseudo_class('insensitive');
        const emergencyReason = policy.whyNot('emergency');
        this._emergencyNote.item.visible = emergencyReason !== '';
        this._emergencyNote.label.text = emergencyReason
            ? `Emergency disconnect: ${emergencyReason}` : '';
    }

    _syncApps() {
        const section = this._appSection;
        section.removeAll();
        const add = (name, value, severity) => {
            const row = infoRow(name);
            row.value.text = value;
            setSeverity(row.value, severity);
            section.addMenuItem(row.item);
        };
        if (this._policy.status === null) {
            add('All applications', 'not enforced',
                this._policy.profile === 'preview' ? 'warning' : 'error');
            return;
        }
        if (!this._policy.can('app-permissions')) {
            add('All applications', 'enforcement not available', 'warning');
            return;
        }
        if (this._apps === null) {
            add('Applications', 'state unknown: the list could not be read', 'warning');
            return;
        }
        if (this._apps === undefined) {
            add('Applications', 'reading the list…', 'neutral');
            return;
        }
        const granted = this._apps.filter(app => app.level && app.level !== 'blocked');
        for (const app of granted.slice(0, MAX_APPS)) {
            const expires = Number(app.expires ?? 0);
            const left = expires ? Math.max(0, expires - Math.floor(Date.now() / 1000)) : 0;
            const level = LEVELS[app.level] ?? `${app.level}`;
            add(`${app.name ?? app.app_id}`, left ? `${level} · ${clock(left)}` : level,
                app.temporary ? 'warning' : null);
        }
        if (granted.length > MAX_APPS)
            add(`${granted.length - MAX_APPS} more`, 'see Control', 'neutral');
        // "Blocked" is a claim about enforcement: made only where the service confirmed
        // the mode (the same rule as the panel label), never for a mode that is merely
        // selected, and never when no mode is on at all.
        const rest = granted.length ? 'Other applications' : 'All applications';
        const display = this._policy.display;
        if (display.enforced)
            add(rest, 'Blocked', 'secure');
        else if (display.key === 'unenforced')
            add(rest, 'not enforced: no mode is on', 'warning');
        else
            add(rest, 'not verified', 'error');
    }

    _onDestroy() {
        this._destroyed = true;                // a request may still be on its way back
        this._clearDialogCheck();
        if (this._reopenId)
            GLib.source_remove(this._reopenId);
        this._reopenId = 0;
        if (this._tickId)
            GLib.source_remove(this._tickId);
        this._tickId = 0;
        if (this._trialTickId)
            GLib.source_remove(this._trialTickId);
        this._trialTickId = 0;
        this._policy.disconnectObject(this);
        this._network.disconnectObject(this);
        Main.layoutManager.removeChrome(this._modeHint);
        this._modeHint.destroy();
        super._onDestroy();
    }
});
