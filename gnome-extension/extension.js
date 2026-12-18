// Privacy OS Panel — GNOME Shell extension entry point.
//
// Left:   launcher, numbered workspaces, focused application
// Centre: the stock clock (unchanged)
// Right:  network policy status with the quick network menu, then the stock
//         system menu (audio, battery, power)
//
// Only public extension interfaces are used (Main.panel.addToStatusArea,
// PanelMenu, PopupMenu). Two optional tweaks touch stock panel items and are
// reverted on disable: hiding the Activities button and hiding the system
// menu's own network/Bluetooth icons.

import GLib from 'gi://GLib';

import * as Main from 'resource:///org/gnome/shell/ui/main.js';
import {Extension} from 'resource:///org/gnome/shell/extensions/extension.js';

import {AppTitle, LauncherButton, WorkspaceIndicator} from './lib/leftPanel.js';
import {StatusIndicator} from './lib/indicator.js';
import {Network} from './lib/network.js';
import {Policy} from './lib/policy.js';

const NATIVE_INDICATORS = ['_network', '_bluetooth'];
const RETRY_LIMIT = 20;

export default class PrivacyOsPanel extends Extension {
    enable() {
        this._settings = this.getSettings();
        this._policy = new Policy();
        this._network = new Network();

        this._launcher = new LauncherButton(this.path);
        this._workspaces = new WorkspaceIndicator();
        this._appTitle = new AppTitle();
        this._status = new StatusIndicator(this.path, this._policy, this._network);

        Main.panel.addToStatusArea('pos-launcher', this._launcher, 0, 'left');
        Main.panel.addToStatusArea('pos-workspaces', this._workspaces, 1, 'left');
        Main.panel.addToStatusArea('pos-app-title', this._appTitle, 2, 'left');
        Main.panel.addToStatusArea('pos-status', this._status, 0, 'right');

        this._hidden = new Map();
        this._retries = 0;
        this._retryId = 0;
        this._settings.connectObject('changed', () => this._applyTweaks(), this);
        Main.sessionMode.connectObject('updated', () => this._applyTweaks(), this);
        this._applyTweaks();

        this._policy.start();
        this._network.start();
    }

    disable() {
        if (this._retryId)
            GLib.source_remove(this._retryId);
        this._retryId = 0;
        this._settings.disconnectObject(this);
        Main.sessionMode.disconnectObject(this);
        this._restoreNative();
        // Not on the lock screen: there the panel has just hidden it itself, and it puts
        // it back on its own when the session is unlocked.
        if (!Main.sessionMode.isLocked)
            Main.panel.statusArea.activities?.container.show();

        this._policy.stop();
        this._network.stop();
        for (const item of [this._status, this._appTitle, this._workspaces, this._launcher])
            item.destroy();
        this._status = this._appTitle = this._workspaces = this._launcher = null;
        this._policy = this._network = this._settings = null;
        this._hidden = null;
    }

    _applyTweaks() {
        this._appTitle.setEnabled(this._settings.get_boolean('show-active-app'));

        const activities = Main.panel.statusArea.activities;
        if (activities) {
            if (this._settings.get_boolean('hide-activities'))
                activities.container.hide();
            else
                activities.container.show();
        }

        if (this._settings.get_boolean('hide-native-network-icons'))
            this._hideNative();
        else
            this._restoreNative();
    }

    // The system menu creates its indicators asynchronously, so they may not
    // exist yet when the extension is enabled during shell start-up.
    _hideNative() {
        const quickSettings = Main.panel.statusArea.quickSettings;
        let pending = false;
        for (const name of NATIVE_INDICATORS) {
            const indicator = quickSettings?.[name];
            if (indicator === undefined) {
                pending = true;
                continue;
            }
            if (indicator === null || this._hidden.has(indicator))
                continue;
            const id = indicator.connect('notify::visible', () => {
                if (indicator.visible)
                    indicator.hide();
            });
            this._hidden.set(indicator, id);
            indicator.hide();
        }
        if (pending && !this._retryId && this._retries < RETRY_LIMIT) {
            this._retryId = GLib.timeout_add(GLib.PRIORITY_DEFAULT, 500, () => {
                this._retryId = 0;
                this._retries++;
                if (this._settings?.get_boolean('hide-native-network-icons'))
                    this._hideNative();
                return GLib.SOURCE_REMOVE;
            });
        }
    }

    _restoreNative() {
        if (!this._hidden)
            return;
        for (const [indicator, id] of this._hidden) {
            indicator.disconnect(id);
            // Let the indicator decide again whether it has anything to show.
            indicator.visible = indicator.get_children().some(child => child.visible);
        }
        this._hidden.clear();
    }
}
