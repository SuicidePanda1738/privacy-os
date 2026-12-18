// Left side of the panel: launcher, numbered workspaces, focused application.

import Clutter from 'gi://Clutter';
import Gio from 'gi://Gio';
import GObject from 'gi://GObject';
import Shell from 'gi://Shell';
import St from 'gi://St';

import * as Main from 'resource:///org/gnome/shell/ui/main.js';
import * as PanelMenu from 'resource:///org/gnome/shell/ui/panelMenu.js';

export function icon(extensionPath, name, styleClass) {
    return new St.Icon({
        gicon: Gio.icon_new_for_string(`${extensionPath}/icons/${name}-symbolic.svg`),
        style_class: styleClass,
        y_align: Clutter.ActorAlign.CENTER,
    });
}

export const LauncherButton = GObject.registerClass(
class PrivacyOsLauncher extends PanelMenu.Button {
    _init(extensionPath) {
        super._init(0.0, 'Applications', true);
        this.add_style_class_name('pos-launcher');
        this.add_child(icon(extensionPath, 'pos-logo', 'pos-launcher-icon'));

        const click = new Clutter.ClickGesture();
        click.connect('recognize', () => this._toggle());
        this.add_action(click);

        Main.overview.connectObject(
            'showing', () => this.add_style_pseudo_class('checked'),
            'hiding', () => this.remove_style_pseudo_class('checked'), this);
    }

    _toggle() {
        if (Main.overview.visible)
            Main.overview.hide();
        else
            Main.overview.showApps();
    }

    vfunc_key_release_event(event) {
        const symbol = event.get_key_symbol();
        if (symbol === Clutter.KEY_Return || symbol === Clutter.KEY_space) {
            this._toggle();
            return Clutter.EVENT_STOP;
        }
        return Clutter.EVENT_PROPAGATE;
    }
});

export const WorkspaceIndicator = GObject.registerClass(
class PrivacyOsWorkspaces extends PanelMenu.Button {
    _init() {
        super._init(0.0, 'Workspaces', true);
        this.add_style_class_name('pos-workspaces-button');
        // The numbers are the buttons; the container itself has no hover state.
        this.track_hover = false;
        this.can_focus = false;

        this._box = new St.BoxLayout({style_class: 'pos-workspaces'});
        this.add_child(this._box);
        this._buttons = [];
        this._watched = [];

        const manager = global.workspace_manager;
        manager.connectObject(
            'notify::n-workspaces', () => this._rebuild(),
            'active-workspace-changed', () => this._sync(), this);
        this._rebuild();
    }

    _rebuild() {
        for (const workspace of this._watched)
            workspace.disconnectObject(this);
        this._watched = [];
        this._box.destroy_all_children();
        this._buttons = [];

        const manager = global.workspace_manager;
        for (let index = 0; index < manager.n_workspaces; index++) {
            const workspace = manager.get_workspace_by_index(index);
            const button = new St.Button({
                style_class: 'pos-ws',
                label: `${index + 1}`,
                can_focus: true,
                y_expand: true,
                accessible_name: `Workspace ${index + 1}`,
            });
            button.connect('clicked', () => workspace.activate(global.get_current_time()));
            this._box.add_child(button);
            this._buttons.push(button);

            workspace.connectObject(
                'window-added', () => this._sync(),
                'window-removed', () => this._sync(), this);
            this._watched.push(workspace);
        }
        this._sync();
    }

    _sync() {
        const manager = global.workspace_manager;
        const active = manager.get_active_workspace_index();
        this._buttons.forEach((button, index) => {
            const workspace = manager.get_workspace_by_index(index);
            const occupied = workspace?.list_windows().some(
                window => !window.skip_taskbar && !window.is_on_all_workspaces()) ?? false;
            button.remove_style_class_name('active');
            button.remove_style_class_name('occupied');
            if (index === active)
                button.add_style_class_name('active');
            else if (occupied)
                button.add_style_class_name('occupied');
        });
    }

    vfunc_scroll_event(event) {
        return Main.wm.handleWorkspaceScroll(event);
    }

    _onDestroy() {
        for (const workspace of this._watched)
            workspace.disconnectObject(this);
        this._watched = [];
        global.workspace_manager.disconnectObject(this);
        super._onDestroy();
    }
});

export const AppTitle = GObject.registerClass(
class PrivacyOsAppTitle extends PanelMenu.Button {
    _init() {
        super._init(0.0, 'Active application', true);
        this.reactive = false;
        this.can_focus = false;
        this.track_hover = false;

        this._label = new St.Label({
            style_class: 'pos-app-title',
            y_align: Clutter.ActorAlign.CENTER,
        });
        this.add_child(this._label);

        this._tracker = Shell.WindowTracker.get_default();
        this._tracker.connectObject('notify::focus-app', () => this._sync(), this);
        Main.overview.connectObject(
            'showing', () => this._sync(),
            'hidden', () => this._sync(), this);
        this._sync();
    }

    _sync() {
        const app = this._tracker.focus_app;
        const visible = app !== null && !Main.overview.visible;
        this._label.text = visible ? app.get_name() : '';
        this.container.visible = visible && this._enabled !== false;
    }

    setEnabled(enabled) {
        this._enabled = enabled;
        this._sync();
    }

    _onDestroy() {
        this._tracker.disconnectObject(this);
        Main.overview.disconnectObject(this);
        super._onDestroy();
    }
});
