// Test-only helper, loaded exclusively by tests/headless/run.sh inside an
// isolated headless GNOME Shell with its own D-Bus session and XDG directories.
// It exposes screenshots and a text description of the panel so tests can
// assert on what is displayed.

import Clutter from 'gi://Clutter';
import Gio from 'gi://Gio';
import GLib from 'gi://GLib';
import Shell from 'gi://Shell';
import St from 'gi://St';

import * as Main from 'resource:///org/gnome/shell/ui/main.js';
import * as PopupMenu from 'resource:///org/gnome/shell/ui/popupMenu.js';
import {Extension} from 'resource:///org/gnome/shell/extensions/extension.js';

const INTERFACE = `
<node>
  <interface name="org.privacyos.TestHelper">
    <method name="Screenshot">
      <arg type="s" direction="in" name="path"/>
      <arg type="b" direction="out" name="ok"/>
    </method>
    <method name="OpenMenu">
      <arg type="s" direction="in" name="role"/>
      <arg type="b" direction="out" name="ok"/>
    </method>
    <method name="CloseMenus"/>
    <method name="Modal">
      <arg type="b" direction="in" name="up"/>
      <arg type="i" direction="out" name="count"/>
    </method>
    <method name="MenuOpen">
      <arg type="s" direction="in" name="role"/>
      <arg type="b" direction="out" name="open"/>
    </method>
    <method name="ClickButton">
      <arg type="s" direction="in" name="role"/>
      <arg type="s" direction="in" name="label"/>
      <arg type="b" direction="out" name="clicked"/>
    </method>
    <method name="ActivateRow">
      <arg type="s" direction="in" name="role"/>
      <arg type="s" direction="in" name="text"/>
      <arg type="s" direction="out" name="result"/>
    </method>
    <method name="Describe">
      <arg type="s" direction="in" name="role"/>
      <arg type="s" direction="out" name="json"/>
    </method>
    <method name="Roles">
      <arg type="as" direction="out" name="roles"/>
    </method>
    <method name="ActivateWorkspace">
      <arg type="u" direction="in" name="index"/>
    </method>
    <method name="Overview">
      <arg type="b" direction="in" name="show"/>
    </method>
    <method name="ExtensionErrors">
      <arg type="s" direction="in" name="uuid"/>
      <arg type="s" direction="out" name="json"/>
    </method>
  </interface>
</node>`;

function describe(actor, depth = 0) {
    const node = {
        type: actor.constructor.name,
        classes: actor.get_style_class_name?.() ?? '',
        visible: actor.visible,
    };
    if (actor instanceof St.Label)
        node.text = actor.text;
    if (actor instanceof St.Button)
        node.label = actor.label ?? '';
    if (actor instanceof St.Icon)
        node.icon = actor.icon_name ?? actor.gicon?.to_string() ?? '';
    if (actor instanceof St.Button || actor.reactive !== undefined)
        node.reactive = actor.reactive;
    const children = actor.get_children().map(child => describe(child, depth + 1));
    if (children.length)
        node.children = children;
    return node;
}

export default class TestHelper extends Extension {
    enable() {
        this._dbus = Gio.DBusExportedObject.wrapJSObject(INTERFACE, this);
        this._dbus.export(Gio.DBus.session, '/org/privacyos/TestHelper');
        this._owner = Gio.bus_own_name_on_connection(Gio.DBus.session,
            'org.privacyos.TestHelper', Gio.BusNameOwnerFlags.NONE, null, null);
    }

    disable() {
        if (this._owner)
            Gio.bus_unown_name(this._owner);
        this._dbus?.unexport();
        this._owner = 0;
        this._dbus = null;
    }

    ScreenshotAsync([path], invocation) {
        const file = Gio.File.new_for_path(path);
        const stream = file.replace(null, false, Gio.FileCreateFlags.NONE, null);
        const shooter = new Shell.Screenshot();
        shooter.screenshot(false, stream, (source, result) => {
            let ok = false;
            try {
                shooter.screenshot_finish(result);
                ok = true;
            } catch (error) {
                console.error(`screenshot failed: ${error}`);
            }
            stream.close(null);
            invocation.return_value(new GLib.Variant('(b)', [ok]));
        });
    }

    OpenMenu(role) {
        const indicator = Main.panel.statusArea[role];
        if (!indicator?.menu)
            return false;
        indicator.menu.open(false);
        return true;
    }

    CloseMenus() {
        for (const indicator of Object.values(Main.panel.statusArea))
            indicator?.menu?.close?.(false);
    }

    // Puts up, or takes down, something modal — what the shell's password dialog is to
    // everything else on the screen.
    Modal(up) {
        if (up && !this._modal) {
            const actor = new St.Widget({reactive: true, width: 1, height: 1});
            Main.layoutManager.uiGroup.add_child(actor);
            this._modal = {actor, grab: Main.pushModal(actor)};
        } else if (!up && this._modal) {
            Main.popModal(this._modal.grab);
            this._modal.actor.destroy();
            this._modal = null;
        }
        return Main.modalCount;
    }

    MenuOpen(role) {
        return Boolean(Main.panel.statusArea[role]?.menu?.isOpen);
    }

    // Presses the first visible button with this label in the role's menu.
    ClickButton(role, label) {
        const root = Main.panel.statusArea[role]?.menu?.actor;
        if (!root)
            return false;
        const pending = [root];
        while (pending.length) {
            const actor = pending.pop();
            if (actor instanceof St.Button && actor.label === label && actor.mapped) {
                actor.emit('clicked', 1);
                return true;
            }
            pending.push(...actor.get_children());
        }
        return false;
    }

    // Clicks the menu row that carries this text, the way a pointer click would: a row
    // GNOME Shell does not treat as clickable (not activatable, or insensitive) is not
    // activated, however many handlers are connected to it.
    ActivateRow(role, text) {
        const root = Main.panel.statusArea[role]?.menu?.actor;
        if (!root)
            return 'no menu';
        const holds = actor => actor instanceof St.Label && actor.text === text ||
            actor.get_children().some(holds);
        const pending = [root];
        while (pending.length) {
            const actor = pending.pop();
            if (actor instanceof PopupMenu.PopupBaseMenuItem && actor.mapped && holds(actor)) {
                if (!actor._activatable)
                    return 'not clickable';
                if (!actor.getSensitive())
                    return 'insensitive';
                actor.activate(Clutter.get_current_event());
                return 'activated';
            }
            pending.push(...actor.get_children());
        }
        return 'no such row';
    }

    Describe(role) {
        const indicator = Main.panel.statusArea[role];
        if (!indicator)
            return JSON.stringify(null);
        const result = {panel: describe(indicator)};
        if (indicator.menu?.actor)
            result.menu = describe(indicator.menu.actor);
        return JSON.stringify(result);
    }

    Roles() {
        return Object.keys(Main.panel.statusArea).filter(
            role => Main.panel.statusArea[role]?.container?.visible);
    }

    ActivateWorkspace(index) {
        global.workspace_manager.get_workspace_by_index(index)
            ?.activate(global.get_current_time());
    }

    Overview(show) {
        if (show)
            Main.overview.show();
        else
            Main.overview.hide();
    }

    ExtensionErrors(uuid) {
        const extension = Main.extensionManager.lookup(uuid);
        if (!extension)
            return JSON.stringify({found: false});
        return JSON.stringify({
            found: true,
            state: extension.state,
            error: extension.error ?? '',
        });
    }
}
