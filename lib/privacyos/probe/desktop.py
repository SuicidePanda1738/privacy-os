"""State of the Privacy OS desktop components for the current user."""

from __future__ import annotations

import os
from dataclasses import dataclass

from .. import paths

# org.gnome.Shell.Extensions state values (js/misc/extensionUtils.js, GNOME 50)
EXTENSION_STATES = {
    1: "active", 2: "inactive", 3: "error", 4: "out of date", 5: "downloading",
    6: "initialized", 7: "deactivating", 8: "activating", 99: "not installed",
}


@dataclass(frozen=True)
class ExtensionState:
    installed: bool
    state: str              # see EXTENSION_STATES, or "shell not reachable"
    error: str
    path: str


def extension_state(uuid: str) -> ExtensionState:
    candidates = [
        os.path.join(str(paths.user_data_dir()), "gnome-shell", "extensions", uuid),
        os.path.join("/usr/share/gnome-shell/extensions", uuid),
    ]
    path = next((c for c in candidates if os.path.isdir(c)), "")
    try:
        import gi
        gi.require_version("Gio", "2.0")
        from gi.repository import Gio, GLib
        bus = Gio.bus_get_sync(Gio.BusType.SESSION, None)
        reply = bus.call_sync(
            "org.gnome.Shell.Extensions", "/org/gnome/Shell/Extensions",
            "org.gnome.Shell.Extensions", "GetExtensionInfo",
            GLib.Variant("(s)", (uuid,)), GLib.VariantType("(a{sv})"),
            Gio.DBusCallFlags.NONE, 3000, None)
        info = reply.unpack()[0]
    except Exception:
        return ExtensionState(bool(path), "shell not reachable", "", path)
    if not info:
        # The shell only learns about a newly installed extension at login.
        state = "installed, not loaded (log out and back in)" if path else "not installed"
        return ExtensionState(bool(path), state, "", path)
    state = EXTENSION_STATES.get(int(info.get("state", 0)), "unknown")
    return ExtensionState(True, state, str(info.get("error", "")), info.get("path", path))


def gsetting(schema: str, key: str):
    """Current value of a GSettings key, or None when the schema is absent."""
    try:
        import gi
        gi.require_version("Gio", "2.0")
        from gi.repository import Gio
        source = Gio.SettingsSchemaSource.get_default()
        found = source.lookup(schema, True) if source else None
        if found is None or not found.has_key(key):
            return None
        return Gio.Settings.new(schema).get_value(key).unpack()
    except Exception:
        return None


def theme_applied(wallpaper_dir: str | None = None) -> dict[str, bool | None]:
    """Which parts of the desktop theme are in effect for this user."""
    config = os.environ.get("XDG_CONFIG_HOME") or os.path.expanduser("~/.config")
    def imports(path: str) -> bool:
        try:
            with open(path, encoding="utf-8") as handle:
                return "privacy-os.css" in handle.read()
        except OSError:
            return False
    background = gsetting("org.gnome.desktop.background", "picture-uri-dark")
    return {
        "gtk4": imports(os.path.join(config, "gtk-4.0", "gtk.css")),
        "gtk3": imports(os.path.join(config, "gtk-3.0", "gtk.css")),
        "wallpaper": None if background is None else "privacy-os" in str(background),
        "dark": (gsetting("org.gnome.desktop.interface", "color-scheme") == "prefer-dark"),
    }
