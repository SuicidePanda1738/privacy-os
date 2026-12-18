"""Apply and restore the per-user desktop configuration.

Runs as the desktop user, never as root. Every GSettings key and file it
touches is recorded in a manifest before the first change, so ``restore``
puts back exactly what was there: keys the user had never set are reset to
their default instead of being pinned to a value.

    manifest: $XDG_STATE_HOME/privacy-os/desktop/manifest.json
"""

from __future__ import annotations

import json
import os
import shutil
import time
from dataclasses import dataclass
from pathlib import Path

import gi

gi.require_version("Gio", "2.0")
from gi.repository import Gio, GLib  # noqa: E402

from . import config, paths, theme as themelib  # noqa: E402

# The stylesheet by name alone: what versions before 0.4.0-alpha.2 wrote, and what the
# skeleton for new accounts still holds (no home directory is known there).
IMPORT_LINE = '@import url("privacy-os.css");'
DOCK_SCHEMA = "org.gnome.shell.extensions.dash-to-dock"
DOCK_UUID = "ubuntu-dock@ubuntu.com"
DING_UUID = "ding@rastersoft.com"
MAX_WORKSPACE_KEYS = 9


class DesktopError(Exception):
    pass


@dataclass
class Setting:
    schema: str
    key: str
    value: GLib.Variant | None = None      # op "set"
    items: tuple[str, ...] = ()            # op "list_add": strings to append
    path: str | None = None                # relocatable schemas


def manifest_path() -> Path:
    return paths.user_state_dir() / "desktop" / "manifest.json"


def load_manifest() -> dict:
    try:
        return json.loads(manifest_path().read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {"version": 1, "settings": [], "files": []}


def save_manifest(manifest: dict) -> None:
    target = manifest_path()
    target.parent.mkdir(parents=True, exist_ok=True)
    temporary = target.with_suffix(".tmp")
    temporary.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    os.replace(temporary, target)


# ── GSettings ─────────────────────────────────────────────────────────────

def _settings(schema: str, path: str | None) -> Gio.Settings | None:
    source = Gio.SettingsSchemaSource.get_default()
    found = source.lookup(schema, True) if source else None
    if found is None:
        return None
    if path:
        return Gio.Settings.new_with_path(schema, path)
    return Gio.Settings.new(schema)


def _variant(value) -> GLib.Variant:
    if isinstance(value, GLib.Variant):
        return value
    if isinstance(value, bool):
        return GLib.Variant("b", value)
    if isinstance(value, int):
        return GLib.Variant("i", value)
    if isinstance(value, float):
        return GLib.Variant("d", value)
    if isinstance(value, (list, tuple)):
        return GLib.Variant("as", list(value))
    return GLib.Variant("s", str(value))


def _coerce(settings: Gio.Settings, key: str, value: GLib.Variant) -> GLib.Variant:
    """Convert to the key's own type (e.g. int → uint32, int → double)."""
    wanted = settings.get_value(key).get_type_string()
    if value.get_type_string() == wanted:
        return value
    raw = value.unpack()
    if wanted in ("u", "i", "x", "t", "n", "q", "y") and isinstance(raw, (int, float)):
        return GLib.Variant(wanted, int(raw))
    if wanted == "d" and isinstance(raw, (int, float)):
        return GLib.Variant("d", float(raw))
    raise DesktopError(
        f"{settings.props.schema_id} {key}: expected type '{wanted}', got '{value.get_type_string()}'")


def _record(manifest: dict, entry: dict) -> dict:
    """Keep the first record for a key: it holds the pre-install state."""
    for existing in manifest["settings"]:
        if all(existing.get(k) == entry.get(k) for k in ("schema", "path", "key", "op")):
            return existing
    manifest["settings"].append(entry)
    return entry


def apply_settings(plan: list[Setting], manifest: dict, *, dry_run: bool, log, save=None) -> None:
    """Apply the plan. save(manifest) is called after a change is recorded and before it
    is made, so a run that stops anywhere leaves a record that restore can work from."""
    def checkpoint() -> None:
        if save is not None:
            save(manifest)

    for item in plan:
        settings = _settings(item.schema, item.path)
        if settings is None or not settings.props.settings_schema.has_key(item.key):
            log(f"  skip   {item.schema} {item.key} (not available on this system)")
            continue
        current = settings.get_value(item.key)
        if item.items:
            existing = list(current.unpack())
            missing = [i for i in item.items if i not in existing]
            if not missing:
                continue
            log(f"  add    {item.schema} {item.key} += {missing}")
            if dry_run:
                continue
            record = _record(manifest, {"schema": item.schema, "path": item.path,
                                        "key": item.key, "op": "list_add", "added": [],
                                        "had_user_value": settings.get_user_value(item.key) is not None})
            record["added"] = sorted(set(record["added"]) | set(missing))
            checkpoint()
            if not settings.set_value(item.key, GLib.Variant("as", existing + missing)):
                log(f"  FAILED {item.schema} {item.key} could not be written")
            continue
        wanted = _coerce(settings, item.key, item.value)
        if current.equal(wanted):
            continue
        log(f"  set    {item.schema} {item.key}: {current.print_(False)} → {wanted.print_(False)}")
        if dry_run:
            continue
        if not settings.is_writable(item.key):
            log(f"  locked {item.schema} {item.key} (not writable, left unchanged)")
            continue
        user_value = settings.get_user_value(item.key)
        record = _record(manifest, {
            "schema": item.schema, "path": item.path, "key": item.key, "op": "set",
            "had_user_value": user_value is not None,
            "previous": user_value.print_(True) if user_value is not None else None,
        })
        # What is being written, kept up to date over repeated installs: restore undoes a key
        # only if it still holds this — a value the user chose afterwards is theirs.
        # Over an earlier installation there is a moment in which the record already names
        # the new value and the key still holds the one written before. Until the write has
        # landed, that one is on record too: both are this installer's, neither the user's.
        new = wanted.print_(True)
        if record.get("applied") not in (None, new):
            # All of them, not only the last: several attempts in a row may not get to write.
            record["applied_before"] = sorted(_ours(record))
        record["applied"] = new
        checkpoint()
        if settings.set_value(item.key, wanted):
            record.pop("applied_before", None)
        else:
            log(f"  FAILED {item.schema} {item.key} could not be written")


def _ours(entry: dict) -> set[str]:
    """Every value this installer has written to a key, or recorded that it was about to
    write: what the key may hold without the user having chosen it."""
    earlier = entry.get("applied_before") or []
    if isinstance(earlier, str):                   # one value: a record written by an earlier build
        earlier = [earlier]
    return {value for value in (entry.get("applied"), *earlier) if value is not None}


def _restore_entry(entry: dict, *, dry_run: bool, log, only_items: list[str] | None = None) -> str:
    """Undo one manifest record (or, for a list, only some of the added items).

    Returns "" or what could not be restored.
    """
    settings = _settings(entry["schema"], entry.get("path"))
    if settings is None or not settings.props.settings_schema.has_key(entry["key"]):
        return ""
    key, name = entry["key"], f"{entry['schema']} {entry['key']}"
    if entry["op"] == "list_add":
        remove = entry.get("added", []) if only_items is None else only_items
        current = list(settings.get_value(key).unpack())
        kept = [i for i in current if i not in remove]
        if kept == current:
            return ""
        log(f"  remove {name} -= {remove}")
        if dry_run:
            return ""
        default = list(settings.get_default_value(key).unpack())
        if only_items is None and not entry.get("had_user_value", True) and kept == default:
            settings.reset(key)                    # it had no value of the user's: it has none again
            return ""
        return "" if settings.set_value(key, GLib.Variant("as", kept)) else f"{name} could not be written"
    applied = entry.get("applied")
    current = settings.get_user_value(key)
    if applied is not None and (current is None or current.print_(True) not in _ours(entry)):
        # Not what was installed any more: the user (or another program) set it since.
        log(f"  kept   {name} (changed since it was installed; left as it is)")
        return ""
    if entry.get("had_user_value"):
        log(f"  restore {name} = {entry['previous']}")
        if dry_run:
            return ""
        previous = GLib.Variant.parse(None, entry["previous"], None, None)
        return "" if settings.set_value(key, previous) else f"{name} could not be written"
    log(f"  reset  {name} (was at its default)")
    if not dry_run:
        settings.reset(key)
    return ""


def restore_settings(manifest: dict, *, dry_run: bool, log) -> list[str]:
    """Undo every recorded setting. Returns what could not be restored."""
    failed = []
    for entry in reversed(manifest.get("settings", [])):
        problem = _restore_entry(entry, dry_run=dry_run, log=log)
        if problem:
            log(f"  FAILED {problem}")
            failed.append(problem)
    return failed


def prune_settings(plan: list[Setting], manifest: dict, *, dry_run: bool, log) -> None:
    """Undo earlier changes that the current configuration no longer asks for.

    Without this, turning an option off in the theme (say, hiding the dock)
    and re-applying would leave the old change in place until a full rollback.
    """
    wanted_sets = {(i.schema, i.path, i.key) for i in plan if not i.items}
    wanted_items: dict[tuple, set[str]] = {}
    for item in plan:
        if item.items:
            wanted_items.setdefault((item.schema, item.path, item.key), set()).update(item.items)

    kept = []
    for entry in manifest.get("settings", []):
        ident = (entry["schema"], entry.get("path"), entry["key"])
        if entry["op"] == "set":
            if ident in wanted_sets:
                kept.append(entry)
            else:
                problem = _restore_entry(entry, dry_run=dry_run, log=log)
                if problem:
                    log(f"  FAILED {problem}")
                if dry_run or problem:             # still in place: the way back stays on record
                    kept.append(entry)
            continue
        stale = [i for i in entry.get("added", []) if i not in wanted_items.get(ident, set())]
        if stale:
            problem = _restore_entry(entry, dry_run=dry_run, log=log, only_items=stale)
            if problem:
                log(f"  FAILED {problem}")
            elif not dry_run:
                entry["added"] = [i for i in entry["added"] if i not in stale]
        if entry.get("added") or dry_run:
            kept.append(entry)
    if not dry_run:
        manifest["settings"] = kept


# ── files ─────────────────────────────────────────────────────────────────

def _config_home() -> Path:
    return Path(os.environ.get("XDG_CONFIG_HOME") or Path.home() / ".config")


def _track_file(manifest: dict, path: Path, op: str, **extra) -> None:
    text = str(path)
    if not any(f["path"] == text and f["op"] == op for f in manifest["files"]):
        manifest["files"].append({"path": text, "op": op, **extra})


def install_file(source: Path, target: Path, manifest: dict, *, dry_run: bool, log, save=None) -> None:
    log(f"  file   {target}")
    if dry_run:
        return
    target.parent.mkdir(parents=True, exist_ok=True)
    _track_file(manifest, target, "file")
    if save is not None:
        save(manifest)                          # recorded before it exists
    shutil.copyfile(source, target)


_BY_NAME = IMPORT_LINE.encode("utf-8")


def import_line(directory: Path) -> str:
    """The line that makes the gtk.css in DIRECTORY load the privacy-os.css next to it.

    By its full address. An application packaged as a snap reads gtk.css through a link in
    a directory of its own, and a stylesheet named without its directory is looked for next
    to that link: "Failed to import: … privacy-os.css: No such file or directory" in the
    application's log, and no theme. The address itself it is allowed to read.
    """
    return f'@import url("{(directory / "privacy-os.css").absolute().as_uri()}");'


def _ending(line: bytes) -> bytes:
    return line[len(line.rstrip(b"\r\n")):]


def add_import(directory: Path, manifest: dict, *, dry_run: bool, log, save=None) -> None:
    """Make gtk.css import privacy-os.css, keeping whatever the user had — byte for byte.

    A gtk.css that is a link (a dotfiles checkout) is not written through, and
    one that is not text is not touched: both are said, and the import is left
    to the user.
    """
    target = directory / "gtk.css"
    line = import_line(directory)
    wanted = line.encode("utf-8")
    if target.is_symlink():
        log(f"  skip   {target} is a link and is not written through; to use the theme there, "
            f"add this as its first line: {line}")
        return
    try:
        original = target.read_bytes()
        existed = True
    except OSError:
        original, existed = b"", False
    try:
        original.decode("utf-8")
    except UnicodeDecodeError:
        log(f"  skip   {target} is not a text file; left as it is")
        return
    if wanted in original:
        return
    lines = original.splitlines(keepends=True)
    by_name = next((index for index, text in enumerate(lines) if text.strip() == _BY_NAME), None)
    if by_name is None:
        log(f"  import {target}")
    else:
        log(f"  import {target} (by its full address: applications packaged as snaps did not find it)")
    if dry_run:
        return
    directory.mkdir(parents=True, exist_ok=True)
    if by_name is None:
        _track_file(manifest, target, "import-line", created=not existed)
    else:
        # On record already: the line was ours (an earlier version's) and goes when this is
        # rolled back. Not on record: it was there before us and comes back as it was.
        _track_file(manifest, target, "import-line", created=False, replaced=IMPORT_LINE)
    if save is not None:
        save(manifest)
    if by_name is None:
        newline = b"\r\n" if b"\r\n" in original else b"\n"
        # @import rules must precede every other rule in a stylesheet.
        target.write_bytes(wanted + newline + original)
    else:
        lines[by_name] = wanted + _ending(lines[by_name])
        target.write_bytes(b"".join(lines))


def restore_files(manifest: dict, *, dry_run: bool, log) -> None:
    for entry in reversed(manifest.get("files", [])):
        path = Path(entry["path"])
        if entry["op"] == "file":
            if path.exists():
                log(f"  delete {path}")
                if not dry_run:
                    path.unlink()
        elif entry["op"] == "import-line":
            if path.is_symlink():
                continue
            try:
                current = path.read_bytes()
            except OSError:
                continue
            # This version's line, and the one earlier versions wrote.
            ours = (import_line(path.parent).encode("utf-8"), _BY_NAME)
            lines = current.splitlines(keepends=True)
            if entry.get("replaced"):              # it stood there before us: back to what it was
                remaining = b"".join(
                    entry["replaced"].encode("utf-8") + _ending(text) if text.strip() == ours[0] else text
                    for text in lines)
            elif lines and lines[0].rstrip(b"\r\n") in ours:
                remaining = b"".join(lines[1:])    # exactly what was put in front, if it is still there
            else:                                  # moved by the user: take that one line out
                remaining = b"".join(text for text in lines if text.strip() not in ours)
            if remaining == current:
                continue
            log(f"  unimport {path}")
            if dry_run:
                continue
            if entry.get("created") and not remaining.strip():
                path.unlink()
            else:
                path.write_bytes(remaining)


# ── plan ──────────────────────────────────────────────────────────────────

def _terminal_profile() -> str | None:
    profiles = _settings("org.gnome.Terminal.ProfilesList", None)
    if profiles is None:
        return None
    schema = profiles.props.settings_schema
    if not (schema.has_key("list") and schema.has_key("default")):
        return None                            # another version of the terminal: nothing to theme
    known = list(profiles.get_value("list").unpack())
    default = profiles.get_string("default")
    return default if default in known else (known[0] if known else None)


def _rgb(color: str) -> str:
    return "rgb({},{},{})".format(*themelib.parse_hex(color))


def _before_us(manifest: dict | None, settings: Gio.Settings, schema: str, key: str) -> list[str]:
    """A list key as it would be without this installer: what the record says it was, if
    the key still holds what was installed; otherwise what it holds now (the user's)."""
    now = list(settings.get_value(key).unpack())
    for entry in (manifest or {}).get("settings", []):
        if (entry.get("schema"), entry.get("path"), entry.get("key"), entry.get("op")) != (schema, None, key, "set"):
            continue
        user_value = settings.get_user_value(key)
        if user_value is None or user_value.print_(True) not in _ours(entry):
            return now                             # changed since: theirs
        if entry.get("had_user_value"):
            return list(GLib.Variant.parse(None, entry["previous"], None, None).unpack())
        return list(settings.get_default_value(key).unpack())
    return now


def build_plan(theme: dict, cfg: dict, wallpaper: Path, manifest: dict | None = None) -> list[Setting]:
    """What the configuration asks of the desktop. `manifest`: the record of an earlier
    installation, for the one setting that is planned relative to what was there before."""
    gnome, typo, desk, dock = theme["gnome"], theme["typography"], theme["desktop"], theme["dock"]
    colors, terminal = theme["colors"], theme["terminal"]
    shortcuts = cfg["desktop"]["shortcuts"]
    clock = cfg["desktop"]["clock"]
    ui_font = themelib.font_description(typo["ui_family"], typo["ui_size_pt"])
    mono_font = themelib.font_description(typo["mono_family"], typo["mono_size_pt"])
    uri = wallpaper.as_uri()
    iface, wm = "org.gnome.desktop.interface", "org.gnome.desktop.wm.preferences"

    plan = [
        Setting(iface, "color-scheme", _variant(gnome["color_scheme"])),
        Setting(iface, "accent-color", _variant(gnome["accent"])),
        Setting(iface, "gtk-theme", _variant(gnome["gtk3_theme"])),
        Setting(iface, "cursor-theme", _variant(gnome["cursor_theme"])),
        Setting(iface, "font-name", _variant(ui_font)),
        Setting(iface, "document-font-name", _variant(ui_font)),
        Setting(iface, "monospace-font-name", _variant(mono_font)),
        Setting(iface, "enable-animations", _variant(bool(theme["animation"]["desktop_animations"]))),
        Setting(iface, "clock-format", _variant(clock["format"])),
        Setting(iface, "clock-show-date", _variant(bool(clock["show_date"]))),
        Setting(iface, "clock-show-weekday", _variant(bool(clock["show_weekday"]))),
        Setting("org.gnome.desktop.background", "picture-uri", _variant(uri)),
        Setting("org.gnome.desktop.background", "picture-uri-dark", _variant(uri)),
        Setting("org.gnome.desktop.background", "picture-options", _variant("zoom")),
        Setting("org.gnome.desktop.background", "primary-color", _variant(colors["desktop_bg"])),
        Setting("org.gnome.desktop.screensaver", "picture-uri", _variant(uri)),
        Setting("org.gnome.desktop.screensaver", "primary-color", _variant(colors["desktop_bg"])),
        Setting(wm, "button-layout", _variant(gnome["button_layout"])),
        Setting(wm, "titlebar-font", _variant(ui_font)),
        Setting(wm, "num-workspaces", _variant(int(desk["workspaces"]["count"]))),
        Setting("org.gnome.mutter", "dynamic-workspaces", _variant(bool(desk["workspaces"]["dynamic"]))),
        Setting("org.gnome.desktop.notifications", "show-in-lock-screen",
                _variant(bool(cfg["desktop"]["notifications"]["show_on_lock_screen"]))),
        Setting("org.gnome.nautilus.preferences", "default-folder-viewer",
                _variant(cfg["desktop"]["files"]["default_view"])),
        Setting("org.gtk.gtk4.Settings.FileChooser", "sort-directories-first",
                _variant(bool(cfg["desktop"]["files"]["sort_directories_first"]))),
    ]
    if os.path.isdir(f"/usr/share/icons/{gnome['icon_theme']}"):
        plan.append(Setting(iface, "icon-theme", _variant(gnome["icon_theme"])))

    # Dock
    plan += [
        Setting(DOCK_SCHEMA, "dock-position", _variant(dock["position"])),
        Setting(DOCK_SCHEMA, "dash-max-icon-size", _variant(int(dock["icon_px"]))),
        Setting(DOCK_SCHEMA, "extend-height", _variant(False)),
        Setting(DOCK_SCHEMA, "dock-fixed", _variant(dock["mode"] == "fixed")),
        Setting(DOCK_SCHEMA, "autohide", _variant(dock["mode"] != "fixed")),
        Setting(DOCK_SCHEMA, "intellihide", _variant(dock["mode"] != "fixed")),
        Setting(DOCK_SCHEMA, "transparency-mode", _variant("FIXED")),
        Setting(DOCK_SCHEMA, "background-opacity", _variant(1.0)),
        Setting(DOCK_SCHEMA, "custom-background-color", _variant(True)),
        Setting(DOCK_SCHEMA, "background-color", _variant(colors["panel_bg"])),
        Setting(DOCK_SCHEMA, "custom-theme-shrink", _variant(True)),
    ]
    gap = int(desk["tiling_gap_px"])
    tiling = "org.gnome.shell.extensions.tiling-assistant"
    plan += [Setting(tiling, key, _variant(gap)) for key in (
        "window-gap", "single-screen-gap", "screen-top-gap", "screen-left-gap",
        "screen-right-gap", "screen-bottom-gap")]

    # Shell extensions
    plan.append(Setting("org.gnome.shell", "disable-user-extensions", _variant(False)))
    plan.append(Setting("org.gnome.shell", "enabled-extensions",
                        items=(cfg["branding"]["extension_uuid"],)))
    disabled = []
    if not desk["icons"]:
        disabled.append(DING_UUID)
    if dock["mode"] == "hidden":
        disabled.append(DOCK_UUID)
    if disabled:
        plan.append(Setting("org.gnome.shell", "disabled-extensions", items=tuple(disabled)))

    # Keyboard shortcuts
    if shortcuts["enabled"]:
        keys = "org.gnome.desktop.wm.keybindings"
        if shortcuts["workspace_keys"]:
            count = min(int(desk["workspaces"]["count"]), MAX_WORKSPACE_KEYS)
            for number in range(1, MAX_WORKSPACE_KEYS + 1):
                # Super+<n> launches the n-th dock application by default; free it.
                plan.append(Setting("org.gnome.shell.keybindings",
                                    f"switch-to-application-{number}", _variant([])))
            plan.append(Setting(DOCK_SCHEMA, "hot-keys", _variant(False)))
            for number in range(1, count + 1):
                plan.append(Setting(keys, f"switch-to-workspace-{number}",
                                    _variant([f"<Super>{number}"])))
                plan.append(Setting(keys, f"move-to-workspace-{number}",
                                    _variant([f"<Super><Shift>{number}"])))
        if shortcuts.get("close_window"):
            plan.append(Setting(keys, "close", items=(shortcuts["close_window"],)))
            # Ubuntu Dock uses <Super>q itself. Two things must not answer one key: the dock
            # gives it up (recorded like every other change, and given back on rollback).
            dock_keys = _settings(DOCK_SCHEMA, None)
            if dock_keys is not None and dock_keys.props.settings_schema.has_key("shortcut"):
                # Planned on every run, colliding right now or not: a plan that dropped this
                # the second time would make the installer "undo" it and bring the clash back.
                # Planned from the dock's keys as they were before the first run: when another
                # key is chosen for closing, the dock gets its own back.
                taken = _before_us(manifest, dock_keys, DOCK_SCHEMA, "shortcut")
                plan.append(Setting(DOCK_SCHEMA, "shortcut", GLib.Variant(
                    "as", [key for key in taken if key != shortcuts["close_window"]])))
        if shortcuts.get("terminal"):
            plan.append(Setting("org.gnome.settings-daemon.plugins.media-keys", "terminal",
                                items=(shortcuts["terminal"],)))

    # Terminals
    ptyxis = _settings("org.gnome.Ptyxis", None)
    if ptyxis is not None:
        uuid = ptyxis.get_string("default-profile-uuid")
        plan.append(Setting("org.gnome.Ptyxis", "interface-style", _variant("dark")))
        plan.append(Setting("org.gnome.Ptyxis", "use-system-font", _variant(True)))
        if uuid:
            plan.append(Setting("org.gnome.Ptyxis.Profile", "palette", _variant("privacy-os"),
                                path=f"/org/gnome/Ptyxis/Profiles/{uuid}/"))
    profile = _terminal_profile()
    if profile:
        schema = "org.gnome.Terminal.Legacy.Profile"
        path = f"/org/gnome/terminal/legacy/profiles:/:{profile}/"
        plan += [
            Setting(schema, "use-theme-colors", _variant(False), path=path),
            Setting(schema, "background-color", _variant(_rgb(terminal["background"])), path=path),
            Setting(schema, "foreground-color", _variant(_rgb(terminal["foreground"])), path=path),
            Setting(schema, "palette", _variant([_rgb(c) for c in terminal["palette"]]), path=path),
            Setting(schema, "bold-is-bright", _variant(False), path=path),
            Setting(schema, "cursor-colors-set", _variant(True), path=path),
            Setting(schema, "cursor-background-color", _variant(_rgb(terminal["cursor"])), path=path),
            Setting(schema, "cursor-foreground-color", _variant(_rgb(terminal["background"])), path=path),
            Setting(schema, "use-system-font", _variant(True), path=path),
        ]
    return plan


def _extension_settings(cfg: dict, *, dry_run: bool, log) -> None:
    """The extension's own preferences (its schema lives in the extension directory)."""
    uuid = cfg["branding"]["extension_uuid"]
    directory = paths.user_data_dir() / "gnome-shell" / "extensions" / uuid / "schemas"
    if not (directory / "gschemas.compiled").exists():
        return
    source = Gio.SettingsSchemaSource.new_from_directory(
        str(directory), Gio.SettingsSchemaSource.get_default(), False)
    schema = source.lookup("org.gnome.shell.extensions.privacy-os-panel", False)
    if schema is None:
        return
    settings = Gio.Settings.new_full(schema, None, None)
    for key, value in (("show-active-app", cfg["panel"]["show_active_app"]),
                       ("hide-native-network-icons", cfg["panel"]["hide_native_network_icons"])):
        if settings.get_boolean(key) != bool(value):
            log(f"  set    panel {key} = {bool(value)}")
            if not dry_run:
                settings.set_boolean(key, bool(value))


def _extension_settings_reset(*, dry_run: bool, log) -> None:
    """The extension's own preferences are ours alone: on restore they go, not stay behind."""
    try:
        cfg = config.load_config()
        directory = (paths.user_data_dir() / "gnome-shell" / "extensions"
                     / cfg["branding"]["extension_uuid"] / "schemas")
        if not (directory / "gschemas.compiled").exists():
            return
        source = Gio.SettingsSchemaSource.new_from_directory(
            str(directory), Gio.SettingsSchemaSource.get_default(), False)
        schema = source.lookup("org.gnome.shell.extensions.privacy-os-panel", False)
        if schema is None:
            return
        settings = Gio.Settings.new_full(schema, None, None)
        for key in schema.list_keys():
            if settings.get_user_value(key) is not None:
                log(f"  reset  panel {key}")
                if not dry_run:
                    settings.reset(key)
    except (GLib.Error, config.ConfigError, KeyError):
        return


# ── entry points ──────────────────────────────────────────────────────────

def _refuse_root() -> None:
    if os.geteuid() == 0:
        raise DesktopError("desktop configuration must run as the desktop user, not as root")


def apply(build_dir: Path | None = None, *, dry_run: bool = False, log=print) -> None:
    _refuse_root()
    build_dir = build_dir or paths.BUILD_DIR
    theme, cfg = config.load_theme(), config.load_config()
    variant = theme["wallpaper"]["variant"]
    sources = {
        "gtk4": build_dir / "theme" / "gtk-4.0" / "privacy-os.css",
        "gtk3": build_dir / "theme" / "gtk-3.0" / "privacy-os.css",
        "palette": build_dir / "theme" / "ptyxis" / "privacy-os.palette",
        "wallpaper": build_dir / "wallpapers" / f"privacy-os-{variant}.png",
    }
    for name, source in sources.items():
        if not source.is_file():
            raise DesktopError(f"missing build output for {name}: {source} (run tools/build.py)")

    manifest = load_manifest()
    manifest.setdefault("created", time.strftime("%Y-%m-%dT%H:%M:%S%z"))
    data = paths.user_data_dir()
    wallpaper = data / "backgrounds" / "privacy-os" / f"privacy-os-{variant}.png"
    try:
        log("Desktop files:")
        # Every change is recorded on disk before it is made (save=save_manifest): a run that
        # is killed, or dies in a library, still leaves what restore needs.
        install_file(sources["wallpaper"], wallpaper, manifest, dry_run=dry_run, log=log, save=save_manifest)
        for name, folder in (("gtk4", "gtk-4.0"), ("gtk3", "gtk-3.0")):
            directory = _config_home() / folder
            install_file(sources[name], directory / "privacy-os.css", manifest,
                         dry_run=dry_run, log=log, save=save_manifest)
            add_import(directory, manifest, dry_run=dry_run, log=log, save=save_manifest)
        if _settings("org.gnome.Ptyxis", None) is not None:
            install_file(sources["palette"],
                         data / "org.gnome.Ptyxis" / "palettes" / "privacy-os.palette",
                         manifest, dry_run=dry_run, log=log, save=save_manifest)
        log("Desktop settings:")
        plan = build_plan(theme, cfg, wallpaper, manifest)
        prune_settings(plan, manifest, dry_run=dry_run, log=log)
        apply_settings(plan, manifest, dry_run=dry_run, log=log, save=save_manifest)
        _extension_settings(cfg, dry_run=dry_run, log=log)
    finally:
        if not dry_run:
            save_manifest(manifest)      # even after an error, so restore can undo the part done
            Gio.Settings.sync()


def restore(*, dry_run: bool = False, log=print) -> bool:
    """Undo apply(). Returns False when there is nothing to restore."""
    _refuse_root()
    manifest = load_manifest()
    if not manifest.get("settings") and not manifest.get("files"):
        return False
    log("Restoring desktop settings:")
    failed = restore_settings(manifest, dry_run=dry_run, log=log)
    _extension_settings_reset(dry_run=dry_run, log=log)
    log("Removing desktop files:")
    restore_files(manifest, dry_run=dry_run, log=log)
    if not dry_run:
        Gio.Settings.sync()
        if failed:
            # The record stays where it is: what could not be written can be tried again.
            raise DesktopError("not everything could be restored: " + "; ".join(failed))
        archive = manifest_path().with_name(time.strftime("manifest-restored-%Y%m%d-%H%M%S.json"))
        os.replace(manifest_path(), archive)
    return True


def main(argv: list[str] | None = None) -> int:
    import argparse
    import sys
    parser = argparse.ArgumentParser(prog="desktop-apply",
                                     description="Apply or restore the Privacy OS desktop configuration.")
    parser.add_argument("action", choices=("apply", "restore", "status"))
    parser.add_argument("--build", type=Path, help="build directory (default: <root>/build)")
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args(argv)
    try:
        if args.action == "apply":
            apply(args.build, dry_run=args.dry_run)
        elif args.action == "restore":
            if not restore(dry_run=args.dry_run):
                print("Nothing to restore: no desktop manifest found.")
        else:
            manifest = load_manifest()
            print(f"manifest: {manifest_path()}")
            print(f"settings recorded: {len(manifest.get('settings', []))}, "
                  f"files recorded: {len(manifest.get('files', []))}")
    except (DesktopError, config.ConfigError, GLib.Error) as exc:
        print(f"desktop-apply: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
