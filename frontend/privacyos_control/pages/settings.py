"""Settings: configuration values, appearance and local import/export."""

from __future__ import annotations

import subprocess
import sys
import time

import gi

gi.require_version("Gtk", "4.0")
gi.require_version("Adw", "1")
from gi.repository import Adw, Gio, GLib, Gtk  # noqa: E402

import yaml  # noqa: E402

from privacyos import desktop_apply, paths  # noqa: E402
from privacyos import status as statuslib  # noqa: E402
from privacyos.status import MODE_NAMES  # noqa: E402

from .. import permissions as permlogic, widgets  # noqa: E402
from ..widgets import KeyValues, Page, Panel  # noqa: E402

WALLPAPERS = ["grid", "crosses", "plain"]
PALETTE = ["desktop_bg", "panel_bg", "app_bg", "surface", "border", "text", "text_muted",
           "accent", "secure", "warning", "error"]


class SettingsPage(Page):
    key, title, icon = "settings", "Settings", "pos-settings-symbolic"

    def __init__(self, ctx) -> None:
        super().__init__(ctx)
        column = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=10)
        self.append(Gtk.ScrolledWindow(child=column, vexpand=True,
                                       hscrollbar_policy=Gtk.PolicyType.NEVER))

        # Network policy (read-only until the backend exists)
        self._network = KeyValues(columns=2)
        self._network_note = widgets.unavailable("")
        body = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        body.append(self._network)
        body.append(self._network_note)
        column.append(Panel("Network policy defaults", body))

        # Appearance (works in every profile: it is per-user desktop configuration)
        self._appearance = KeyValues(columns=2)
        swatches = Gtk.Box(spacing=4)
        for name in PALETTE:
            swatch = Gtk.Box()
            swatch.add_css_class("pos-swatch")
            swatch.set_tooltip_text(f"{name}  {ctx.theme['colors'][name]}")
            provider = Gtk.CssProvider()
            provider.load_from_string(f"* {{ background-color: {ctx.theme['colors'][name]}; }}")
            swatch.get_style_context().add_provider(provider, Gtk.STYLE_PROVIDER_PRIORITY_USER)
            swatches.append(swatch)
        self._wallpaper = Gtk.DropDown.new_from_strings([w.capitalize() for w in WALLPAPERS])
        self._wallpaper.set_selected(WALLPAPERS.index(ctx.theme["wallpaper"]["variant"]))
        apply_wallpaper = widgets.button("Apply wallpaper")
        apply_wallpaper.connect("clicked", lambda *_: self._apply_wallpaper())
        reapply = widgets.button("Re-apply theme")
        reapply.connect("clicked", lambda *_: self._run_desktop("apply"))
        edit = widgets.button("Open theme file")
        edit.connect("clicked", lambda *_: self._open_theme())
        restore = widgets.button("Restore desktop defaults…")
        restore.connect("clicked", lambda *_: self._confirm_restore())
        self._desktop_controls = [self._wallpaper, apply_wallpaper, reapply, restore]
        self._appearance_note = widgets.label("", "pos-small", wrap=True)
        self._appearance_note.add_css_class("pos-muted")
        body = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        body.append(self._appearance)
        body.append(swatches)
        body.append(self.toolbar(widgets.label("Wallpaper", "pos-key"), self._wallpaper,
                                 apply_wallpaper, reapply, edit, restore))
        body.append(self._appearance_note)
        column.append(Panel("Desktop appearance", body))

        # Logging, notifications, maintenance
        self._logging = KeyValues(columns=2)
        column.append(Panel("Logging and maintenance defaults", self._logging))

        # Configuration and recovery
        export = widgets.button("Export configuration…")
        export.connect("clicked", lambda *_: self._export())
        self._import = widgets.button("Import configuration…")
        self._reset = widgets.button("Reset application permissions")
        self._reset.connect("clicked", lambda *_: self._reset_permissions())
        self._wizard = widgets.button("Open first-run assistant")
        self._wizard.connect("clicked", lambda *_: self._open_assistant())
        self._config_note = widgets.label("", "pos-small", wrap=True)
        self._config_note.add_css_class("pos-muted")
        body = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        body.append(self.toolbar(export, self._import, self._reset, self._wizard))
        body.append(self._config_note)
        column.append(Panel("Configuration and recovery", body))

    def refresh(self) -> None:
        ctx, cfg, theme = self.ctx, self.ctx.config, self.ctx.theme
        network = cfg["network"]
        boot = network["boot_mode"]
        self._network.set("Default boot mode", MODE_NAMES.get(boot, "none (no mode at boot)"))
        self._network.set("Strict boot (Radio Silence)", "on" if network["strict_boot"] else "off")
        self._network.set("Permissions after a restart", statuslib.after_restart_text(
            ctx.status, configured=network.get("permissions_persist_across_reboot") is True))
        subnets = network["approved_local_subnets"]
        self._network.set("Approved local subnets",
                          ", ".join(map(str, subnets)) or "none — no local network is trusted yet")
        temporary = network["temporary_permission"]
        self._network.set("Temporary permission presets",
                          ", ".join(f"{m} min" for m in temporary["presets_minutes"])
                          + f" (default {temporary['default_minutes']} min)")
        reason = ctx.why_not("set-mode")
        self._network_note.set_text(
            (reason + " Values shown are the configured defaults from config/*.yaml.")
            if reason else "")
        self._network_note.set_visible(bool(reason))

        typo = theme["typography"]
        self._appearance.set("Theme", str(theme.get("name", "")))
        self._appearance.set("Interface font", f"{typo['ui_family']} {typo['ui_size_pt']} pt")
        self._appearance.set("Monospace font", f"{typo['mono_family']} {typo['mono_size_pt']} pt")
        self._appearance.set("Panel height", f"{theme['panel']['height_px']} px")
        self._appearance.set("Corner radius", f"{theme['radius']['control_px']} / "
                             f"{theme['radius']['surface_px']} / {theme['radius']['window_px']} px")
        self._appearance.set("Dock", theme["dock"]["mode"])
        installed = bool(desktop_apply.load_manifest().get("settings"))
        for control in self._desktop_controls:
            widgets.gate(control, installed,
                         "The desktop theme is not installed for this user "
                         "(run ./install.sh --preview or --desktop).")
        if not self._appearance_note.get_text() or not installed:
            self._appearance_note.set_text(
                "All appearance values come from config/theme.yaml. A personal override file "
                "changes them without touching the installed copy."
                if installed else
                "The desktop theme is not installed for this user; appearance controls are "
                "disabled. Install with ./install.sh --preview.")

        monitoring, maintenance = cfg["monitoring"], network["maintenance"]
        self._logging.set("Log retention", f"{monitoring['retention_days']} days")
        self._logging.set("Maximum database size", f"{monitoring['max_database_mb']} MiB")
        self._logging.set("Log rate limit", f"{monitoring['log_rate_limit_per_minute']} events/min")
        self._logging.set("Packet payload capture",
                          "on" if monitoring["capture_payloads"] else "off (never by default)")
        self._logging.set("Maintenance presets",
                          ", ".join(f"{m} min" for m in maintenance["presets_minutes"]))
        self._logging.set("Maintenance default", f"{maintenance['default_minutes']} min")
        self._logging.set("Notifications on lock screen",
                          "shown" if cfg["desktop"]["notifications"]["show_on_lock_screen"]
                          else "hidden")

        widgets.gate(self._import, False, "Importing configuration needs the backend "
                                          "to validate and apply it.")
        widgets.gate(self._reset, ctx.can("app-permissions"), ctx.why_not("app-permissions"))
        widgets.gate(self._wizard, True, "")

    # ── configuration and recovery ───────────────────────────────────────
    def _reset_permissions(self) -> None:
        """Ask the service to block every application that holds a permission. Never needs a password."""
        def listed(ok: bool, result: object) -> None:
            if not ok:
                self._config_note.set_text(f"The permissions could not be read: {result}")
                return
            holders = permlogic.holders(list(result[0]))
            if not holders:
                self._config_note.set_text(permlogic.reset_text(0, []))
                return
            answers: list[tuple[str, bool, object]] = []

            def answered(app_id: str, ok: bool, result: object) -> None:
                answers.append((app_id, ok, result))
                if len(answers) == len(holders):
                    problems = [f"{name}: {why}" for name, good, why in answers if not good]
                    self._config_note.set_text(
                        permlogic.reset_text(sum(1 for _, good, _ in answers if good), problems))
            for app_id in holders:
                self.ctx.backend.call(
                    "SetAppPermission", GLib.Variant("(ssa{sv})", (app_id, "blocked", {})),
                    lambda ok, result, app_id=app_id: answered(app_id, ok, result))
        self.ctx.backend.call("ListAppPermissions", None, listed, "(aa{sv})")

    def _open_assistant(self) -> None:
        from ..firstrun_window import FirstRunWindow
        root = self.get_root()
        application = root.get_application() if isinstance(root, Gtk.Window) else None
        FirstRunWindow(application, self.ctx).present()

    # ── appearance actions ───────────────────────────────────────────────
    def _run_desktop(self, action: str) -> None:
        tool = paths.ROOT / "tools" / "desktop-apply.py"
        build = [sys.executable, str(paths.ROOT / "tools" / "build.py")]
        note = self._appearance_note

        def work() -> str:
            if action == "apply":
                done = subprocess.run(build, capture_output=True, text=True, check=False)
                if done.returncode != 0:
                    return f"Theme build failed: {done.stderr.strip() or done.stdout.strip()}"
            done = subprocess.run([sys.executable, str(tool), action],
                                  capture_output=True, text=True, check=False)
            if done.returncode != 0:
                return f"{action} failed: {done.stderr.strip()}"
            return ("Theme re-applied. Shell panel changes appear after the extension reloads "
                    "(log out and back in)." if action == "apply"
                    else "Desktop settings restored to their previous values.")

        note.set_text("Working…")
        self.ctx.run_async(work, lambda result: (note.set_text(str(result)), self.refresh()))

    def _apply_wallpaper(self) -> None:
        variant = WALLPAPERS[self._wallpaper.get_selected()]
        override = paths.user_config_dir() / "theme.yaml"
        try:
            data = yaml.safe_load(override.read_text(encoding="utf-8")) or {}
        except (OSError, yaml.YAMLError):
            data = {}
        data.setdefault("wallpaper", {})["variant"] = variant
        override.parent.mkdir(parents=True, exist_ok=True)
        override.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")
        self._run_desktop("apply")

    def _open_theme(self) -> None:
        override = paths.user_config_dir() / "theme.yaml"
        if not override.exists():
            override.parent.mkdir(parents=True, exist_ok=True)
            override.write_text(
                "# Personal theme overrides. Any key from config/theme.yaml can be set here,\n"
                "# for example:\n#\n# colors:\n#   accent: \"#A6B4C0\"\n# panel:\n"
                "#   height_px: 28\n", encoding="utf-8")
        Gio.AppInfo.launch_default_for_uri(override.as_uri(), None)
        self._appearance_note.set_text(f"Editing {override}. Press Re-apply theme afterwards.")

    def _confirm_restore(self) -> None:
        dialog = Adw.AlertDialog(
            heading="Restore desktop defaults?",
            body="Every desktop setting changed by Privacy OS (theme, fonts, wallpaper, dock, "
                 "workspaces, shortcuts, terminal colours) is put back to its previous value. "
                 "The applications stay installed.")
        dialog.add_response("cancel", "Cancel")
        dialog.add_response("restore", "Restore")
        dialog.set_response_appearance("restore", Adw.ResponseAppearance.DESTRUCTIVE)
        dialog.set_default_response("cancel")
        dialog.set_close_response("cancel")
        dialog.connect("response", lambda _d, response: response == "restore"
                       and self._run_desktop("restore"))
        dialog.present(self.get_root())

    # ── export ───────────────────────────────────────────────────────────
    def _export(self) -> None:
        payload = {"exported": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
                   "profile": self.ctx.profile, "config": self.ctx.config,
                   "theme": self.ctx.theme}
        text = yaml.safe_dump(payload, sort_keys=False)
        dialog = Gtk.FileDialog(title="Export configuration",
                                initial_name=time.strftime("privacy-os-config-%Y%m%d.yaml"))

        def saved(source, result) -> None:
            try:
                target = source.save_finish(result)
                target.replace_contents(text.encode("utf-8"), None, False,
                                        Gio.FileCreateFlags.PRIVATE, None)
                self._config_note.set_text(f"Configuration exported to {target.get_path()}")
            except GLib.Error as error:
                if not error.matches(Gtk.DialogError.quark(), Gtk.DialogError.DISMISSED):
                    self._config_note.set_text(f"Export failed: {error.message}")

        dialog.save(self.get_root(), None, saved)
