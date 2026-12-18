"""Application object: styling, icons and the single main window."""

from __future__ import annotations

import os
import subprocess
import sys

import gi

gi.require_version("Gtk", "4.0")
gi.require_version("Adw", "1")
gi.require_version("Gdk", "4.0")
from gi.repository import Adw, Gdk, Gio, GLib, Gtk  # noqa: E402

from privacyos import config, paths, theme as themelib  # noqa: E402

from .context import Context  # noqa: E402
from .window import Window  # noqa: E402


class Application(Adw.Application):
    def __init__(self, ctx: Context) -> None:
        super().__init__(application_id=ctx.config["branding"]["app_id"],
                         flags=Gio.ApplicationFlags.HANDLES_COMMAND_LINE)
        self.ctx = ctx
        self._page = ""
        self.add_main_option("page", ord("p"), GLib.OptionFlags.NONE, GLib.OptionArg.STRING,
                             "Open a specific page (overview, interfaces, applications, "
                             "activity, privacy, vpn, mac, settings, diagnostics)", "PAGE")
        self.add_main_option("maximized", ord("m"), GLib.OptionFlags.NONE, GLib.OptionArg.NONE,
                             "Start maximized", None)
        self.add_main_option("first-run", 0, GLib.OptionFlags.NONE, GLib.OptionArg.NONE,
                             "Show the first-run assistant (once per user)", None)
        self.add_main_option("force", 0, GLib.OptionFlags.NONE, GLib.OptionArg.NONE,
                             "With --first-run: show it even if it was completed before", None)
        self._maximized = False
        self._first_run = False
        self._force = False

    def do_startup(self) -> None:
        Adw.Application.do_startup(self)
        Adw.StyleManager.get_default().set_color_scheme(Adw.ColorScheme.FORCE_DARK)
        self._load_styles()
        self._load_icons()
        self.ctx.start()
        quit_action = Gio.SimpleAction.new("quit", None)
        quit_action.connect("activate", lambda *_: self.quit())
        self.add_action(quit_action)
        self.set_accels_for_action("app.quit", ["<Control>q"])

    def do_command_line(self, command_line: Gio.ApplicationCommandLine) -> int:
        options = command_line.get_options_dict().end().unpack()
        self._page = options.get("page", "")
        self._maximized = bool(options.get("maximized", False))
        self._first_run = bool(options.get("first-run", False))
        self._force = bool(options.get("force", False))
        self.activate()
        return 0

    def do_activate(self) -> None:
        if self._first_run:
            self._first_run = False
            from privacyos import firstrun
            if firstrun.is_done() and not self._force:
                if self.get_active_window() is None:
                    self.quit()                # started at login after it was completed: nothing to show
                return
            from .firstrun_window import FirstRunWindow
            FirstRunWindow(self, self.ctx).present()
            return
        window = self.get_active_window()
        if window is None:
            window = Window(self, self.ctx)
        if self._page:
            window.show_page(self._page)
            self._page = ""
        if self._maximized:
            window.maximize()
        window.present()

    def do_shutdown(self) -> None:
        self.ctx.stop()
        Adw.Application.do_shutdown(self)

    def _load_styles(self) -> None:
        """Render the stylesheets from the theme at start-up.

        Rendering in memory keeps the application correct even when it runs
        straight from the source tree or the system-wide GTK theme file is
        absent.
        """
        tokens = themelib.flatten(self.ctx.theme)
        display = Gdk.Display.get_default()
        for template in ("gtk4.css.in", "control-app.css.in"):
            provider = Gtk.CssProvider()
            try:
                css = themelib.render_file(paths.THEMES_DIR / template, tokens)
            except (themelib.ThemeError, OSError) as exc:
                print(f"privacy-os-control: {exc}", file=sys.stderr)
                continue
            provider.load_from_string(css)
            Gtk.StyleContext.add_provider_for_display(
                display, provider, Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION + 1)

    def _load_icons(self) -> None:
        icons = paths.BUILD_DIR / "icons"
        if not (icons / "symbolic").is_dir():
            cache = os.path.join(GLib.get_user_cache_dir(), "privacy-os", "icons")
            subprocess.run([sys.executable, str(paths.ROOT / "icons" / "render.py"),
                            "--out", cache], check=False, stdout=subprocess.DEVNULL)
            icons = type(icons)(cache)
        theme = Gtk.IconTheme.get_for_display(Gdk.Display.get_default())
        theme.add_search_path(str(icons / "symbolic"))
        theme.add_search_path(str(icons))


def main(argv: list[str]) -> int:
    try:
        ctx = Context()
    except config.ConfigError as exc:
        print(f"privacy-os-control: configuration error: {exc}", file=sys.stderr)
        return 2
    GLib.set_prgname(ctx.config["branding"]["app_id"])
    GLib.set_application_name(f"{ctx.config['branding']['name']} Control")
    return Application(ctx).run(argv)
