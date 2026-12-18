"""Main window: compact navigation sidebar and one content area."""

from __future__ import annotations

import gi

gi.require_version("Gtk", "4.0")
gi.require_version("Adw", "1")
from gi.repository import Adw, GLib, Gtk  # noqa: E402

from privacyos import __version__, status as statuslib  # noqa: E402

from . import widgets  # noqa: E402
from .pages import PAGES  # noqa: E402

TICK_SECONDS = 2


class Window(Adw.ApplicationWindow):
    def __init__(self, app: Adw.Application, ctx) -> None:
        super().__init__(application=app)
        self.ctx = ctx
        self.add_css_class("pos-window")
        self.set_title(f"{ctx.config['branding']['name']} Control")
        self.set_icon_name(ctx.config["branding"]["app_id"])
        self.set_default_size(1240, 720)
        self.set_size_request(720, 480)

        self._pages: dict[str, widgets.Page] = {}
        self._stack = Gtk.Stack(transition_type=Gtk.StackTransitionType.NONE, vexpand=True)
        self._nav = Gtk.ListBox(selection_mode=Gtk.SelectionMode.SINGLE)
        self._nav.add_css_class("pos-sidebar")
        self._nav.add_css_class("navigation-sidebar")
        for page_class in PAGES:
            page = page_class(ctx)
            self._pages[page.key] = page
            # Every page scrolls as a whole when the window is shorter than its
            # content; tables inside still expand to fill spare height.
            self._stack.add_named(
                Gtk.ScrolledWindow(child=page, hscrollbar_policy=Gtk.PolicyType.NEVER,
                                   vexpand=True), page.key)
            row = Gtk.ListBoxRow()
            row.page_key = page.key
            box = Gtk.Box(spacing=10)
            box.append(Gtk.Image(icon_name=page.icon))
            box.append(widgets.label(page.title, hexpand=True))
            row.set_child(box)
            self._nav.append(row)
        self._nav.connect("row-selected", self._row_selected)

        # Sidebar
        sidebar = Adw.ToolbarView()
        sidebar_header = Adw.HeaderBar(show_end_title_buttons=False, show_start_title_buttons=False)
        sidebar_header.set_title_widget(
            widgets.label(ctx.config["branding"]["short_name"], "pos-mono", xalign=0.5))
        sidebar.add_top_bar(sidebar_header)
        sidebar.set_content(Gtk.ScrolledWindow(child=self._nav, vexpand=True,
                                               hscrollbar_policy=Gtk.PolicyType.NEVER))
        self._footer = widgets.label("", "pos-sidebar-footer", wrap=True)
        sidebar.add_bottom_bar(self._footer)

        # Content
        content = Adw.ToolbarView()
        header = Adw.HeaderBar()
        self._title = widgets.label("", "pos-page-title", xalign=0.5)
        header.set_title_widget(self._title)
        self._sidebar_button = Gtk.ToggleButton(icon_name="sidebar-show-symbolic",
                                                tooltip_text="Show navigation", visible=False)
        header.pack_start(self._sidebar_button)
        self._pill = widgets.pill()
        refresh = widgets.button("", "flat", icon="view-refresh-symbolic",
                                 tooltip="Refresh this page")
        refresh.connect("clicked", lambda *_: self._refresh_pressed())
        header.pack_end(refresh)
        header.pack_end(self._pill)
        content.add_top_bar(header)
        self._notice = widgets.label("", "pos-notice", wrap=True)
        content.add_top_bar(self._notice)
        # Shown only while the backend counts down an unconfirmed change.
        self._trial_left, self._trial_timer = 0, 0
        self._trial_text = widgets.label("", "pos-notice", wrap=True)
        self._trial_text.set_hexpand(True)
        widgets.set_severity(self._trial_text, "warning")
        keep = widgets.button("Keep", "suggested-action")
        keep.connect("clicked", lambda *_: self._trial_call("ConfirmChange"))
        revert = widgets.button("Revert now")
        revert.connect("clicked", lambda *_: self._trial_call("RevertChange"))
        self._trial_bar = Gtk.Box(spacing=8, visible=False, margin_start=12, margin_end=12,
                                  margin_top=4, margin_bottom=4)
        for child in (self._trial_text, keep, revert):
            self._trial_bar.append(child)
        content.add_top_bar(self._trial_bar)
        content.set_content(self._stack)

        self._split = Adw.OverlaySplitView(sidebar=sidebar, content=content,
                                           min_sidebar_width=196, max_sidebar_width=216)
        self._sidebar_button.bind_property(
            "active", self._split, "show-sidebar", 1 | 2)   # BIDIRECTIONAL | SYNC_CREATE
        narrow = Adw.Breakpoint.new(Adw.BreakpointCondition.parse("max-width: 860sp"))
        narrow.add_setter(self._split, "collapsed", True)
        narrow.add_setter(self._sidebar_button, "visible", True)
        self.add_breakpoint(narrow)
        self._sidebar_button.set_active(True)
        self.set_content(self._split)

        ctx.subscribe(self._state_changed)
        self._state_changed()
        self._nav.select_row(self._nav.get_row_at_index(0))
        self._timer = GLib.timeout_add_seconds(TICK_SECONDS, self._tick)
        self.connect("close-request", self._closing)

    # ── navigation ───────────────────────────────────────────────────────
    def show_page(self, key: str) -> None:
        index = next((i for i, page in enumerate(self._pages) if page == key), None)
        if index is not None:
            self._nav.select_row(self._nav.get_row_at_index(index))

    def _row_selected(self, _listbox, row) -> None:
        if row is None:
            return
        page = self._pages[row.page_key]
        self._stack.set_visible_child_name(page.key)
        self._title.set_text(page.title)
        if self._split.get_collapsed():
            self._split.set_show_sidebar(False)
        page.reload()

    def _current(self) -> widgets.Page | None:
        return self._pages.get(self._stack.get_visible_child_name() or "")

    def _refresh_current(self) -> None:
        page = self._current()
        if page is not None:
            page.refresh()

    def _refresh_pressed(self) -> None:
        page = self._current()
        if page is not None:
            page.reload()

    def _tick(self) -> bool:
        page = self._current()
        if page is not None and page.live and self.is_visible():
            page.refresh()
        return True

    def _closing(self, *_args) -> bool:
        if self._timer:
            GLib.source_remove(self._timer)
            self._timer = 0
        if self._trial_timer:
            GLib.source_remove(self._trial_timer)
            self._trial_timer = 0
        return False

    # ── change on trial ──────────────────────────────────────────────────
    def _trial_call(self, method: str) -> None:
        what = {"ConfirmChange": "Keeping the change", "RevertChange": "Undoing the change"}.get(method, method)

        def done(ok: bool, result: object) -> None:
            if not ok:                      # shown with the countdown, not overwritten by it
                self._trial_problem = f"{what} failed: {result}"
                self._trial_show()
        self._trial_problem = ""
        self.ctx.backend.call(method, None, done)

    def _trial_show(self) -> None:
        self._trial_bar.set_visible(self._trial_left > 0)
        if self._trial_left > 0:
            problem = getattr(self, "_trial_problem", "")
            self._trial_text.set_text((problem + " " if problem else "") + statuslib.trial_text(self._trial_left))

    def _trial_tick(self) -> bool:
        self._trial_left = max(0, self._trial_left - 1)
        self._trial_show()
        if self._trial_left > 0:
            return True
        self._trial_timer = 0
        self.ctx.backend.refresh()
        return False

    def _trial_sync(self) -> None:
        self._trial_left = statuslib.trial_remaining(self.ctx.status)
        if self._trial_left > 0 and not self._trial_timer:
            self._trial_timer = GLib.timeout_add_seconds(1, self._trial_tick)
        elif self._trial_left == 0 and self._trial_timer:
            GLib.source_remove(self._trial_timer)
            self._trial_timer = 0
        if self._trial_left == 0:
            self._trial_problem = ""           # it belonged to the trial that is over
        self._trial_show()

    # ── policy state ─────────────────────────────────────────────────────
    def _state_changed(self) -> None:
        self._trial_sync()
        state = self.ctx.state
        self._pill.set_text(state.label)
        self._pill.set_tooltip_text(state.detail)
        widgets.set_severity(self._pill, state.severity)
        notices = {
            "preview": ("warning",
                        "PREVIEW PROFILE — system information on these pages is real. No network "
                        "policy is enforced, and controls that need the backend are disabled."),
            "no-backend": ("error",
                           "The network policy service is not reachable. Enforcement state is "
                           "unknown; controls that need this service are disabled."),
            "error": ("error", f"POLICY ERROR — {state.detail}"),
            "unenforced": ("warning", state.detail),
        }
        severity, text = notices.get(state.key, (None, ""))
        self._notice.set_visible(bool(text))
        self._notice.set_text(text)
        widgets.set_severity(self._notice, severity)
        profile = self.ctx.profile or "not installed"
        self._footer.set_text(f"v{__version__} · profile: {profile}")
        self._refresh_current()
