"""Small building blocks shared by the pages. All styling is by CSS class."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable

import gi

gi.require_version("Gtk", "4.0")
gi.require_version("Adw", "1")
from gi.repository import Adw, Gio, GObject, Gtk, Pango  # noqa: E402

SEVERITIES = ("pos-secure", "pos-warning", "pos-error", "pos-neutral", "pos-on")


def label(text: str = "", *classes: str, xalign: float = 0.0, wrap: bool = False,
          selectable: bool = False, ellipsize: bool = False, hexpand: bool = False) -> Gtk.Label:
    widget = Gtk.Label(label=text, xalign=xalign, wrap=wrap, selectable=selectable,
                       hexpand=hexpand)
    if wrap:
        widget.set_wrap_mode(Pango.WrapMode.WORD_CHAR)
        widget.set_natural_wrap_mode(Gtk.NaturalWrapMode.NONE)
    if ellipsize:
        widget.set_ellipsize(Pango.EllipsizeMode.END)
    for name in classes:
        widget.add_css_class(name)
    return widget


def set_severity(widget: Gtk.Widget, severity: str | None) -> None:
    for name in SEVERITIES:
        widget.remove_css_class(name)
    if severity:
        widget.add_css_class(f"pos-{severity}")


def section_title(text: str) -> Gtk.Label:
    return label(text.upper(), "pos-section-title")


def unavailable(reason: str) -> Gtk.Label:
    """Explains why the controls next to it are disabled."""
    return label(reason, "pos-unavailable", wrap=True)


def pill(text: str = "", severity: str | None = None) -> Gtk.Label:
    widget = label(text, "pos-pill", xalign=0.5)
    widget.set_valign(Gtk.Align.CENTER)
    set_severity(widget, severity)
    return widget


def button(text: str, *classes: str, tooltip: str = "", icon: str = "") -> Gtk.Button:
    widget = Gtk.Button(label=text) if not icon else Gtk.Button(icon_name=icon)
    widget.set_valign(Gtk.Align.CENTER)
    if tooltip:
        widget.set_tooltip_text(tooltip)
    for name in classes:
        widget.add_css_class(name)
    return widget


def gate(widget: Gtk.Widget, enabled: bool, reason: str) -> None:
    """Enable a control only when its backend capability exists."""
    widget.set_sensitive(enabled)
    widget.set_tooltip_text("" if enabled else reason)


def side_by_side(*children: Gtk.Widget, spacing: int = 10) -> Gtk.Grid:
    """Equal columns for surfaces whose height depends on their width.

    Not a horizontal Gtk.Box. When a box hands out its width it asks every child how wide
    it would be at the height the row was given, and a grid of wrapping labels needs, by
    its own account, the height it would have at its narrowest: GTK logs "Trying to
    measure … for height of 236, but it needs at least 2470". A grid asks each child for
    its height at the width it is given.
    """
    grid = Gtk.Grid(column_spacing=spacing, column_homogeneous=True)
    for column, child in enumerate(children):
        child.set_hexpand(True)
        grid.attach(child, column, 0, 1, 1)
    return grid


class Tile(Gtk.Box):
    """Overview tile: small caption, one prominent value, one line of detail."""

    def __init__(self, caption: str) -> None:
        super().__init__(orientation=Gtk.Orientation.VERTICAL, spacing=2, hexpand=True)
        self.add_css_class("pos-tile")
        self.append(label(caption.upper(), "pos-tile-label", ellipsize=True))
        self._value = label("—", "pos-tile-value", ellipsize=True)
        self._detail = label("", "pos-tile-detail", wrap=True)
        self._detail.set_lines(2)
        self._detail.set_ellipsize(Pango.EllipsizeMode.END)
        self.append(self._value)
        self.append(self._detail)

    def set(self, value: str, detail: str = "", severity: str | None = None) -> None:
        self._value.set_text(value)
        self._detail.set_text(detail)
        self._detail.set_tooltip_text(detail)
        set_severity(self._value, severity)


class Panel(Gtk.Box):
    """Bordered surface with a caption row and a body."""

    def __init__(self, caption: str, body: Gtk.Widget, trailing: Gtk.Widget | None = None,
                 padded: bool = True) -> None:
        super().__init__(orientation=Gtk.Orientation.VERTICAL)
        self.add_css_class("pos-panel")
        header = Gtk.Box(spacing=8)
        header.add_css_class("pos-panel-header")
        header.append(label(caption.upper(), "pos-tile-label", hexpand=True))
        if trailing is not None:
            header.append(trailing)
        self.append(header)
        if padded:
            body.add_css_class("pos-panel-body")
        self.append(body)


class KeyValues(Gtk.Grid):
    """Two-column list of facts; values are selectable so they can be copied."""

    def __init__(self, columns: int = 1) -> None:
        super().__init__(row_spacing=4, column_spacing=12)
        self._columns = max(1, columns)
        self._values: dict[str, Gtk.Label] = {}
        self._count = 0

    def set(self, key: str, value: str, severity: str | None = None) -> None:
        if key not in self._values:
            column = (self._count % self._columns) * 2
            row = self._count // self._columns
            self.attach(label(key, "pos-key"), column, row, 1, 1)
            value_label = label("", "pos-value", selectable=True, wrap=True, hexpand=True)
            self.attach(value_label, column + 1, row, 1, 1)
            self._values[key] = value_label
            self._count += 1
        self._values[key].set_text(value)
        set_severity(self._values[key], severity)


class Row(GObject.Object):
    """Model item for a Table; bump ``rev`` to redraw its cells in place."""

    rev = GObject.Property(type=int, default=0)

    def __init__(self, key: Any, data: Any) -> None:
        super().__init__()
        self.key = key
        self.data = data


@dataclass
class Column:
    title: str
    text: Callable[[Any], str]
    severity: Callable[[Any], str | None] | None = None   # colours the text
    dot: Callable[[Any], str | None] | None = None        # leading state dot
    icon: Callable[[Any], Any] | None = None              # leading Gio.Icon / icon name
    mono: bool = False
    expand: bool = False
    width: int = 0
    xalign: float = 0.0
    tooltip: Callable[[Any], str] | None = None


class Table(Gtk.Overlay):
    """Dense, read-only data table built on Gtk.ColumnView."""

    def __init__(self, columns: list[Column], key: Callable[[Any], Any], *,
                 selectable: bool = False, on_select: Callable[[Any], None] | None = None,
                 empty_text: str = "Nothing to show.", min_height: int = 0) -> None:
        super().__init__(vexpand=True, hexpand=True)
        self._key = key
        self._on_select = on_select
        self.store = Gio.ListStore(item_type=Row)
        if selectable:
            self.selection = Gtk.SingleSelection(model=self.store, autoselect=False,
                                                 can_unselect=True)
            self.selection.connect("notify::selected-item", self._selected_changed)
        else:
            self.selection = Gtk.NoSelection(model=self.store)
        self.view = Gtk.ColumnView(model=self.selection, show_column_separators=False,
                                   show_row_separators=False)
        self.view.add_css_class("pos-table")
        for column in columns:
            factory = Gtk.SignalListItemFactory()
            factory.connect("setup", self._setup, column)
            factory.connect("bind", self._bind, column)
            factory.connect("unbind", self._unbind)
            view_column = Gtk.ColumnViewColumn(title=column.title.upper(), factory=factory,
                                               expand=column.expand, resizable=True)
            if column.width:
                view_column.set_fixed_width(column.width)
            self.view.append_column(view_column)
        scroller = Gtk.ScrolledWindow(child=self.view, vexpand=True, hexpand=True)
        scroller.set_policy(Gtk.PolicyType.AUTOMATIC, Gtk.PolicyType.AUTOMATIC)
        if min_height:
            scroller.set_min_content_height(min_height)
        self.set_child(scroller)
        self._empty = label(empty_text, "pos-empty", xalign=0.5, wrap=True)
        self._empty.set_halign(Gtk.Align.CENTER)
        self._empty.set_valign(Gtk.Align.CENTER)
        self._empty.set_can_target(False)
        self.add_overlay(self._empty)

    # ── cells ────────────────────────────────────────────────────────────
    @staticmethod
    def _setup(_factory, item: Gtk.ListItem, column: Column) -> None:
        box = Gtk.Box(spacing=6)
        if column.dot:
            dot = Gtk.Box(valign=Gtk.Align.CENTER)
            dot.add_css_class("pos-dot")
            box.append(dot)
        if column.icon:
            box.append(Gtk.Image())
        text = label("", "pos-mono" if column.mono else "pos-cell", xalign=column.xalign,
                     ellipsize=True, hexpand=True)
        box.append(text)
        item.set_child(box)

    @staticmethod
    def _apply(item: Gtk.ListItem, column: Column) -> None:
        row = item.get_item()
        if row is None:
            return
        child = item.get_child().get_first_child()
        if column.dot:
            set_severity(child, column.dot(row.data))
            child = child.get_next_sibling()
        if column.icon:
            icon = column.icon(row.data)
            if isinstance(icon, str):
                child.set_from_icon_name(icon)
            elif icon is not None:
                child.set_from_gicon(icon)
            else:
                child.clear()
            child = child.get_next_sibling()
        value = column.text(row.data)
        child.set_text(value)
        child.set_tooltip_text(column.tooltip(row.data) if column.tooltip else value)
        set_severity(child, column.severity(row.data) if column.severity else None)

    def _bind(self, _factory, item: Gtk.ListItem, column: Column) -> None:
        self._apply(item, column)
        row = item.get_item()
        item.pos_row = row
        item.pos_handler = row.connect("notify::rev", lambda *_: self._apply(item, column))

    @staticmethod
    def _unbind(_factory, item: Gtk.ListItem) -> None:
        row, handler = getattr(item, "pos_row", None), getattr(item, "pos_handler", 0)
        if row is not None and handler:
            row.disconnect(handler)
        item.pos_row, item.pos_handler = None, 0

    # ── data ─────────────────────────────────────────────────────────────
    def update(self, items: list[Any]) -> None:
        """Show ``items``. Rows that stay in place are refreshed without rebuilding."""
        keys = [self._key(item) for item in items]
        current = [self.store.get_item(i) for i in range(self.store.get_n_items())]
        if [row.key for row in current] == keys:
            for row, data in zip(current, items):
                row.data = data
                row.rev += 1
        else:
            selected = self.selected_key()
            rows = [Row(key, data) for key, data in zip(keys, items)]
            self.store.splice(0, len(current), rows)
            if selected is not None and selected in keys and hasattr(self.selection, "set_selected"):
                self.selection.set_selected(keys.index(selected))
        self._empty.set_visible(not items)

    def set_empty_text(self, text: str) -> None:
        self._empty.set_text(text)

    def selected(self) -> Any:
        row = self.selection.get_selected_item() if hasattr(self.selection, "get_selected_item") else None
        return row.data if row is not None else None

    def selected_key(self) -> Any:
        row = self.selection.get_selected_item() if hasattr(self.selection, "get_selected_item") else None
        return row.key if row is not None else None

    def _selected_changed(self, *_args) -> None:
        if self._on_select:
            self._on_select(self.selected())


class Page(Gtk.Box):
    """Base class for the content pages."""

    key = ""
    title = ""
    icon = ""
    live = False            # True: refresh() is called on every tick while visible

    def __init__(self, ctx) -> None:
        super().__init__(orientation=Gtk.Orientation.VERTICAL, spacing=10)
        self.ctx = ctx
        page = int(ctx.theme["spacing"]["page_px"])
        for side in ("top", "bottom", "start", "end"):
            getattr(self, f"set_margin_{side}")(page)

    def refresh(self) -> None:
        """Re-read system state and update the widgets."""

    def reload(self) -> None:
        """The user asked for this page: opened it, or pressed Refresh.

        Unlike refresh(), which the timer and every change of status call too, this is a
        request by a person. A page that had stopped asking the service for something
        (after a refusal) asks again here.
        """
        self.refresh()

    def toolbar(self, *children: Gtk.Widget) -> Gtk.Widget:
        """A row of controls that wraps onto further lines in a narrow window."""
        box = Adw.WrapBox(child_spacing=6, line_spacing=6)
        box.add_css_class("pos-toolbar")
        for child in children:
            if isinstance(child, Gtk.Label):
                # Status text shrinks instead of forcing the window wider.
                child.set_ellipsize(Pango.EllipsizeMode.END)
                child.set_hexpand(False)
            box.append(child)
        return box
