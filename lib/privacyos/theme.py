"""Theme tokens and template rendering.

Templates (themes/*.in) contain ``{{ token.path }}`` placeholders, optionally
followed by filters:

    {{ colors.accent }}                      → #A6B4C0
    {{ colors.accent | alpha(0.2) }}         → rgba(166, 180, 192, 0.2)
    {{ colors.surface | mix(colors.text, 0.1) }}   → blend, 10 % towards text
    {{ colors.border | rgb }}                → 53, 59, 64

An unknown token or filter is an error, so a typo can never silently produce
a broken stylesheet.
"""

from __future__ import annotations

import re
from pathlib import Path


class ThemeError(Exception):
    pass


def flatten(tree: dict, prefix: str = "") -> dict[str, object]:
    """{'colors': {'text': '#fff'}} → {'colors.text': '#fff'}; lists use indexes."""
    flat: dict[str, object] = {}
    for key, value in tree.items():
        path = f"{prefix}{key}"
        if isinstance(value, dict):
            flat.update(flatten(value, path + "."))
        elif isinstance(value, list):
            for index, item in enumerate(value):
                flat[f"{path}.{index}"] = item
        else:
            flat[path] = value
    return flat


def parse_hex(color: str) -> tuple[int, int, int]:
    if not re.fullmatch(r"#[0-9A-Fa-f]{6}", str(color)):
        raise ThemeError(f"not a #RRGGBB colour: {color!r}")
    return int(color[1:3], 16), int(color[3:5], 16), int(color[5:7], 16)


def to_hex(rgb: tuple[float, float, float]) -> str:
    return "#" + "".join(f"{max(0, min(255, round(c))):02X}" for c in rgb)


def mix(color: str, other: str, ratio: float) -> str:
    """Blend ``color`` towards ``other``; ratio 0 keeps color, 1 gives other."""
    if not 0.0 <= ratio <= 1.0:
        raise ThemeError(f"mix ratio must be between 0 and 1, got {ratio}")
    a, b = parse_hex(color), parse_hex(other)
    return to_hex(tuple(x + (y - x) * ratio for x, y in zip(a, b)))


def alpha(color: str, opacity: float) -> str:
    if not 0.0 <= opacity <= 1.0:
        raise ThemeError(f"alpha must be between 0 and 1, got {opacity}")
    r, g, b = parse_hex(color)
    return f"rgba({r}, {g}, {b}, {opacity:g})"


def rgb(color: str) -> str:
    return ", ".join(str(c) for c in parse_hex(color))


_PLACEHOLDER = re.compile(r"\{\{(.*?)\}\}")
_FILTER = re.compile(r"^(\w+)(?:\((.*)\))?$")


def _format(value: object) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, float) and value.is_integer():
        return str(int(value))
    return str(value)


def _lookup(tokens: dict[str, object], name: str, where: str) -> object:
    if name not in tokens:
        raise ThemeError(f"{where}: unknown theme token '{name}'")
    return tokens[name]


def _argument(tokens: dict[str, object], raw: str, where: str) -> object:
    raw = raw.strip()
    try:
        return float(raw)
    except ValueError:
        return _lookup(tokens, raw, where)


def render(template: str, tokens: dict[str, object], *, name: str = "template") -> str:
    """Substitute every placeholder in ``template``."""

    def replace(match: re.Match) -> str:
        line = template.count("\n", 0, match.start()) + 1
        where = f"{name}:{line}"
        parts = [part.strip() for part in match.group(1).split("|")]
        value: object = _lookup(tokens, parts[0], where)
        for spec in parts[1:]:
            parsed = _FILTER.match(spec)
            if not parsed:
                raise ThemeError(f"{where}: malformed filter '{spec}'")
            func, raw_args = parsed.group(1), parsed.group(2)
            args = [_argument(tokens, a, where) for a in raw_args.split(",")] if raw_args else []
            try:
                if func == "alpha" and len(args) == 1:
                    value = alpha(str(value), float(args[0]))
                elif func == "mix" and len(args) == 2:
                    value = mix(str(value), str(args[0]), float(args[1]))
                elif func == "rgb" and not args:
                    value = rgb(str(value))
                else:
                    raise ThemeError(f"unknown filter '{spec}'")
            except ThemeError as exc:
                raise ThemeError(f"{where}: {exc}") from None
        return _format(value)

    return _PLACEHOLDER.sub(replace, template)


def render_file(source: Path, tokens: dict[str, object]) -> str:
    return render(source.read_text(encoding="utf-8"), tokens, name=source.name)


def font_description(family: str, size_pt: float) -> str:
    """Pango font string used by GSettings, e.g. 'Ubuntu Sans 10'."""
    return f"{family} {_format(float(size_pt))}"
