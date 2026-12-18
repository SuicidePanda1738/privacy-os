#!/usr/bin/env python3
"""Render the Privacy OS wallpapers with cairo.

Flat, matte and quiet by design: one background colour and, depending on the
variant, a low-contrast registration pattern. Colours come from
config/theme.yaml. Output is a PNG in the build directory.

    wallpapers/render.py --out build/wallpapers            # variant from theme.yaml
    wallpapers/render.py --variant crosses --width 1920 --height 1080
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

import cairo

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))

from privacyos import config, theme as themelib  # noqa: E402

VARIANTS = ("grid", "crosses", "plain")


def _source(ctx: cairo.Context, color: str) -> None:
    r, g, b = themelib.parse_hex(color)
    ctx.set_source_rgb(r / 255, g / 255, b / 255)


def render(variant: str, width: int, height: int, colors: dict, out: Path) -> None:
    surface = cairo.ImageSurface(cairo.FORMAT_RGB24, width, height)
    ctx = cairo.Context(surface)
    _source(ctx, colors["desktop_bg"])
    ctx.paint()

    # Pattern pitch is defined at 4K and scales with the output width, so the
    # on-screen density is the same at 1080p, 1440p and 4K.
    scale = width / 3840
    faint = themelib.mix(colors["desktop_bg"], colors["text"], 0.07)
    strong = themelib.mix(colors["desktop_bg"], colors["text"], 0.14)

    if variant == "grid":
        pitch = 48 * scale
        columns, rows = int(width / pitch) + 2, int(height / pitch) + 2
        x0 = (width - (columns - 1) * pitch) / 2
        y0 = (height - (rows - 1) * pitch) / 2
        for row in range(rows):
            for column in range(columns):
                major = row % 4 == 0 and column % 4 == 0
                _source(ctx, strong if major else faint)
                size = (3.0 if major else 2.0) * scale
                ctx.rectangle(x0 + column * pitch - size / 2, y0 + row * pitch - size / 2, size, size)
                ctx.fill()
    elif variant == "crosses":
        pitch = 192 * scale
        arm, thickness = 9 * scale, 2 * scale
        columns, rows = int(width / pitch) + 2, int(height / pitch) + 2
        x0 = (width - (columns - 1) * pitch) / 2
        y0 = (height - (rows - 1) * pitch) / 2
        _source(ctx, strong)
        for row in range(rows):
            for column in range(columns):
                cx, cy = x0 + column * pitch, y0 + row * pitch
                ctx.rectangle(cx - arm, cy - thickness / 2, 2 * arm, thickness)
                ctx.rectangle(cx - thickness / 2, cy - arm, thickness, 2 * arm)
                ctx.fill()
    elif variant != "plain":
        raise SystemExit(f"unknown wallpaper variant: {variant}")

    out.parent.mkdir(parents=True, exist_ok=True)
    surface.write_to_png(str(out))


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--out", type=Path, default=ROOT / "build" / "wallpapers")
    parser.add_argument("--variant", choices=VARIANTS + ("all",))
    parser.add_argument("--width", type=int)
    parser.add_argument("--height", type=int)
    args = parser.parse_args()
    theme = config.load_theme()
    width = args.width or int(theme["wallpaper"]["width"])
    height = args.height or int(theme["wallpaper"]["height"])
    selected = args.variant or theme["wallpaper"]["variant"]
    for variant in (VARIANTS if selected == "all" else (selected,)):
        target = args.out / f"privacy-os-{variant}.png"
        render(variant, width, height, theme["colors"], target)
        print(f"wallpaper: {target} ({width}x{height})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
