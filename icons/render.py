#!/usr/bin/env python3
"""Generate the Privacy OS icon set.

Symbolic icons are 16×16, fill-only (GTK and GNOME Shell recolour fills, not
strokes) and monochrome. The application icon takes its colours from the
theme. Output goes to the build directory; nothing is downloaded.

    icons/render.py --out build/icons
"""

from __future__ import annotations

import argparse
import math
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))

from privacyos import config  # noqa: E402

FILL = "#2e3436"     # conventional symbolic-icon colour; recoloured at runtime


def n(value: float) -> str:
    return f"{value:.3f}".rstrip("0").rstrip(".")


def rect(x: float, y: float, w: float, h: float, r: float = 0) -> str:
    radius = f' rx="{n(r)}"' if r else ""
    return f'<rect x="{n(x)}" y="{n(y)}" width="{n(w)}" height="{n(h)}"{radius}/>'


def circle(cx: float, cy: float, r: float) -> str:
    return f'<circle cx="{n(cx)}" cy="{n(cy)}" r="{n(r)}"/>'


def ring(cx: float, cy: float, outer: float, inner: float) -> str:
    """Annulus as one even-odd path."""
    def loop(r: float) -> str:
        return (f"M{n(cx - r)} {n(cy)}a{n(r)} {n(r)} 0 1 0 {n(2 * r)} 0"
                f"a{n(r)} {n(r)} 0 1 0 {n(-2 * r)} 0z")
    return f'<path fill-rule="evenodd" d="{loop(outer)}{loop(inner)}"/>'


def sector(cx: float, cy: float, outer: float, inner: float, start: float, end: float) -> str:
    """Ring segment between two angles (degrees, 0 = east, clockwise on screen)."""
    def point(r: float, angle: float) -> str:
        rad = math.radians(angle)
        return f"{n(cx + r * math.cos(rad))} {n(cy + r * math.sin(rad))}"
    large = 1 if (end - start) % 360 > 180 else 0
    return (f'<path d="M{point(outer, start)}A{n(outer)} {n(outer)} 0 {large} 1 {point(outer, end)}'
            f'L{point(inner, end)}A{n(inner)} {n(inner)} 0 {large} 0 {point(inner, start)}z"/>')


def line(x1: float, y1: float, x2: float, y2: float, width: float) -> str:
    """A straight stroke expressed as a filled polygon with round caps."""
    length = math.hypot(x2 - x1, y2 - y1)
    ox, oy = -(y2 - y1) / length * width / 2, (x2 - x1) / length * width / 2
    points = [(x1 + ox, y1 + oy), (x2 + ox, y2 + oy), (x2 - ox, y2 - oy), (x1 - ox, y1 - oy)]
    polygon = " ".join(f"{n(x)},{n(y)}" for x, y in points)
    return f'<polygon points="{polygon}"/>' + circle(x1, y1, width / 2) + circle(x2, y2, width / 2)


def polyline(points: list[tuple[float, float]], width: float) -> str:
    return "".join(line(*a, *b, width) for a, b in zip(points, points[1:]))


def frame(x: float, y: float, w: float, h: float, t: float, r: float = 0) -> str:
    """Rectangle outline of thickness t as an even-odd path."""
    def loop(x0: float, y0: float, w0: float, h0: float, r0: float) -> str:
        if r0 <= 0:
            return f"M{n(x0)} {n(y0)}h{n(w0)}v{n(h0)}h{n(-w0)}z"
        return (f"M{n(x0 + r0)} {n(y0)}h{n(w0 - 2 * r0)}a{n(r0)} {n(r0)} 0 0 1 {n(r0)} {n(r0)}"
                f"v{n(h0 - 2 * r0)}a{n(r0)} {n(r0)} 0 0 1 {n(-r0)} {n(r0)}h{n(-(w0 - 2 * r0))}"
                f"a{n(r0)} {n(r0)} 0 0 1 {n(-r0)} {n(-r0)}v{n(-(h0 - 2 * r0))}"
                f"a{n(r0)} {n(r0)} 0 0 1 {n(r0)} {n(-r0)}z")
    return (f'<path fill-rule="evenodd" d="{loop(x, y, w, h, r)}'
            f'{loop(x + t, y + t, w - 2 * t, h - 2 * t, max(0, r - t))}"/>')


SHIELD_OUTER = "M8 1 14 3.4V7.6C14 11.3 11.6 13.9 8 15 4.4 13.9 2 11.3 2 7.6V3.4z"
SHIELD_INNER = "M8 2.7 12.5 4.5V7.6C12.5 10.4 10.8 12.4 8 13.4 5.2 12.4 3.5 10.4 3.5 7.6V4.5z"
SLASH = line(2.4, 2.0, 13.6, 14.0, 1.5)


def glyphs() -> dict[str, str]:
    wifi = (circle(8, 12.6, 1.5)
            + sector(8, 13, 5.6, 4.1, -135, -45)
            + sector(8, 13, 8.6, 7.1, -135, -45)
            + sector(8, 13, 11.6, 10.1, -135, -45))
    ethernet = (frame(5, 1.5, 6, 4.5, 1.3)
                + frame(1, 10, 5.5, 4.5, 1.3) + frame(9.5, 10, 5.5, 4.5, 1.3)
                + rect(7.35, 6, 1.3, 2) + rect(3.1, 7.6, 9.8, 1.3)
                + rect(3.1, 7.6, 1.3, 2.6) + rect(11.6, 7.6, 1.3, 2.6))
    bluetooth = polyline([(4.6, 5.1), (11, 11.1), (8, 14), (8, 2), (11, 4.9), (4.6, 10.9)], 1.4)
    cellular = (rect(1.5, 11, 2.6, 3.5) + rect(5, 8, 2.6, 6.5)
                + rect(8.5, 5, 2.6, 9.5) + rect(12, 1.5, 2.6, 13))
    vpn = (ring(4.8, 8, 3.6, 1.8) + rect(8, 7.2, 7, 1.6)
           + rect(11, 8.6, 1.5, 2.4) + rect(13.5, 8.6, 1.5, 1.8))
    shield = f'<path fill-rule="evenodd" d="{SHIELD_OUTER}{SHIELD_INNER}"/>'
    shield_solid = f'<path d="{SHIELD_OUTER}"/>'
    logo = frame(1.5, 1.5, 13, 13, 1.6, 2) + rect(5.6, 5.6, 4.8, 4.8, 0.6)
    apps = (rect(2, 2, 5, 5, 0.8) + rect(9, 2, 5, 5, 0.8)
            + rect(2, 9, 5, 5, 0.8) + rect(9, 9, 5, 5, 0.8))
    emergency = ring(8, 8, 7, 5.4) + rect(4, 7.1, 8, 1.8, 0.4)
    activity = polyline([(1.5, 9), (4.5, 9), (6.5, 3.5), (9.5, 12.5), (11.5, 7), (14.5, 7)], 1.4)
    services = (rect(2, 2.5, 12, 2.2, 0.5) + rect(2, 6.9, 12, 2.2, 0.5) + rect(2, 11.3, 12, 2.2, 0.5))
    overview = (frame(1.5, 1.5, 13, 13, 1.4, 1.5) + rect(4.2, 8.4, 1.8, 3.4)
                + rect(7.1, 5.4, 1.8, 6.4) + rect(10, 6.9, 1.8, 4.9))
    mac = (frame(1.5, 4, 13, 8, 1.3, 1.2) + circle(4.9, 8, 1.1) + circle(8, 8, 1.1) + circle(11.1, 8, 1.1))
    settings = (rect(1.5, 3.4, 13, 1.4, 0.4) + rect(1.5, 7.3, 13, 1.4, 0.4) + rect(1.5, 11.2, 13, 1.4, 0.4)
                + circle(5, 4.1, 2) + circle(10.5, 8, 2) + circle(6.5, 11.9, 2))
    diagnostics = (frame(1.5, 2, 13, 9.5, 1.3, 1) + rect(5, 13, 6, 1.4, 0.4) + rect(7.3, 11, 1.4, 2.4)
                   + polyline([(4, 7.6), (6, 7.6), (7.2, 5), (8.8, 9.2), (10, 6.8), (12, 6.8)], 1))
    return {
        "pos-wifi": wifi,
        "pos-wifi-off": wifi + SLASH,
        "pos-ethernet": ethernet,
        "pos-ethernet-off": ethernet + SLASH,
        "pos-bluetooth": bluetooth,
        "pos-bluetooth-off": bluetooth + SLASH,
        "pos-cellular": cellular,
        "pos-cellular-off": cellular + SLASH,
        "pos-vpn": vpn,
        "pos-vpn-off": vpn + SLASH,
        "pos-shield": shield,
        "pos-shield-solid": shield_solid,
        "pos-logo": logo,
        "pos-apps": apps,
        "pos-emergency": emergency,
        "pos-activity": activity,
        "pos-services": services,
        "pos-overview": overview,
        "pos-mac": mac,
        "pos-settings": settings,
        "pos-diagnostics": diagnostics,
    }


def symbolic_svg(body: str) -> str:
    return ('<?xml version="1.0" encoding="UTF-8"?>\n'
            '<svg xmlns="http://www.w3.org/2000/svg" width="16" height="16" viewBox="0 0 16 16">'
            f'<g fill="{FILL}">{body}</g></svg>\n')


def app_icon_svg(theme: dict) -> str:
    c = theme["colors"]
    return f'''<?xml version="1.0" encoding="UTF-8"?>
<svg xmlns="http://www.w3.org/2000/svg" width="128" height="128" viewBox="0 0 128 128">
  <rect x="8" y="8" width="112" height="112" rx="14" fill="{c["app_bg"]}" stroke="{c["border"]}" stroke-width="2"/>
  <path fill="{c["accent"]}" fill-rule="evenodd" d="M40 30h48a10 10 0 0 1 10 10v48a10 10 0 0 1-10 10H40a10 10 0 0 1-10-10V40a10 10 0 0 1 10-10zM42 40a2 2 0 0 0-2 2v44a2 2 0 0 0 2 2h44a2 2 0 0 0 2-2V42a2 2 0 0 0-2-2z"/>
  <rect x="52" y="52" width="24" height="24" rx="3" fill="{c["secure"]}"/>
</svg>
'''


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--out", type=Path, default=ROOT / "build" / "icons")
    args = parser.parse_args()
    theme = config.load_theme()
    symbolic = args.out / "symbolic"
    symbolic.mkdir(parents=True, exist_ok=True)
    for name, body in glyphs().items():
        (symbolic / f"{name}-symbolic.svg").write_text(symbolic_svg(body), encoding="utf-8")
    (args.out / "org.privacyos.Control.svg").write_text(app_icon_svg(theme), encoding="utf-8")
    print(f"icons: {len(glyphs())} symbolic + application icon → {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
