#!/usr/bin/env python3
"""Renders the BruceEDR logo (the violet shield) to every raster the app, the installer and the README use.

    python tools/render-brand.py                      write the assets listed below
    python tools/render-brand.py --check              check the icon file, write nothing
    python tools/render-brand.py --contact OUT.png --before OLD.ico
                                                      write a before/after sheet of the icon (OLD.ico is the icon to compare against)

Writes, relative to the repository root:

    gui/BruceEDR.Gui/Assets/bruce.ico      16, 20, 24, 32, 40, 48, 64, 128 and 256 px, PNG entries, transparent
    gui/BruceEDR.Gui/Assets/bruce_256.png  256 px
    docs/bruce.png                         512 px, the README logo
    installer/art/shield.png               335 x 384 px, the shield on the installer's dialog and banner (render.py turns it into the bitmaps)

The logo is vector artwork: a shield filled with a violet gradient and a dark glyph cut with the even-odd rule. The geometry
below is that artwork (the same path data as the interface's Art.Brand drawing in gui/BruceEDR.Gui/Themes/Art.xaml). Every pixel
is drawn here with Pillow: shapes are filled at a high supersampling factor and averaged down, quadratic curves are cut into 64
short segments, and the gradient is evaluated per pixel, so the output is identical on every run. No browser, no SVG library,
no network, nothing but the standard library and Pillow.

The 16 and 20 px images are hand tuned: the shield is snapped to whole pixels so its sides are crisp, and the glyph's small
window is opened up so it does not clog.
"""
import argparse
import io
import re
import struct
import sys
from pathlib import Path

from PIL import Image, ImageChops, ImageDraw, ImageFont

ROOT = Path(__file__).resolve().parent.parent

# ---- the artwork (viewBox 0 0 40 44) -------------------------------------------------------------------------------

SHIELD = "M20 1 38 7V20Q37 34 20 43Q3 34 2 20V7Z"
GLYPH = "M10 11h11l7 4v4l-4 2 5 3v3l-9 8-10-8 5-3 5 5 3-3-13-7zm6 5 4 2 3-1-3-1z"   # fill-rule evenodd
GLYPH_COLOR = (0x19, 0x16, 0x2B)
# linearGradient x1=0 y1=0 x2=.75 y2=1 in object bounding box units, with these stops (offset, colour)
GRADIENT_END = (0.75, 1.0)
GRADIENT_STOPS = ((0.00, (0xD2, 0xC7, 0xFF)), (0.63, (0x97, 0x82, 0xFF)), (1.00, (0x70, 0x64, 0xEC)))
SHIELD_BOX = (2.0, 1.0, 38.0, 43.0)     # the shield's own bounds inside the 40 x 44 viewBox
CURVE_STEPS = 64

ICON_SIZES = (16, 20, 24, 32, 40, 48, 64, 128, 256)

# Whole-pixel placement of the shield for the sizes where soft edges would smear it: size -> (width, height, left, top).
SNAP = {16: (14, 16, 1, 0), 20: (18, 20, 1, 0), 24: (20, 24, 2, 0)}
# The glyph's window (the small cut out of the top bar) is only 7 x 2 units wide in the artwork, under one pixel at 16 px.
# At these sizes it is opened to the polygon below and the whole glyph is scaled up a little about its centre.
SMALL_HOLE = {
    16: ([(15.0, 15.2), (20.0, 18.3), (24.2, 17.0), (20.0, 15.2)], 1.06),
    20: ([(15.3, 15.5), (20.0, 18.2), (23.7, 17.0), (20.0, 15.5)], 1.04),
}
GLYPH_CENTRE = (19.5, 23.0)

ICON_PATHS = {
    "ico": "gui/BruceEDR.Gui/Assets/bruce.ico",
    "png256": "gui/BruceEDR.Gui/Assets/bruce_256.png",
    "readme": "docs/bruce.png",
    "shield": "installer/art/shield.png",
}


# ---- path data -----------------------------------------------------------------------------------------------------

_TOKEN = re.compile(r"[MmLlHhVvQqZz]|[-+]?(?:\d+\.?\d*|\.\d+)(?:[eE][-+]?\d+)?")


def parse_path(d):
    """Path data (M L H V Q Z, absolute and relative) to a list of polygons, curves flattened."""
    toks = _TOKEN.findall(d)
    i = 0
    cmd = None
    x = y = sx = sy = 0.0
    subs = []
    cur = None

    def num():
        nonlocal i
        v = float(toks[i])
        i += 1
        return v

    while i < len(toks):
        if toks[i].isalpha():
            cmd = toks[i]
            i += 1
            if cmd in "Zz":
                x, y = sx, sy
                cur = None
                continue
        elif cmd is None:
            raise ValueError("path data starts with a number")
        rel = cmd.islower()
        c = cmd.upper()
        if c == "M":
            nx, ny = num(), num()
            if rel:
                nx, ny = x + nx, y + ny
            x, y = sx, sy = nx, ny
            cur = [(x, y)]
            subs.append(cur)
            cmd = "l" if rel else "L"     # further pairs after a move are line segments
            continue
        if cur is None:                    # a drawing command straight after Z starts a new polygon at the start point
            cur = [(x, y)]
            subs.append(cur)
        if c == "L":
            nx, ny = num(), num()
            if rel:
                nx, ny = x + nx, y + ny
        elif c == "H":
            nx, ny = num(), y
            if rel:
                nx = x + nx
        elif c == "V":
            nx, ny = x, num()
            if rel:
                ny = y + ny
        elif c == "Q":
            cx, cy, nx, ny = num(), num(), num(), num()
            if rel:
                cx, cy, nx, ny = x + cx, y + cy, x + nx, y + ny
            for k in range(1, CURVE_STEPS + 1):
                t = k / CURVE_STEPS
                u = 1.0 - t
                cur.append((u * u * x + 2 * u * t * cx + t * t * nx, u * u * y + 2 * u * t * cy + t * t * ny))
            x, y = nx, ny
            continue
        else:
            raise ValueError("unsupported path command " + cmd)
        cur.append((nx, ny))
        x, y = nx, ny
    return subs


# ---- drawing -------------------------------------------------------------------------------------------------------

def supersample_for(width, height):
    return min(32, max(8, 4096 // max(width, height)))


def coverage(polys, width, height, place):
    """Coverage mask (mode L) of polygons filled with the even-odd rule, antialiased by supersampling."""
    ss = supersample_for(width, height)
    mask = None
    for poly in polys:
        pts = []
        for px, py in poly:
            qx, qy = place(px, py)
            pts.append((qx * ss, qy * ss))
        layer = Image.new("1", (width * ss, height * ss), 0)
        ImageDraw.Draw(layer).polygon(pts, fill=1)
        mask = layer if mask is None else ImageChops.logical_xor(mask, layer)
    return mask.convert("L").resize((width, height), Image.BOX)


def lerp_stops(t):
    t = min(1.0, max(0.0, t))
    for (o0, c0), (o1, c1) in zip(GRADIENT_STOPS, GRADIENT_STOPS[1:]):
        if t <= o1:
            f = 0.0 if o1 == o0 else (t - o0) / (o1 - o0)
            return tuple(int(round(a + (b - a) * f)) for a, b in zip(c0, c1))
    return GRADIENT_STOPS[-1][1]


def gradient_layer(width, height, box):
    """The shield's gradient as an RGB image. box is the shield's bounding box in pixels (x0, y0, x1, y1): like an SVG
    gradient in object bounding box units, the gradient vector and its stops are measured inside that box."""
    x0, y0, x1, y1 = box
    bw, bh = max(x1 - x0, 1e-6), max(y1 - y0, 1e-6)
    ex, ey = GRADIENT_END
    norm = ex * ex + ey * ey
    cols = [((i + 0.5) - x0) / bw * ex for i in range(width)]
    data = []
    for j in range(height):
        rowpart = ((j + 0.5) - y0) / bh * ey
        for i in range(width):
            data.append(lerp_stops((cols[i] + rowpart) / norm))
    img = Image.new("RGB", (width, height))
    img.putdata(data)
    return img


def compose(width, height, place, box, glyph):
    """The shield and its glyph as an RGBA image on a transparent background."""
    base = gradient_layer(width, height, box).convert("RGBA")
    base.putalpha(coverage(parse_path(SHIELD), width, height, place))
    mark = Image.new("RGBA", (width, height), GLYPH_COLOR + (255,))
    mark.putalpha(coverage(glyph, width, height, place))
    return Image.alpha_composite(base, mark)


def placement(size):
    """Returns (place, box): place maps viewBox units to pixels, box is the shield's pixel bounds."""
    bx0, by0, bx1, by1 = SHIELD_BOX
    if size in SNAP:
        w, h, left, top = SNAP[size]
        sx, sy = w / (bx1 - bx0), h / (by1 - by0)
    else:
        margin = max(1.0, 0.03 * size)
        sx = sy = (size - 2 * margin) / (by1 - by0)
        w, h = (bx1 - bx0) * sx, (by1 - by0) * sy
        left, top = (size - w) / 2.0, margin

    def place(px, py):
        return left + (px - bx0) * sx, top + (py - by0) * sy
    return place, (left, top, left + w, top + h)


def glyph_polys(size):
    polys = parse_path(GLYPH)
    if size in SMALL_HOLE:
        hole, grow = SMALL_HOLE[size]
        gx, gy = GLYPH_CENTRE
        polys = [polys[0], list(hole)]
        polys = [[(gx + (px - gx) * grow, gy + (py - gy) * grow) for px, py in poly] for poly in polys]
    return polys


def render_logo(size):
    """The logo as an RGBA image of size x size px on a transparent background."""
    place, box = placement(size)
    return compose(size, size, place, box, glyph_polys(size))


def render_fit(width, height):
    """The shield exactly as tall as the canvas and centred across it, for the installer's shield picture."""
    bx0, by0, bx1, by1 = SHIELD_BOX
    s = height / (by1 - by0)
    shield_w = (bx1 - bx0) * s
    left = (width - shield_w) / 2.0

    def place(px, py):
        return left + (px - bx0) * s, (py - by0) * s
    return compose(width, height, place, (left, 0.0, left + shield_w, float(height)), parse_path(GLYPH))


# ---- files ---------------------------------------------------------------------------------------------------------

def png_bytes(img):
    buf = io.BytesIO()
    img.save(buf, format="PNG", optimize=True, compress_level=9)
    return buf.getvalue()


def ico_bytes(frames):
    """frames: (size, PNG bytes) pairs in ascending size. A 256 px entry is stored with width and height 0, as the format says."""
    head = struct.pack("<HHH", 0, 1, len(frames))
    offset = 6 + 16 * len(frames)
    entries, blobs = b"", b""
    for size, data in frames:
        dim = 0 if size >= 256 else size
        entries += struct.pack("<BBBBHHII", dim, dim, 0, 0, 1, 32, len(data), offset + len(blobs))
        blobs += data
    return head + entries + blobs


def read_ico(data):
    """The icon's directory: a list of dicts (width, height, bpp, size, offset, is_png, image)."""
    reserved, kind, count = struct.unpack_from("<HHH", data, 0)
    if reserved != 0 or kind != 1:
        raise ValueError("not an icon file")
    out = []
    for n in range(count):
        w, h, _colours, _res, _planes, bpp, length, offset = struct.unpack_from("<BBBBHHII", data, 6 + 16 * n)
        blob = data[offset:offset + length]
        is_png = blob[:8] == b"\x89PNG\r\n\x1a\n"
        img = Image.open(io.BytesIO(blob)).convert("RGBA") if is_png else None
        out.append({"width": w or 256, "height": h or 256, "bpp": bpp, "bytes": length, "offset": offset,
                    "png": is_png, "image": img})
    return out


def write_assets():
    frames = []
    for size in ICON_SIZES:
        frames.append((size, png_bytes(render_logo(size))))
    (ROOT / ICON_PATHS["ico"]).write_bytes(ico_bytes(frames))
    (ROOT / ICON_PATHS["png256"]).write_bytes(png_bytes(render_logo(256)))
    (ROOT / ICON_PATHS["readme"]).write_bytes(png_bytes(render_logo(512)))
    (ROOT / ICON_PATHS["shield"]).write_bytes(png_bytes(render_fit(335, 384)))
    for key, rel in ICON_PATHS.items():
        print("wrote", rel, (ROOT / rel).stat().st_size, "bytes")


def check_ico(path):
    data = Path(path).read_bytes()
    entries = read_ico(data)
    problems = []
    print("%s: %d images" % (path, len(entries)))
    for e in entries:
        print("  %3d x %-3d  %2d bit  %6d bytes  %s" % (e["width"], e["height"], e["bpp"], e["bytes"], "PNG" if e["png"] else "BMP"))
        if e["bpp"] != 32:
            problems.append("%d px entry is %d bit" % (e["width"], e["bpp"]))
        if e["png"]:
            img = e["image"]
            if img.size != (e["width"], e["height"]):
                problems.append("%d px entry holds a %s image" % (e["width"], img.size))
            if img.getpixel((0, 0))[3] != 0:
                problems.append("%d px entry is not transparent in its corner" % e["width"])
    sizes = [e["width"] for e in entries]
    if sizes != list(ICON_SIZES):
        problems.append("sizes are %s, expected %s" % (sizes, list(ICON_SIZES)))
    for p in problems:
        print("PROBLEM:", p)
    return not problems


# ---- contact sheet -------------------------------------------------------------------------------------------------

def _font(size, bold=False):
    for name in ("segoeuib.ttf" if bold else "segoeui.ttf", "arialbd.ttf" if bold else "arial.ttf"):
        try:
            return ImageFont.truetype(name, size)
        except OSError:
            continue
    return ImageFont.load_default()


def contact_sheet(out_path, before_ico):
    """Old icon against new icon at 16, 24, 32, 48 and 256 px on a dark and a light background, with 6x zooms of the small sizes."""
    shown = (16, 24, 32, 48, 256)
    zoomed = (16, 24, 32)
    new = {s: render_logo(s) for s in shown}
    old_frames = {e["width"]: e["image"] for e in read_ico(Path(before_ico).read_bytes()) if e["image"] is not None}

    def old(s):
        if s in old_frames:
            return old_frames[s]
        big = old_frames[max(old_frames)]
        return big.resize((s, s), Image.LANCZOS)

    gap, pad, label_w = 28, 28, 76
    row_icons_w = sum(shown) + gap * (len(shown) - 1)
    row_zoom_w = sum(s * 6 for s in zoomed) + gap * (len(zoomed) - 1)
    panel_w = label_w + max(row_icons_w, row_zoom_w) + pad
    row_h, zoom_h, title_h = 256 + 20, 192 + 20, 40
    panel_h = title_h + 2 * row_h + 2 * zoom_h + pad
    width = 2 * panel_w + 3 * pad
    height = panel_h + 2 * pad + 44
    sheet = Image.new("RGB", (width, height), (118, 118, 126))
    d = ImageDraw.Draw(sheet)
    d.text((pad, 12), "BruceEDR icon: before and after (1:1 on the first two rows, then the small sizes zoomed 6x with no smoothing)",
           fill=(255, 255, 255), font=_font(15, True))
    themes = (("Dark background", (24, 24, 30), (232, 232, 240)), ("Light background", (246, 246, 249), (30, 30, 40)))
    for pi, (name, bg, fg) in enumerate(themes):
        px0 = pad + pi * (panel_w + pad)
        py0 = 44 + pad
        d.rectangle((px0, py0, px0 + panel_w, py0 + panel_h), fill=bg)
        d.text((px0 + 14, py0 + 10), name, fill=fg, font=_font(14, True))
        y = py0 + title_h
        for label, getter in (("Before", old), ("After", lambda s: new[s])):
            d.text((px0 + 14, y + 120), label, fill=fg, font=_font(13))
            x = px0 + label_w
            for s in shown:
                img = getter(s)
                sheet.paste(img, (x, y + (row_h - s) // 2), img)
                d.text((x, y + row_h - 16), "%d px" % s, fill=fg, font=_font(10))
                x += s + gap
            y += row_h
        for label, getter in (("Before", old), ("After", lambda s: new[s])):
            d.text((px0 + 14, y + 80), label + " x6", fill=fg, font=_font(13))
            x = px0 + label_w
            for s in zoomed:
                img = getter(s).resize((s * 6, s * 6), Image.NEAREST)
                sheet.paste(img, (x, y + (zoom_h - s * 6) // 2), img)
                x += s * 6 + gap
            y += zoom_h
    Path(out_path).parent.mkdir(parents=True, exist_ok=True)
    sheet.save(out_path)
    print("wrote", out_path, sheet.size)


def main(argv):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--check", action="store_true", help="check the shipped icon and write nothing")
    ap.add_argument("--contact", metavar="OUT.png", help="write a before/after contact sheet")
    ap.add_argument("--before", metavar="OLD.ico", help="the icon to compare against in the contact sheet")
    args = ap.parse_args(argv)
    if args.check:
        return 0 if check_ico(ROOT / ICON_PATHS["ico"]) else 1
    if args.contact:
        if not args.before:
            ap.error("--contact needs --before OLD.ico")
        contact_sheet(args.contact, args.before)
        return 0
    write_assets()
    return 0 if check_ico(ROOT / ICON_PATHS["ico"]) else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
