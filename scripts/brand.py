"""Regenerate every raster brand asset and the lockups from assets/brand/terrako-mark.svg.

    pip install pillow fonttools brotli numpy      (no network is used at run time)
    python scripts/brand.py                         (from the repo root)
    node scripts/brand.mjs                          (the SVG variants; run it first)

The mark is parsed from the SVG (tile radius, gradient stops, arc geometry), so editing the
SVG and re-running this script updates the icons. The wordmark "Terrako" is Source Serif 4
(semibold), taken from the bundled @fontsource-variable package in apps/desktop/node_modules
and turned into outlines: the lockups carry no font reference and nothing is fetched.

Writes:
  apps/desktop/build/{icon.ico,icon.icns,icon.png,32x32.png,128x128.png,128x128@2x.png,icons/<N>x<N>.png}
  packaging/flatpak/app.paranoia.Paranoia.png
  assets/brand/{app-icon-128.png,app-icon-512.png,lockup-light.{svg,png},lockup-dark.{svg,png},social-preview.png}
  site/og.png
The icon tile is the one place the brand uses a gradient (see docs/BRAND.md); the lockup
wordmark and everything else is flat.
"""
import io
import re
import struct
import sys
import tempfile
from pathlib import Path

from fontTools.pens.basePen import BasePen
from fontTools.ttLib import TTFont
from fontTools.varLib import instancer
from PIL import Image, ImageChops, ImageDraw

ROOT = Path(__file__).resolve().parent.parent
BRAND = ROOT / "assets/brand"
BUILD = ROOT / "apps/desktop/build"
FONT = ROOT / "apps/desktop/node_modules/@fontsource-variable/source-serif-4/files/source-serif-4-latin-wght-normal.woff2"
IVORY, GRAPHITE = "#FAF9F5", "#1F1E1D"
SCREENSHOT = ROOT / "docs/screenshots/pseudocode-dark.png"


# ---------------------------------------------------------------- the mark

def parse_mark(svg):
    """Pull the geometry out of terrako-mark.svg (kept exactly as supplied)."""
    stops = re.findall(r'<stop offset="([\d.]+)" stop-color="(#[0-9A-Fa-f]{6})"', svg)
    rx = float(re.search(r'<rect width="512" height="512" rx="([\d.]+)"', svg).group(1))
    arcs = [
        (float(a), float(b), float(r), float(x), float(w), c)
        for a, b, r, x, c, w in re.findall(
            r'<path d="M([\d.]+) ([\d.]+) A([\d.]+)\d* \d+ \d \d \d ([\d.]+) [\d.]+"[^>]*stroke="(#[0-9A-Fa-f]{6})" stroke-width="([\d.]+)"', svg
        )
    ]
    dome = re.search(r'<path d="M([\d.]+) ([\d.]+) A([\d.]+) [\d.]+ 0 0 1 ([\d.]+) [\d.]+ Z" fill="(#[0-9A-Fa-f]{6})"', svg)
    bar = re.search(r'<rect x="([\d.]+)" y="([\d.]+)" width="([\d.]+)" height="([\d.]+)" rx="([\d.]+)" fill="(#[0-9A-Fa-f]{6})"', svg)
    return {"stops": stops, "rx": rx, "arcs": arcs, "dome": dome.groups(), "bar": bar.groups()}


def hexrgb(h):
    return tuple(int(h[i : i + 2], 16) for i in (1, 3, 5))


MARK = parse_mark((BRAND / "terrako-mark.svg").read_text(encoding="utf8"))
CX, CY = 256.0, 318.0  # centre of the arcs (endpoints at y=318, symmetric about x=256)


def half_annulus(r_out, r_in, n=720):
    import math

    outer = [(CX + r_out * math.cos(math.pi + math.pi * i / n), CY + r_out * math.sin(math.pi + math.pi * i / n)) for i in range(n + 1)]
    inner = [(CX + r_in * math.cos(2 * math.pi - math.pi * i / n), CY + r_in * math.sin(2 * math.pi - math.pi * i / n)) for i in range(n + 1)]
    return outer + inner


def half_disc(r, n=720):
    import math

    return [(CX + r * math.cos(math.pi + math.pi * i / n), CY + r * math.sin(math.pi + math.pi * i / n)) for i in range(n + 1)]


def render_mark(size, tile=True):
    """RGBA render of the mark at size x size (supersampled, so edges are antialiased)."""
    ss = 8 if size <= 256 else 4
    n = size * ss
    k = n / 512.0
    scale = lambda pts: [(x * k, y * k) for x, y in pts]
    top, bottom = hexrgb(MARK["stops"][0][1]), hexrgb(MARK["stops"][-1][1])
    grad = Image.linear_gradient("L").resize((n, n))
    img = ImageChops.composite(Image.new("RGB", (n, n), bottom), Image.new("RGB", (n, n), top), grad)
    layers = []  # (mask, colour)
    for _, _, r, _, w, col in MARK["arcs"]:
        m = Image.new("L", (n, n), 0)
        ImageDraw.Draw(m).polygon(scale(half_annulus(r + w / 2, r - w / 2)), fill=255)
        layers.append((m, col))
    dome_r, dome_col = float(MARK["dome"][2]), MARK["dome"][4]
    m = Image.new("L", (n, n), 0)
    ImageDraw.Draw(m).polygon(scale(half_disc(dome_r)), fill=255)
    bx, by, bw, bh, brx, bcol = float(MARK["bar"][0]), float(MARK["bar"][1]), float(MARK["bar"][2]), float(MARK["bar"][3]), float(MARK["bar"][4]), MARK["bar"][5]
    ImageDraw.Draw(m).rounded_rectangle([bx * k, by * k, (bx + bw) * k - 1, (by + bh) * k - 1], radius=brx * k, fill=255)
    layers.append((m, dome_col))
    for mask, col in layers:
        img.paste(Image.new("RGB", (n, n), hexrgb(col)), (0, 0), mask)
    alpha = Image.new("L", (n, n), 0)
    ImageDraw.Draw(alpha).rounded_rectangle([0, 0, n - 1, n - 1], radius=MARK["rx"] * k, fill=255)
    out = img.resize((size, size), Image.LANCZOS)
    out.putalpha(alpha.resize((size, size), Image.LANCZOS))
    return out


# ---------------------------------------------------------------- the wordmark

class Flatten(BasePen):
    """Glyph outline -> list of closed polygons (font units, y up)."""

    def __init__(self, glyphset):
        super().__init__(glyphset)
        self.contours, self.cur = [], []

    def _moveTo(self, p):
        self.cur = [p]

    def _lineTo(self, p):
        self.cur.append(p)

    def _curveToOne(self, a, b, c):
        p0 = self.cur[-1]
        for i in range(1, 17):
            t = i / 16
            u = 1 - t
            self.cur.append((u**3 * p0[0] + 3 * u * u * t * a[0] + 3 * u * t * t * b[0] + t**3 * c[0], u**3 * p0[1] + 3 * u * u * t * a[1] + 3 * u * t * t * b[1] + t**3 * c[1]))

    def _qCurveToOne(self, a, c):
        p0 = self.cur[-1]
        for i in range(1, 17):
            t = i / 16
            u = 1 - t
            self.cur.append((u * u * p0[0] + 2 * u * t * a[0] + t * t * c[0], u * u * p0[1] + 2 * u * t * a[1] + t * t * c[1]))

    def _closePath(self):
        if self.cur:
            self.contours.append(self.cur)
        self.cur = []

    _endPath = _closePath


def kern_pairs(font, glyph_names):
    """Horizontal pair kerning from GPOS 'kern' (PairPos formats 1 and 2), in font units."""
    gpos = font["GPOS"].table
    feats = [f for f in gpos.FeatureList.FeatureRecord if f.FeatureTag == "kern"]
    lookups = sorted({i for f in feats for i in f.Feature.LookupListIndex})
    out = {}
    for a, b in zip(glyph_names, glyph_names[1:]):
        val = 0
        for li in lookups:
            for st in gpos.LookupList.Lookup[li].SubTable:
                if st.LookupType == 9:
                    st = st.ExtSubTable
                if st.LookupType != 2 and getattr(st, "LookupType", 2) != 2:
                    continue
                cov = st.Coverage.glyphs
                if a not in cov:
                    continue
                if st.Format == 1:
                    for pvr in st.PairSet[cov.index(a)].PairValueRecord:
                        if pvr.SecondGlyph == b and pvr.Value1:
                            val += getattr(pvr.Value1, "XAdvance", 0) or 0
                elif st.Format == 2:
                    c1 = st.ClassDef1.classDefs.get(a, 0)
                    c2 = st.ClassDef2.classDefs.get(b, 0)
                    v = st.Class1Record[c1].Class2Record[c2].Value1
                    val += (getattr(v, "XAdvance", 0) or 0) if v else 0
                if val:
                    break
            if val:
                break
        out[(a, b)] = val
    return out


def wordmark_outline(text="Terrako", weight=600):
    """Return (polygons, width, ascent_cap) in font units; polygons are y-down, origin at baseline-left."""
    vf = TTFont(str(FONT))
    font = instancer.instantiateVariableFont(vf, {"wght": weight})
    gs, cmap = font.getGlyphSet(), font.getBestCmap()
    names = [cmap[ord(ch)] for ch in text]
    kern = kern_pairs(font, names)
    x, polys, placed = 0, [], []
    for i, nm in enumerate(names):
        placed.append((text[i], x))
        pen = Flatten(gs)
        gs[nm].draw(pen)
        polys += [[(px + x, -py) for px, py in c] for c in pen.contours]
        x += gs[nm].width + (kern.get((nm, names[i + 1]), 0) if i + 1 < len(names) else 0)
    cap = font["OS/2"].sCapHeight
    ttf = Path(tempfile.gettempdir()) / f"brand-source-serif-{weight}.ttf"
    font.save(str(ttf))
    return polys, x, cap, placed, ttf


def polys_to_path(polys, sx, tx, ty):
    return "".join("M" + "L".join(f"{tx + px * sx:.2f} {ty + py * sx:.2f}" for px, py in c) + "Z" for c in polys)


def raster_text(placed, ttf, size, sx, tx, baseline, ss=4):
    """Antialiased mask of the wordmark drawn by FreeType (handles the font's overlapping contours)."""
    from PIL import ImageFont

    w, h = size
    f = ImageFont.truetype(str(ttf), max(1, round(1000 * sx * ss)))
    mask = Image.new("L", (w * ss, h * ss), 0)
    d = ImageDraw.Draw(mask)
    for ch, x in placed:
        d.text(((tx + x * sx) * ss, baseline * ss), ch, font=f, fill=255, anchor="ls")
    return mask.resize(size, Image.LANCZOS)


# ---------------------------------------------------------------- containers

def png_bytes(im):
    b = io.BytesIO()
    im.save(b, "PNG", optimize=True)
    return b.getvalue()


def write_ico(path, frames):
    """Windows icon: PNG frame for 256, 32-bit BMP (DIB + AND mask) for the smaller ones."""
    entries, blobs = [], []
    for sz, im in frames:
        if sz >= 256:
            data = png_bytes(im)
        else:
            rgba = im.convert("RGBA")
            px = rgba.load()
            rows = []
            for y in range(sz - 1, -1, -1):
                rows.append(b"".join(struct.pack("BBBB", px[x, y][2], px[x, y][1], px[x, y][0], px[x, y][3]) for x in range(sz)))
            mask_row = b"\x00" * (((sz + 31) // 32) * 4)
            data = struct.pack("<IiiHHIIiiII", 40, sz, sz * 2, 1, 32, 0, 0, 0, 0, 0, 0) + b"".join(rows) + mask_row * sz
        entries.append((0 if sz >= 256 else sz, len(data)))
        blobs.append(data)
    out = struct.pack("<HHH", 0, 1, len(frames))
    off = 6 + 16 * len(frames)
    for (d, ln), blob in zip(entries, blobs):
        out += struct.pack("<BBBBHHII", d, d, 0, 0, 1, 32, ln, off)
        off += ln
    path.write_bytes(out + b"".join(blobs))


def write_icns(path, renders):
    """macOS icon: ICNS container with PNG payloads (no iconutil needed)."""
    types = [("icp4", 16), ("icp5", 32), ("icp6", 64), ("ic07", 128), ("ic08", 256), ("ic09", 512), ("ic10", 1024),
             ("ic11", 32), ("ic12", 64), ("ic13", 256), ("ic14", 512)]
    body = b""
    for tag, sz in types:
        data = png_bytes(renders[sz])
        body += tag.encode() + struct.pack(">I", 8 + len(data)) + data
    path.write_bytes(b"icns" + struct.pack(">I", 8 + len(body)) + body)


# ---------------------------------------------------------------- lockups

def lockup(dark, w=991, h=300):
    polys, adv, cap, placed, ttf = wordmark_outline()
    ink = IVORY if dark else GRAPHITE
    tile = 200
    tx_tile, ty_tile = 40, (h - tile) // 2
    sx = (0.60 * tile) / cap  # cap height is 60% of the tile height
    tx = tx_tile + tile + 44
    ty = h / 2 + cap * sx / 2  # baseline
    path = polys_to_path(polys, sx, tx, ty)
    # tile as an inline group scaled from the 512 viewBox; the gradient is the icon's own
    mark = (BRAND / "terrako-mark.svg").read_text(encoding="utf8")
    inner = re.search(r"<svg[^>]*>(.*)</svg>", mark, re.S).group(1).strip()
    inner = inner.replace('id="bg"', 'id="lk-bg"').replace("url(#bg)", "url(#lk-bg)").replace('id="t"', 'id="lk-t"').replace("url(#t)", "url(#lk-t)")
    svg = (
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {w} {h}" width="{w}" height="{h}" role="img" aria-label="Terrako">\n'
        f'<g transform="translate({tx_tile} {ty_tile}) scale({tile / 512:.5f})">{inner}</g>\n'
        f'<path d="{path}" fill="{ink}"/>\n</svg>\n'
    )
    im = Image.new("RGBA", (w, h), (0, 0, 0, 0))
    im.alpha_composite(render_mark(tile * 2).resize((tile, tile), Image.LANCZOS), (tx_tile, ty_tile))
    m = raster_text(placed, ttf, (w, h), sx, tx, ty)
    im.paste(Image.new("RGBA", (w, h), hexrgb(ink) + (255,)), (0, 0), m)
    return svg, im


def social_preview():
    w, h = 1280, 640
    im = Image.new("RGB", (w, h), hexrgb(IVORY))
    _, lk = lockup(False, 991, 300)
    lk = lk.resize((int(991 * 1.0), 300), Image.LANCZOS)
    im.paste(lk, ((w - 991) // 2, 120), lk)
    polys, adv, cap, placed, ttf = wordmark_outline("Local-first reverse engineering", 400)
    sx = 40 / cap * 0.7
    tw = adv * sx
    m = raster_text(placed, ttf, (w, h), sx, (w - tw) / 2, 470)
    im.paste(Image.new("RGB", (w, h), hexrgb("#57544C")), (0, 0), m)
    return im


def og_image():
    """Same layout as site/make-assets.py (lockup left, pseudocode screenshot right)."""
    og = Image.new("RGB", (1200, 630), hexrgb(IVORY))
    logo = Image.open(BRAND / "lockup-light.png").convert("RGBA")
    wd = 420
    logo = logo.resize((wd, round(logo.height * wd / logo.width)), Image.LANCZOS)
    og.paste(logo, (56, (630 - logo.height) // 2), logo)
    shot = Image.open(SCREENSHOT).convert("RGB").resize((640, 400), Image.LANCZOS)
    x, y = 504, 115
    og.paste(Image.new("RGB", (642, 402), hexrgb(GRAPHITE)), (x - 1, y - 1))
    og.paste(shot, (x, y))
    og.quantize(128, method=Image.Quantize.MEDIANCUT, dither=Image.Dither.NONE).save(ROOT / "site/og.png", optimize=True)


def main():
    if not FONT.exists():
        sys.exit(f"missing {FONT}: run npm ci in apps/desktop first")
    sizes = [16, 24, 32, 48, 64, 128, 256, 512, 1024]
    renders = {s: render_mark(s) for s in sizes}
    (BUILD / "icons").mkdir(parents=True, exist_ok=True)
    for s in [16, 24, 32, 48, 64, 128, 256, 512]:
        renders[s].save(BUILD / "icons" / f"{s}x{s}.png", optimize=True)
    renders[512].save(BUILD / "icon.png", optimize=True)
    renders[32].save(BUILD / "32x32.png", optimize=True)
    renders[128].save(BUILD / "128x128.png", optimize=True)
    renders[256].save(BUILD / "128x128@2x.png", optimize=True)
    write_ico(BUILD / "icon.ico", [(s, renders[s]) for s in (16, 24, 32, 48, 64, 128, 256)])
    write_icns(BUILD / "icon.icns", renders)
    renders[512].save(ROOT / "packaging/flatpak/app.paranoia.Paranoia.png", optimize=True)
    renders[128].save(BRAND / "app-icon-128.png", optimize=True)
    renders[512].save(BRAND / "app-icon-512.png", optimize=True)
    for dark in (False, True):
        name = "dark" if dark else "light"
        svg, im = lockup(dark)
        (BRAND / f"lockup-{name}.svg").write_text(svg, encoding="utf8")
        im.save(BRAND / f"lockup-{name}.png", optimize=True)
    social_preview().save(BRAND / "social-preview.png", optimize=True)
    og_image()
    print("brand rasters written")


if __name__ == "__main__":
    main()
