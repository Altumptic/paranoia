"""Builds docs/launch/gallery/*.png (1270x760, the size Product Hunt asks for, and the 240x240 thumbnail) from
docs/screenshots and assets/brand. Needs Pillow, and npm ci in apps/desktop for the fonts. Run from the repo root:
    python docs/launch/make-gallery.py
Flat colour only. The captions are claims: keep them true to the README."""
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

ROOT = Path(__file__).resolve().parent.parent.parent
OUT = Path(__file__).resolve().parent / "gallery"
FONTS = ROOT / "apps/desktop/node_modules/@fontsource-variable"
IVORY, GRAPHITE, MUTED = (0xFA, 0xF9, 0xF5), (0x1F, 0x1E, 0x1D), (0x57, 0x54, 0x4C)
SIZE = (1270, 760)

SHOTS = [
    ("overview-dark", "See what a program is before you read any code", "Format, protections, entropy and where to start. PE, ELF, Mach-O and firmware."),
    ("walkthrough-3-side-by-side", "Read what a security update changed", "Two Ubuntu builds of gzip: 75 functions matched, 4 changed, both versions side by side."),
    ("pseudocode-dark", "Pseudocode you can check", "Tested by running it against a real processor. The failures are published too."),
    ("walkthrough-4-recognised", "Name a function once", "The next version starts with your names, from a database on your computer."),
    ("graph-dark", "Follow the control flow", "Listing, graph, pseudocode and bytes stay on the same address."),
]


def font(family, size, weight):
    f = ImageFont.truetype(str(next((FONTS / family / "files").glob(f"{family}-latin-wght-normal.woff2"))), size)
    f.set_variation_by_axes([weight])
    return f


def save(im, name):
    im.quantize(256, method=Image.Quantize.MEDIANCUT, dither=Image.Dither.NONE).save(OUT / name, optimize=True)


OUT.mkdir(exist_ok=True)
title, text = font("source-serif-4", 40, 600), font("inter", 21, 400)
for n, (shot, head, line) in enumerate(SHOTS, 1):
    im = Image.new("RGB", SIZE, IVORY)
    draw = ImageDraw.Draw(im)
    for f, s, y, c in ((title, head, 50, GRAPHITE), (text, line, 94, MUTED)):
        assert draw.textlength(s, font=f) < SIZE[0] - 80, s
        draw.text((SIZE[0] / 2, y), s, font=f, fill=c, anchor="mm")
    w, h = 960, 600
    x, y = (SIZE[0] - w) // 2, 134
    im.paste(GRAPHITE, (x - 1, y - 1, x + w + 1, y + h + 1))
    im.paste(Image.open(ROOT / f"docs/screenshots/{shot}.png").convert("RGB").resize((w, h), Image.LANCZOS), (x, y))
    save(im, f"{n}-{shot}.png")
Image.open(ROOT / "assets/brand/app-icon-512.png").resize((240, 240), Image.LANCZOS).save(OUT / "thumbnail-240.png", optimize=True)
