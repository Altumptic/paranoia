"""Rebuild site/img/*.png and site/og.png from the committed brand assets and
screenshots. Needs Pillow (pip install pillow). Run from the repo root:
    python site/make-assets.py
Flat colour only; output is palette PNG to keep files small."""
from pathlib import Path
from PIL import Image

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "site"
IVORY, GRAPHITE = (0xFA, 0xF9, 0xF5), (0x1F, 0x1E, 0x1D)
SHOTS = ["pseudocode-dark", "listing-light", "graph-dark"]


def save(im, path, colors=128):
    im.convert("RGB").quantize(colors, method=Image.Quantize.MEDIANCUT, dither=Image.Dither.NONE).save(path, optimize=True)


for name in SHOTS:
    im = Image.open(ROOT / "docs/screenshots" / f"{name}.png").convert("RGB")
    save(im.resize((1000, 625), Image.LANCZOS), OUT / "img" / f"{name}.png")

og = Image.new("RGB", (1200, 630), IVORY)
logo = Image.open(ROOT / "assets/brand/lockup-light.png").convert("RGBA")
w = 420
logo = logo.resize((w, round(logo.height * w / logo.width)), Image.LANCZOS)
og.paste(logo, (56, (630 - logo.height) // 2), logo)
shot = Image.open(ROOT / "docs/screenshots/pseudocode-dark.png").convert("RGB").resize((640, 400), Image.LANCZOS)
x, y = 504, 115
og.paste(Image.new("RGB", (642, 402), GRAPHITE), (x - 1, y - 1))
og.paste(shot, (x, y))
save(og, OUT / "og.png", 64)
