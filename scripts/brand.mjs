// Generates the brand SVGs from the canonical mark, assets/brand/terrako-mark.svg (kept exactly as
// supplied; never edited by this script):
//   assets/brand/app-icon.svg                 copy of the mark (the icon tile)
//   apps/desktop/public/favicon.svg, site/favicon.svg   copies of the mark
//   assets/brand/terrako-sun.svg, terrako-sun-ivory.svg  the mark without its tile, flat colour
// The rasters (icons, ICO, ICNS, lockups, social preview, og image) are made by scripts/brand.py.
// Run from anywhere: node scripts/brand.mjs
import { readFileSync, writeFileSync, mkdirSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const file = (p) => path.join(root, p);

// Brand palette (docs/BRAND.md).
export const TERRACOTTA = "#D2693A";
export const PEACH = "#F6C6A4";
export const IVORY = "#FAF9F5";
export const GRAPHITE = "#1F1E1D";

const mark = readFileSync(file("assets/brand/terrako-mark.svg"), "utf8");
if (/c2pa|jumbf|<metadata/i.test(mark)) throw new Error("terrako-mark.svg must not carry c2pa/provenance metadata");

// The tile-less mark: two arcs, a half sun and the horizon bar, for backgrounds that supply the colour.
const sun = (strata, dawn) => `<svg xmlns="http://www.w3.org/2000/svg" viewBox="84 164 344 210">
<path d="M110 318 A146 146 0 0 1 402 318" fill="none" stroke="${strata}" stroke-width="36"/>
<path d="M164 318 A92 92 0 0 1 348 318" fill="none" stroke="${dawn}" stroke-width="36"/>
<path d="M214 318 A42 42 0 0 1 298 318 Z" fill="${strata}"/>
<rect x="92" y="338" width="328" height="28" rx="14" fill="${strata}"/>
</svg>
`;

mkdirSync(file("assets/brand"), { recursive: true });
writeFileSync(file("assets/brand/app-icon.svg"), mark);
writeFileSync(file("apps/desktop/public/favicon.svg"), mark);
writeFileSync(file("site/favicon.svg"), mark);
writeFileSync(file("assets/brand/terrako-sun.svg"), sun(TERRACOTTA, "#E8865A"));
writeFileSync(file("assets/brand/terrako-sun-ivory.svg"), sun(IVORY, PEACH));
console.log("brand svgs written");
