// Generates the brand SVGs from the canonical mark, assets/brand/terrako-mark.svg (kept exactly as
// supplied; never edited by this script):
//   apps/desktop/public/favicon.svg, site/favicon.svg   copies of the mark
// The rasters (icons, ICO, lockups, social preview, og image) are made by scripts/brand.py.
// Run from anywhere: node scripts/brand.mjs
import { readFileSync, writeFileSync, mkdirSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const file = (p) => path.join(root, p);

const mark = readFileSync(file("assets/brand/terrako-mark.svg"), "utf8");
if (/c2pa|jumbf|<metadata/i.test(mark)) throw new Error("terrako-mark.svg must not carry c2pa/provenance metadata");

mkdirSync(file("assets/brand"), { recursive: true });
writeFileSync(file("apps/desktop/public/favicon.svg"), mark);
writeFileSync(file("site/favicon.svg"), mark);
console.log("brand svgs written");
