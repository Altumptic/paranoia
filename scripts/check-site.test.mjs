// Tests for scripts/check-site.mjs. Run: node scripts/check-site.test.mjs
import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync, readFileSync, statSync, readdirSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { checkSite } from "./check-site.mjs";

const here = path.dirname(fileURLToPath(import.meta.url));
const dir = mkdtempSync(path.join(os.tmpdir(), "check-site-"));
writeFileSync(path.join(dir, "a.png"), "x");
writeFileSync(path.join(dir, "s.css"), "x");

const page = (body, head = "") =>
  `<!doctype html><html lang="en"><head><title>t</title>${head}</head><body><h1>x</h1>${body}</body></html>`;

const good = page(
  `<a href="https://example.org/x">ext</a><a href="#h">in</a><h2 id="h">h</h2><img src="a.png" alt=""><a href="a.png?x=1">f</a>`,
  `<style>body{background:url("a.png");color:#000}</style><link rel="icon" href="a.png"><meta property="og:image" content="a.png">`,
);
assert.deepEqual(checkSite(good, dir), [], "good page passes");

const bad = {
  "remote stylesheet": page("", `<link rel="stylesheet" href="https://cdn.example/x.css">`),
  "protocol-relative link tag": page("", `<link rel="stylesheet" href="//cdn.example/x.css">`),
  "css @import": page("", `<style>@import url("https://x.example/f.css");</style>`),
  "css @import bare": page("", `<style>@import "http://x.example/f.css";</style>`),
  "css url http": page("", `<style>@font-face{src:url(https://x.example/f.woff2)}</style>`),
  "css url in attribute": page(`<div style="background:url('http://x.example/a.png')"></div>`),
  "script src": page(`<script src="a.js"></script>`),
  "remote script src": page(`<script src="https://x.example/a.js"></script>`),
  "remote image": page(`<img src="https://x.example/a.png" alt="x">`),
  "image without alt": page(`<img src="a.png">`),
  "missing file link": page(`<a href="nope.html">x</a>`),
  "missing image file": page(`<img src="nope.png" alt="x">`),
  "missing og image": page("", `<meta property="og:image" content="og-missing.png">`),
  "broken anchor": page(`<a href="#nowhere">x</a>`),
  "iframe": page(`<iframe src="a.png"></iframe>`),
  "two h1": page(`<h1>y</h1>`),
  "no lang": good.replace(' lang="en"', ""),
};
for (const [name, html] of Object.entries(bad)) {
  assert.ok(checkSite(html, dir).length > 0, `must fail: ${name}`);
}

// The real page passes, and the site stays small and font-free.
const site = path.join(here, "..", "site");
assert.deepEqual(checkSite(readFileSync(path.join(site, "index.html"), "utf8"), site), [], "site/index.html passes");
const size = (d) =>
  readdirSync(d, { withFileTypes: true }).reduce((n, e) => n + (e.isDirectory() ? size(path.join(d, e.name)) : statSync(path.join(d, e.name)).size), 0);
assert.ok(size(site) < 1.5 * 1024 * 1024, "site/ is under 1.5 MB");

// WCAG 2.2 contrast of the page's colour pairs (AA: 4.5 for text, 3 for UI).
const lum = (hex) => {
  const c = [1, 3, 5].map((i) => parseInt(hex.slice(i, i + 2), 16) / 255).map((v) => (v <= 0.03928 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4));
  return 0.2126 * c[0] + 0.7152 * c[1] + 0.0722 * c[2];
};
const ratio = (a, b) => {
  const [x, y] = [lum(a), lum(b)].sort((p, q) => q - p);
  return (x + 0.05) / (y + 0.05);
};
const html = readFileSync(path.join(site, "index.html"), "utf8");
const block = (re) => Object.fromEntries([...html.match(re)[1].matchAll(/--([a-z-]+):(#[0-9A-Fa-f]{6})/g)].map((m) => [m[1], m[2]]));
const light = block(/:root\{([^}]*--bg[^}]*)\}/);
const dark = block(/prefers-color-scheme:dark\)\{\s*:root\{([^}]*)\}/);
for (const [name, t] of [["light", { ...light }], ["dark", { ...light, ...dark }]]) {
  for (const k of ["fg", "muted"]) for (const bg of ["bg", "panel"])
    assert.ok(ratio(t[k], t[bg]) >= 4.5, `${name}: ${k} on ${bg} ${ratio(t[k], t[bg]).toFixed(2)}`);
  assert.ok(ratio(t["btn-fg"], t["btn-bg"]) >= 4.5, `${name}: button text ${ratio(t["btn-fg"], t["btn-bg"]).toFixed(2)}`);
  assert.ok(ratio(t.focus, t.bg) >= 3, `${name}: focus ring`);
  // The clay accent is decorative only (a bar next to text), so it is not held to 3:1.
}
console.log("check-site tests: ok");
