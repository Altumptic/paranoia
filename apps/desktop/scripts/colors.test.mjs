// Guards the themes against hard-coded colours. Every colour must come from a token in src/styles/app.css
// (the only token file), so the standard and High contrast themes stay correct (contrast.test.mjs measures
// the tokens). This scans src/**/*.{css,ts,tsx} for #hex, rgb(), rgba(), hsl(), hsla() and named colours used
// as a colour value. Canvas code must read tokens with getComputedStyle (see cssVar in NavBand.tsx).
// Run: node --test scripts/colors.test.mjs
import { test } from "node:test";
import assert from "node:assert/strict";
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join, relative, dirname } from "node:path";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const srcDir = join(root, "src");
const TOKEN_FILE = "src/styles/app.css";

// Justified exceptions. `snippet` is matched as a substring of the offending line.
const ALLOW = [
  { file: "src/components/Logo.tsx", snippet: "fill=", reason: "Brand mark: fixed Clay #D97757 / Ivory #FAF9F5 (docs/BRAND.md) and the #fff/#000 of an SVG mask, which is a luminance mask and not a theme colour." },
  { file: "src/components/Logo.tsx", snippet: "stroke=", reason: "Brand mark highlight stroke, fixed brand Ivory (docs/BRAND.md)." },
  { file: "src/components/views/OverviewView.tsx", snippet: "rgba(", reason: "Builds an rgba() string from a token value read at runtime (withAlpha); the literal is only the format, not a colour." },
];

const LITERAL = /#[0-9a-fA-F]{3,8}\b|\b(?:rgba?|hsla?)\(|\b(?:color|background|border|outline|fill|stroke)(?:-color)?\s*:\s*(?:white|black|red|blue|green|gray|grey|yellow|orange|purple|cyan|magenta)\b/;

function walk(dir) {
  const out = [];
  for (const n of readdirSync(dir)) {
    const p = join(dir, n);
    if (statSync(p).isDirectory()) out.push(...walk(p));
    else if (/\.(css|tsx?)$/.test(p)) out.push(p);
  }
  return out;
}

function scan() {
  const found = [];
  for (const file of walk(srcDir)) {
    const rel = relative(root, file).replaceAll("\\", "/");
    if (rel === TOKEN_FILE) continue;
    readFileSync(file, "utf8")
      .split("\n")
      .forEach((line, i) => {
        const code = line.replace(/^\s*(\/\/|\/\*|\*).*$/, "");
        if (LITERAL.test(code)) found.push({ file: rel, line: i + 1, text: line.trim() });
      });
  }
  return found;
}

const allowed = (f) => ALLOW.some((a) => a.file === f.file && f.text.includes(a.snippet));

test("every colour ALLOW entry has a reason", () => {
  for (const a of ALLOW) assert.ok(a.reason.length > 10, `${a.file} lacks a reason`);
});

test("no hard-coded colours outside the token file", () => {
  const bad = scan()
    .filter((f) => !allowed(f))
    .map((f) => `${f.file}:${f.line}: ${f.text}`);
  assert.deepEqual(bad, [], "use a var(--token) from src/styles/app.css, or add an ALLOW entry with a reason");
});

test("every colour ALLOW entry still matches something", () => {
  const found = scan();
  for (const a of ALLOW) assert.ok(found.some((f) => f.file === a.file && f.text.includes(a.snippet)), `stale allowlist entry: ${a.file} ${a.snippet}`);
});

// Custom properties set from script at runtime instead of in a stylesheet.
const RUNTIME_SET = /\bsetProperty\(\s*["'](--[\w-]+)["']/g;
// References that the views and layout area still has to rename (owned outside the token file):
// --text-dim → --muted, --border → --line, --panel-2 → --bg-1, --bg → --bg-0. Remove each once it is gone.
const PENDING = new Set(["--text-dim", "--border", "--panel-2", "--bg"]);

function customProperties() {
  const declared = new Set();
  const used = new Map();
  for (const file of walk(srcDir)) {
    const rel = relative(root, file).replaceAll("\\", "/");
    const text = readFileSync(file, "utf8");
    if (file.endsWith(".css")) for (const m of text.matchAll(/(?:^|[{;\s])(--[\w-]+)\s*:/g)) declared.add(m[1]);
    for (const m of text.matchAll(RUNTIME_SET)) declared.add(m[1]);
    // var(--x), and tokens read from script with cssVar("--x") / getPropertyValue("--x").
    for (const m of text.matchAll(/var\(\s*(--[\w-]+)|(?:cssVar|getPropertyValue)\(\s*["'](--[\w-]+)["']/g)) {
      const name = m[1] ?? m[2];
      if (!used.has(name)) used.set(name, rel);
    }
  }
  return { declared, used };
}

test("every custom property that is used is declared (app.css or set at runtime)", () => {
  const { declared, used } = customProperties();
  const missing = [...used].filter(([name]) => !declared.has(name) && !PENDING.has(name)).map(([name, file]) => `${name} (first used in ${file})`);
  assert.deepEqual(missing, [], "an undeclared var() is invalid at computed-value time: the property silently drops (a border vanishes, a colour falls back)");
});

test("the scanner flags a literal (self-check)", () => {
  assert.ok(LITERAL.test("color: #fff;"));
  assert.ok(LITERAL.test("fill: rgba(1,2,3,.5)"));
  assert.ok(LITERAL.test("background: red;"));
  assert.ok(!LITERAL.test("color: var(--danger);"));
});
