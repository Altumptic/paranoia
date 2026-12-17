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

// An undefined custom property makes the whole declaration invalid at computed-value time (a border
// shorthand silently becomes "none"). The shell's styles and components may use only defined tokens.
// views.css is checked once its own leftovers are cleaned up.
const SHELL = ["src/styles/layout.css", ...readdirSync(join(srcDir, "components")).filter((n) => n.endsWith(".tsx")).map((n) => `src/components/${n}`)];

function definedProps() {
  const out = new Set();
  for (const file of walk(srcDir)) for (const m of readFileSync(file, "utf8").matchAll(/(--[\w-]+)\s*:/g)) out.add(m[1]);
  return out;
}

test("the shell uses only custom properties that are defined", () => {
  const defined = definedProps();
  const bad = [];
  for (const rel of SHELL) {
    readFileSync(join(root, rel), "utf8")
      .split("\n")
      .forEach((line, i) => {
        for (const m of line.matchAll(/var\(\s*(--[\w-]+)/g)) if (!defined.has(m[1])) bad.push(`${rel}:${i + 1}: ${m[1]}`);
      });
  }
  assert.deepEqual(bad, [], "define the token in src/styles/app.css or use an existing one");
});

test("the scanner flags a literal (self-check)", () => {
  assert.ok(LITERAL.test("color: #fff;"));
  assert.ok(LITERAL.test("fill: rgba(1,2,3,.5)"));
  assert.ok(LITERAL.test("background: red;"));
  assert.ok(!LITERAL.test("color: var(--danger);"));
});
