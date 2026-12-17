// Guards the colour contrast of the design tokens in src/styles/app.css.
// Parses the custom properties of the light, dark and high-contrast blocks and checks the
// WCAG 2.2 contrast ratio (relative luminance, 1.4.3 and 1.4.11) of the pairs that carry text,
// controls and focus. No dependencies: run with `node --test scripts/contrast.test.mjs`.
// These are measured ratios, not a claim of WCAG conformance.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

const css = readFileSync(join(dirname(fileURLToPath(import.meta.url)), "..", "src", "styles", "app.css"), "utf8");

/** Text of the first rule whose selector is exactly `selector`. */
function block(selector) {
  const esc = selector.replace(/[.*+?^${}()|[\]\\]/g, (c) => `\\${c}`);
  const m = new RegExp(`(^|\\n)[ \\t]*${esc} \\{`).exec(css);
  if (!m) throw new Error(`rule not found: ${selector}`);
  const open = m.index + m[0].length - 1;
  let depth = 0;
  for (let i = open; i < css.length; i++) {
    if (css[i] === "{") depth++;
    else if (css[i] === "}" && --depth === 0) return css.slice(open + 1, i);
  }
  throw new Error(`unbalanced braces: ${selector}`);
}

function props(text) {
  const out = {};
  for (const m of text.matchAll(/(--[\w-]+):\s*([^;]+);/g)) out[m[1]] = m[2].trim();
  return out;
}

const HEX = /^#[0-9a-f]{6}$/i;
const colours = (p) => Object.fromEntries(Object.entries(p).filter(([, v]) => HEX.test(v)));

function lum(hex) {
  const [r, g, b] = [1, 3, 5].map((i) => parseInt(hex.slice(i, i + 2), 16) / 255).map((v) => (v <= 0.03928 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4));
  return 0.2126 * r + 0.7152 * g + 0.0722 * b;
}
export function ratio(a, b) {
  const [x, y] = [lum(a), lum(b)];
  return (Math.max(x, y) + 0.05) / (Math.min(x, y) + 0.05);
}

const light = colours(props(block(":root")));
const darkBase = colours(props(block(':root[data-theme="dark"]')));
const darkMedia = colours(props(block(':root:not([data-theme="light"])')));
const hcLight = { ...light, ...colours(props(block(':root[data-contrast="high"]'))) };
const hcDarkBase = { ...darkBase, ...colours(props(block(':root[data-contrast="high"][data-theme="dark"]'))) };
const hcDarkMedia = { ...darkMedia, ...colours(props(block(':root[data-contrast="high"]:not([data-theme="light"])'))) };

const BG = ["--bg-0", "--bg-1", "--bg-2", "--bg-3", "--bg-4"];
const SELECTED = ["--bg-hover", "--bg-active"];
const STATUS = ["--warn", "--danger", "--info", "--violet", "--ok", "--fmt-pe", "--fmt-elf", "--fmt-macho", "--edge-true", "--edge-false", "--edge-uncond", "--edge-fall", "--lib"];
const SYNTAX = Object.keys(light).filter((k) => k.startsWith("--syn-"));

/**
 * Known shortfalls of the standard themes, measured and pinned: `floor` is the lowest ratio seen,
 * so a token cannot get worse unnoticed. The high-contrast themes have no exceptions.
 */
const EXCEPTIONS = {
  "light|--faint on --bg": { floor: 1.84, why: "--faint is placeholder and disabled text, which WCAG 1.4.3 exempts for inactive controls; the high-contrast theme lifts it to 7:1" },
  "dark|--faint on --bg": { floor: 2.13, why: "same as light: placeholder and disabled text" },
  "light|--accent-ink on --accent": { floor: 3.9, why: "white on the shipped light Clay #c96442 measures 3.90:1; the brand colour is kept, high contrast uses a deeper Clay" },
  "light|--line-strong on --bg": { floor: 1.39, why: "layer separators are decorative (1.4.11 covers component boundaries only); high contrast raises them to 3:1" },
  "dark|--line-strong on --bg": { floor: 1.63, why: "same as light: decorative layer separators" },
};

const themes = [
  { name: "light", t: light, min: { text: 4.5, accent: 3, ink: 4.5 } },
  { name: "dark", t: darkBase, min: { text: 4.5, accent: 3, ink: 4.5 } },
  { name: "light+high-contrast", t: hcLight, high: true, min: { text: 7, accent: 4.5, ink: 7 } },
  { name: "dark+high-contrast", t: hcDarkBase, high: true, min: { text: 7, accent: 4.5, ink: 7 } },
];

function check(theme, label, fg, bgs, min, out) {
  const key = `${theme.name.replace("+high-contrast", "")}|${label}`;
  const ex = !theme.high && EXCEPTIONS[key];
  const worst = Math.min(...bgs.map((bg) => ratio(theme.t[fg], theme.t[bg])));
  if (ex) {
    assert.ok(worst >= ex.floor - 0.005, `${theme.name}: ${label} fell to ${worst.toFixed(2)}:1, below its pinned floor ${ex.floor} (${ex.why})`);
    return;
  }
  out.push([`${theme.name}: ${label}`, worst, min]);
}

for (const theme of themes) {
  test(`contrast: ${theme.name}`, () => {
    const rows = [];
    for (const fg of ["--text", "--text-2", "--muted"]) check(theme, `${fg} on --bg`, fg, BG, theme.min.text, rows);
    for (const fg of ["--text", "--text-2"]) check(theme, `${fg} on --bg-selected`, fg, SELECTED, theme.min.text, rows);
    check(theme, "--faint on --bg", "--faint", BG, theme.high ? 7 : 0, rows);
    check(theme, "--accent-ink on --accent", "--accent-ink", ["--accent"], theme.min.ink, rows);
    check(theme, "--accent on --bg", "--accent", BG, theme.min.accent, rows);
    // Clay as small text sits only on bg-2 cards and dialogs (the inspector address), where --accent-2 is used.
    check(theme, "--accent-2 on --bg-2", "--accent-2", ["--bg-2"], 4.5, rows);
    // A chosen preference, an open toggle and the selected palette result are marked by a Clay border or bar
    // against the selection fill (WCAG 1.4.11).
    check(theme, "--accent on --bg-active", "--accent", ["--bg-active"], 3, rows);
    check(theme, "--line-strong on --bg", "--line-strong", BG, 3, rows);
    if (theme.high) {
      for (const fg of ["--line", "--line-2"]) check(theme, `${fg} on --bg`, fg, BG, 3, rows);
      for (const fg of [...STATUS, ...SYNTAX]) check(theme, `${fg} on --bg-0..2`, fg, BG.slice(0, 3), 4.5, rows);
    }
    const bad = rows.filter(([, got, min]) => got < min).map(([n, got, min]) => `${n} = ${got.toFixed(2)}:1, needs ${min}:1`);
    assert.deepEqual(bad, []);
  });
}

test("the system-dark media block matches the explicit dark theme", () => {
  assert.deepEqual(darkMedia, darkBase);
  assert.deepEqual(colours(props(block(':root[data-contrast="high"]:not([data-theme="light"])'))), colours(props(block(':root[data-contrast="high"][data-theme="dark"]'))));
  assert.deepEqual(hcDarkMedia, hcDarkBase);
});

test("high contrast overrides every colour token of both base themes", () => {
  for (const [name, base, over] of [
    ["light", light, colours(props(block(':root[data-contrast="high"]')))],
    ["dark", darkBase, colours(props(block(':root[data-contrast="high"][data-theme="dark"]')))],
  ]) {
    const missing = Object.keys(base).filter((k) => !(k in over) && k !== "--veil" && k !== "--shadow-color" && k !== "--kraft");
    assert.deepEqual(missing, [], `${name}: tokens not overridden by high contrast`);
  }
});

test("high contrast is flat: no gradients, shadows, glows or blur", () => {
  const hcText = [block(':root[data-contrast="high"]'), block(':root[data-contrast="high"][data-theme="dark"]'), block(':root[data-contrast="high"] :focus-visible')].join("\n");
  assert.doesNotMatch(hcText, /gradient|shadow|glow|blur/i);
  assert.doesNotMatch(css, /--accent-glow/);
  assert.match(block(':root[data-contrast="high"] :focus-visible'), /outline:\s*3px solid/);
});

test("ratio() matches known WCAG values", () => {
  assert.equal(ratio("#000000", "#ffffff").toFixed(2), "21.00");
  assert.equal(ratio("#777777", "#ffffff").toFixed(2), "4.48");
});
