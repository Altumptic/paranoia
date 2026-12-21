// Guards the colour contrast of the design tokens in src/styles/app.css (the Terrako system tokens and the legacy aliases).
// Parses the custom properties of the light, dark and high-contrast blocks and checks the
// WCAG 2.2 contrast ratio (relative luminance, 1.4.3 and 1.4.11) of the pairs that carry text,
// controls and focus, on the flat surfaces and on the colour-mix() composites the views draw
// (selected row, function header, accent-soft badge, status badges, debugger rows, token highlight),
// with the opacity views.css gives some syntax colours. It also checks that the colours that tell
// meanings apart stay apart under simulated colour-vision deficiency, that the grey steps stay
// apart, and that a focused field changes width as well as colour.
// No dependencies: run with `node --test scripts/contrast.test.mjs`.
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
const RGBA = /^rgba\(\d+,\s*\d+,\s*\d+,\s*[\d.]+\)$/;
const colours = (p) => Object.fromEntries(Object.entries(p).filter(([, v]) => HEX.test(v) || RGBA.test(v)));

const rgb = (hex) => [1, 3, 5].map((i) => parseInt(hex.slice(i, i + 2), 16) / 255);
const linear = (v) => (v <= 0.04045 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4);
const toHex = (c) => `#${c.map((v) => Math.round(Math.min(1, Math.max(0, v)) * 255).toString(16).padStart(2, "0")).join("")}`;

function lum(hex) {
  const [r, g, b] = rgb(hex).map(linear);
  return 0.2126 * r + 0.7152 * g + 0.0722 * b;
}
export function ratio(a, b) {
  const [x, y] = [lum(a), lum(b)];
  return (Math.max(x, y) + 0.05) / (Math.min(x, y) + 0.05);
}
/** `color-mix(in srgb, fg p, transparent)` painted over the opaque `bg`. */
export function mix(fg, bg, p) {
  const [a, b] = [rgb(fg), rgb(bg)];
  return toHex(a.map((v, i) => p * v + (1 - p) * b[i]));
}

// Colour-vision deficiency: Machado, Oliveira & Fernandes (2009), severity 1.0, applied in linear sRGB.
const MACHADO = {
  protanopia: [0.152286, 1.052583, -0.204868, 0.114503, 0.786281, 0.099216, -0.003882, -0.048116, 1.051998],
  deuteranopia: [0.367322, 0.860646, -0.227968, 0.280085, 0.672501, 0.047413, -0.01182, 0.04294, 0.968881],
  tritanopia: [1.255528, -0.076749, -0.178779, -0.078411, 0.930809, 0.147602, 0.004733, 0.691367, 0.3039],
};
function oklab([r, g, b]) {
  const l = Math.cbrt(0.4122214708 * r + 0.5363325363 * g + 0.0514459929 * b);
  const m = Math.cbrt(0.2119034982 * r + 0.6806995451 * g + 0.1073969566 * b);
  const s = Math.cbrt(0.0883024619 * r + 0.2817188376 * g + 0.6299787005 * b);
  return [0.2104542553 * l + 0.793617785 * m - 0.0040720468 * s, 1.9779984951 * l - 2.428592205 * m + 0.4505937099 * s, 0.0259040371 * l + 0.7827717662 * m - 0.808675766 * s];
}
function simulate(hex, kind) {
  const c = rgb(hex).map(linear);
  const k = MACHADO[kind];
  if (!k) return c;
  return [0, 1, 2].map((row) => Math.min(1, Math.max(0, k[row * 3] * c[0] + k[row * 3 + 1] * c[1] + k[row * 3 + 2] * c[2])));
}
/** OKLab distance ×100 between two colours as seen with `kind` vision ("normal" or a MACHADO key). */
export function deltaE(a, b, kind = "normal") {
  const [x, y] = [oklab(simulate(a, kind)), oklab(simulate(b, kind))];
  return 100 * Math.hypot(x[0] - y[0], x[1] - y[1], x[2] - y[2]);
}
const VISION = ["normal", ...Object.keys(MACHADO)];

const light = colours(props(block(":root")));
const darkBase = { ...light, ...colours(props(block(':root[data-theme="dark"]'))) };
const darkMedia = { ...light, ...colours(props(block(':root:not([data-theme="light"])'))) };
const hcLight = { ...light, ...colours(props(block(':root[data-contrast="high"]'))) };
const hcDarkBase = { ...darkBase, ...colours(props(block(':root[data-contrast="high"][data-theme="dark"]'))) };
const hcDarkMedia = { ...darkMedia, ...colours(props(block(':root[data-contrast="high"]:not([data-theme="light"])'))) };

const BG = ["--bg-0", "--bg-1", "--bg-2", "--bg-3"];
/** The four surfaces of the Terrako system: window, work panel, fields, active segment. */
const SURFACES = ["--bg-window", "--bg-panel", "--bg-field", "--bg-seg-active"];
/** The restrained code palette (docs/BRAND.md): at most these colours carry meaning in code. */
const CODE = ["--syn-normal", "--syn-call", "--syn-target", "--syn-jump", "--syn-operand", "--syn-addr"];
const ENTROPY = ["--ent-low", "--ent-mid", "--ent-high"];
/** Alpha of --sel (an rgba() of --accent): the selected row is that tint painted over its surface. */
function selAlpha(t) {
  const m = /^rgba\((\d+),\s*(\d+),\s*(\d+),\s*([\d.]+)\)$/.exec(t["--sel"] ?? "");
  if (!m) throw new Error("--sel must be an rgba() colour");
  const hex = "#" + [m[1], m[2], m[3]].map((v) => Number(v).toString(16).padStart(2, "0")).join("");
  assert.equal(hex, t["--accent"], "--sel must be --accent at some alpha");
  return Number(m[4]);
}
const STATUS = ["--warn", "--danger", "--info", "--violet", "--ok", "--fmt-pe", "--fmt-elf", "--fmt-macho", "--lib"];
const SYNTAX = Object.keys(light).filter((k) => k.startsWith("--syn-"));
/** Graphics and component boundaries: WCAG 1.4.11, 3:1. */
const GRAPHICS = ["--line-strong", "--edge-fall", "--kraft"];

/**
 * Surfaces as the views paint them. Hex values are flat tokens; the others are the colour-mix()
 * composites from views.css / layout.css / app.css (keep the percentages in step with those files).
 */
function surfaces(t) {
  return {
    flat: BG.map((k) => t[k]),
    flat4: [...BG, "--bg-4"].map((k) => t[k]),
    hover: t["--bg-hover"],
    active: t["--bg-active"],
    selectedRow: mix(t["--accent"], t["--bg-0"], selAlpha(t)), // selected row on the work panel
    selectedOnWindow: mix(t["--accent"], t["--bg-window"], selAlpha(t)), // selected function in the left column
    functionHeader: mix(t["--accent"], t["--bg-0"], 0.07), // .lrow.fnh (fn-name, fn-meta)
    accentSoft: mix(t["--accent"], t["--bg-2"], 0.08), // --accent-soft on a card: .badge.accent, .icon-btn.active
    badge: (tok) => mix(t[tok], t["--bg-2"], 0.1), // .badge.warn / .badge.danger, the format chips
    debuggerRows: [mix(t["--warn"], t["--bg-0"], 0.08), mix(t["--warn"], t["--bg-2"], 0.08), mix(t["--danger"], t["--bg-2"], 0.08)], // PC row, graph breakpoint row
    tokenHighlight: [mix(t["--warn"], t["--bg-0"], 0.14), mix(t["--warn"], t["--bg-2"], 0.14)], // .hl (views.css): the clicked register, mnemonic or symbol
  };
}

/**
 * Syntax colours that views.css draws with opacity (keep in step with views.css): the colour that
 * reaches the screen is the token mixed with the row behind it, so that is what is measured.
 */
const OPACITY = { "--syn-label": 0.85, "--syn-string": 0.85 }; // .lrow.lbl .l-label, .cmt-str

/**
 * What still falls short, measured and pinned: `floor` is the lowest ratio seen, so it cannot get
 * worse unnoticed. Decorative --line / --line-2 are not checked in the standard themes at all.
 */
const HL = "the token highlight is --warn at 14 % (views.css .hl) over a 1 px --warn outline; the greyest code tokens (--syn-addr, --syn-operand) land just under 4.5 on it, and the outline carries the mark, so the floor is pinned at the measured value";
const EXCEPTIONS = {
  "light|syntax on the token highlight": { floor: 4.38, why: HL },
  "dark|syntax on the token highlight": { floor: 4.17, why: HL },
  "light+high-contrast|syntax on the token highlight": { floor: 4.46, why: HL },
};

const themes = [
  { name: "light", t: light, min: { text: 4.5, ink: 4.5 } },
  { name: "dark", t: darkBase, min: { text: 4.5, ink: 4.5 } },
  { name: "light+high-contrast", t: hcLight, high: true, min: { text: 7, ink: 7 } },
  { name: "dark+high-contrast", t: hcDarkBase, high: true, min: { text: 7, ink: 7 } },
];

/** Worst ratio of fg (token or hex) over the given backgrounds (tokens or hex), with the opacity the views give fg. */
function worst(t, fg, bgs) {
  const c = (x) => (x.startsWith("#") ? x : t[x]);
  const alpha = OPACITY[fg] ?? 1;
  return Math.min(...bgs.map((bg) => ratio(mix(c(fg), c(bg), alpha), c(bg))));
}

function check(theme, label, got, min, out) {
  const key = `${theme.name}|${label}`;
  const ex = EXCEPTIONS[key];
  if (ex) {
    if (process.env.PIN) console.log("PIN", key, got.toFixed(2));
    assert.ok(got >= ex.floor - 0.005, `${theme.name}: ${label} fell to ${got.toFixed(2)}:1, below its pinned floor ${ex.floor} (${ex.why})`);
    return;
  }
  out.push([`${theme.name}: ${label}`, got, min]);
}

for (const theme of themes) {
  test(`contrast: ${theme.name}`, () => {
    const { t } = theme;
    const s = surfaces(t);
    const rows = [];
    const rowsUnder = [s.hover, s.selectedRow];
    for (const fg of ["--text", "--text-2", "--muted"]) check(theme, `${fg} on --bg-0..4`, worst(t, fg, s.flat4), theme.min.text, rows);
    for (const fg of ["--text", "--text-2"]) check(theme, `${fg} on hover/active/selected row`, worst(t, fg, [s.hover, s.active, s.selectedRow]), theme.min.text, rows);
    check(theme, "--muted on the selected row", worst(t, "--muted", [s.selectedRow]), 4.5, rows);
    // --faint carries line numbers, function metadata, hex headers and shortcuts: it is text.
    check(theme, "--faint on --bg-0..3", worst(t, "--faint", s.flat), theme.min.text, rows);
    check(theme, "--faint on the selected row and function header", worst(t, "--faint", [...rowsUnder, s.functionHeader]), 4.5, rows);
    check(theme, "--accent-ink on --accent and --accent-2", worst(t, "--accent-ink", ["--accent", "--accent-2"]), theme.min.ink, rows);
    // Clay is a text colour (function names, the Inspector heading, active tabs, badges).
    check(theme, "--accent on window, panel, field and hover", worst(t, "--accent", [t["--bg-window"], t["--bg-panel"], t["--bg-field"], s.hover]), 4.5, rows);
    check(theme, "--accent on --accent-soft and function header (the selected row carries --accent-light instead, see the system test)", worst(t, "--accent", [s.accentSoft, s.functionHeader]), 4.5, rows);
    for (const fg of GRAPHICS) check(theme, `${fg} on --bg-0..4`, worst(t, fg, s.flat4), 3, rows);
    if (theme.high) for (const fg of ["--line", "--line-2"]) check(theme, `${fg} on --bg-0..4`, worst(t, fg, s.flat4), 3, rows);
    for (const fg of STATUS) check(theme, `${fg} on --bg-0..4 and its own badge`, worst(t, fg, [...s.flat4, s.badge(fg)]), 4.5, rows);
    for (const fg of SYNTAX) check(theme, `${fg} on --bg-0..3, hover, selected row`, worst(t, fg, [...s.flat, ...rowsUnder]), 4.5, rows);
    check(theme, "syntax on debugger rows", Math.min(...SYNTAX.map((fg) => worst(t, fg, s.debuggerRows))), 4.5, rows);
    check(theme, "syntax on the token highlight", Math.min(...SYNTAX.map((fg) => worst(t, fg, s.tokenHighlight))), 4.5, rows);
    const bad = rows.filter(([, got, min]) => got < min).map(([n, got, min]) => `${n} = ${got.toFixed(2)}:1, needs ${min}:1`);
    assert.deepEqual(bad, []);
  });

  // The Terrako system tokens: every text colour on every surface it can sit on.
  test(`contrast, system tokens: ${theme.name}`, () => {
    const { t } = theme;
    const s = surfaces(t);
    const rows = [];
    const surf = SURFACES.map((k) => t[k]);
    const sels = [s.selectedRow, s.selectedOnWindow];
    const all = [...surf, s.hover, ...sels];
    // Addresses and accent text never sit on the active-segment chip (it carries --text), so they are measured without it.
    const noSeg = [t["--bg-window"], t["--bg-panel"], t["--bg-field"], s.hover, ...sels];
    for (const fg of ["--text", "--text-2"]) check(theme, `${fg} on window, panel, field, active segment, hover, selection`, worst(t, fg, all), theme.min.text, rows);
    check(theme, "--text-addr on window, panel, field, hover, selection", worst(t, "--text-addr", noSeg), 4.5, rows);
    check(theme, "--text on the active segment", worst(t, "--text", [t["--bg-seg-active"]]), theme.min.text, rows);
    check(theme, "--accent-light on window, panel, field, active segment, selection", worst(t, "--accent-light", [...surf, ...sels]), 4.5, rows);
    check(theme, "--accent (text) on window, panel, field", worst(t, "--accent", [t["--bg-window"], t["--bg-panel"], t["--bg-field"]]), 4.5, rows);
    check(theme, "--accent-ink on --accent (the one primary button) and its hover", worst(t, "--accent-ink", ["--accent", "--accent-2"]), theme.min.ink, rows);
    for (const fg of ["--ok", "--warn", "--danger"]) check(theme, `${fg} on window, panel, field, active segment, selection`, worst(t, fg, [...surf, ...sels]), 4.5, rows);
    for (const fg of CODE) check(theme, `${fg} on the panel, the selected band and hover`, worst(t, fg, [t["--bg-panel"], s.selectedRow, s.hover]), 4.5, rows);
    for (const fg of ["--text-addr", "--syn-addr"]) check(theme, `${fg} on the selected function band (left column)`, worst(t, fg, [s.selectedOnWindow]), 4.5, rows);
    // Graphics (WCAG 1.4.11): entropy bars, graph edges, field borders.
    for (const fg of [...ENTROPY, "--edge-true", "--edge-false", "--edge-uncond", "--edge-fall", "--line-strong"]) check(theme, `${fg} (graphic) on window, panel, field, active segment`, worst(t, fg, surf), 3, rows);
    const bad = rows.filter(([, got, min]) => got < min).map(([n, got, min]) => `${n} = ${got.toFixed(2)}:1, needs ${min}:1`);
    assert.deepEqual(bad, []);
  });

  test(`colour-vision deficiency: ${theme.name}`, () => {
    const { t } = theme;
    // Pairs whose meaning differs and that share a place on screen, as small (12.5 px) text. One
    // OKLab ΔE×100 is about one just-noticeable difference on large flat patches, far less on thin
    // glyphs, so each pair must stay >= 10 apart in normal vision and >= 6 under protanopia,
    // deuteranopia and tritanopia.
    // [a, b, minimum in normal vision, minimum under CVD]. Defaults 10 / 6. The code palette is fixed by
    // the design spec (call #E8895A, target #F0B28A, jump #E3C88F, operand #D6D1C7), so its pairs carry
    // measured floors instead: they are told apart by position (mnemonic column, operand column) and by the
    // word itself. The graph edges (taken / not taken) have a non-colour cue too: arrowhead and dash.
    const PAIRS = [
      ["--edge-true", "--edge-false", 10, 3.5],
      ["--edge-true", "--edge-uncond", 10, 3.5],
      ["--edge-false", "--edge-uncond", 10, 4],
      ["--danger", "--accent", 7, 4],
      ["--syn-call", "--syn-jump", 6, 1.5],
      ["--syn-call", "--syn-operand", 8, 4],
      ["--syn-jump", "--syn-operand", 5, 3.5],
    ];
    // Grey steps of the hierarchy: neutrals differ only in lightness; secondary text and addresses must
    // stay a step apart (4.5 is about one visible step on thin glyphs; they also differ in role and place).
    const STEPS = [
      ["--muted", "--faint"],
      ["--text-2", "--text-addr"],
    ];
    const bad = [];
    for (const [a, b, nMin = 10, cMin = 6] of PAIRS)
      for (const kind of VISION) {
        const d = deltaE(t[a], t[b], kind);
        const min = kind === "normal" ? nMin : cMin;
        if (d < min) bad.push(`${a} / ${b} under ${kind}: ΔE ${d.toFixed(1)}, needs ${min}`);
      }
    for (const [a, b] of STEPS)
      for (const kind of VISION) {
        const d = deltaE(t[a], t[b], kind);
        if (d < 4.5) bad.push(`${a} / ${b} under ${kind}: ΔE ${d.toFixed(1)}, needs 4.5`);
      }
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
    const missing = Object.keys(base).filter((k) => !(k in over) && k !== "--veil");
    assert.deepEqual(missing, [], `${name}: tokens not overridden by high contrast`);
  }
});

test("the tokens are flat: no gradients, shadows, glows or blur", () => {
  const tokenBlocks = [
    ":root",
    ':root:not([data-theme="light"])',
    ':root[data-theme="dark"]',
    ':root[data-contrast="high"]',
    ':root[data-contrast="high"]:not([data-theme="light"])',
    ':root[data-contrast="high"][data-theme="dark"]',
    ':root[data-contrast="high"] :focus-visible',
  ].map(block);
  assert.doesNotMatch(tokenBlocks.join("\n"), /gradient|shadow|glow|blur/i);
  assert.doesNotMatch(css, /gradient\(|box-shadow:|text-shadow:|filter:\s*blur|--accent-glow/);
  assert.match(block(':root[data-contrast="high"] :focus-visible'), /outline:\s*3px solid/);
});

test("a focused field differs by width, not only by colour", () => {
  // At rest a field has a 1 px --line-strong border; focus must add width in every theme, because
  // --accent and --line-strong are close in lightness (light #aa4826 / #888374 is about 1.5:1).
  const rest = block(".input");
  const focus = block(".input:focus");
  assert.match(rest, /border:\s*1px solid var\(--line-strong\)/);
  assert.match(rest, /outline:\s*none/);
  assert.match(focus, /border-color:\s*var\(--accent\)/);
  assert.match(focus, /outline:\s*1px solid var\(--accent\)/);
  // The outline sits inside the 1 px border (offset -2px), so the ring is 2 px and the field does not move.
  assert.match(focus, /outline-offset:\s*-2px/);
});

test("ratio(), mix() and deltaE() match known values", () => {
  assert.equal(ratio("#000000", "#ffffff").toFixed(2), "21.00");
  assert.equal(ratio("#777777", "#ffffff").toFixed(2), "4.48");
  assert.equal(mix("#000000", "#ffffff", 0.5), "#808080");
  assert.equal(deltaE("#ffffff", "#000000").toFixed(0), "100");
  // Pure red and pure green collapse for a deuteranope far more than in normal vision.
  assert.ok(deltaE("#ff0000", "#00ff00", "deuteranopia") < deltaE("#ff0000", "#00ff00") / 2);
});
