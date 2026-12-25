// Guards the interface dictionaries (src/i18n/uk.ts, en.ts) and the components that use them.
// - key parity: every key of uk exists in en and vice versa, no duplicates, no empty values;
// - the same {placeholders} in both languages, and the plural forms each language needs (uk one/few/many, en one/other);
// - the per-area blocks (@@shell, @@views, @@overview, @@dialogs) are present, in order, and every key sits in one;
// - the uk plural rule gives the right form for the numbers that go wrong most often;
// - no hard-coded Latin UI text remains in src/components (JSX text and the label-like attributes), except an
//   allow-list of code, technical names and file names.
// The dictionaries are parsed statically (oxc, bundled with rolldown), so the test needs no TypeScript runtime.
// Run: node --test scripts/i18n.test.mjs
import assert from "node:assert/strict";
import { readdirSync, readFileSync, statSync } from "node:fs";
import { dirname, join, relative } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { parseSync, transformSync } from "rolldown/utils";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const src = join(root, "src");
const AREAS = ["shell", "views", "overview", "dialogs"];

function parse(file, text) {
  const r = parseSync(file, text, { lang: "tsx" });
  if (r.errors.length) throw new Error(`${file}: ${r.errors[0].message}`);
  return r.program;
}
const keyName = (p) => (p.key.type === "Identifier" ? p.key.name : String(p.key.value));
const strOf = (n) => (n.type === "Literal" && typeof n.value === "string" ? n.value : n.type === "TemplateLiteral" && n.expressions.length === 0 ? n.quasis[0].value.cooked : null);

/** Reads the exported dictionary object statically: { key: string | { form: string } }. */
function readDict(rel, exportName) {
  const file = join(src, rel);
  const text = readFileSync(file, "utf8");
  const program = parse(file, text);
  let obj = null;
  const find = (n) => {
    if (!n || typeof n !== "object") return;
    if (Array.isArray(n)) return n.forEach(find);
    if (n.type === "VariableDeclarator" && n.id.name === exportName) {
      let init = n.init;
      while (init && (init.type === "TSSatisfiesExpression" || init.type === "TSAsExpression")) init = init.expression;
      obj = init;
    }
    for (const v of Object.values(n)) if (v && typeof v === "object") find(v);
  };
  find(program);
  assert.ok(obj && obj.type === "ObjectExpression", `${rel}: export ${exportName} must be an object literal`);
  const entries = [];
  for (const p of obj.properties) {
    assert.equal(p.type, "Property", `${rel}: only plain "key": value entries are allowed (no spreads or methods)`);
    const key = keyName(p);
    const s = strOf(p.value);
    if (s !== null) entries.push({ key, value: s, start: p.start });
    else {
      assert.equal(p.value.type, "ObjectExpression", `${rel}: "${key}" must be a string or a { one, few, many } object`);
      const forms = {};
      for (const f of p.value.properties) {
        const v = strOf(f.value);
        assert.notEqual(v, null, `${rel}: "${key}.${keyName(f)}" must be a string literal`);
        forms[keyName(f)] = v;
      }
      entries.push({ key, value: forms, start: p.start });
    }
  }
  return { entries, text };
}

const uk = readDict("i18n/uk.ts", "uk");
const en = readDict("i18n/en.ts", "en");
const byKey = (d) => new Map(d.entries.map((e) => [e.key, e.value]));
const placeholders = (v) => {
  const forms = typeof v === "string" ? [v] : Object.values(v);
  return new Set(forms.flatMap((f) => [...f.matchAll(/\{(\w+)\}/g)].map((m) => m[1])));
};

test("no duplicate keys, no empty values", () => {
  for (const [name, d] of [["uk", uk], ["en", en]]) {
    const seen = new Set();
    for (const e of d.entries) {
      assert.ok(!seen.has(e.key), `${name}: duplicate key ${e.key}`);
      seen.add(e.key);
      const forms = typeof e.value === "string" ? [e.value] : Object.values(e.value);
      for (const f of forms) assert.ok(f.trim() !== "", `${name}: empty text for ${e.key}`);
    }
  }
});

test("every key in uk exists in en and vice versa", () => {
  const u = new Set(uk.entries.map((e) => e.key));
  const e = new Set(en.entries.map((x) => x.key));
  assert.deepEqual([...u].filter((k) => !e.has(k)), [], "keys missing in en.ts");
  assert.deepEqual([...e].filter((k) => !u.has(k)), [], "keys missing in uk.ts");
});

test("both languages use the same placeholders and the plural forms they need", () => {
  const u = byKey(uk);
  const e = byKey(en);
  const bad = [];
  for (const [key, uv] of u) {
    const ev = e.get(key);
    if (ev === undefined) continue;
    const [pu, pe] = [placeholders(uv), placeholders(ev)];
    if ([...pu].sort().join() !== [...pe].sort().join()) bad.push(`${key}: placeholders differ (uk {${[...pu]}}, en {${[...pe]}})`);
    if (typeof uv !== "string") {
      if (!(uv.one && uv.few && uv.many)) bad.push(`${key}: uk plural needs one, few and many`);
      if (!pu.has("count")) bad.push(`${key}: a uk plural entry must use {count}`);
    }
    if (typeof ev !== "string" && !(ev.one && ev.other)) bad.push(`${key}: en plural needs one and other`);
    if ((typeof uv === "string") !== (typeof ev === "string")) bad.push(`${key}: plural in one language only`);
  }
  assert.deepEqual(bad, []);
});

test("the per-area blocks exist in both files, in order, and every key is inside one", () => {
  for (const [name, d] of [["uk", uk], ["en", en]]) {
    let last = -1;
    const spans = AREAS.map((a) => {
      const s = d.text.indexOf(`// @@${a}`);
      const e = d.text.indexOf(`// @@end ${a}`);
      assert.ok(s >= 0 && e > s, `${name}: block @@${a} ... @@end ${a} is missing`);
      assert.ok(s > last, `${name}: block @@${a} is out of order`);
      last = e;
      return [s, e];
    });
    for (const e of d.entries) assert.ok(spans.some(([s, t]) => e.start > s && e.start < t), `${name}: ${e.key} is outside every area block`);
  }
});

test("the Ukrainian plural rule", async () => {
  const js = transformSync("plural.ts", readFileSync(join(src, "i18n", "plural.ts"), "utf8"), { lang: "ts" }).code;
  const { pluralCategory } = await import(`data:text/javascript;base64,${Buffer.from(js).toString("base64")}`);
  const want = { 1: "one", 2: "few", 3: "few", 4: "few", 5: "many", 11: "many", 12: "many", 14: "many", 21: "one", 22: "few", 25: "many", 101: "one", 111: "many", 112: "many", 309: "many", 0: "many" };
  for (const [n, cat] of Object.entries(want)) assert.equal(pluralCategory("uk", Number(n)), cat, `uk ${n}`);
  assert.equal(pluralCategory("uk", 1.5), "other");
  assert.equal(pluralCategory("en", 1), "one");
  assert.equal(pluralCategory("en", 2), "other");
  assert.equal(pluralCategory("en", 0), "other");
});

// ---------- hard-coded Latin text in components ----------

test("the first start follows the language of the system", async () => {
  const js = transformSync("system.ts", readFileSync(join(src, "i18n", "system.ts"), "utf8"), { lang: "ts" }).code;
  const { langFor } = await import(`data:text/javascript,${encodeURIComponent(js)}`);
  for (const [tag, lang] of [["uk", "uk"], ["uk-UA", "uk"], ["en-US", "en"], ["de-DE", "en"], ["ukx", "en"], [undefined, "en"]]) assert.equal(langFor(tag), lang, String(tag));
});

/** Technical names, code and file names that stay Latin in every language (word-level allow-list). */
const TECHNICAL = new Set(
  [
    "Terrako", "SHA", "MD", "PIE", "NX", "RELRO", "FORTIFY", "ELF", "PE", "COFF", "Mach", "DWARF", "PDB", "x86", "x64", "ARM", "ARM64", "AArch64", "RISC", "MIPS", "WASM", "WebAssembly",
    "C++", "Rust", "Go", "Python", "JSON", "SARIF", "HTML", "CSV", "PNG", "SVG", "URL", "ID", "API", "MCP", "GDB", "IDA", "Ghidra", "FLIRT", "CRT", "MSVC", "GCC", "DLL", "SO", "DYLIB", "EXE", "VA", "RVA", "RAM", "ROM",
    "GitHub", "Ollama", "Claude", "OpenAI", "LM", "Studio", "Ctrl", "Shift", "Alt", "Cmd", "Enter", "Esc", "Tab", "Space", "Del", "Backspace", 
    "libc", "strlen", "malloc", "memcpy", "main", "text", "rodata", "data", "bss", "plt", "got", "eax", "rax", "rsp", "rbp", "rip", "al", "px", "ms", "KiB", "MiB", "GiB", "KB", "MB", "GB", "bit", "sub", "loc",
  ].map((w) => w.toLowerCase()),
);
/** Attributes whose string value is shown to people or read by a screen reader. */
const LABEL_ATTRS = new Set(["title", "aria-label", "aria-description", "aria-placeholder", "aria-roledescription", "aria-valuetext", "placeholder", "alt", "label", "text", "heading", "caption", "description", "hint", "emptyText"]);
/** Elements whose text is code by nature. */
const CODE_TAGS = new Set(["code", "kbd", "pre", "samp", "var"]);
/**
 * Justified exceptions: `file` and a `snippet` of the offending text. Keep this list short; every entry needs a reason.
 * (Empty on purpose: new code goes through t().)
 */
const ALLOW = [];
/** Justified exceptions for the toast/print scan: log lines that are technical output, not interface text. */
const CALL_ALLOW = [];

function latinWords(text) {
  // Drop things that are code-like: {placeholders}, URLs, paths with a dot or slash, snake/camel identifiers, hex.
  const cleaned = text.replace(/https?:\/\/\S+/g, " ").replace(/\{\w+\}/g, " ").replace(/\S*[./\\_]\S*/g, " ").replace(/\b0x[0-9a-f]+\b/gi, " ");
  return [...cleaned.matchAll(/[A-Za-z][A-Za-z0-9+]*/g)].map((m) => m[0]).filter((w) => w.length > 1 && !TECHNICAL.has(w.toLowerCase()) && !/^[A-Z0-9]{2,}$/.test(w) && !/^[a-z]+[A-Z]/.test(w));
}

function walkFiles(dir) {
  const out = [];
  for (const n of readdirSync(dir)) {
    const p = join(dir, n);
    if (statSync(p).isDirectory()) out.push(...walkFiles(p));
    else if (p.endsWith(".tsx")) out.push(p);
  }
  return out;
}

function lintComponent(file) {
  const text = readFileSync(file, "utf8");
  const program = parse(file, text);
  const rel = relative(root, file).replaceAll("\\", "/");
  const found = [];
  const lineOf = (pos) => text.slice(0, pos).split("\n").length;
  const report = (node, s) => {
    const words = latinWords(s);
    if (words.length === 0) return;
    if (ALLOW.some((a) => a.file === rel && s.includes(a.snippet))) return;
    found.push(`${rel}:${lineOf(node.start)}: "${s.trim().slice(0, 60)}" (${words.slice(0, 3).join(", ")})`);
  };
  /** Static strings reachable inside an attribute or child expression (ternary / logical branches, templates). */
  const strings = (n, out = []) => {
    if (!n) return out;
    const s = strOf(n);
    if (s !== null) out.push([n, s]);
    else if (n.type === "TemplateLiteral") n.quasis.forEach((q) => out.push([n, q.value.cooked]));
    else if (n.type === "ConditionalExpression") [n.consequent, n.alternate].forEach((c) => strings(c, out));
    else if (n.type === "LogicalExpression") strings(n.right, out);
    else if (n.type === "BinaryExpression" && n.operator === "+") [n.left, n.right].forEach((c) => strings(c, out));
    return out;
  };
  const visit = (n, inCode) => {
    if (!n || typeof n !== "object") return;
    if (Array.isArray(n)) return n.forEach((c) => visit(c, inCode));
    if (n.type === "JSXElement") {
      const el = n.openingElement;
      const tag = el.name.type === "JSXIdentifier" ? el.name.name : "";
      const code = inCode || CODE_TAGS.has(tag) || el.attributes.some((a) => a.type === "JSXAttribute" && a.name.name === "className" && /\b(mono|code)\b/.test(String(strOf(a.value?.expression ?? a.value) ?? "")));
      for (const a of el.attributes) {
        if (a.type !== "JSXAttribute" || !a.value || !LABEL_ATTRS.has(a.name.name)) continue;
        const v = a.value.type === "JSXExpressionContainer" ? a.value.expression : a.value;
        for (const [node, s] of strings(v)) report(node, s);
      }
      for (const c of n.children) {
        if (c.type === "JSXText") {
          if (!code) report(c, c.value);
        } else if (c.type === "JSXExpressionContainer") {
          if (!code) for (const [node, s] of strings(c.expression)) report(node, s);
          visit(c.expression, code);
        } else visit(c, code);
      }
      for (const a of el.attributes) if (a.type === "JSXAttribute" && a.value?.type === "JSXExpressionContainer") visit(a.value.expression, code);
      return;
    }
    for (const v of Object.values(n)) if (v && typeof v === "object") visit(v, inCode);
  };
  visit(program, false);
  return found;
}

test("no hard-coded Latin UI text in the components (use t() and the dictionaries)", () => {
  const all = walkFiles(join(src, "components")).flatMap(lintComponent);
  assert.deepEqual(all, [], "move these strings to src/i18n/uk.ts and en.ts (your area's block), or add a justified ALLOW entry");
});

// ---------- toasts and console lines built outside the components ----------

function walkTs(dir) {
  const out = [];
  for (const n of readdirSync(dir)) {
    const p = join(dir, n);
    if (statSync(p).isDirectory()) {
      if (!["i18n", "brand", "engine"].includes(n)) out.push(...walkTs(p));
    } else if (p.endsWith(".ts") && !p.endsWith(".d.ts")) out.push(p);
  }
  return out;
}

/** `x.toast("text")` / `x.print("text")` / `toast(...)`: the first argument is shown to people, so it must go through t(). */
function lintCalls(file) {
  const text = readFileSync(file, "utf8");
  const rel = relative(root, file).replaceAll("\\", "/");
  const found = [];
  const visit = (n) => {
    if (!n || typeof n !== "object") return;
    if (Array.isArray(n)) return n.forEach(visit);
    if (n.type === "CallExpression") {
      const c = n.callee;
      const name = c.type === "MemberExpression" && c.property.type === "Identifier" ? c.property.name : c.type === "Identifier" ? c.name : "";
      const a = n.arguments[0];
      if ((name === "toast" || name === "print") && a) {
        const parts = [];
        const grab = (x) => {
          const s = strOf(x);
          if (s !== null) parts.push(s);
          else if (x.type === "TemplateLiteral") x.quasis.forEach((q) => parts.push(q.value.cooked));
          else if (x.type === "ConditionalExpression") [x.consequent, x.alternate].forEach(grab);
          else if (x.type === "BinaryExpression" && x.operator === "+") [x.left, x.right].forEach(grab);
        };
        grab(a);
        const words = latinWords(parts.join(" "));
        if (words.length) found.push(`${rel}:${text.slice(0, a.start).split("\n").length}: "${parts.join("").trim().slice(0, 60)}" (${words.slice(0, 3).join(", ")})`);
      }
    }
    for (const v of Object.values(n)) if (v && typeof v === "object") visit(v);
  };
  visit(parse(file, text));
  return found;
}

test("toasts and console lines outside the components go through t()", () => {
  // Console lines of the scripting layer and the debugger/log text that quote raw engine output stay as they are.
  const all = walkTs(src).flatMap(lintCalls).filter((l) => !CALL_ALLOW.some((a) => l.includes(a)));
  assert.deepEqual(all, [], "use t() with a key from the @@shell block of the dictionaries, or add a justified CALL_ALLOW entry");
});

test("the scanner finds Latin words and ignores technical names (self-check)", () => {
  assert.deepEqual(latinWords("Open file"), ["Open", "file"]);
  assert.deepEqual(latinWords("SHA-256 · PIE"), []);
  assert.deepEqual(latinWords("Відбиток файлу"), []);
  assert.deepEqual(latinWords("src/main.rs"), []);
  assert.deepEqual(latinWords("{count} байт"), []);
});
