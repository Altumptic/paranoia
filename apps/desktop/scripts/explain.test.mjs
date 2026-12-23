// Unit tests for src/explain.ts: the gloss dictionary, the deterministic summary, the naming rule and the label hints.
// Run: node --test scripts/explain.test.mjs
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { test } from "node:test";
import { fileURLToPath, pathToFileURL } from "node:url";
import { transformSync } from "rolldown/utils";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const js = transformSync("explain.ts", readFileSync(join(root, "src", "explain.ts"), "utf8"), { lang: "ts" }).code;
const m = await import(`data:text/javascript;base64,${Buffer.from(js).toString("base64")}`);

const callee = (name, count = 1) => ({ name, count, is_import: false });
const facts = (over) => ({ name: "sub_6A90", address: 0x6a90, size: 309, instructions: 40, blocks: 3, calls: 3, xrefs: 2, isImportThunk: false, callees: [], ...over });

test("glosses: decoration is stripped, unknown names have none", () => {
  assert.equal(m.glossOf("strlen"), "len");
  assert.equal(m.glossOf("__memcpy_chk"), "copy");
  assert.equal(m.glossOf("strlen@plt"), "len");
  assert.equal(m.glossOf("strlen@GLIBC_2.2.5"), "len");
  assert.equal(m.glossOf("__imp_CreateFileW"), "open");
  assert.equal(m.glossOf("HeapAlloc"), "alloc");
  assert.equal(m.glossOf("_Znwm"), "alloc");
  assert.equal(m.glossOf("xalloc_die"), "oom");
  assert.equal(m.glossOf("treat_file"), null);
  assert.equal(m.glossOf("sub_25B0"), null);
  assert.equal(m.glossOf(""), null);
});

test("automatic names", () => {
  assert.ok(m.isAutoName("sub_6A90"));
  assert.ok(m.isAutoName("nullsub_1"));
  assert.ok(!m.isAutoName("main"));
  assert.ok(!m.isAutoName("sub_main"));
});

test("strdup shape: length + allocator + copy + no-memory handler suggests xstrdup", () => {
  const f = facts({ callees: [callee("strlen"), callee("malloc"), callee("__memcpy_chk"), callee("xalloc_die")] });
  const e = m.explainFunction(f);
  assert.deepEqual(e.suggestion, { name: "xstrdup", rule: "explain.rule.strdup" });
  assert.ok(e.enough && e.inferred);
  assert.equal(e.sentences[0].key, "explain.shape.strdup");
});

test("no suggestion when the shape is not there, the name is taken, the function is named or has other callees", () => {
  assert.equal(m.suggestName(facts({ callees: [callee("strlen"), callee("malloc")] })), null);
  const all = [callee("strlen"), callee("malloc"), callee("memcpy")];
  assert.equal(m.suggestName(facts({ callees: all }))?.name, "strdup_copy");
  assert.equal(m.suggestName(facts({ callees: all, taken: new Set(["strdup_copy"]) })), null);
  assert.equal(m.suggestName(facts({ name: "zip", callees: all })), null);
  assert.equal(m.suggestName(facts({ callees: [...all, callee("treat_file")] })), null);
  assert.equal(m.suggestName(facts({ callees: all, instructions: 400 })), null);
});

test("not enough data: no inferred sentence, no suggestion, only counts", () => {
  const e = m.explainFunction(facts({ callees: [callee("sub_1000"), callee("sub_2000")] }));
  assert.equal(e.enough, false);
  assert.equal(e.inferred, false);
  assert.equal(e.suggestion, null);
  assert.ok(e.sentences.every((s) => s.key.startsWith("explain.facts")));
});

test("calls with glosses, thunks, wrappers and library functions", () => {
  const e = m.explainFunction(facts({ callees: [callee("strlen", 3), callee("printf"), callee("treat_file")] }));
  const calls = e.sentences.find((s) => s.key === "explain.calls");
  assert.equal(calls.params.list, "strlen, printf");
  assert.ok(m.explainFunction(facts({ isImportThunk: true })).sentences.some((s) => s.key === "explain.thunk"));
  assert.ok(m.explainFunction(facts({ instructions: 4, callees: [callee("sub_9")] })).sentences.some((s) => s.key === "explain.wrapper"));
  assert.ok(m.explainFunction(facts({ library: true })).sentences.some((s) => s.key === "explain.library"));
});


// The label hints live in src/components/views/labelHints.ts and use glossOf from explain.ts; both are
// transpiled into a temp directory so the relative import resolves.
const dir = mkdtempSync(join(tmpdir(), "terrako-hints-"));
writeFileSync(join(dir, "explain.mjs"), js);
const hintsJs = transformSync("labelHints.ts", readFileSync(join(root, "src", "components", "views", "labelHints.ts"), "utf8"), { lang: "ts" }).code.replace('"../../explain"', '"./explain.mjs"');
writeFileSync(join(dir, "labelHints.mjs"), hintsJs);
const { labelHints } = await import(pathToFileURL(join(dir, "labelHints.mjs")).href);

const ins = (address, mnemonic, flow = "none", operands = [], target = null) => ({ address, mnemonic, flow, operands, target });
const reg = (t) => ({ k: "register", t });
const sym = (t) => ({ k: "symbol", t });

test("label hints: allocator, test, branch", () => {
  const code = [
    ins(0x10, "call", "call", [sym("malloc")]),
    ins(0x15, "test", "none", [reg("rax"), reg("rax")]),
    ins(0x18, "je", "condjump", [], 0x40),
    ins(0x1a, "mov"),
  ];
  const h = labelHints(code);
  assert.equal(h.get(0x40), "memNone");
  assert.equal(h.get(0x1a), "memOk");
  const jne = [code[0], code[1], ins(0x18, "jne", "condjump", [], 0x40), code[3]];
  assert.equal(labelHints(jne).get(0x40), "memOk");
});

test("label hints: no pattern, no hints", () => {
  assert.equal(labelHints([ins(0, "call", "call", [sym("strlen")]), ins(5, "test", "none", [reg("rax"), reg("rax")]), ins(8, "je", "condjump", [], 0x40), ins(9, "nop")]).size, 0);
  assert.equal(labelHints([ins(0, "call", "call", [sym("malloc")]), ins(5, "mov", "none", [reg("rdi"), reg("rax")]), ins(8, "je", "condjump", [], 0x40)]).size, 0);
});
