// Unit tests for the pure logic of the "Про файл" screen (src/components/overview/logic.ts).
// Run: node --test scripts/overview.test.mjs
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { transformSync } from "rolldown/utils";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const code = transformSync("logic.ts", readFileSync(join(root, "src/components/overview/logic.ts"), "utf8"), { lang: "ts" }).code;
const L = await import("data:text/javascript;base64," + Buffer.from(code).toString("base64"));
const mit = (name, enabled, detail = "") => ({ name, enabled, detail });
const perms = (s) => ({ r: s.includes("r"), w: s.includes("w"), x: s.includes("x") });
const sec = (name, vaddr, vsize, offset, raw, p) => ({ name, segment: null, vaddr, vsize, offset, raw_size: raw, perms: perms(p), entropy: 5, flags: 0 });

test("protections: only what the engine reports, Stripped and Encrypted are not protections", () => {
  const list = L.protections([mit("PIE", true), mit("NX", true), mit("RELRO", true, "Partial RELRO"), mit("Stack canary", false), mit("FORTIFY_SOURCE", false), mit("Stripped", true), mit("Encrypted", true)]);
  assert.deepEqual(list.map((p) => p.id), ["pie", "nx", "relroPartial", "canary", "fortify"]);
  assert.deepEqual(L.protectionCount(list), { have: 3, total: 5 });
  assert.equal(L.protectionCount(L.protections([])).total, 0);
});

test("protections: PE names, unknown names fall back to the engine's own name", () => {
  const list = L.protections([mit("ASLR", true), mit("DEP / NX", true), mit("Control Flow Guard", false), mit("Mystery", true)]);
  assert.deepEqual(list.map((p) => [p.id, p.tech]), [["aslr", "ASLR"], ["nx", "DEP"], ["cfg", "CFG"], ["unknown", "Mystery"]]);
});

test("section kinds by well-known name, with permission-based fallback", () => {
  for (const [n, k] of [[".text", "code"], [".rodata", "rodata"], [".rdata", "rodata"], [".bss", "bss"], [".idata", "imports"], [".reloc", "reloc"], [".rsrc", "resources"], ["__text", "code"], [".rela.dyn", "reloc"], [".debug_info", "debug"]]) assert.equal(L.sectionKind(n), k, n);
  assert.equal(L.sectionKind(".weird"), null);
  assert.equal(L.sectionFallback(perms("rx")), "exec");
  assert.equal(L.sectionFallback(perms("rw")), "writable");
  assert.equal(L.sectionFallback(perms("r")), "readonly");
});

test("main sections: largest ones, in address order, count of the rest", () => {
  const s = [sec(".a", 0x3000, 10, 0, 10, "r"), sec(".b", 0x1000, 500, 0, 500, "rx"), sec(".c", 0x2000, 300, 0, 300, "rw"), sec(".none", 0, 900, 0, 900, "r"), sec(".bss", 0x4000, 400, 0, 0, "rw")];
  const m = L.mainSections(s, 3);
  assert.deepEqual(m.rows.map((r) => r.name), [".b", ".c", ".bss"]);
  assert.equal(m.hidden, 1);
  assert.equal(m.rows[2].size, 400);
  assert.deepEqual(L.accessWords(perms("rx")), ["r", "x"]);
});

test("entropy bars and ranges", () => {
  assert.deepEqual(L.entropyBars([]), []);
  assert.deepEqual(L.entropyBars([1, 3], 64), [1, 3]);
  assert.deepEqual(L.entropyBars([1, 3, 5, 7], 2), [2, 6]);
  assert.deepEqual(L.barRange(0, 50, 100, 10), [0, 5]);
  assert.deepEqual(L.barRange(95, 5, 100, 10), [9, 10]);
  assert.equal(L.barRange(0, 0, 100, 10), null);
  assert.equal(L.barRange(0, 10, 0, 10), null);
});

test("section under an address", () => {
  const s = [sec(".text", 0x1000, 0x100, 0, 0x100, "rx"), sec(".bss", 0x2000, 0x100, 0, 0, "rw")];
  assert.equal(L.sectionAt(s, 0x1010).name, ".text");
  assert.equal(L.sectionAt(s, 0x2010), null);
  assert.equal(L.sectionAt(s, null), null);
});

test("function counts", () => {
  const f = (name, o = {}) => ({ name, address: 1, size: 1, blocks: 1, instructions: 1, calls: 0, xrefs: 0, source: "scan", is_import_thunk: false, ...o });
  assert.deepEqual(L.functionCounts([f("main"), f("sub_6A90"), f("strlen", { library: true }), f("sub_10", { is_import_thunk: true })]), { total: 4, named: 2, library: 2 });
  const facts = L.startFacts({ entry: 0x10 }, [f("sub_1"), f("main", { address: 0x40 })], 9);
  assert.deepEqual(facts, { mainAddr: 0x40, entry: 0x10, unnamed: 1, strings: 9 });
  assert.equal(L.startFacts({ entry: 0 }, [], null).entry, null);
});

test("what the file is: kind, os, packed hint", () => {
  assert.equal(L.kindNoun("Position-independent executable"), "program");
  assert.equal(L.kindNoun("Dynamic-link library"), "library");
  assert.equal(L.kindNoun(".NET assembly (DLL)"), "dotnetLibrary");
  assert.equal(L.kindNoun("Type 0x9"), "file");
  assert.equal(L.osOf("pe"), "windows");
  assert.equal(L.osOf("raw"), null);
  assert.equal(L.programFacts({ kind: "Executable", format: "elf", bits: 64, arch: "x86_64", entropy: 7.5 }, "x86-64").packedLooking, true);
});

test("sizes and hashes", () => {
  const u = { b: "Б", kb: "КБ", mb: "МБ" };
  assert.equal(L.formatSize(512, u, "en-US"), "512 Б");
  assert.equal(L.formatSize(97690, u, "en-US"), "95.4 КБ");
  assert.equal(L.shortHash("c2580b15aaaaaaaaaaaaaaaaaaaa3753e"), "c2580b15…3753e");
  assert.equal(L.shortHash("abcd"), "abcd");
  assert.deepEqual(L.fingerprint({ sha256: "", md5: "" }), []);
  assert.equal(L.fingerprint({ sha256: "a".repeat(64), md5: "b".repeat(32) }).length, 2);
});
