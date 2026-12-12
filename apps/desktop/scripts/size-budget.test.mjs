// Tests for scripts/size-budget.mjs with good and bad fixture builds, and a check of the real budgets.json.
// Run with `node --test scripts/size-budget.test.mjs`.
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { check, findRemoteUrls } from "./size-budget.mjs";

const here = dirname(fileURLToPath(import.meta.url));
const script = join(here, "size-budget.mjs");
const budgets = JSON.parse(readFileSync(join(here, "..", "budgets.json"), "utf8"));

/** Deterministic incompressible-ish text of about `n` bytes. */
function noise(n) {
  let x = 12345;
  let s = "";
  while (s.length < n) {
    x = (x * 1103515245 + 12345) & 0x7fffffff;
    s += x.toString(36);
  }
  return s.slice(0, n);
}

function fixture(files) {
  const dir = mkdtempSync(join(tmpdir(), "pn-size-"));
  for (const [name, content] of Object.entries(files)) {
    const p = join(dir, name);
    mkdirSync(dirname(p), { recursive: true });
    writeFileSync(p, content);
  }
  return dir;
}

const small = { budgets: { js: { maxGzipBytes: 5000 }, css: { maxGzipBytes: 5000 } }, allowedRemote: [{ prefix: "https://github.com/Altumptic/", reason: "test" }] };

test("good fixture passes", () => {
  const dir = fixture({
    "index.html": '<script type="module" src="./assets/a.js"></script>',
    "assets/a.js": `const repo="https://github.com/Altumptic/paranoia";${noise(1000)}`,
    "assets/a.css": "body{color:#1F1E1D}",
  });
  try {
    const { sizes, errors } = check(dir, small);
    assert.deepEqual(errors, []);
    assert.ok(sizes.js > 0 && sizes.css > 0);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("a file over budget fails and names the kind", () => {
  const dir = fixture({ "assets/a.js": noise(20000) });
  try {
    const { errors } = check(dir, small);
    assert.equal(errors.length, 1);
    assert.match(errors[0], /^js is \d+ bytes gzip, over the budget of 5000/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("remote URLs not on the allowlist fail", () => {
  const dir = fixture({
    "index.html": '<link rel="stylesheet" href="//cdn.example.com/x.css">',
    "assets/a.js": 'fetch("https://tracker.example.com/p")',
    "assets/a.css": '@font-face{src:url(https://fonts.example.com/f.woff2)}',
  });
  try {
    const { errors } = check(dir, small);
    assert.equal(errors.length, 3);
    assert.ok(errors.some((e) => e.includes("index.html") && e.includes("//cdn.example.com/x.css")));
    assert.ok(errors.some((e) => e.includes("https://tracker.example.com/p")));
    assert.ok(errors.some((e) => e.includes("https://fonts.example.com/f.woff2")));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("an allowlist prefix must match from the start of the URL", () => {
  const dir = fixture({ "assets/a.js": 'x("https://evil.example/?u=https://github.com/Altumptic/")' });
  try {
    const { errors } = check(dir, small);
    assert.ok(errors.some((e) => e.includes("https://evil.example/")));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("findRemoteUrls ignores relative paths and finds websockets", () => {
  assert.deepEqual(findRemoteUrls('a("./assets/x.js");b("/x");url(data:image/png;base64,AAAA)'), []);
  assert.deepEqual(findRemoteUrls('new WebSocket("wss://h.example/s")'), ["wss://h.example/s"]);
});

test("a missing or non-positive budget is an error", () => {
  const dir = fixture({ "assets/a.js": "1" });
  try {
    assert.equal(check(dir, { budgets: { js: {} } }).errors.length, 1);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("CLI exits 1 on a bad fixture, 0 on a good one, and skips when dist is absent", () => {
  const good = fixture({ "assets/a.js": "1" });
  const bad = fixture({ "assets/a.js": 'fetch("https://tracker.example.com/")' });
  const cfg = join(good, "..", `pn-budgets-${process.pid}.json`);
  writeFileSync(cfg, JSON.stringify(small));
  try {
    const run = (dist) => spawnSync(process.execPath, [script, "--dist", dist, "--budgets", cfg], { encoding: "utf8" });
    assert.equal(run(good).status, 0);
    const b = run(bad);
    assert.equal(b.status, 1);
    assert.match(b.stderr, /FAIL remote URL/);
    const missing = run(join(good, "nope"));
    assert.equal(missing.status, 0);
    assert.match(missing.stdout, /skipped/);
  } finally {
    rmSync(good, { recursive: true, force: true });
    rmSync(bad, { recursive: true, force: true });
    rmSync(cfg, { force: true });
  }
});

test("budgets.json is well formed and every allowlist entry has a reason", () => {
  for (const kind of ["js", "css", "wasm"]) assert.ok(budgets.budgets[kind].maxGzipBytes > 0, kind);
  for (const a of budgets.allowedRemote) {
    assert.match(a.prefix, /^(https?):\/\//);
    assert.ok(a.reason && a.reason.length > 10, a.prefix);
  }
});
