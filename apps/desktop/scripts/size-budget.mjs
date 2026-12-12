// Bundle size budget and remote-resource gate for the built desktop frontend (dist/).
//   node scripts/size-budget.mjs [--dist <dir>] [--budgets <file>]
// Fails (exit 1) when the gzip size of the JS, CSS or wasm output is over its budget in
// budgets.json, or when a built text file references a remote URL that is not on the allowlist
// in budgets.json. Skips with exit 0 and a message when dist/ has not been built.
// No dependencies. Sizes are gzip level 9 of the emitted files (fonts and other assets are not budgeted).
import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { dirname, extname, join, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { gzipSync } from "node:zlib";

const here = dirname(fileURLToPath(import.meta.url));
const TEXT = new Set([".js", ".mjs", ".css", ".html", ".svg", ".json", ".webmanifest"]);
const KINDS = { js: [".js", ".mjs"], css: [".css"], wasm: [".wasm"] };

function walk(dir) {
  const out = [];
  for (const name of readdirSync(dir)) {
    const p = join(dir, name);
    if (statSync(p).isDirectory()) out.push(...walk(p));
    else out.push(p);
  }
  return out.sort();
}

/** Absolute URLs (and protocol-relative ones in src/href/url()) in a text. */
export function findRemoteUrls(text) {
  const urls = new Set();
  for (const m of text.matchAll(/\b(?:https?|wss?|ftp):\/\/[^\s"'`)<>\\]+/gi)) urls.add(m[0]);
  for (const m of text.matchAll(/(?:\b(?:src|href|action|poster)\s*=\s*["']?|url\(\s*["']?|@import\s+["']?)(\/\/[^\s"'`)<>\\]+)/gi)) urls.add(m[1]);
  return [...urls];
}

const isAllowed = (url, allow) => allow.some((a) => url.startsWith(a.prefix));

/**
 * Checks a built directory against a config of the shape
 * { budgets: { js|css|wasm: { maxGzipBytes } }, allowedRemote: [{ prefix, reason }] }.
 * Returns { sizes, errors }.
 */
export function check(distDir, config) {
  const errors = [];
  const sizes = { js: 0, css: 0, wasm: 0 };
  for (const file of walk(distDir)) {
    const ext = extname(file).toLowerCase();
    const rel = relative(distDir, file).split("\\").join("/");
    const buf = readFileSync(file);
    for (const [kind, exts] of Object.entries(KINDS)) if (exts.includes(ext)) sizes[kind] += gzipSync(buf, { level: 9 }).length;
    if (TEXT.has(ext)) {
      for (const url of findRemoteUrls(buf.toString("utf8"))) {
        if (!isAllowed(url, config.allowedRemote ?? [])) errors.push(`remote URL not on the allowlist in ${rel}: ${url}`);
      }
    }
  }
  for (const [kind, limit] of Object.entries(config.budgets ?? {})) {
    const max = limit?.maxGzipBytes;
    if (!(max > 0)) errors.push(`budgets.${kind}.maxGzipBytes is missing or not positive`);
    else if ((sizes[kind] ?? 0) > max) errors.push(`${kind} is ${sizes[kind]} bytes gzip, over the budget of ${max} (+${sizes[kind] - max})`);
  }
  return { sizes, errors };
}

function main() {
  const args = process.argv.slice(2);
  const opt = (name, dflt) => (args.includes(name) ? args[args.indexOf(name) + 1] : dflt);
  const dist = resolve(opt("--dist", join(here, "..", "dist")));
  const budgetsFile = resolve(opt("--budgets", join(here, "..", "budgets.json")));
  if (!existsSync(dist)) {
    console.log(`size-budget: skipped, ${dist} does not exist (run "npm run build" first)`);
    return 0;
  }
  const { sizes, errors } = check(dist, JSON.parse(readFileSync(budgetsFile, "utf8")));
  for (const [kind, n] of Object.entries(sizes)) console.log(`size-budget: ${kind} ${n} bytes gzip`);
  for (const e of errors) console.error(`size-budget: FAIL ${e}`);
  if (errors.length === 0) console.log("size-budget: ok");
  return errors.length ? 1 : 0;
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) process.exitCode = main();
