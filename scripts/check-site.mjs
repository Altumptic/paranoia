#!/usr/bin/env node
// Guard for site/index.html (no dependencies).
// Fails when the page loads a remote resource, has a script src, an image
// without alt, a link to a file that does not exist, a broken in-page anchor,
// or does not have exactly one h1 and a lang attribute.
// Usage: node scripts/check-site.mjs [site-dir]
import { existsSync, readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const REMOTE = /^(?:[a-z][a-z0-9+.-]*:)?\/\//i; // http://, https://, //host
const isRemote = (v) => REMOTE.test(v.trim());

function attrs(tag) {
  const out = {};
  const re = /([^\s"'<>\/=]+)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'>]+)))?/g;
  const body = tag.replace(/^<\s*[a-z0-9-]+/i, "");
  let m;
  while ((m = re.exec(body))) out[m[1].toLowerCase()] = m[2] ?? m[3] ?? m[4] ?? "";
  return out;
}

export function checkSite(html, dir) {
  const problems = [];
  const tags = [...html.matchAll(/<\s*([a-z][a-z0-9-]*)\b[^>]*>/gi)].map((m) => ({
    name: m[1].toLowerCase(),
    raw: m[0],
    a: attrs(m[0]),
  }));

  // CSS: @import and url() anywhere (style blocks and style attributes).
  for (const m of html.matchAll(/@import\s+(?:url\()?\s*["']?([^"')\s;]+)/gi))
    if (isRemote(m[1])) problems.push(`@import of a remote file: ${m[1]}`);
  for (const m of html.matchAll(/url\(\s*["']?([^"')]+)/gi)) {
    const v = m[1].trim();
    if (isRemote(v)) problems.push(`url() loads a remote file: ${v}`);
    else if (/^[a-z][a-z0-9+.-]*:/i.test(v) && !/^data:/i.test(v)) problems.push(`url() with a scheme: ${v}`);
    else if (!/^data:/i.test(v) && !fileExists(dir, v)) problems.push(`url() points at a missing file: ${v}`);
  }

  const ids = new Set(tags.map((t) => t.a.id).filter(Boolean));

  for (const t of tags) {
    if (t.name === "script" && "src" in t.a) problems.push(`script src is not allowed: ${t.a.src}`);
    if (t.name === "link" && t.a.href !== undefined && isRemote(t.a.href))
      problems.push(`<link> loads a remote file: ${t.a.href}`);
    if (t.name === "meta" && /^refresh$/i.test(t.a["http-equiv"] ?? "")) problems.push("meta refresh is not allowed");
    if (t.name === "img" && !("alt" in t.a)) problems.push(`image without alt: ${t.a.src ?? t.raw}`);
    for (const k of ["src", "srcset", "poster", "data", "action"]) {
      const v = t.a[k];
      if (v === undefined) continue;
      if (k === "srcset" ? v.split(",").some((s) => isRemote(s.trim().split(/\s+/)[0])) : isRemote(v))
        problems.push(`<${t.name} ${k}> loads a remote resource: ${v}`);
    }
    if (["iframe", "embed", "object", "frame"].includes(t.name)) problems.push(`<${t.name}> is not allowed`);

    // Local link targets.
    const refs = [];
    if (t.a.href !== undefined && (t.name === "a" || t.name === "link" || t.name === "area")) refs.push(t.a.href);
    if (t.a.src !== undefined && !isRemote(t.a.src)) refs.push(t.a.src);
    if (t.name === "meta" && /^(og|twitter):image$/.test(t.a.property ?? t.a.name ?? "") && t.a.content) refs.push(t.a.content);
    for (const r of refs) {
      const v = r.trim();
      if (!v || isRemote(v) || /^(?:[a-z][a-z0-9+.-]*):/i.test(v)) continue; // https:, mailto:, data:
      if (v.startsWith("#")) {
        if (v.length > 1 && !ids.has(decodeURIComponent(v.slice(1)))) problems.push(`anchor without a target: ${v}`);
      } else if (!fileExists(dir, v)) problems.push(`link to a file that does not exist: ${v}`);
    }
  }

  const h1 = tags.filter((t) => t.name === "h1").length;
  if (h1 !== 1) problems.push(`expected exactly one h1, found ${h1}`);
  const htmlTag = tags.find((t) => t.name === "html");
  if (!htmlTag || !htmlTag.a.lang) problems.push("html element has no lang attribute");
  if (!tags.some((t) => t.name === "title")) problems.push("no <title>");
  return problems;
}

function fileExists(dir, ref) {
  const clean = ref.split("#")[0].split("?")[0];
  if (clean === "") return true;
  return existsSync(path.join(dir, decodeURIComponent(clean)));
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const dir = path.resolve(process.argv[2] ?? path.join(path.dirname(fileURLToPath(import.meta.url)), "..", "site"));
  const file = path.join(dir, "index.html");
  if (!existsSync(file)) {
    console.error(`check-site: ${file} not found`);
    process.exit(1);
  }
  const problems = checkSite(readFileSync(file, "utf8"), dir);
  if (problems.length) {
    for (const p of problems) console.error(`check-site: ${p}`);
    process.exit(1);
  }
  console.log("check-site: ok");
}
