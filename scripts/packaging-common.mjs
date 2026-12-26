// Shared helpers for deterministic, zero-network package-manager manifest generators.
// Every generator reads checksums from a release's signed SHA256SUMS (verify it first, docs/VERIFY.md)
// and refuses release candidates, missing hashes, malformed dates and unfilled placeholders.

export const TAG = /^v(\d+\.\d+\.\d+)$/;
export const REPO_URL = "https://github.com/Altumptic/Terrako";

/** `sha256sum` output → { file: lowercase_sha256 }. */
export function parseSums(text) {
  const out = {};
  for (const line of text.split(/\r?\n/)) {
    const m = /^([0-9a-f]{64}) [ *](\S+)$/.exec(line.trim());
    if (m) out[m[2]] = m[1];
  }
  return out;
}

/** Strict final release tag `vMAJOR.MINOR.PATCH` → `MAJOR.MINOR.PATCH`. */
export function parseReleaseTag(tag) {
  const m = TAG.exec(tag);
  if (!m) throw new Error(`"${tag}" is not a release tag (vMAJOR.MINOR.PATCH); a release candidate is not packaged`);
  return m[1];
}

/** Ensures `date` is an ISO calendar date (`YYYY-MM-DD`). */
export function validateDate(date) {
  if (!/^\d{4}-\d{2}-\d{2}$/.test(date)) throw new Error(`"${date}" is not YYYY-MM-DD`);
  return date;
}

/** Looks up a filename in parsed `SHA256SUMS` or throws. */
export function requireHash(sums, filename) {
  const h = sums[filename];
  if (!h || !/^[0-9a-f]{64}$/.test(h)) throw new Error(`${filename} is not in the SHA256SUMS`);
  return h;
}

/** File name prefixes of a release: up to v0.11.0 "Paranoia", later "Terrako". The checksum list says which. */
export function assetPrefixes(sums) {
  const renamed = Object.keys(sums).some((f) => /^terrako-/i.test(f));
  return renamed ? { app: "Terrako", cli: "terrako-cli" } : { app: "Paranoia", cli: "paranoia-cli" };
}

/** GitHub Release download URL for an artifact attached to `tag`. */
export function releaseUrl(tag, filename) {
  return `${REPO_URL}/releases/download/${tag}/${filename}`;
}

/** Replaces `@KEY@` placeholders and refuses any leftover `@TOKEN@`. */
export function fillTemplate(template, vars) {
  let out = template;
  for (const [key, value] of Object.entries(vars)) {
    out = out.replaceAll(`@${key}@`, value);
  }
  if (/@[A-Z0-9_]+@/.test(out)) {
    const left = out.match(/@[A-Z0-9_]+@/g);
    throw new Error(`unfilled placeholder(s): ${[...new Set(left)].join(", ")}`);
  }
  return out;
}
