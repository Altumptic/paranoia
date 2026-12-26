#!/usr/bin/env node
// Generates Homebrew Formula (CLI/MCP for macOS & Linux) and Cask (macOS .dmg) from a release's
// verified SHA256SUMS. Nothing is downloaded here.
//
//   node scripts/homebrew-manifest.mjs --tag v0.10.0 --sums SHA256SUMS --date 2026-12-01 --out build/homebrew
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { assetPrefixes, fillTemplate, parseReleaseTag, parseSums, releaseUrl, requireHash, validateDate } from "./packaging-common.mjs";

const here = join(dirname(fileURLToPath(import.meta.url)), "..", "packaging", "homebrew");

export { parseSums };

export function loadTemplates(dir = here) {
  return {
    formula: readFileSync(join(dir, "Formula", "paranoia.rb.in"), "utf8"),
    cask: readFileSync(join(dir, "Casks", "paranoia.rb.in"), "utf8"),
  };
}

export function generate({ tag, sums, date, templates = loadTemplates() }) {
  const version = parseReleaseTag(tag);
  validateDate(date);
  const names = assetPrefixes(sums);
  const cli = (target) => `${names.cli}-${tag}-${target}.tar.gz`;
  const dmg = (arch) => `${names.app}-${version}-mac-${arch}.dmg`;
  const vars = {
    VERSION: version,
    APP: names.app,
    TAG: tag,
    DATE: date,
    CLI_MACOS_ARM64_URL: releaseUrl(tag, cli("macos-arm64")),
    CLI_MACOS_ARM64_SHA256: requireHash(sums, cli("macos-arm64")),
    CLI_MACOS_X64_URL: releaseUrl(tag, cli("macos-x64")),
    CLI_MACOS_X64_SHA256: requireHash(sums, cli("macos-x64")),
    CLI_LINUX_ARM64_URL: releaseUrl(tag, cli("linux-arm64")),
    CLI_LINUX_ARM64_SHA256: requireHash(sums, cli("linux-arm64")),
    CLI_LINUX_X64_URL: releaseUrl(tag, cli("linux-x64")),
    CLI_LINUX_X64_SHA256: requireHash(sums, cli("linux-x64")),
    DMG_ARM64_SHA256: requireHash(sums, dmg("arm64")),
    DMG_X64_SHA256: requireHash(sums, dmg("x64")),
  };
  return {
    version,
    formula: fillTemplate(templates.formula, vars),
    cask: fillTemplate(templates.cask, vars),
  };
}

export function writeBundle({ tag, sums, date, out }) {
  const r = generate({ tag, sums, date });
  const formulaDir = join(out, "Formula");
  const caskDir = join(out, "Casks");
  mkdirSync(formulaDir, { recursive: true });
  mkdirSync(caskDir, { recursive: true });
  writeFileSync(join(formulaDir, "paranoia.rb"), r.formula);
  writeFileSync(join(caskDir, "paranoia.rb"), r.cask);
  return { formulaDir, caskDir, version: r.version };
}

function main(argv) {
  const opt = (n) => (argv.includes(n) ? argv[argv.indexOf(n) + 1] : undefined);
  const [tag, sumsFile, date, out] = [opt("--tag"), opt("--sums"), opt("--date"), opt("--out") ?? "build/homebrew"];
  if (!tag || !sumsFile || !date) {
    console.error("usage: homebrew-manifest.mjs --tag vX.Y.Z --sums SHA256SUMS --date YYYY-MM-DD [--out DIR]");
    process.exit(2);
  }
  try {
    const r = writeBundle({ tag, sums: parseSums(readFileSync(sumsFile, "utf8")), date, out });
    console.log(`wrote ${r.formulaDir}/paranoia.rb and ${r.caskDir}/paranoia.rb`);
  } catch (e) {
    console.error(`homebrew-manifest: ${e.message}`);
    process.exit(1);
  }
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) main(process.argv.slice(2));
