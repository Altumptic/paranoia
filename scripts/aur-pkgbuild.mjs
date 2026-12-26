#!/usr/bin/env node
// Generates AUR PKGBUILD and .SRCINFO files for paranoia-bin (desktop) and paranoia-cli-bin
// (static musl CLI/MCP) from a release's verified SHA256SUMS. Nothing is downloaded here.
//
//   node scripts/aur-pkgbuild.mjs --tag v0.10.0 --sums SHA256SUMS --date 2026-12-01 --out build/aur
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { assetPrefixes, fillTemplate, parseReleaseTag, parseSums, releaseUrl, requireHash, validateDate } from "./packaging-common.mjs";

const here = join(dirname(fileURLToPath(import.meta.url)), "..", "packaging", "aur");

export { parseSums };

export function loadTemplates(dir = here) {
  const read = (sub, name) => readFileSync(join(dir, sub, name), "utf8");
  return {
    desktop: {
      pkgbuild: read("paranoia-bin", "PKGBUILD.in"),
      srcinfo: read("paranoia-bin", ".SRCINFO.in"),
    },
    cli: {
      pkgbuild: read("paranoia-cli-bin", "PKGBUILD.in"),
      srcinfo: read("paranoia-cli-bin", ".SRCINFO.in"),
    },
  };
}

export function generate({ tag, sums, date, templates = loadTemplates() }) {
  const version = parseReleaseTag(tag);
  validateDate(date);
  const names = assetPrefixes(sums);
  const deb = (arch) => `${names.app}-${version}-linux-${arch}.deb`;
  const cli = (arch) => `${names.cli}-${tag}-linux-${arch}.tar.gz`;
  const vars = {
    VERSION: version,
    APP: names.app,
    CLI: names.cli,
    TAG: tag,
    DATE: date,
    DEB_X64_URL: releaseUrl(tag, deb("amd64")),
    DEB_X64_SHA256: requireHash(sums, deb("amd64")),
    DEB_ARM64_URL: releaseUrl(tag, deb("arm64")),
    DEB_ARM64_SHA256: requireHash(sums, deb("arm64")),
    CLI_X64_URL: releaseUrl(tag, cli("x64")),
    CLI_X64_SHA256: requireHash(sums, cli("x64")),
    CLI_ARM64_URL: releaseUrl(tag, cli("arm64")),
    CLI_ARM64_SHA256: requireHash(sums, cli("arm64")),
  };
  return {
    version,
    desktop: {
      pkgbuild: fillTemplate(templates.desktop.pkgbuild, vars),
      srcinfo: fillTemplate(templates.desktop.srcinfo, vars),
    },
    cli: {
      pkgbuild: fillTemplate(templates.cli.pkgbuild, vars),
      srcinfo: fillTemplate(templates.cli.srcinfo, vars),
    },
  };
}

export function writeBundle({ tag, sums, date, out }) {
  const r = generate({ tag, sums, date });
  const deskDir = join(out, "paranoia-bin");
  const cliDir = join(out, "paranoia-cli-bin");
  mkdirSync(deskDir, { recursive: true });
  mkdirSync(cliDir, { recursive: true });
  writeFileSync(join(deskDir, "PKGBUILD"), r.desktop.pkgbuild);
  writeFileSync(join(deskDir, ".SRCINFO"), r.desktop.srcinfo);
  writeFileSync(join(cliDir, "PKGBUILD"), r.cli.pkgbuild);
  writeFileSync(join(cliDir, ".SRCINFO"), r.cli.srcinfo);
  return { deskDir, cliDir, version: r.version };
}

function main(argv) {
  const opt = (n) => (argv.includes(n) ? argv[argv.indexOf(n) + 1] : undefined);
  const [tag, sumsFile, date, out] = [opt("--tag"), opt("--sums"), opt("--date"), opt("--out") ?? "build/aur"];
  if (!tag || !sumsFile || !date) {
    console.error("usage: aur-pkgbuild.mjs --tag vX.Y.Z --sums SHA256SUMS --date YYYY-MM-DD [--out DIR]");
    process.exit(2);
  }
  try {
    const r = writeBundle({ tag, sums: parseSums(readFileSync(sumsFile, "utf8")), date, out });
    console.log(`wrote ${r.deskDir} and ${r.cliDir}`);
  } catch (e) {
    console.error(`aur-pkgbuild: ${e.message}`);
    process.exit(1);
  }
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) main(process.argv.slice(2));
