#!/usr/bin/env node
// Generates WinGet 1.6.0 multi-file manifests for Altumptic.Paranoia (desktop NSIS) and
// Altumptic.Paranoia.CLI (portable exe) from a release's verified SHA256SUMS.
// Nothing is downloaded here.
//
//   node scripts/winget-manifest.mjs --tag v0.10.0 --sums SHA256SUMS --date 2026-12-01 --out build/winget
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { assetPrefixes, fillTemplate, parseReleaseTag, parseSums, releaseUrl, requireHash, validateDate } from "./packaging-common.mjs";

const here = join(dirname(fileURLToPath(import.meta.url)), "..", "packaging", "winget");

export { parseSums };

/** Loads all six WinGet `.in` templates from `dir`. */
export function loadTemplates(dir = here) {
  const read = (name) => readFileSync(join(dir, name), "utf8");
  return {
    desktop: {
      version: read("Altumptic.Paranoia.yaml.in"),
      installer: read("Altumptic.Paranoia.installer.yaml.in"),
      locale: read("Altumptic.Paranoia.locale.en-US.yaml.in"),
    },
    cli: {
      version: read("Altumptic.Paranoia.CLI.yaml.in"),
      installer: read("Altumptic.Paranoia.CLI.installer.yaml.in"),
      locale: read("Altumptic.Paranoia.CLI.locale.en-US.yaml.in"),
    },
  };
}

/** Generates both desktop and CLI WinGet manifest sets for a final release tag. */
export function generate({ tag, sums, date, templates = loadTemplates() }) {
  const version = parseReleaseTag(tag);
  validateDate(date);
  const names = assetPrefixes(sums);
  const setupFile = `${names.app}-Setup-${version}.exe`;
  const cliFile = `${names.cli}-${tag}-windows-x64.exe`;
  const vars = {
    VERSION: version,
    TAG: tag,
    DATE: date,
    SETUP_URL: releaseUrl(tag, setupFile),
    SETUP_SHA256_UPPER: requireHash(sums, setupFile).toUpperCase(),
    CLI_URL: releaseUrl(tag, cliFile),
    CLI_SHA256_UPPER: requireHash(sums, cliFile).toUpperCase(),
  };
  return {
    version,
    desktop: {
      version: fillTemplate(templates.desktop.version, vars),
      installer: fillTemplate(templates.desktop.installer, vars),
      locale: fillTemplate(templates.desktop.locale, vars),
    },
    cli: {
      version: fillTemplate(templates.cli.version, vars),
      installer: fillTemplate(templates.cli.installer, vars),
      locale: fillTemplate(templates.cli.locale, vars),
    },
  };
}

/** Writes the standard `microsoft/winget-pkgs` manifest directory tree under `out`. */
export function writeBundle({ tag, sums, date, out }) {
  const r = generate({ tag, sums, date });
  const deskDir = join(out, "manifests", "a", "Altumptic", "Paranoia", r.version);
  const cliDir = join(out, "manifests", "a", "Altumptic", "Paranoia", "CLI", r.version);
  mkdirSync(deskDir, { recursive: true });
  mkdirSync(cliDir, { recursive: true });
  writeFileSync(join(deskDir, "Altumptic.Paranoia.yaml"), r.desktop.version);
  writeFileSync(join(deskDir, "Altumptic.Paranoia.installer.yaml"), r.desktop.installer);
  writeFileSync(join(deskDir, "Altumptic.Paranoia.locale.en-US.yaml"), r.desktop.locale);
  writeFileSync(join(cliDir, "Altumptic.Paranoia.CLI.yaml"), r.cli.version);
  writeFileSync(join(cliDir, "Altumptic.Paranoia.CLI.installer.yaml"), r.cli.installer);
  writeFileSync(join(cliDir, "Altumptic.Paranoia.CLI.locale.en-US.yaml"), r.cli.locale);
  return { deskDir, cliDir, version: r.version };
}

function main(argv) {
  const opt = (n) => (argv.includes(n) ? argv[argv.indexOf(n) + 1] : undefined);
  const [tag, sumsFile, date, out] = [opt("--tag"), opt("--sums"), opt("--date"), opt("--out") ?? "build/winget"];
  if (!tag || !sumsFile || !date) {
    console.error("usage: winget-manifest.mjs --tag vX.Y.Z --sums SHA256SUMS --date YYYY-MM-DD [--out DIR]");
    process.exit(2);
  }
  try {
    const r = writeBundle({ tag, sums: parseSums(readFileSync(sumsFile, "utf8")), date, out });
    console.log(`wrote ${r.deskDir} and ${r.cliDir}`);
  } catch (e) {
    console.error(`winget-manifest: ${e.message}`);
    process.exit(1);
  }
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) main(process.argv.slice(2));
