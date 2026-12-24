#!/usr/bin/env node
// Generates all package-manager manifests (Flatpak, WinGet, Homebrew, AUR) for a final release
// from its single verified SHA256SUMS file.
//
//   node scripts/packaging-manifests.mjs --tag v0.10.0 --sums SHA256SUMS --date 2026-12-01 --out build/packaging
import { copyFileSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { parseSums } from "./packaging-common.mjs";
import { generate as generateFlatpak } from "./flatpak-manifest.mjs";
import { writeBundle as writeWinget } from "./winget-manifest.mjs";
import { writeBundle as writeHomebrew } from "./homebrew-manifest.mjs";
import { writeBundle as writeAur } from "./aur-pkgbuild.mjs";

const flatpakDir = join(dirname(fileURLToPath(import.meta.url)), "..", "packaging", "flatpak");

function writeFlatpak({ tag, sums, date, out }) {
  const r = generateFlatpak({
    tag,
    sums,
    date,
    template: readFileSync(join(flatpakDir, "app.paranoia.Paranoia.yml.in"), "utf8"),
    metainfo: readFileSync(join(flatpakDir, "app.paranoia.Paranoia.metainfo.xml.in"), "utf8"),
  });
  mkdirSync(out, { recursive: true });
  writeFileSync(join(out, "app.paranoia.Paranoia.yml"), r.manifest);
  writeFileSync(join(out, "app.paranoia.Paranoia.metainfo.xml"), r.metainfo);
  for (const f of ["app.paranoia.Paranoia.desktop", "app.paranoia.Paranoia.png"]) {
    copyFileSync(join(flatpakDir, f), join(out, f));
  }
}

function main(argv) {
  const opt = (n) => (argv.includes(n) ? argv[argv.indexOf(n) + 1] : undefined);
  const [tag, sumsFile, date, out] = [opt("--tag"), opt("--sums"), opt("--date"), opt("--out") ?? "build/packaging"];
  if (!tag || !sumsFile || !date) {
    console.error("usage: packaging-manifests.mjs --tag vX.Y.Z --sums SHA256SUMS --date YYYY-MM-DD [--out DIR]");
    process.exit(2);
  }
  try {
    const sums = parseSums(readFileSync(sumsFile, "utf8"));
    writeFlatpak({ tag, sums, date, out: join(out, "flatpak") });
    writeWinget({ tag, sums, date, out: join(out, "winget") });
    writeHomebrew({ tag, sums, date, out: join(out, "homebrew") });
    writeAur({ tag, sums, date, out: join(out, "aur") });
    console.log(`wrote packaging bundle to ${out} (flatpak, winget, homebrew, aur)`);
  } catch (e) {
    console.error(`packaging-manifests: ${e.message}`);
    process.exit(1);
  }
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) main(process.argv.slice(2));
