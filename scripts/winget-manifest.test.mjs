import test from "node:test";
import assert from "node:assert/strict";
import { generate, parseSums } from "./winget-manifest.mjs";

const a = "a".repeat(64);
const b = "b".repeat(64);
const sums = parseSums(`${a}  Paranoia-Setup-0.10.0.exe\n${b} *paranoia-cli-v0.10.0-windows-x64.exe\n`);

test("winget manifests use schema 1.6.0, uppercase SHA-256 and exact release URLs", () => {
  const r = generate({ tag: "v0.10.0", sums, date: "2026-12-01" });
  assert.match(r.desktop.version, /ManifestVersion: 1\.6\.0/);
  assert.match(r.desktop.installer, /InstallerType: nullsoft/);
  assert.match(r.desktop.installer, /ReleaseDate: 2026-12-01/);
  assert.match(r.desktop.installer, /InstallerUrl: https:\/\/github\.com\/Altumptic\/paranoia\/releases\/download\/v0\.10\.0\/Paranoia-Setup-0\.10\.0\.exe/);
  assert.match(r.desktop.installer, new RegExp(`InstallerSha256: ${a.toUpperCase()}`));
  assert.match(r.desktop.locale, /License: Apache-2\.0/);
  assert.match(r.desktop.locale, /ReleaseNotesUrl: https:\/\/github\.com\/Altumptic\/paranoia\/releases\/tag\/v0\.10\.0/);

  assert.match(r.cli.version, /PackageIdentifier: Altumptic\.Paranoia\.CLI/);
  assert.match(r.cli.installer, /InstallerType: portable/);
  assert.match(r.cli.installer, /- paranoia/);
  assert.match(r.cli.installer, /InstallerUrl: https:\/\/github\.com\/Altumptic\/paranoia\/releases\/download\/v0\.10\.0\/paranoia-cli-v0\.10\.0-windows-x64\.exe/);
  assert.match(r.cli.installer, new RegExp(`InstallerSha256: ${b.toUpperCase()}`));

  const all = [r.desktop.version, r.desktop.installer, r.desktop.locale, r.cli.version, r.cli.installer, r.cli.locale].join("\n");
  assert.doesNotMatch(all, /@[A-Z0-9_]+@/);
});

test("winget refuses release candidates, missing files and bad dates", () => {
  assert.throws(() => generate({ tag: "v0.10.0-rc.1", sums, date: "2026-12-01" }), /release candidate/);
  assert.throws(() => generate({ tag: "v0.10.1", sums, date: "2026-12-01" }), /not in the SHA256SUMS/);
  assert.throws(() => generate({ tag: "v0.10.0", sums, date: "2026/12/01" }), /YYYY-MM-DD/);
  assert.throws(() => generate({ tag: "v0.10.0", sums: parseSums(`${a}  Paranoia-Setup-0.10.0.exe\n`), date: "2026-12-01" }), /paranoia-cli-v0\.10\.0-windows-x64\.exe/);
});
