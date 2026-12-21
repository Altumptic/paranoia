import test from "node:test";
import assert from "node:assert/strict";
import { generate, parseSums } from "./aur-pkgbuild.mjs";

const h = (c) => c.repeat(64);
const sums = parseSums(
  [
    `${h("a")}  Paranoia-0.10.0-linux-amd64.deb`,
    `${h("b")}  Paranoia-0.10.0-linux-arm64.deb`,
    `${h("c")}  paranoia-cli-v0.10.0-linux-x64.tar.gz`,
    `${h("d")}  paranoia-cli-v0.10.0-linux-arm64.tar.gz`,
  ].join("\n"),
);

test("AUR PKGBUILD and .SRCINFO match checksums and keep desktop/CLI binaries conflict-free", () => {
  const r = generate({ tag: "v0.10.0", sums, date: "2026-12-01" });
  assert.match(r.desktop.pkgbuild, /pkgname=paranoia-bin/);
  assert.match(r.desktop.pkgbuild, /pkgver=0\.10\.0/);
  assert.match(r.desktop.pkgbuild, new RegExp(`sha256sums_x86_64=\\('${h("a")}'\\)`));
  assert.match(r.desktop.pkgbuild, new RegExp(`sha256sums_aarch64=\\('${h("b")}'\\)`));
  assert.match(r.desktop.pkgbuild, /paranoia-desktop/);
  assert.match(r.desktop.srcinfo, /pkgbase = paranoia-bin/);
  assert.match(r.desktop.srcinfo, /pkgver = 0\.10\.0/);

  assert.match(r.cli.pkgbuild, /pkgname=paranoia-cli-bin/);
  assert.match(r.cli.pkgbuild, /depends=\(\)/);
  assert.match(r.cli.pkgbuild, new RegExp(`sha256sums_x86_64=\\('${h("c")}'\\)`));
  assert.match(r.cli.pkgbuild, new RegExp(`sha256sums_aarch64=\\('${h("d")}'\\)`));
  assert.match(r.cli.srcinfo, /pkgbase = paranoia-cli-bin/);
  assert.match(r.cli.srcinfo, /provides = paranoia/);

  const all = [r.desktop.pkgbuild, r.desktop.srcinfo, r.cli.pkgbuild, r.cli.srcinfo].join("\n");
  assert.doesNotMatch(all, /@[A-Z0-9_]+@/);
});

test("AUR refuses release candidates, missing files and bad dates", () => {
  assert.throws(() => generate({ tag: "v0.10.0-rc.1", sums, date: "2026-12-01" }), /release candidate/);
  assert.throws(() => generate({ tag: "v0.10.1", sums, date: "2026-12-01" }), /not in the SHA256SUMS/);
  assert.throws(() => generate({ tag: "v0.10.0", sums, date: "bad-date" }), /YYYY-MM-DD/);
});
