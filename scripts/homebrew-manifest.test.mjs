import test from "node:test";
import assert from "node:assert/strict";
import { generate, parseSums } from "./homebrew-manifest.mjs";

const h = (c) => c.repeat(64);
const sums = parseSums(
  [
    `${h("1")}  paranoia-cli-v0.10.0-macos-arm64.tar.gz`,
    `${h("2")}  paranoia-cli-v0.10.0-macos-x64.tar.gz`,
    `${h("3")}  paranoia-cli-v0.10.0-linux-arm64.tar.gz`,
    `${h("4")}  paranoia-cli-v0.10.0-linux-x64.tar.gz`,
    `${h("5")}  Paranoia-0.10.0-mac-arm64.dmg`,
    `${h("6")}  Paranoia-0.10.0-mac-x64.dmg`,
  ].join("\n"),
);

test("homebrew formula and cask contain all architectures, checksums and quarantine caveats", () => {
  const r = generate({ tag: "v0.10.0", sums, date: "2026-12-01" });
  assert.match(r.formula, /class Paranoia < Formula/);
  assert.match(r.formula, new RegExp(`sha256 "${h("1")}"`));
  assert.match(r.formula, new RegExp(`sha256 "${h("2")}"`));
  assert.match(r.formula, new RegExp(`sha256 "${h("3")}"`));
  assert.match(r.formula, new RegExp(`sha256 "${h("4")}"`));
  assert.match(r.cask, /cask "paranoia" do/);
  assert.match(r.cask, new RegExp(`arm:\\s+"${h("5")}"`));
  assert.match(r.cask, new RegExp(`intel:\\s+"${h("6")}"`));
  assert.match(r.cask, /xattr -dr com\.apple\.quarantine/);
  assert.doesNotMatch(r.formula + r.cask, /@[A-Z0-9_]+@/);
});

test("homebrew refuses release candidates, missing archives and bad dates", () => {
  assert.throws(() => generate({ tag: "v0.10.0-rc.2", sums, date: "2026-12-01" }), /release candidate/);
  assert.throws(() => generate({ tag: "v0.10.1", sums, date: "2026-12-01" }), /not in the SHA256SUMS/);
  assert.throws(() => generate({ tag: "v0.10.0", sums, date: "today" }), /YYYY-MM-DD/);
});
