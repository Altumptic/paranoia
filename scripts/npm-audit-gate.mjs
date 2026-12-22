// CI gate for `npm audit`: any known advisory fails the build, except the ones listed in
// ACCEPTED below. Each accepted advisory carries a reason and an expiry date (PSB §12:
// an exception without an expiry date is a violation); once a date passes the advisory
// fails the build again, which forces a review. Keep docs/PSB.md in sync with this list.
//
//   cd apps/desktop && node ../../scripts/npm-audit-gate.mjs

import { spawnSync } from "node:child_process";

/** advisory id -> { pkg, reason, until } */
const ACCEPTED = {
  "GHSA-g3hv-75wg-m249": {
    pkg: "minimatch",
    until: "2027-01-31",
    reason:
      "minimatch < 11.0.1 (DoS through glob amplification) is used only by electron-builder's packaging tools " +
      "(@electron/asar, @electron/universal, dir-compare, filelist) with fixed glob patterns from our own " +
      "package.json. The app has no runtime dependencies and app.asar contains no node_modules (PSB-EX-4). " +
      "Re-checked 2026-12-12: minimatch 11.0.12 is published, but it is a major version the packaging tools do not accept.",
  },
};

// node-tar (22 advisories, all in 7.5.24, the version electron-builder pins; the fix is tar 8, a major version the
// packaging tools do not support). Same analysis for all of them.
const TAR = {
  pkg: "tar",
  until: "2027-01-31",
  reason:
    "node-tar <= 8.0.1 (archive extraction and parsing flaws: symlink escapes, PAX header injection, resource use) is " +
    "pinned to 7.5.24 by electron-builder (app-builder-lib, node-gyp); the fixed 8.x is a major version they do not " +
    "accept. It runs only on the build machine: app-builder-lib packs the Linux archives it makes itself and unpacks " +
    "the Electron and Node archives it downloads from their release servers over HTTPS; nothing is extracted from a " +
    "file the app or a user opens. The app has no runtime dependencies and app.asar contains no node_modules " +
    "(PSB-EX-7).",
};
for (const id of ["GHSA-25mm-r35j-6hgm", "GHSA-mhqm-9wj8-w7r4", "GHSA-jmj2-9c5q-vw73", "GHSA-hqgx-p3r3-2cfg", "GHSA-gvrf-jx37-rjv5", "GHSA-6wwr-g865-f46r", "GHSA-4pf9-5fpx-xmr6", "GHSA-3wwj-8j6r-q339", "GHSA-98v3-7xjr-fg83", "GHSA-wpwg-r92p-fjjh", "GHSA-rgjp-p5j7-w36x", "GHSA-qv2w-fc3h-pm27", "GHSA-p96f-8xj2-g85p", "GHSA-mpg7-vg3p-wc3m", "GHSA-ffhw-4r4q-5cwv", "GHSA-7c32-79xj-j3jp", "GHSA-xm6h-2993-3ch9", "GHSA-9hmx-4f52-v64x", "GHSA-9239-v992-p74f", "GHSA-5qxq-cgm8-6j7r", "GHSA-343g-5v7x-x325", "GHSA-72fp-85cc-g945"]) ACCEPTED[id] = TAR;
// minimatch.escape() output (a second advisory in the package PSB-EX-4 covers): the packaging tools do not call escape().
for (const id of ["GHSA-c859-jr93-m5j4"]) {
  ACCEPTED[id] = {
    pkg: "minimatch",
    until: "2027-01-31",
    reason:
      "minimatch.escape() returns text that matches more or less than its input. The packaging tools that use " +
      "minimatch (@electron/asar, @electron/universal, dir-compare, filelist) do not call escape(); they match fixed " +
      "glob patterns from our own package.json (PSB-EX-4). The app has no runtime dependencies.",
  };
}

// glob 7.2.3 (used by @electron/asar and, through rimraf, by electron-winstaller): an absolute `ignore` pattern is bypassed when
// the root path contains braces. The fix is glob 14, a major version those tools do not accept.
ACCEPTED["GHSA-c6wh-w8c3-cv3g"] = {
  pkg: "glob",
  until: "2027-01-31",
  reason:
    "glob <= 14.0.5 skips an absolute `ignore` pattern when the root or cwd path contains braces. The copy in the " +
    "lockfile is 7.2.3, used at build time by @electron/asar and rimraf (electron-winstaller) with fixed patterns from " +
    "our own configuration; the fixed glob 14 is a major version they do not accept. The app has no runtime " +
    "dependencies and app.asar contains no node_modules (PSB-EX-8).",
};

// plist 3.1.0 (pinned exactly by app-builder-lib; ^3 by @electron/osx-sign and @electron/universal): deep recursion in the binary
// property-list parser. The fix is plist 5.0.1, a major version (ESM only from 5) that these tools do not accept.
ACCEPTED["GHSA-rwwr-mcmf-whxp"] = {
  pkg: "plist",
  until: "2027-01-31",
  reason:
    "plist <5.0.1 recurses without a limit when it parses a crafted binary property list. The copy in the lockfile is " +
    "3.1.0, used on the build machine by app-builder-lib, @electron/osx-sign and @electron/universal to read and write " +
    "the Info.plist and entitlements of the Electron bundle and of our own configuration; nothing a user opens is " +
    "parsed with it. The fixed 5.x is a major version (ESM only) they do not accept. The app has no runtime " +
    "dependencies and app.asar contains no node_modules (PSB-EX-10).",
};

const today = new Date().toISOString().slice(0, 10);
const r = spawnSync("npm", ["audit", "--json"], { encoding: "utf8", shell: process.platform === "win32", maxBuffer: 64 * 1024 * 1024 });
let report;
try {
  report = JSON.parse(r.stdout);
} catch {
  console.error("npm audit did not return JSON:\n" + (r.stdout || "") + (r.stderr || ""));
  process.exit(2);
}
if (report.error) {
  console.error("npm audit failed: " + (report.error.summary ?? JSON.stringify(report.error)));
  process.exit(2);
}

/** Every advisory in the report, once, with the packages it hits. */
const advisories = new Map();
for (const [name, v] of Object.entries(report.vulnerabilities ?? {})) {
  for (const via of v.via ?? []) {
    if (typeof via !== "object") continue; // a pointer to another vulnerable package
    const id = (via.url ?? "").split("/").pop() || via.source;
    const a = advisories.get(id) ?? { id, title: via.title, severity: via.severity, url: via.url, packages: new Set() };
    a.packages.add(name);
    advisories.set(id, a);
  }
}

let failed = 0;
for (const a of advisories.values()) {
  const ok = ACCEPTED[a.id];
  const pkgs = [...a.packages].join(", ");
  if (ok && today <= ok.until) {
    console.log(`accepted until ${ok.until}: ${a.id} (${a.severity}) ${a.title} — ${pkgs}\n  ${ok.reason}`);
  } else {
    failed++;
    console.error(`${ok ? `EXPIRED ${ok.until}` : "FAIL"}: ${a.id} (${a.severity}) ${a.title} — ${pkgs}\n  ${a.url}`);
  }
}
const total = report.metadata?.vulnerabilities?.total ?? 0;
console.log(`\n${advisories.size} advisories (${total} affected packages): ${advisories.size - failed} accepted, ${failed} blocking`);
process.exit(failed ? 1 : 0);
