/** What Help → About says about the program, its parts and the standards it is measured against. */

import type { Key } from "./i18n";

const REPO = "https://github.com/Altumptic/Terrako";

export const LINKS = {
  repo: REPO,
  docs: `${REPO}/tree/main/docs`,
  architecture: `${REPO}/blob/main/docs/ARCHITECTURE.md`,
  verification: `${REPO}/blob/main/docs/VERIFICATION.md`,
  standards: `${REPO}/blob/main/docs/STANDARDS.md`,
  psb: `${REPO}/blob/main/docs/PSB.md`,
  security: `${REPO}/blob/main/SECURITY.md`,
  changelog: `${REPO}/blob/main/CHANGELOG.md`,
  releases: `${REPO}/releases`,
  issues: `${REPO}/issues`,
  roadmap: `${REPO}/blob/main/docs/ROADMAP.md`,
  verify: `${REPO}/blob/main/docs/VERIFY.md`,
  privacy: `${REPO}/blob/main/docs/PRIVACY.md`,
  altumptic: "https://altumptic.com/standards",
} as const;

/** Where vulnerability reports, corrections and reports of fake copies go (also in SECURITY.md). */
export const REPORT_EMAIL = "security@altumptic.com";

export const DESCRIPTION: Key = "about.desc";

/** Formerly Paranoia; the name from terra, earth, and terracotta (stress on the second syllable: te-RRA-ko). */
export const NAME_NOTE: Key = "about.nameNote";

export interface Standard {
  name: Key;
  status: Key;
  note: Key;
}

/** Self-assessment, not certification. Kept in step with docs/STANDARDS.md and docs/PSB.md. */
export const STANDARDS: Standard[] = [
  { name: "about.std.PSB.name", status: "about.std.PSB.status", note: "about.std.PSB.note" },
  { name: "about.std.ISO25010.name", status: "about.std.ISO25010.status", note: "about.std.ISO25010.note" },
  { name: "about.std.Vuln.name", status: "about.std.Vuln.status", note: "about.std.Vuln.note" },
  { name: "about.std.SDL.name", status: "about.std.SDL.status", note: "about.std.SDL.note" },
  { name: "about.std.Cert.name", status: "about.std.Cert.status", note: "about.std.Cert.note" },
];

export interface Credit {
  name: Key;
  what: Key;
  licence: string;
}

const LICENCES = ["Apache-2.0", "—", "Apache-2.0", "ISC", "SIL OFL 1.1", "MIT", "MIT", "MIT / Apache-2.0 / BSD (Cargo.lock)"];
export const CREDITS: Credit[] = [
  { name: "about.cr.Contributors.name", what: "about.cr.Contributors.what", licence: LICENCES[0] },
  { name: "about.cr.Altumptic.name", what: "about.cr.Altumptic.what", licence: LICENCES[1] },
  { name: "about.cr.Mark.name", what: "about.cr.Mark.what", licence: LICENCES[2] },
  { name: "about.cr.Lucide.name", what: "about.cr.Lucide.what", licence: LICENCES[3] },
  { name: "about.cr.Fonts.name", what: "about.cr.Fonts.what", licence: LICENCES[4] },
  { name: "about.cr.Electron.name", what: "about.cr.Electron.what", licence: LICENCES[5] },
  { name: "about.cr.React.name", what: "about.cr.React.what", licence: LICENCES[6] },
  { name: "about.cr.Libs.name", what: "about.cr.Libs.what", licence: LICENCES[7] },
];
