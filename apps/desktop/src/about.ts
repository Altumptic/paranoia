/** What Help → About says about the program, its parts and the standards it is measured against. */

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
export const REPORT_EMAIL = "altumptic@gmail.com";

export const DESCRIPTION =
  "Terrako opens PE, ELF and Mach-O programs and raw firmware images, disassembles them, recovers functions and cross-references, " +
  "and writes pseudocode for x86, x64, AArch64 and Thumb-2. Everything runs on your machine.";

/** Formerly Paranoia; the name from terra, earth, and terracotta (stress on the second syllable: te-RRA-ko). */
export const NAME_NOTE =
  "Terrako, formerly Paranoia. The name comes from the Latin terra, earth, and terracotta. Said te-RRA-ko, stress on the second syllable.";

export interface Standard {
  name: string;
  status: string;
  note: string;
}

/** Self-assessment, not certification. Kept in step with docs/STANDARDS.md and docs/PSB.md. */
export const STANDARDS: Standard[] = [
  {
    name: "Altumptic Strata 1.1 (Product Security Baseline)",
    status: "class C, self-assessed",
    note: "Signed checksums, build attestations, SBOM, no telemetry, local-first. Open exceptions (unsigned Windows files, ad-hoc signed macOS builds) are listed with expiry dates.",
  },
  {
    name: "ISO/IEC 25010 (product quality)",
    status: "self-assessed",
    note: "Pseudocode is checked by running it against the machine. On 3 000 random x86-64 functions the default view agrees with the processor on 99.6 %, and on gcc's output with no mismatch; compiled programs with calls and stack variables are only partly covered.",
  },
  {
    name: "Vulnerability handling (ISO/IEC 29147, 30111)",
    status: "followed",
    note: "A private reporting channel, response times and a supported-versions table in SECURITY.md.",
  },
  {
    name: "Secure development (ISO/IEC 27034 spirit)",
    status: "partly",
    note: "Reviewed changes, signed commits, dependency audits in CI. One maintainer: no independent audit yet.",
  },
  {
    name: "ISO/IEC 27001, 15408, ISO 9001",
    status: "not claimed",
    note: "These certify an organisation or a product evaluation, not source code.",
  },
];

export interface Credit {
  name: string;
  what: string;
  licence: string;
}

export const CREDITS: Credit[] = [
  { name: "Terrako contributors", what: "The program, engine and interface", licence: "Apache-2.0" },
  { name: "Altumptic", what: "Security baseline and release process the project follows", licence: "—" },
  { name: "The Terrako mark", what: "The sun over strata (assets/brand/terrako-mark.svg)", licence: "Apache-2.0" },
  { name: "Lucide", what: "Interface icons", licence: "ISC" },
  { name: "Inter, Source Serif 4, JetBrains Mono", what: "Typefaces", licence: "SIL OFL 1.1" },
  { name: "Electron", what: "Desktop shell", licence: "MIT" },
  { name: "React, Zustand, Vite", what: "Interface", licence: "MIT" },
  { name: "iced-x86, yaxpeax-arm, goblin, gimli, pdb, redb", what: "Disassembly, binary formats, debug information, storage", licence: "MIT / Apache-2.0 / BSD (see Cargo.lock)" },
];
