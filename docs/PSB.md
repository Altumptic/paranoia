# Strata (Altumptic Product Security Baseline): Terrako

Terrako is in class C, local-first tooling (a reverse-engineering tool, offline, no account). Class C requires PSB-Core plus supply chain. This page records how each requirement is met, with evidence, and lists every exception with an expiry date.

Status key: ✅ met · ⚠️ met with an exception · ➖ not applicable to class C · ❌ not met

Claim: **Built to Strata 1.1, class C, self-assessed on 2026-12-18**, with the exceptions listed below. Strata (<https://altumptic.com/standards>) is the Altumptic Product Security Baseline; 1.1 has been final since 2026-12-10. Nobody independent has audited this page.

## Labels

`PSB-C` · `EARLY` · `SIGNED` · `ATTESTED` · `SBOM` · `NO-TELEMETRY` · `LOCAL-FIRST` · `AUDIT:NONE` · `DISCLOSURE:OK`

`EARLY` is the version label of a 0.y.z release: only the latest release is supported ([SECURITY.md](../SECURITY.md#supported-versions)). `SIGNED` means signed checksums: `SHA256SUMS` carries a Sigstore keyless signature whose identity is this repository's release workflow (see [VERIFY.md](VERIFY.md)). The Windows executables themselves are **not** Authenticode-signed yet (exception PSB-EX-1), and the macOS builds are ad-hoc signed rather than Developer ID-signed and notarised (exception PSB-EX-5).

## 0. Principles

| | Requirement | Status | Evidence |
| --- | --- | --- | --- |
| P1 | Open by default | ✅ | All code Apache-2.0 in this repository; no closed components |
| P2 | Least data | ✅ | No telemetry, no accounts, no network by itself; the only user-started connections are the update check, the optional assistant and a GDB server you connect the debugger to ([SECURITY-DESIGN.md § Network](SECURITY-DESIGN.md#network)) |
| P3 | Prove, don't claim | ✅ | Signed checksums, attestations, SBOM, tests named in [SECURITY-DESIGN.md](SECURITY-DESIGN.md) |
| P4 | Fail closed | ✅ | Untrusted IPC senders, unchosen file paths and declined confirmations are refused, never bypassed |
| P5 | Authorized scope only | ✅ | A tool for analysing software you are allowed to analyse; the debugger only starts programs the user chooses and warns before every start |
| P6 | Name the limits | ✅ | Known limits and non-goals in [SECURITY-DESIGN.md](SECURITY-DESIGN.md); roadmap lists what is missing |

## 2. Cryptography and data protection

| Requirement | Status | Notes |
| --- | --- | --- |
| Allowed algorithms only | ✅ | SHA-256 for identity and integrity; Sigstore (ECDSA P-256 with Fulcio, justified by the Sigstore ecosystem) for signatures. MD5 / SHA-1 are displayed for file identification only, never for a security decision |
| Keys and secrets | ➖ | The product holds no keys of its own. The optional AI assistant can store the user's own API key, encrypted with the OS keystore (`safeStorage`) and never exposed to the page. CI uses OIDC tokens for signing; the optional Authenticode certificate would live in GitHub encrypted secrets |
| Data at rest | ➖ | Only the user's own annotations and recent-file list, stored locally ([data stored](SECURITY-DESIGN.md#data-stored)) |
| Data in transit | ➖ | No network traffic unless the user connects the debugger to a GDB server (confirmed in a native dialog, [§ Remote debugging](SECURITY-DESIGN.md#remote-debugging)), presses Check for updates (one request to the GitHub release list, [§ Update check](SECURITY-DESIGN.md#update-check)) or configures the optional AI assistant: loopback by default, `https://` otherwise, with native consent ([SECURITY-DESIGN.md § AI assistant](SECURITY-DESIGN.md#ai-assistant)). The MCP server (`paranoia mcp`) uses stdio only ([SECURITY-DESIGN.md § MCP server](SECURITY-DESIGN.md#mcp-server)) |

Where reports go: vulnerabilities, corrections and fake sites or apps to **altumptic@gmail.com** (PGP for exploit details; see [SECURITY.md](../SECURITY.md)), bugs and feature requests to GitHub issues. Terrako collects no usage data, so there are no analytics to send anywhere.

MD5 and SHA-1 appear in the program only to identify files (the hashes and the import hash that other tools and databases use, such as VirusTotal); nothing is signed, authenticated or protected with them. Everything the project signs or verifies uses SHA-256 and Sigstore.

## 3. Release authenticity

| Requirement | Status | Evidence |
| --- | --- | --- |
| `SHA256SUMS` | ✅ | Publish job, `.github/workflows/ci.yml` |
| Signed checksums, published identity | ✅ | `SHA256SUMS.sigstore.json` (cosign keyless, Rekor log); identity documented in [VERIFY.md](VERIFY.md) |
| Provenance | ✅ | `actions/attest-build-provenance` for every package and `SHA256SUMS` |
| SBOM | ✅ | CycloneDX JSON for Rust crates and npm packages, attached to the release and attested (v0.5.1's SBOM lacked the npm packages; fixed from v0.6.0) |
| Security changes in release notes | ✅ | Release checklist below |
| Windows Authenticode | ⚠️ | PSB-EX-1 |
| macOS Developer ID signing and notarisation | ⚠️ | PSB-EX-5 |

## §14: versions and releases

| Rule | Status | Evidence |
| --- | --- | --- |
| Semantic Versioning, pre-releases as `-rc.N` | ✅ | `scripts/release.mjs check` |
| One version everywhere (tag, file names, `--version`, About, README) | ✅ | From 0.10.0-rc.2 the files carry the candidate suffix and `scripts/release.mjs check --tag` fails the release when the tag differs. 0.10.0-rc.1, published earlier, says `0.10.0` inside |
| Pre-releases are never "Latest"; an update never offers one to a stable user | ✅ | `scripts/release.mjs`, `electron/update.test.cjs` |
| Stable means checked (14 / 7 / 1 day candidate, no open Critical or High) | ➖ | Early (0.y.z) line: no Stable release yet |
| Releases are built and signed by CI from a signed tag | ⚠️ | CI builds, signs and attests every file from the tag (`ci.yml` publish job; nothing is uploaded by hand). The tags are annotated but not cryptographically signed. PSB-EX-9 |
| Honest, dated notes; no silent security fixes | ✅ | CHANGELOG, release notes template |
| Nothing is deleted | ✅ | A bad release is withdrawn with a notice |
| Support table with real dates | ✅ | [SECURITY.md](../SECURITY.md#supported-versions) |
| Response targets (Critical 72 h / 7 days, High 7 / 30 days, Medium 90 days) | ✅ | [SECURITY.md](../SECURITY.md#what-you-can-expect) |
| Marketing words forbidden by the baseline ("military-grade", "unhackable", "100% anonymous", "AI-secured") | ✅ | Not used anywhere in the repository; checked by `scripts/release.mjs check` |

## 5. Hardened surfaces (desktop)

| Requirement | Status | Evidence |
| --- | --- | --- |
| Minimal OS permissions, explained | ✅ | No admin rights, all permission requests denied ([SECURITY-DESIGN.md § OS permissions](SECURITY-DESIGN.md#os-permissions)) |
| Auto-update only from a signed channel | ➖ | No auto-update. A user-started check tells you a newer release exists and opens its page; download and verification stay manual |
| No debug builds on stable | ✅ | DevTools disabled in packaged builds; Electron fuses disable `RunAsNode`, `NODE_OPTIONS`, `--inspect`; asar integrity enforced |
| CSP without eval | ⚠️ | `script-src 'self' 'wasm-unsafe-eval'`, no `'unsafe-eval'`, no inline script (PSB-EX-2 for `'wasm-unsafe-eval'`) |
| Renderer isolation | ⚠️ | Sandbox, `contextIsolation`, no Node integration, sender checks on every IPC handler, file allow-list, native confirmations; Electron's extra `file://` privileges kept (PSB-EX-3) |

## 6. Privacy

| Requirement | Status | Notes |
| --- | --- | --- |
| Data inventory | ✅ | [SECURITY-DESIGN.md § Data stored](SECURITY-DESIGN.md#data-stored) |
| No silent PII | ✅ | The recent-files list stores full paths locally; this is stated in the inventory |
| No analytics SDKs | ✅ | None in the dependency tree (see SBOM) |
| Export / delete | ✅ | Delete the app's data folder: `%APPDATA%\Paranoia` on Windows, `~/.config/Paranoia` on Linux, `~/Library/Application Support/Paranoia` on macOS |

## 7. Secure development lifecycle

| Requirement | Status | Evidence |
| --- | --- | --- |
| Threat model | ✅ | [SECURITY-DESIGN.md](SECURITY-DESIGN.md) (not required for class C, provided anyway) |
| Pinned dependencies | ✅ | `Cargo.lock`, `package-lock.json`; GitHub Actions pinned to commit SHAs |
| Audit in CI, critical CVEs block release | ✅ | `audit` job: `cargo audit`, and `npm audit` through `scripts/npm-audit-gate.mjs` (any advisory fails; accepted ones carry an expiry date, see PSB-EX-4, PSB-EX-7, PSB-EX-8 and PSB-EX-10); the publish job depends on it |
| CI secrets short-lived | ✅ | Signing and attestations use OIDC; release job has the only write permissions |
| Second pair of eyes on security diffs | ⚠️ | Single-maintainer project: security-relevant changes are recorded in commit messages and release notes (founder sign-off) |
| Negative tests for untrusted input | ✅ | Noise and mutation tests in `paranoia-core` (decoders, loaders, type and `.pat` parsers) |

## 8. Vulnerability disclosure

| Requirement | Status | Evidence |
| --- | --- | --- |
| Policy and `security.txt` | ✅ | <https://altumptic.com/security>, <https://altumptic.com/.well-known/security.txt> (Terrako is in scope) |
| Contact with current PGP key | ✅ | [SECURITY.md](../SECURITY.md) |
| GitHub Security Advisories for OSS | ✅ | Private vulnerability reporting is enabled on the repository (checked 2026-12-18); email stays available ([SECURITY.md](../SECURITY.md)) |

## Exceptions

| ID | Deviation | Why | Compensating control | Expires |
| --- | --- | --- | --- | --- |
| PSB-EX-1 | Windows executables are not Authenticode-signed | No code-signing certificate yet ([SIGNING.md](SIGNING.md)) | `SHA256SUMS` + Sigstore signature + GitHub attestations; stated on the README and in every release | 2027-04-30 |
| PSB-EX-2 | CSP allows `'wasm-unsafe-eval'` | The browser build runs the engine as WebAssembly; the directive allows compiling WebAssembly only, not JavaScript `eval` | No `'unsafe-eval'`, no inline script; the desktop app uses the native engine | 2027-04-30 (review: split desktop and web CSP) |
| PSB-EX-3 | Electron fuse `grantFileProtocolExtraPrivileges` left on | The app is loaded from `file://` and starts workers from it | Navigation blocked, no remote content, CSP; plan: move to a custom `app://` protocol | 2027-04-30 |
| PSB-EX-4 | `npm audit` accepts GHSA-g3hv-75wg-m249 (minimatch < 11.0.1, moderate, DoS through glob amplification) | Only electron-builder's packaging tools (`@electron/asar`, `@electron/universal`, `dir-compare`, `filelist`) use it, with fixed glob patterns from our own `package.json`; upstream pins minimatch 3 / 5 / 9, which have no fix. The app has no runtime dependencies and `app.asar` contains no `node_modules` (checked: 34 own files). Re-checked 2026-12-12: minimatch 11.0.12 exists but is a major version the tools do not accept | The gate script fails on every other advisory and on this one after the expiry date; Dependabot proposes electron-builder updates | 2027-01-31 |
| PSB-EX-5 | macOS builds are ad-hoc signed, not Developer ID-signed or notarised | No Apple Developer Program membership / Developer ID certificate yet ([SIGNING.md](SIGNING.md)); CI signing and notarisation are wired but gated on secrets | `SHA256SUMS` + Sigstore signature + GitHub attestations cover the `.dmg`/`.zip`; the Gatekeeper limitation is stated in the README and [VERIFY.md](VERIFY.md); the app runs after the user allows it once | 2027-04-30 |
| PSB-EX-7 | `npm audit` accepts 22 node-tar advisories (tar <= 8.0.1: symlink escapes, PAX header injection, resource use; GHSA-xm6h-2993-3ch9 and GHSA-9hmx-4f52-v64x, unbounded memory use on a crafted archive, added 2026-12-02; three more, GHSA-9239-v992-p74f, GHSA-5qxq-cgm8-6j7r and GHSA-343g-5v7x-x325, added 2026-12-09) and minimatch's `escape()` advisory GHSA-c859-jr93-m5j4 | electron-builder pins tar 7.5.24 (fix: tar 8, a major version `app-builder-lib` and `node-gyp` do not accept) and uses minimatch only for fixed patterns. tar runs on the build machine only: it packs archives the build makes and unpacks the Electron and Node archives downloaded over HTTPS from their release servers; nothing is extracted from a file the app or a user opens. The app has no runtime dependencies and `app.asar` contains no `node_modules`. Re-checked 2026-12-12: tar 8.1.7 exists but `app-builder-lib` and `node-gyp` do not accept it | The gate script fails on every other advisory and on these after the expiry date; Dependabot proposes electron-builder updates; `cross-spawn` (critical, Windows batch-file injection) was fixed by updating the lockfile | 2027-01-31 |
| PSB-EX-8 | `npm audit` accepts the `glob` advisory GHSA-c6wh-w8c3-cv3g (an absolute `ignore` pattern is skipped when the root path contains braces) | The lockfile has glob 7.2.3, used by `@electron/asar` and (through `rimraf`) `electron-winstaller`; the fix is a new major version (glob 15.0.3 on 2026-12-12; glob 14 per the advisory), which they do not accept. Both run on the build machine with fixed patterns from our own configuration; the app has no runtime dependencies and `app.asar` contains no `node_modules` | The gate script fails on every other advisory and on this one after the expiry date; Dependabot proposes electron-builder updates | 2027-01-31 |
| PSB-EX-9 | Release tags are not cryptographically signed | No maintainer signing key is set up yet | `main` accepts only signed commits through reviewed pull requests; every release file carries a Sigstore-signed checksum and a build attestation that name the workflow and commit | 2027-04-30 |
| PSB-EX-10 | `npm audit` accepts the `plist` advisory GHSA-rwwr-mcmf-whxp (uncontrolled recursion in the binary property-list parser, published 2026-12-21) | The lockfile has plist 3.1.0, pinned exactly by `app-builder-lib` and required as ^3 by `@electron/osx-sign` and `@electron/universal`; the fix is plist 5.0.1, a new major version (ESM only) they do not accept. It runs on the build machine and reads the property lists of the Electron bundle and of our own configuration; the app has no runtime dependencies and `app.asar` contains no `node_modules` | The gate script fails on every other advisory and on this one after the expiry date; Dependabot proposes electron-builder updates | 2027-01-31 |

An exception without an expiry date is a violation of the baseline; these are reviewed before every release.

## Release checklist

- [ ] PSB class and labels current on README
- [ ] No deprecated crypto on new paths
- [ ] `SHA256SUMS`, signature, attestations and SBOM present on the release (CI)
- [ ] Verify guide run on a clean machine
- [ ] Fail-closed behaviour covered (IPC checks, confirmations)
- [ ] No new telemetry or network access
- [ ] Limits, exceptions and audit status updated
- [ ] SECURITY.md contacts valid; `security.txt` not expired (expires 2027-10-23)
- [ ] README and release notes match the shipped version and capabilities
