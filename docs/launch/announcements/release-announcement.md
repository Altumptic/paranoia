Draft, not posted.

# Release announcement (template)

This is a template, not an announcement. Fill the placeholders from the release that exists on the day, never from memory. The GitHub release body is generated from [.github/release-notes.md](../../../.github/release-notes.md) (placeholders `{{tag}}` and `{{version}}`); this text should link to it, not repeat its tables.

Re-check before posting: the release exists and is not a draft; `SHA256SUMS` verifies and the asset list in the release matches the Downloads table in the release notes; the CHANGELOG section for the version is final; the x86 sentence is checked against the tagged commit (C·SSA is the default x86 view on main since #64; check that this release contains it); whether the release is marked pre-release.

## Template

Title: Paranoia {{version}}

Paranoia {{version}} is out: {{one sentence taken from the first lines of the CHANGELOG section for this version}}.

What changed (copy three items from [CHANGELOG.md](../../../CHANGELOG.md), unedited in meaning):
- {{item 1}}
- {{item 2}}
- {{item 3}}

Downloads and how to verify them: {{release URL}}. The release notes list every file and the verification commands. The checksums are signed with Sigstore and every file has a build attestation.

Known limits, always included:
- Early release: only the latest version is supported.
- No independent audit.
- Windows files are not Authenticode-signed (SmartScreen may warn). macOS apps are ad-hoc signed and not notarised (Gatekeeper blocks the first launch).
- x86 pseudocode: {{state the default view and its measured agreement from docs/VERIFICATION.md at this tag}}. Read it next to the listing.

Full list: README Limits at {{tag}}.

## Notes

- If the release is a pre-release (for example an rc), say so in the first line and link the stable release as well.
- File names differ between desktop files (`{{version}}`) and CLI files (`{{tag}}`, with the leading v). Check the release page before writing any command.

## Sources

- [../../../.github/release-notes.md](../../../.github/release-notes.md)
- [../../../CHANGELOG.md](../../../CHANGELOG.md)
- [../../RELEASING.md](../../RELEASING.md)
- [../../VERIFY.md](../../VERIFY.md)
- [../../VERIFICATION.md](../../VERIFICATION.md)
