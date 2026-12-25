Draft, not posted.

# Pre-launch checklist

Re-check before use: every item below on the day. State changes quickly (releases, open pull requests, advisories). Do not recommend or start a launch while any item in sections 1 and 2 is open.

## 1. What must be true first (blockers)

- [ ] A release exists that you want people to download, with notes (generated from [.github/release-notes.md](../../.github/release-notes.md)) and marked as latest. On 2026-12-23 the latest is 0.11.0, which must not be announced: its update check fails, it asks Google for a spelling dictionary at start, and the verification commands in its notes name the old repository. The next release fixes all three.
- [ ] Installers verified, not only built: `sha256sum -c SHA256SUMS --ignore-missing`, `cosign verify-blob`, and `gh attestation verify` run by a human on at least one file per platform ([../VERIFY.md](../VERIFY.md)). The audit ran the checksum step only.
- [ ] The Linux and macOS packages started by hand once by someone, ideally one person per platform, since CI only starts them ([../../README.md](../../README.md) Limits).
- [ ] README and the project site are honest and match the release: the stale "no tagged release" sentence, the hard-coded v0.9.0 CLI example, the x86/x64-only pseudocode sentence, the unsourced speed sentence, the "browser build" wording and the two-versus-three network paths are corrected. These are in files outside this folder and belong to other work.
- [ ] The release you announce contains C·SSA as the default x86 view (merged to main in #64). README, STANDARDS, ROADMAP and VERIFICATION say so.
- [ ] Advisory exceptions are current: every exception in [../PSB.md](../PSB.md) has a future expiry date and still describes reality (PSB-EX-1 Windows signing, PSB-EX-5 macOS), and Dependabot and security advisories are triaged.
- [ ] The altumptic.com comparison page follows the same measured-claims rule before it is linked (not checked here; it is outside this repository).
- [ ] A security contact that works: the notes in [../../SECURITY.md](../../SECURITY.md) say a mailbox does not receive mail yet. Confirm what the preferred first channel is before announcing to a security audience.
- [ ] Every draft in this folder is re-read against its Sources at the release's tagged commit, and each TODO-VERIFY is resolved or removed.
- [ ] `node scripts/release.mjs check` passes with this folder present (it scans for forbidden words).

## 2. Strongly recommended before posting

- [ ] Social preview image uploaded (flat brand colours from [../BRAND.md](../BRAND.md)).
- [ ] A short top-of-README "what it is, for whom, install in a minute" section.
- [ ] Demo video or GIF made from [demo-storyboard.md](demo-storyboard.md), sample hash recorded.
- [ ] A way to receive questions that is not a security channel (Discussions or a clear issues policy).

## 3. What only the owner can do

- Decide to launch, and post: the owner's own accounts only; no one posts on the owner's behalf.
- Change repository settings: social preview, topics, Discussions, branch protection.
- Merge pull requests (including #64) and cut releases and tags.
- Obtain signing: Windows code-signing and an Apple Developer ID, if wanted; add repository secrets.
- Create accounts at package managers or other services, and submit packages.
- Make the security mailbox work, or confirm the channel.
- Read the rules of each venue and decide whether the self-promotion limits allow a post ([outreach.md](outreach.md)).
- Answer comments and issues in the first days.

## 4. Order to post in

1. Release published, verified, notes final (section 1 done).
2. Technical write-up on a page the owner controls: [announcements/blog-post.md](announcements/blog-post.md).
3. Release announcement on the GitHub release page itself: [announcements/release-announcement.md](announcements/release-announcement.md).
4. Mastodon and LinkedIn: [announcements/mastodon.md](announcements/mastodon.md), [announcements/linkedin.md](announcements/linkedin.md).
5. Product Hunt, on a different day from Show HN: [announcements/product-hunt.md](announcements/product-hunt.md).
6. Show HN on a weekday when the owner can answer for several hours: [announcements/show-hn.md](announcements/show-hn.md).
7. r/ReverseEngineering only after reading its rules: [announcements/reddit-reverseengineering.md](announcements/reddit-reverseengineering.md).
8. X thread: [announcements/x-thread.md](announcements/x-thread.md).
9. Newsletters, podcasts and conferences: [outreach.md](outreach.md), after the first reactions show what people ask.
10. Start collecting the numbers in [metrics.md](metrics.md) on day one, and apply its decision rules.

Do not post the same text everywhere on the same day without being able to answer it. Do not reply to criticism with claims that are not in the repository; fix the repository and say so.

## Sources

- [../../.github/release-notes.md](../../.github/release-notes.md)
- [../VERIFY.md](../VERIFY.md)
- [../PSB.md](../PSB.md)
- [../../SECURITY.md](../../SECURITY.md)
- [../../README.md](../../README.md)
- [../RELEASING.md](../RELEASING.md)
- [../BRAND.md](../BRAND.md)
