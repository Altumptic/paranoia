Draft, not posted.

# Launch kit

Drafts for telling people about Terrako: positioning, wording, announcement texts, answers to hard questions, a demo plan, outreach targets, measurement and the order of work. Nothing here has been posted, sent or published. Every file lists its sources at the bottom and says what to re-check before use.

Read [checklist.md](checklist.md) first. It says what must be true before anything is posted. Do not post while a blocker in it is open.

| File | What it is |
| --- | --- |
| [checklist.md](checklist.md) | Ordered pre-launch checklist, owner-only actions, posting order |
| [positioning.md](positioning.md) | Audience, problem, at most three measured differentiators, what we do not claim |
| [messaging.md](messaging.md) | One-liner, 30-word, 100-word and tweet-length text; vocabulary |
| [faq.md](faq.md) | Honest answers to the hard questions |
| [demo-storyboard.md](demo-storyboard.md) | 60-90 second screencast and 20-second GIF plan |
| [outreach.md](outreach.md) | Communities, newsletters, podcasts, conferences (verify each) |
| [metrics.md](metrics.md) | Privacy-respecting measurement; 30, 60, 90 day targets |
| [announcements/product-hunt.md](announcements/product-hunt.md) | Product Hunt fields, gallery and first comment |
| [announcements/show-hn.md](announcements/show-hn.md) | Show HN title and first comment |
| [announcements/reddit-reverseengineering.md](announcements/reddit-reverseengineering.md) | r/ReverseEngineering post |
| [announcements/reddit-malware.md](announcements/reddit-malware.md) | r/Malware post |
| [announcements/mastodon.md](announcements/mastodon.md) | Mastodon posts |
| [announcements/linkedin.md](announcements/linkedin.md) | LinkedIn post |
| [announcements/x-thread.md](announcements/x-thread.md) | X thread |
| [announcements/release-announcement.md](announcements/release-announcement.md) | Template tied to [.github/release-notes.md](../../.github/release-notes.md) |
| [announcements/blog-post.md](announcements/blog-post.md) | Technical post: checking decompiler output against a processor |

## Rules for everything in this folder

- Only measured claims, each traceable to a file in this repository. If a number cannot be traced, it is left out or marked TODO-VERIFY.
- No superlatives, no "replaces IDA or Ghidra", no audit or certification claims (the project has none: AUDIT:NONE), nothing disparaging about other tools. The four words the Product Security Baseline forbids are listed in [docs/PSB.md](../PSB.md); `scripts/release.mjs check` scans this folder for them.
- Limits go next to strengths, in the same text.
- Nothing may load remote resources, trackers, analytics or web fonts.
- Brand: [docs/BRAND.md](../BRAND.md).

Known drift to fix or re-check before any text is copied out: the README speed sentence (`notepad.exe` 45 ms, `shell32.dll` about a second) has no source file in the repository, so it is not used here; C·SSA has been the default x86 view on main since #64, so check that the release you link contains it (see [positioning.md](positioning.md)).

## Sources

- [../BRAND.md](../BRAND.md)
- [../PSB.md](../PSB.md)
- [../../scripts/release.mjs](../../scripts/release.mjs) (forbidden-word scan)
