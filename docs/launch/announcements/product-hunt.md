Draft, not posted.

# Product Hunt

Re-check before posting: the release you link is the latest one, was made from a commit that has every screenshot feature, and its assets verify; the numbers still match [docs/VERIFICATION.md](../../VERIFICATION.md); Product Hunt's current rules and field limits ([how to build a product page](https://help.producthunt.com/en/articles/17834537-4-build-your-product-page), read on 2026-12-22). **Do not link 0.11.0**: its update check fails, it asks Google for a spelling dictionary at start, and the verification commands in its notes name the old repository. The owner posts, from their own account.

## Fields

| Field | Limit | Text |
| --- | --- | --- |
| Name | 40 | Terrako |
| Tagline | 60 | Offline reverse engineering for files you cannot upload |
| Link | | https://github.com/Altumptic/Terrako |
| Topics | 3 | Open Source, Security, Developer Tools (pick from the site's list) |
| Pricing | | Free |

Description (limit 500):

> Terrako is an open-source reverse-engineering app for Windows, Linux and macOS. Open a PE, ELF, Mach-O or firmware file to read its code as a listing, a graph or C-like pseudocode, and compare two versions function by function. Names you give come back in related files. No account, no telemetry; your file stays on your computer. We test the pseudocode against a real processor and publish the failures. Early release, not independently audited.

## Gallery

Built from the real screenshots by [make-gallery.py](../make-gallery.py), 1270x760:

1. [What a program is](../gallery/1-overview-dark.png)
2. [What a security update changed](../gallery/2-walkthrough-3-side-by-side.png)
3. [Pseudocode](../gallery/3-pseudocode-dark.png)
4. [Function memory](../gallery/4-walkthrough-4-recognised.png)
5. [Graph](../gallery/5-graph-dark.png)

Thumbnail, 240x240: [thumbnail-240.png](../gallery/thumbnail-240.png). A video is optional: [demo-storyboard.md](../demo-storyboard.md).

## First comment

Hi, I make Terrako.

It is for a situation many security people know: you have a program to take apart, and you may not upload it anywhere because it came from a customer or a case.

An example of what it does. Ubuntu shipped a security fix for gzip. I opened the old and the new program in Terrako, without the source. It matched 75 functions and showed that 4 changed. In the pseudocode you can see the fix: two tables are now cleared before use, because another function had left its data in them. The steps, file hashes and screenshots are here, so you can repeat it: https://github.com/Altumptic/Terrako/blob/main/docs/WALKTHROUGH.md

What I would like you to know before you download it:

- It is an early release and nobody has audited it independently.
- The Windows files are not signed with a Microsoft-trusted certificate, so SmartScreen may warn. The macOS app is not notarised, so you have to allow it by hand. The checksums are signed with Sigstore, and the README shows how to check them.
- The pseudocode is a reading aid. We run it against a real processor and QEMU: of 810 000 small functions compiled by gcc for nine processor targets, none differ and 12 376 (1.5 %) could not be compared. Real programs are harder than that. Keep the listing next to it.
- There is an optional AI assistant. It is off until you choose a server, and then it sends decompiled text to that server. It works with local models too.

I would like to hear where it fails: a file it reads wrongly, or a step that confused you. Issues are open on GitHub.

## Do not

- Ask for upvotes, in the post, in messages or anywhere else. Ask for feedback.
- Answer with claims that are not in the repository.

## Before the day

- Posts can be scheduled up to 30 days ahead and start at midnight Pacific time. Choose a day when you can answer comments.
- Try the download once on each system as a stranger would, from the link in the post.

## Sources

- [../../../README.md](../../../README.md)
- [../../WALKTHROUGH.md](../../WALKTHROUGH.md)
- [../../VERIFICATION.md](../../VERIFICATION.md)
- [../../PRIVACY.md](../../PRIVACY.md)
- [../../VERIFY.md](../../VERIFY.md)
