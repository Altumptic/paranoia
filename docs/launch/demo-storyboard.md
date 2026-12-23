Draft, not posted.

# Demo storyboard

Re-check before recording: every step below against the app of the release you show (menu names, keys, tab names); the sample's SHA-256 is noted; nothing on screen shows a path, user name or file from your own machine; the x86 pseudocode view that is the default at that release (C·SSA on main since #64; the line-based C view is one click away).

## Sample

The README screenshots are taken by [scripts/screenshots.cjs](../../scripts/screenshots.cjs) with `gzip` as the sample: the script serves a binary at `/sample.bin` and opens it under the name `gzip`. The script does not say which build of gzip it is, so the owner must record the exact file and its SHA-256 in the video description. TODO-VERIFY: which gzip binary was used for the committed screenshots. Do not use a malware sample in a public video.

The script drives the browser build of the interface. Record the desktop app instead and say so; the views and keys are the same ones listed in the README Keys table.

## Screencast, 60 to 90 seconds

Voice-over or captions, no music with licence questions, no cursor effects. Brand: flat colours only; use the app's own theme (settings menu, Preferences).

| Time | Shot | Say or caption |
| --- | --- | --- |
| 0-5 | Welcome screen (light theme), as in `docs/screenshots/welcome-light.png` | "Terrako: reverse engineering that stays on your machine." |
| 5-12 | Open the sample with `Ctrl O` (or drop the file). The "Про файл" (About the file) tab shows | "No sample upload, no account, no telemetry." |
| 12-22 | Function list on the left; click a function of moderate size. Switch with `Space` between listing and graph | "Listing and control-flow graph." |
| 22-35 | `Tab` or `F5` for pseudocode | "Pseudocode. Read it next to the listing." |
| 35-45 | `N` to rename a function, `;` to add a comment, `X` for cross references | "Names and comments are saved per file hash." |
| 45-58 | Analysis, Function memory: Learn this file, then open a second file and Recognise | "Names you set come back in related files, from a database on your computer." (Needs a second related file: use two builds of the same open-source program that you can name in the description.) |
| 58-70 | Terminal: `paranoia info sample`, `paranoia pseudo sample <function>` | "The same engine as a command-line tool." |
| 70-85 | Help, About, Standards tab | "No independent audit. Windows builds are unsigned. Verify downloads." (show docs/VERIFY.md commands) |

If the video runs over 90 seconds, cut the second-file step first.

## 20-second GIF

Silent, 1440x900 scaled down, under the size limit of the place it is posted (check that place).

1. 0-3 s: drop the sample, the "Про файл" tab appears.
2. 3-8 s: click a function, graph tab.
3. 8-14 s: pseudocode tab.
4. 14-20 s: `N`, type a name, Enter; the name appears in the list.

Add a one-line caption: "Local-first. No telemetry." Nothing else.

## Capture checklist

- Record on a clean profile so recent files and names from other work are not visible.
- Hide window titles that show paths.
- Re-take the README screenshots with the same script if the interface changed ([../../scripts/screenshots.cjs](../../scripts/screenshots.cjs), run by hand in CI).
- Host the video where the owner chooses; do not embed third-party players in the README or a site (they load remote resources). Link instead.

## Sources

- [../../scripts/screenshots.cjs](../../scripts/screenshots.cjs)
- [../../README.md](../../README.md) (Keys, Command line)
- [../FUNCTION-MEMORY.md](../FUNCTION-MEMORY.md)
- [../BRAND.md](../BRAND.md)
- [../VERIFY.md](../VERIFY.md)
