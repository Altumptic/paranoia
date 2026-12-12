# Privacy and accessibility

## Privacy

Paranoia is local-first: it works on your computer and has no account, no telemetry and no analytics.

| What | Where it is | Notes |
| --- | --- | --- |
| The files you open | Read from where they are; never uploaded | The browser build analyses them in WebAssembly in the page |
| Names, comments, types you set | A local database in the app's data folder, per file hash | Windows `%APPDATA%\Paranoia`, Linux `~/.config/Paranoia`, macOS `~/Library/Application Support/Paranoia`. Delete the folder to remove everything |
| The recent-files list | The same folder; it holds full paths | Stated in [SECURITY-DESIGN.md](SECURITY-DESIGN.md#data-inventory) |
| Display preferences (theme, interface size, reduced motion) | The page's local storage | Never leaves the computer |
| The AI assistant | Off until you set a server | Sends only what you ask it about, to the server you chose |
| Update check | Only when you choose Help → Check for updates | One request to GitHub; no identifier is sent |

There is nothing to opt out of, so there are no "reports" to send to the project: no usage statistics, no crash reports. To tell the project something, see [SECURITY.md](../SECURITY.md#where-to-send-what) (vulnerabilities, corrections and fake copies go to altumptic@gmail.com; bugs go to GitHub issues).

Not claimed: GDPR, NIS2 or Cyber Resilience Act compliance. Because the program holds no personal data of anyone but you, on your own machine, most of their duties on a data controller do not apply, but nobody has assessed that.

## Accessibility

What exists: every action has a keyboard path (command palette, menu shortcuts, `Tab` and `Esc` in dialogs), dialogs have roles and labels, light and dark themes follow the system, the interface size can be raised to 140 % and motion can be reduced (View → Preferences). A high-contrast option (View → Preferences, and on by default when the system asks for more contrast) moves text and neutrals to at least 7:1 and draws a 3 px focus outline. A test (`apps/desktop/scripts/contrast.test.mjs`, run in CI) measures the WCAG 2.2 contrast ratios of the colour tokens in the light, dark and high-contrast themes. These are measured ratios of the token pairs, not a claim of WCAG conformance: colours that views draw themselves, and hard-coded colours outside the tokens, are not covered.

What is missing: no screen-reader audit, the standard themes still have known shortfalls (placeholder and disabled text, decorative separators, and white text on the light Clay button measure below the usual thresholds; they are pinned in the test and fixed by high contrast), the graph view is visual only, and no localisation (the interface is English). These are listed in the [roadmap](ROADMAP.md).
