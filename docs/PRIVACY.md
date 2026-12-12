# Privacy and accessibility

## Privacy

Paranoia is local-first: it works on your computer and has no account, no telemetry and no analytics.

| What | Where it is | Notes |
| --- | --- | --- |
| The files you open | Read from where they are; never uploaded | The browser build analyses them in WebAssembly in the page |
| Names, comments, types you set | A local database in the app's data folder, per file hash | Windows `%APPDATA%\Paranoia`, Linux `~/.config/Paranoia`, macOS `~/Library/Application Support/Paranoia`. Delete the folder to remove everything |
| The recent-files list | The same folder; it holds full paths | Stated in [SECURITY-DESIGN.md](SECURITY-DESIGN.md#data-stored) |
| Display preferences (theme, interface size, reduced motion) | The page's local storage | Never leaves the computer |
| The AI assistant | Off until you set a server | Sends only what you ask it about, to the server you chose |
| Update check | Only when you choose Help → Check for updates | One request to GitHub; no identifier is sent |

There is nothing to opt out of, so there are no "reports" to send to the project: no usage statistics, no crash reports. To tell the project something, see [SECURITY.md](../SECURITY.md#where-to-send-what) (vulnerabilities, corrections and fake copies go to altumptic@gmail.com; bugs go to GitHub issues).

Not claimed: GDPR, NIS2 or Cyber Resilience Act compliance. Because the program holds no personal data of anyone but you, on your own machine, most of their duties on a data controller do not apply, but nobody has assessed that.

## Accessibility

What exists: every action has a keyboard path (command palette, menu shortcuts, `Tab` and `Esc` in dialogs), dialogs have roles and labels, light and dark themes follow the system, the interface size can be raised to 140 % and motion can be reduced (View → Preferences). A high-contrast option (View → Preferences, and on by default when the system asks for more contrast) moves text and neutrals to at least 7:1 and draws a 3 px focus outline. A test (`apps/desktop/scripts/contrast.test.mjs`, run in CI) measures the WCAG 2.2 contrast ratios of the colour tokens in the light, dark and high-contrast themes: text, syntax and status colours at 4.5:1 on the flat surfaces and on the tinted rows the views paint (selected row, function header, badges), field outlines and graph edges at 3:1, and it checks that colours with different meanings (graph edges, danger and accent, call and return) stay apart under simulated protanopia, deuteranopia and tritanopia. Another test (`scripts/colors.test.mjs`) keeps every colour in the token file. These are measured ratios of the token pairs, not a claim of WCAG conformance; the tables are in [BRAND.md](BRAND.md).

What is missing: no screen-reader audit; in the standard themes the debugger's current-instruction row (a 22 % warning tint) lowers grey operands to 3.99:1 in light and 3.16:1 in dark (pinned in the test); the graph view is visual only and tells branch edges apart by colour alone; and no localisation (the interface is English). These are listed in the [roadmap](ROADMAP.md).
