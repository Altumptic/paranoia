# Privacy and accessibility

## Privacy

Terrako is local-first: it works on your computer and has no account, no telemetry and no analytics.

| What | Where it is | Notes |
| --- | --- | --- |
| The files you open | Read from where they are; never uploaded | The browser build analyses them in WebAssembly in the page |
| Names, comments, types you set | A local database in the app's data folder, per file hash | Windows `%APPDATA%\Paranoia`, Linux `~/.config/Paranoia`, macOS `~/Library/Application Support/Paranoia`. Delete the folder to remove everything |
| The recent-files list | The same folder; it holds full paths | Stated in [SECURITY-DESIGN.md](SECURITY-DESIGN.md#data-stored) |
| Display preferences (theme, interface size, reduced motion) | The page's local storage | Never leaves the computer |
| The AI assistant | Off until you set a server | Sends only what you ask it about, to the server you chose |
| Update check | Only when you choose Help → Check for updates | One request to GitHub; no identifier is sent |

There is nothing to opt out of, so there are no "reports" to send to the project: no usage statistics, no crash reports. To tell the project something, see [SECURITY.md](../SECURITY.md#where-to-send-what) (vulnerabilities, corrections and fake copies go to security@altumptic.com or contact@altumptic.com, as SECURITY.md says; bugs go to GitHub issues).

Not claimed: GDPR, NIS2 or Cyber Resilience Act compliance. Because the program holds no personal data of anyone but you, on your own machine, most of their duties on a data controller do not apply, but nobody has assessed that.

## Accessibility

What exists: every action has a keyboard path (command palette, the settings menu that holds every command of the former menu bar, shortcuts, `Tab` and `Esc` in dialogs), dialogs have roles and labels, light and dark themes follow the system, the interface size can be raised to 140 % and motion can be reduced (Preferences). A high-contrast option (Preferences, and on by default when the system asks for more contrast) moves text and neutrals to at least 7:1 and draws a 3 px focus outline. The interface language is Ukrainian on a Ukrainian system, otherwise English (Preferences, Мова / Language changes it); `<html lang>` follows it. A test (`apps/desktop/scripts/contrast.test.mjs`, run in CI) measures the WCAG 2.2 contrast ratios of the colour tokens in the light, dark and the two high-contrast themes: every text token (`--text`, `--text-2`, `--text-addr`, `--accent-light`, the state colours and the six code colours) at 4.5:1 on the window, the work panel, the fields, hover and the selected row (the terracotta selection tint over the panel and over the window), the action colour's ink at 4.5:1 on the button fill, field outlines, graph edges and entropy bars at 3:1, and 7:1 for text in high contrast. It checks that colours with different meanings (graph edges, danger and accent, the code colours) are far enough apart in OKLab ΔE×100 in normal vision and under simulated protanopia, deuteranopia and tritanopia, with measured floors where the design fixes the colours: a floor against near-identical colours on small text, not proof that every reader tells them apart, which is why danger, protections and graph branches also carry an icon, a word, an arrowhead or a dash. A focused field changes width as well as colour (a 2 px accent ring). Other tests keep every colour in the token file (`scripts/colors.test.mjs`), keep the English and Ukrainian dictionaries in step and keep Latin UI text out of the components (`scripts/i18n.test.mjs`), and lint the components for missing accessible names and keyboard semantics (`scripts/a11y-lint.test.mjs`). These are measured ratios of the token pairs, not a claim of WCAG conformance; the tables are in [BRAND.md](BRAND.md).

What is missing: no screen-reader audit; two warning tints in the views lower code colours below 4.5:1 (pinned in the test at their measured floors, about 3.2:1 on the debugger's current-instruction row in light and 2.8:1 on the highlight of a clicked register, mnemonic or symbol in dark; the lists are in BRAND.md); and the interface has two languages only (Ukrainian and English). These are listed in the [roadmap](ROADMAP.md).
