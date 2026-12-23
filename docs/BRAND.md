# Brand

## Name

**Terrako** (formerly Paranoia), from the Latin *terra*, earth, and terracotta. It is said with the stress on the second syllable, te-RRA-ko.

## Mark

The mark is a sun rising over layers of earth. The arcs are strata, the circle is the dawn, and a horizon line sits under it. The colour is terracotta orange.

The canonical file is `assets/brand/terrako-mark.svg`, used exactly as supplied. In the interface it is the logo tile at the top left of the header (a terracotta tile with the arcs), next to the word "Terrako" set in Source Serif 4. **Gradient exception:** the mark and the app icon built from it contain one linear gradient (terracotta, light to deep) behind the layers. That is the only gradient in the brand; the rule below, flat colour only, applies to the interface itself and does not change.

## Principles

Terrako is a disassembler for ordinary people. The interface should be understandable, calm and pleasant: at first glance a person knows where they are and what they see.

- **Hierarchy before decoration.** One lighter work panel on a darker window; everything else sits directly on the window. No border around every block, no cards, no tiles with identical numbers, no gradients, sparkles, glows or emoji. Separation comes from space and from the `--line` hairline (7 % of the text colour).
- **Lots of air.** A 4 px grid (`--sp-1`..`--sp-6`); 28 px code rows; 56 px header.
- **One action colour.** Terracotta (`--accent`) is only the main action and the selection. There is one terracotta button per screen; every other button is an outline. Names, labels and links use the light accent (`--accent-light`).
- **Plain words.** Every label is Ukrainian and plain; the technical name (PIE, SHA-256, `sub_6A90`) is secondary grey text beside it, never the label itself. English is available in Preferences (Мова / Language) and is the fallback for any missing string.
- **Honest.** Nothing in the interface claims an analysis or AI result the code did not produce. Descriptions are built by rules from real data; a missing fact is shown as "не знайдено" or a neutral sentence, never invented.

### Layout (1440x900)

| Region | Size | Content |
| --- | --- | --- |
| Header | 56 px (`--header-h`) | Logo and "Terrako" in serif, breadcrumbs, search with a `Ctrl K` hint, one settings button (every command of the old menu bar, grouped, plus preferences) |
| Left column | 256 px (`--col-left`), no border, on the window background | Segment Функції / Рядки / Імпорти; list grouped "Відомі" and "Без назви"; address in grey at the right of each name; the selected row is a terracotta tint with light text |
| Centre | the rest, one panel `--bg-panel`, radius 16 px (`--radius-panel`) | Function title in serif, a plain description, an outline "Перейменувати" button, underline tabs Про файл / Код / Схема / Як на C / Байти |
| Right column | 300 px (`--col-right`), no cards, section headings only | "Що вона робить", "Викликає", "Хто її викликає"; on the About-file screen "З чого почати" and "Відбиток файлу" |

There is no status bar of tiny numbers; information that is needed moves into the header or the panels.

## Brand constants

These are fixed and do not change with the theme. They are used by the mark, the app icon and the lockups, and they are the roots of the interface palette below.

| Name | Hex | Use |
| --- | --- | --- |
| Ink | `#141617` | Darkest neutral; text on light, the base of Night |
| Sand | `#D4BE98` | Warm light background |
| Paper | `#E0CFB0` | Paper tone; the light theme is a calmer, lighter Paper/Ivory derived from it |
| Stone | `#777B74` | Mid neutral |
| Clay | `#C96D42` | The terracotta of the brand; the root of every accent below |
| Clay deep | `#6A2B10` | Text on Sand; the light theme's `--accent-light` |
| Night | `#141617` | Dark background of the brand |
| Night panel | `#1A1D1E` | Dark panel of the brand |
| Ember | `#E78A4E` | Accent on dark brand surfaces |
| Done / Warning / Danger | `#1D7347` / `#7A5200` / `#A12622` | Functional state colours only; never decoration |
| Kraft | `#D4A27F` | Secondary warm tone; the section map on dark (light uses a deeper `#8f6040` for 3:1) |

Never pure black on pure white. Several brand values do not reach 4.5:1 as text on the interface surfaces, so the interface tokens are adjusted minimally and every adjustment is listed below.

Typography: **Source Serif 4** 600 for headings (the file or function name, page titles, the wordmark), **Inter** 14 px for UI, **JetBrains Mono** 13.5 px with a 28 px line for code and addresses. All three are bundled (`@fontsource-variable`); nothing is loaded from the network.

Assets:

- `assets/brand/terrako-mark.svg`: the mark, which is also the app icon (a rounded tile with the gradient above)
- `assets/brand/lockup-light.png`, `lockup-dark.png`: mark and wordmark, for light and dark pages

The product's identifiers (the `paranoia` command, release file names, configuration folders, localStorage keys, IPC channels) are not part of the visual brand and have not been renamed; see [RENAME.md](RENAME.md).

## Rules

- Flat colour only in the interface (the mark is the one exception, above): no gradients, glows, shadows or blur. The selected row is a flat translucent terracotta tint (`--sel`), a focused field gets a 2 px accent ring (the accent border plus a 1 px accent outline inside it), so focus changes width and not only hue.
- Text, including placeholder text, line numbers, metadata and code colours, reaches **4.5:1** on the surfaces the test measures: window, panel, field, hover, and the selected row (`--sel` over the panel and over the window). The active-segment chip carries `--text` only. In high contrast, `--text` and `--text-2` reach **7:1** (and so do `--text-addr`, in practice).
- Component boundaries and meaningful graphics reach **3:1** (WCAG 1.4.11): `--line-strong` is the field and control outline, `--edge-*` the graph edges, `--ent-*` the entropy bars, `--kraft` the section-map segment. `--line` is a decorative hairline in the standard themes (in high contrast it is a 3:1 line).
- **No opacity on text.** A quieter tone is a token that already reaches 4.5:1, never `opacity` on a token. Two older rules in views.css still do it (`.lrow.lbl .l-label` and `.cmt-str`, 85 %); the test measures `--syn-label` and `--syn-string` through that opacity.
- **Colour is never the only cue.** Danger always also carries an icon or a word. Graph edges: green for "так" (branch taken), terracotta for "ні" (not taken), with a non-colour cue (arrowhead shape or dash) in the graph view. A protection is a check mark or "не знайдено", not a colour alone.
- **Code is restrained.** Six colours, no more: normal instructions `--syn-normal`, a call `--syn-call` with its target name `--syn-target`, jumps `--syn-jump`, operands `--syn-operand`, addresses and raw `sub_...` names `--syn-addr`. The selected or current row is a full-width tinted band.
- Users can change the theme, language, high contrast, interface size and motion (Preferences), not the colours or typefaces.
- Every colour is a token in `apps/desktop/src/styles/app.css` (`scripts/colors.test.mjs`), and every `var(--x)` must be declared there.

`apps/desktop/scripts/contrast.test.mjs` measures all of this in CI: WCAG 2.2 relative luminance on the flat tokens and on the translucent selection painted over its surface, plus an OKLab distance check for the pairs that must stay apart (graph edges, danger and accent, and the code colours): ΔE×100 of at least 10 in normal vision and at least 6 under Machado (2009) protanopia, deuteranopia and tritanopia simulation, with measured, justified floors for the pairs whose colours the design fixes (listed in the test). One ΔE×100 is roughly one just-noticeable difference on large flat patches and much less on thin glyphs, so this is a floor that keeps the pairs from being near-identical, not proof that every reader tells them apart; the non-colour cues above still apply. These are measured ratios, not a WCAG conformance claim.

## Theme tokens

Each cell is the hex value and the lowest contrast ratio measured for that token in that theme, on the surfaces named in the group. HC = high contrast (`html[data-contrast="high"]`). Dark is the home theme; the light theme is a calm Paper/Ivory derived from the Altumptic palette; the two high-contrast themes keep the same structure with text at 7:1.

New names (the system): `--bg-window`, `--bg-panel`, `--bg-field`, `--bg-seg-active`, `--text`, `--text-2`, `--text-addr`, `--accent`, `--accent-2` (hover fill), `--accent-ink`, `--accent-light`, `--sel`, `--line`, `--ok`, `--warn`, `--danger`, `--syn-normal`, `--syn-call`, `--syn-target`, `--syn-jump`, `--syn-operand`, `--syn-addr`, `--ent-low`, `--ent-mid`, `--ent-high`. Legacy aliases still in `app.css` for views that have not migrated: `--bg-0`..`--bg-4`, `--bg-hover`, `--bg-active`, `--line-2`, `--muted`, `--faint`, `--syn-bytes`, `--syn-mnem`, `--syn-ret`, `--syn-reg`, `--syn-num`, `--syn-sym`, `--syn-kw`, `--syn-punct`, `--syn-comment`, `--syn-user-comment`, `--syn-label`, `--syn-string`.

Adjustments to the specified colours (each needed to reach 4.5:1 for text, or to keep meanings apart):

- Dark `--text-addr` and `--syn-addr`: `#8E928A` to `#959991`. The specified grey reaches 4.13:1 on the selected row (terracotta at 16 % over the panel); the adjusted one reaches 4.52:1.
- Light accent: the brand Clay `#C96D42` is 3.3:1 on the Ivory panel, too low for text and for light ink on a button, so the light action colour is `#9F4824` (same hue, lower lightness; ink `#FBF7EE` on it 5.73:1). Danger is crimson `#9E1B34`, not `#A12622`, so it stays apart from the terracotta (ΔE×100 above 7); Done is `#135E37` (the specified `#1D7347` is 3.75:1 on the Paper-toned window) and Warning `#735000`.
- Dark `--accent` as a *text* colour is 4.25:1 on the active segment; it is the fill colour, and text on a selection or tint is `--text` or `--accent-light`, so `--accent` is measured as text only on window, panel and field.
- Graph edge "ні" in the light theme is `#C4653A` (3.03:1, the 3:1 graphic threshold): a darker colour would not stay apart from the green under protanopia; the arrowhead and dash cue carries the rest.

Surfaces (no ratio: these are the backgrounds):

| Token | Light | Dark | HC light | HC dark |
| --- | --- | --- | --- | --- |
| `--bg-window` | `#e9e0cb` | `#161917` | `#f4eedd` | `#0e100f` |
| `--bg-panel` | `#f8f4e9` | `#1d201e` | `#fffdf7` | `#161917` |
| `--bg-field` | `#f1eada` | `#1f2320` | `#f1ead8` | `#1d201e` |
| `--bg-seg-active` | `#fbf8f0` | `#2c312d` | `#e6dcc4` | `#2e332f` |
| `--bg-hover` | `#ece4d0` | `#252926` | `#e6dcc4` | `#2a2e2b` |
| `--sel` | `rgba(159, 72, 36, 0.14)` | `rgba(217, 120, 74, 0.16)` | `rgba(143, 58, 32, 0.20)` | `rgba(240, 154, 124, 0.22)` |
| `--line` | `rgba(30, 31, 29, 0.10)` | `rgba(236, 231, 221, 0.07)` | `#6b6c63` | `#8c9088` |

Text, measured on every surface it can sit on (columns: hex, lowest ratio). `--text` and `--text-2` on window, panel, field, active segment, hover and both selection tints; `--text-addr` on the same without the active segment; `--accent-light` on window, panel, field, active segment and both selection tints; `--accent` as a text colour on window, panel and field only:

| Token | Light | Dark | HC light | HC dark |
| --- | --- | --- | --- | --- |
| `--text` | `#1e1f1d` 10.51 | `#ece7dd` 10.63 | `#141617` 11.50 | `#faf6ec` 10.77 |
| `--text-2` | `#3d403b` 6.69 | `#a9aca4` 5.69 | `#262826` 9.41 | `#e4e1d8` 8.89 |
| `--text-addr` | `#50544d` 4.91 | `#959991` 4.52 | `#363933` 7.43 | `#c9cbc3` 7.09 |
| `--accent-light` | `#6a2b10` 6.79 | `#f0b28a` 7.13 | `#5a220c` 7.97 | `#f8c9a8` 7.70 |
| `--accent` | `#9f4824` 4.67 | `#d9784a` 5.10 | `#8f3a20` 6.26 | `#f09a7c` 7.53 |

The action colour and its ink (ratio of `--accent-ink` on the fill; the hover fill `--accent-2` is measured the same way):

| Token | Light | Dark | HC light | HC dark |
| --- | --- | --- | --- | --- |
| `--accent` fill | `#9f4824` ink `#fbf7ee` 5.73 | `#d9784a` ink `#161917` 5.68 | `#8f3a20` ink `#fffdf7` 7.39 | `#f09a7c` ink `#0e100f` 8.75 |

State colours, on window, panel, field, active segment and both selection tints:

| Token | Light | Dark | HC light | HC dark |
| --- | --- | --- | --- | --- |
| `--ok` | `#135e37` 4.97 | `#a8cba2` 7.31 | `#1c5c38` 5.04 | `#b6ddb0` 7.72 |
| `--warn` | `#735000` 4.64 | `#e0a95a` 6.23 | `#6b4500` 5.37 | `#f0bd70` 6.76 |
| `--danger` | `#9e1b34` 5.01 | `#ffbfbe` 8.39 | `#8a1020` 6.11 | `#ffd5db` 8.74 |

Code palette, on the panel, the selected row and hover:

| Token | Light | Dark | HC light | HC dark |
| --- | --- | --- | --- | --- |
| `--syn-normal` | `#1e1f1d` 12.36 | `#ece7dd` 10.63 | `#141617` 12.93 | `#faf6ec` 10.77 |
| `--syn-call` | `#96431d` 5.03 | `#e8895a` 5.09 | `#8a3515` 5.75 | `#f5a47f` 5.81 |
| `--syn-target` | `#6a2b10` 7.98 | `#f0b28a` 7.13 | `#5a220c` 8.96 | `#f8c9a8` 7.70 |
| `--syn-jump` | `#6e4c00` 5.82 | `#e3c88f` 8.06 | `#5e3d00` 6.98 | `#f2d590` 8.13 |
| `--syn-operand` | `#3d403b` 7.86 | `#d6d1c7` 8.61 | `#262826` 10.58 | `#e4e1d8` 8.89 |
| `--syn-addr` | `#50544d` 5.77 | `#959991` 4.52 | `#363933` 8.36 | `#c9cbc3` 7.09 |

Graphics (3:1), on window, panel, field and active segment:

| Token | Light | Dark | HC light | HC dark |
| --- | --- | --- | --- | --- |
| `--line-strong` | `#6f7067` 3.82 | `#7e827a` 3.38 | `#5a5b52` 5.04 | `#9a9d95` 4.68 |
| `--edge-true` | `#135e37` 5.96 | `#a8cba2` 7.40 | `#1c5c38` 5.84 | `#b6ddb0` 8.56 |
| `--edge-false` | `#c4653a` 3.03 | `#d9784a` 4.25 | `#8f3a20` 5.51 | `#f09a7c` 5.90 |
| `--edge-uncond` | `#2f6196` 4.89 | `#81afdc` 5.74 | `#2c588c` 5.34 | `#88c0ee` 6.64 |
| `--edge-fall` | `#7a7b70` 3.27 | `#838780` 3.62 | `#5a5b52` 5.04 | `#9a978d` 4.41 |
| `--ent-low` | `#135e37` 5.96 | `#a8cba2` 7.40 | `#1c5c38` 5.84 | `#b6ddb0` 8.56 |
| `--ent-mid` | `#8a6a00` 3.86 | `#e3c88f` 8.16 | `#6b4500` 6.22 | `#f2d590` 9.01 |
| `--ent-high` | `#c4653a` 3.03 | `#e8895a` 5.15 | `#8f3a20` 5.51 | `#f5a47f` 6.44 |


Legacy tokens (`--muted`, `--faint`, `--bg-*`, the older `--syn-*`) are measured as before on `--bg-0`..`--bg-3`, hover and the selected row; they are aliases of the values above (for example `--muted` is `--text-2`, `--faint` is `--text-addr`) or earthy variants of the code colours, and they disappear as the views migrate.

### What still falls short

Pinned in `contrast.test.mjs` with the lowest measured value, so it cannot get worse unnoticed. All of these are tints in views.css, and the fix is in the views (a lighter tint), not darker tokens:

- The debugger PC row paints `--warn` at 22 % (`.lrow.ins.pc`, `.gb-line.pc`). The lowest syntax colour on it measures 3.2:1 in light, 3.5:1 in dark and 3.8:1 in light high contrast; dark high contrast passes.
- The token highlight (`.hl`, the register, mnemonic or symbol you clicked) paints `--warn` at 32 %. The lowest syntax colour on it measures 2.9:1 in light, 2.8:1 in dark, 3.3:1 in light high contrast and 3.8:1 in dark high contrast.
- `.lrow.lbl .l-label` and `.cmt-str` draw `--syn-label` and `--syn-string` at 85 % opacity. They reach 4.5:1 through it, but the opacity should go.

## Type scale

Defined in `app.css`. 11 px is the floor for any text (at the 85 % interface size it renders at about 9.4 px).

| Token | Size | Use |
| --- | --- | --- |
| `--fs-2xs` | 11px | Key caps, kind tags |
| `--fs-xs` | 12px | Badges, metadata |
| `--fs-sm` | 13px | Secondary UI, small buttons |
| `--fs-md` | 14px | Body UI (Inter) |
| `--fs-code` | 13.5px | Listing and code (JetBrains Mono), `--lh-code` 28px |
| `--fs-lg` | 16px | Dialog titles |
| `--fs-xl` | 22px | Section headings (Source Serif 4) |
| `--fs-title` | 28px | File and function name (Source Serif 4, 600) |
| `--fs-display` | 32px | Welcome heading |
| `--fs-hero` | 44px | Welcome wordmark (Source Serif 4) |

Weights: `--fw-regular` 400, `--fw-medium` 500, `--fw-semibold` 600, `--fw-bold` 700. Line heights: `--lh-ui` 1.5, `--lh-code` 28px. Radii: `--radius-btn` 10px, `--radius-ctl` 8px (fields, small controls), `--radius-panel` 16px. Spacing: `--sp-1`..`--sp-6` = 4, 8, 12, 16, 24, 32 px.

## Language

Interface text lives in `apps/desktop/src/i18n/` (`uk.ts` primary, `en.ts` fallback); components call `t("key", params)` (plural forms for Ukrainian: one / few / many). `scripts/i18n.test.mjs` checks key parity and that no hard-coded Latin UI text remains in the components.
