# Brand

## Name

**Terrako** (formerly Paranoia), from the Latin *terra*, earth, and terracotta. It is said with the stress on the second syllable, te-RRA-ko.

## Mark

The mark is a sun rising over layers of earth. The arcs are strata, the circle is the dawn, and a horizon line sits under it. The colour is terracotta orange.

The canonical file is `assets/brand/terrako-mark.svg`, used exactly as supplied. **Gradient exception:** the mark and the app icon built from it contain one linear gradient (terracotta, light to deep) behind the layers. That is the only gradient in the brand; the rule below, flat colour only, applies to the interface itself and does not change.

## Brand constants

These are fixed and do not change with the theme. They are used by the mark, the app icon and the lockups.

| Name | Hex | Use |
| --- | --- | --- |
| Clay | `#D97757` | The terracotta of the brand; the root of every accent below. The interface tokens do not change |
| Ivory | `#FAF9F5` | Light background |
| Graphite | `#1F1E1D` | Dark background, text on light |
| Kraft | `#D4A27F` | Secondary warm tone; the section map on dark (light uses a deeper `#a87957` for 3:1) |

Typography: **Source Serif 4** for headings and the wordmark, **Inter** for UI, **JetBrains Mono** for code. All three are bundled (`@fontsource`); nothing is loaded from the network.

Assets:

- `assets/brand/terrako-mark.svg`: the mark, which is also the app icon (a rounded tile with the gradient above)
- `assets/brand/lockup-light.png`, `lockup-dark.png`: mark and wordmark, for light and dark pages

The product's identifiers (the `paranoia` command, release file names, configuration folders) are not part of the visual brand and have not been renamed; see [RENAME.md](RENAME.md).

## Rules

- Flat colour only in the interface (the mark is the one exception, above): no gradients, glows, shadows or blur. Layers are separated by 1 px borders; a focused field gets a 2 px accent ring (the accent border plus a 1 px accent outline inside it), so focus changes width and not only hue; the only soft-edged marks allowed are the 2 px accent or warning bars on the edge of a selected row.
- Text, including placeholder text, line numbers, metadata and syntax colours, reaches **4.5:1** on the surfaces the test measures: `--bg-0`..`--bg-3`, the hover row and the selected row (Clay at 13 % over `--bg-0`). The debugger PC row and the token highlight do not yet (see [What still falls short](#what-still-falls-short)). Status colours also reach 4.5:1 on `--bg-4` and on their own 10 % badge. In high contrast, `--text`, `--text-2`, `--muted` and `--faint` reach **7:1**.
- Component boundaries and meaningful graphics reach **3:1** (WCAG 1.4.11): `--line-strong` is the field and control outline, `--edge-fall` the fall-through graph edge, `--kraft` the section-map segment. `--line` and `--line-2` are decorative separators and are the only tokens below these thresholds in the standard themes.
- **No opacity on text.** A quieter tone is a token that already reaches 4.5:1, never `opacity` on a token. Two older rules in views.css still do it (`.lrow.lbl .l-label` and `.cmt-str`, 85 %); the test measures `--syn-label` and `--syn-string` through that opacity, and the tokens are set so the colour that reaches the screen still reaches 4.5:1. Removing the opacity is a views follow-up.
- **Colour is never the only cue.** Danger always also carries an icon or a word: no red/orange pair survives protanopia fully. Operand roles are told apart by shape first (`0x…`, `"…"`, register names, symbol names) and by colour second. Graph edges follow the IDA convention (true green, false red, unconditional blue); they must gain a non-colour cue (dash or marker) in the graph view, after which their colour is a secondary cue.
- Users can change the theme, high contrast, interface size and motion (View → Preferences), not the colours or typefaces.
- Every colour is a token in `apps/desktop/src/styles/app.css` (`scripts/colors.test.mjs`), and every `var(--x)` must be declared there.

`apps/desktop/scripts/contrast.test.mjs` measures all of this in CI: WCAG 2.2 relative luminance on the flat tokens and on the `color-mix()` composites the views paint, plus an OKLab distance check for the pairs that must stay apart (graph edges, danger and accent, call and return, call and label, call and accent, number and string or label, user comment and jump or comment): ΔE×100 of at least 10 in normal vision and at least 6 under Machado (2009) protanopia, deuteranopia and tritanopia simulation. One ΔE×100 is roughly one just-noticeable difference on large flat patches and much less on thin 12.5 px glyphs, so this is a floor that keeps the pairs from being near-identical, not proof that every reader tells them apart; the non-colour cues above still apply. The grey steps (`--muted` and `--faint`; keyword, comment and punctuation) must be at least 6 apart in every vision. These are measured ratios, not a WCAG conformance claim.

## Theme tokens

Each cell is the hex value and the lowest contrast ratio measured for that token in that theme, on the surfaces named in the group. HC = high contrast (`html[data-contrast="high"]`).

Clay in the interface: the brand Clay `#D97757` measures 2.96:1 on Ivory, which is not enough for text, so the light theme uses a deeper Clay `#aa4826` (OKLCH hue and chroma of the old light accent `#c96442`, lower lightness; white on it 5.73:1, where white on `#c96442` was 3.90:1) and dark a lighter one `#f08c6b`; light HC uses `#8f3a20` and dark HC `#f09a7c`. `--accent-2` is the hover and pressed fill of primary buttons. Danger is crimson in every theme, a red that leans to blue, away from Clay's orange, so it never reads as Clay: light `#9e0027` against `#aa4826` measures ΔE×100 10.6 in normal vision and 12.5, 8.3 and 6.4 under protanopia, deuteranopia and tritanopia.

Surfaces (no ratio: these are the backgrounds):

| Token | Light | Dark | HC light | HC dark |
| --- | --- | --- | --- | --- |
| `--bg-0` | `#faf9f5` | `#262624` | `#faf9f5` | `#1f1e1d` |
| `--bg-1` | `#f5f4ee` | `#1f1e1d` | `#f5f4ee` | `#171615` |
| `--bg-2` | `#ffffff` | `#30302e` | `#ffffff` | `#262624` |
| `--bg-3` | `#f0eee6` | `#2b2a28` | `#f5f4ee` | `#1f1e1d` |
| `--bg-4` | `#e8e6dc` | `#3a3936` | `#efede4` | `#30302e` |
| `--bg-hover` | `#efede4` | `#353432` | `#e8e6dc` | `#3a3936` |
| `--bg-active` | `#f5e6dd` | `#3e322b` | `#f3dccf` | `#4a3328` |

Lines, on `--bg-0`..`--bg-4` (needs 3:1 except the decorative `--line` and `--line-2` in light and dark):

| Token | Light | Dark | HC light | HC dark |
| --- | --- | --- | --- | --- |
| `--line` | `#e6e3d8` 1.03 | `#3a3936` 1.00 | `#7d7b74` 3.61 | `#88857c` 3.59 |
| `--line-2` | `#ddd9cc` 1.13 | `#44433f` 1.17 | `#716f68` 4.29 | `#918e85` 4.04 |
| `--line-strong` | `#888374` 3.03 | `#84827c` 3.01 | `#6b6962` 4.68 | `#9a978d` 4.52 |

Text. `--text` and `--text-2` on `--bg-0`..`--bg-4`, hover, active and the selected row; `--muted` and `--faint` on `--bg-0`..`--bg-3`, hover, the selected row and the function-header row (Clay 7 %):

| Token | Light | Dark | HC light | HC dark |
| --- | --- | --- | --- | --- |
| `--text` | `#1f1e1d` 13.15 | `#f5f4ee` 10.48 | `#1f1e1d` 12.64 | `#faf9f5` 10.96 |
| `--text-2` | `#45423b` 7.92 | `#cdcbc3` 7.11 | `#2e2d2a` 10.46 | `#ece9df` 9.51 |
| `--muted` | `#57544c` 5.97 | `#b6b4ad` 5.85 | `#383732` 9.22 | `#dfdcd1` 8.41 |
| `--faint` | `#69665d` 4.54 | `#a09e96` 4.53 | `#4a4944` 6.97 | `#c8c5bb` 6.69 |

`--faint` sits at the readable limit, so the hierarchy is built from it: `--muted` is one step (OKLab lightness 0.065 to 0.07, ΔE×100 6.4 in light and 7.1 in dark) further from the background, and `--text-2` one more step. `--text-2` is darker in light and lighter in dark than before, to make room for that step.

Accent. `--accent` on `--bg-0`..`--bg-4`, hover, `--accent-soft` (11 % on a card), the function-header row and the selected row; `--accent-2` and `--accent-ink` against each other:

| Token | Light | Dark | HC light | HC dark |
| --- | --- | --- | --- | --- |
| `--accent` | `#aa4826` 4.53 | `#f08c6b` 4.54 | `#8f3a20` 5.81 | `#f09a7c` 5.29 |
| `--accent-2` | `#993915` 7.12 | `#ff9c7a` 8.15 | `#7a3019` 9.27 | `#f5ae94` 9.01 |
| `--accent-ink` on `--accent` | `#ffffff` 5.73 | `#1f1e1d` 6.87 | `#ffffff` 7.52 | `#1f1e1d` 7.62 |

Status, on `--bg-0`..`--bg-4` and their own 10 % badge; `--edge-fall` and `--kraft` on `--bg-0`..`--bg-4` at 3:1:

| Token | Light | Dark | HC light | HC dark |
| --- | --- | --- | --- | --- |
| `--danger` | `#9e0027` 6.76 | `#ffbfbe` 6.70 | `#7f133d` 8.44 | `#ffd5db` 8.72 |
| `--warn` | `#915b00` 4.54 | `#e0a95a` 5.19 | `#7a4f0d` 6.07 | `#f0bd70` 7.08 |
| `--ok` | `#556d4b` 4.57 | `#9abe88` 5.23 | `#497144` 4.80 | `#a2d19e` 7.04 |
| `--info` | `#3669a0` 4.55 | `#81afdc` 4.77 | `#2c588c` 6.21 | `#88c0ee` 6.40 |
| `--violet` | `#7757a3` 4.56 | `#b9a0de` 4.80 | `#6a4a96` 5.90 | `#c9b4e8` 6.55 |
| `--lib` | `#1d7087` 4.51 | `#6cc0d6` 5.29 | `#1d6074` 6.01 | `#6cc0d6` 6.06 |
| `--fmt-pe` | `#3669a0` 4.55 | `#81afdc` 4.77 | `#2c588c` 6.21 | `#88c0ee` 6.40 |
| `--fmt-elf` | `#95591f` 4.50 | `#e0a95a` 5.19 | `#7d4a17` 6.25 | `#f0bd70` 7.08 |
| `--fmt-macho` | `#7757a3` 4.56 | `#b9a0de` 4.80 | `#6a4a96` 5.90 | `#c9b4e8` 6.55 |
| `--edge-true` | `#556d4b` 4.57 | `#9abe88` 5.23 | `#497144` 4.80 | `#a2d19e` 7.04 |
| `--edge-false` | `#9e0027` 6.76 | `#ffbfbe` 6.70 | `#7f133d` 8.44 | `#ffd5db` 8.72 |
| `--edge-uncond` | `#3669a0` 4.55 | `#81afdc` 4.77 | `#2c588c` 6.21 | `#88c0ee` 6.40 |
| `--edge-fall` | `#878378` 3.03 | `#84827b` 3.00 | `#6b6962` 4.68 | `#9a978d` 4.52 |
| `--kraft` | `#a87957` 3.03 | `#d4a27f` 5.10 | `#a87957` 3.23 | `#d4a27f` 5.84 |

Syntax, on `--bg-0`..`--bg-3`, hover and the selected row. `--syn-label` and `--syn-string` are measured through the 85 % opacity views.css gives them, so their numbers are what reaches the screen:

| Token | Light | Dark | HC light | HC dark |
| --- | --- | --- | --- | --- |
| `--syn-mnem` | `#1f1e1d` 13.15 | `#ece9df` 10.00 | `#1f1e1d` 12.86 | `#faf9f5` 10.96 |
| `--syn-call` | `#905270` 4.58 | `#dd9ebb` 5.60 | `#6d4860` 5.91 | `#ecaecf` 6.34 |
| `--syn-jump` | `#905a00` 4.55 | `#e3be70` 6.86 | `#784f06` 5.56 | `#f2cb7f` 7.49 |
| `--syn-ret` | `#9e0027` 6.68 | `#ffbfbe` 7.78 | `#7f133d` 7.87 | `#ffd5db` 8.68 |
| `--syn-reg` | `#2f5f94` 5.21 | `#92b9df` 5.91 | `#2a5a8f` 5.49 | `#a8c8ea` 6.66 |
| `--syn-num` | `#a14b22` 4.68 | `#eb9466` 5.18 | `#9e4844` 4.69 | `#fca27f` 5.84 |
| `--syn-sym` | `#1f6b5c` 5.01 | `#9fd0bf` 7.08 | `#14594a` 6.35 | `#aedccd` 7.65 |
| `--syn-string` | `#654600` 4.86 | `#e3c16c` 5.56 | `#714600` 4.57 | `#f4d680` 6.35 |
| `--syn-label` | `#065748` 4.88 | `#a7e7d5` 6.76 | `#00493c` 5.65 | `#b5ecdc` 6.86 |
| `--syn-addr` | `#69665d` 4.54 | `#a09e96` 4.53 | `#55534e` 5.94 | `#bcb9ae` 5.88 |
| `--syn-bytes` | `#69665d` 4.54 | `#a09e96` 4.53 | `#55534e` 5.94 | `#bcb9ae` 5.88 |
| `--syn-kw` | `#45423b` 7.92 | `#cdcbc3` 7.47 | `#31302b` 10.22 | `#e7e5da` 9.14 |
| `--syn-punct` | `#69665d` 4.54 | `#a09e96` 4.53 | `#55534e` 5.94 | `#bcb9ae` 5.88 |
| `--syn-comment` | `#57544c` 5.97 | `#b6b4ad` 5.85 | `#44423d` 7.76 | `#d1cec4` 7.33 |
| `--syn-user-comment` | `#7754aa` 4.57 | `#a499dc` 4.72 | `#6b4ca0` 5.13 | `#afb4f9` 5.89 |

The greys are three steps, the same steps as the text hierarchy: keywords (`dword ptr`, `if`, `return`) at the `--text-2` step, auto comments at the `--muted` step, and addresses, bytes and punctuation at the `--faint` step. Each step is ΔE×100 6.3 to 7.2 from the next in every theme and every simulated vision. A user comment is violet, its own colour. The return mnemonic uses the danger colour (crimson). A call is plum, apart from Clay, from return and from labels; a label is a deep teal, the family of symbol names (a label is a name), apart from numbers and calls.

### What still falls short

Pinned in `contrast.test.mjs` with the lowest measured value, so it cannot get worse unnoticed. All of these are tints or opacity in views.css, and the fix is in the views (a lighter tint, no opacity), not darker tokens:

- The debugger PC row paints `--warn` at 22 % (`.lrow.ins.pc`, `.gb-line.pc`). On it the lowest syntax colour measures 4.00:1 in light, 3.17:1 in dark (grey operands on the graph PC line) and 4.13:1 in light high contrast; dark high contrast passes.
- The token highlight (`.hl`, the register, mnemonic or symbol you clicked, in the listing and in pseudocode) paints `--warn` at 32 %. On it the lowest syntax colour measures 3.43:1 in light, 2.59:1 in dark, 3.49:1 in light high contrast and 3.57:1 in dark high contrast. In light and dark the lowest is the `--faint` grey step (addresses, bytes, punctuation); in high contrast it is `--syn-num`.
- `.lrow.lbl .l-label` and `.cmt-str` draw `--syn-label` and `--syn-string` at 85 % opacity. They reach 4.5:1 through it (the table above), but the opacity should go.
- `--line` and `--line-2` in light and dark are decorative separators (above).

## Type scale

Defined in `app.css`; views migrate to these tokens. 10.5 px is the floor for any text (at the 85 % interface size it renders at about 8.9 px).

| Token | Size | Use |
| --- | --- | --- |
| `--fs-2xs` | 10.5px | Key caps, kind tags |
| `--fs-xs` | 11px | Badges, metadata |
| `--fs-sm` | 12px | Secondary UI, small buttons |
| `--fs-code` | 12.5px | Listing and code |
| `--fs-md` | 13px | Body UI |
| `--fs-lg` | 15px | Dialog titles |
| `--fs-xl` | 20px | Section headings (Source Serif 4) |
| `--fs-display` | 28px | Page headings (Source Serif 4) |
| `--fs-hero` | 44px | Welcome wordmark (Source Serif 4) |

Weights: `--fw-regular` 400, `--fw-medium` 500, `--fw-semibold` 600, `--fw-bold` 700. Line heights: `--lh-ui` 1.45, `--lh-code` 1.6.
