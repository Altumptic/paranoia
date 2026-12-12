# Brand

The Paranoia mark is a whale traced from the original drawing (`assets/brand/whale.jpg`) into a single vector path (`apps/desktop/src/brand/whale.ts`).

## Brand constants

These are fixed and do not change with the theme. They are used by the mark, the app icon and the lockups.

| Name | Hex | Use |
| --- | --- | --- |
| Clay | `#D97757` | The whale, the app icon tile; the root of every accent below |
| Ivory | `#FAF9F5` | Light background, the whale on the app icon |
| Graphite | `#1F1E1D` | Dark background, text on light |
| Kraft | `#D4A27F` | Secondary warm tone; the section map on dark (light uses a deeper `#a87957` for 3:1) |

Typography: **Source Serif 4** for headings and the wordmark, **Inter** for UI, **JetBrains Mono** for code. All three are bundled (`@fontsource`); nothing is loaded from the network.

Assets:

- `assets/brand/app-icon.svg`: the app icon (clay tile, ivory whale, swell line). PNG and ICO versions are in `apps/desktop/build/`
- `assets/brand/paranoia-mark.svg`, `paranoia-mark-ivory.svg`: the whale on its own
- `assets/brand/lockup-light.png`, `lockup-dark.png`: whale and wordmark

Regenerate the SVGs with `node scripts/brand.mjs`.

## Rules

- Flat colour only: no gradients, glows, shadows or blur. Layers are separated by 1 px borders; a focused field gets an accent border; the only soft-edged marks allowed are the 2 px accent or warning bars on the edge of a selected row.
- Text, including placeholder text, line numbers, metadata and syntax colours, reaches **4.5:1** on every surface it is drawn on: `--bg-0`..`--bg-3`, the hover row and the selected row (Clay at 13 % over `--bg-0`). Status colours also reach 4.5:1 on `--bg-4` and on their own 10 % badge. In high contrast, `--text`, `--text-2`, `--muted` and `--faint` reach **7:1**.
- Component boundaries and meaningful graphics reach **3:1** (WCAG 1.4.11): `--line-strong` is the field and control outline, `--edge-fall` the fall-through graph edge, `--kraft` the section-map segment. `--line` and `--line-2` are decorative separators and are the only tokens below these thresholds in the standard themes.
- **No opacity on text.** A quieter tone is a token that already reaches 4.5:1, never `opacity` on a token (opacity lowers the contrast outside what the test can see).
- **Colour is never the only cue.** Danger always also carries an icon or a word: no red/orange pair survives protanopia fully. Operand roles are told apart by shape first (`0x…`, `"…"`, register names, symbol names) and by colour second. Graph edges follow the IDA convention (true green, false red, unconditional blue); they must gain a non-colour cue (dash or marker) in the graph view, after which their colour is a secondary cue.
- Users can change the theme, high contrast, interface size and motion (View → Preferences), not the colours or typefaces.
- Every colour is a token in `apps/desktop/src/styles/app.css` (`scripts/colors.test.mjs`), and every `var(--x)` must be declared there.

`apps/desktop/scripts/contrast.test.mjs` measures all of this in CI: WCAG 2.2 relative luminance on the flat tokens and on the `color-mix()` composites the views paint, plus an OKLab ΔE ≥ 3 check under Machado (2009) protanopia, deuteranopia and tritanopia simulation for the pairs that must stay apart (graph edges, danger and accent, call and return, number and string or label, user comment and jump or comment). These are measured ratios, not a WCAG conformance claim.

## Theme tokens

Each cell is the hex value and the lowest contrast ratio measured for that token in that theme, on the surfaces named in the group. HC = high contrast (`html[data-contrast="high"]`).

Clay in the interface: the brand Clay `#D97757` measures 2.96:1 on Ivory, which is not enough for text, so the light theme uses a deeper Clay `#aa4826` (OKLCH hue and chroma of the old light accent `#c96442`, lower lightness; white on it 5.73:1, where white on `#c96442` was 3.90:1) and dark a lighter one `#f08c6b`; light HC uses `#8f3a20` and dark HC `#f09a7c`. `--accent-2` is the hover and pressed fill of primary buttons. Danger is a separate red (light, dark) or crimson (HC) so it never reads as Clay.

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
| `--text-2` | `#4d4c48` 6.79 | `#c3c1b8` 6.40 | `#2e2d2a` 10.46 | `#ece9df` 9.51 |
| `--muted` | `#66645d` 4.68 | `#a6a49b` 4.86 | `#403f3b` 8.15 | `#d6d3c9` 7.71 |
| `--faint` | `#69665d` 4.54 | `#a09e96` 4.53 | `#4a4944` 6.97 | `#c8c5bb` 6.69 |

In the standard themes `--faint` and `--muted` are now almost the same tone, because both have to be readable text; the hierarchy between them is carried by size and weight.

Accent. `--accent` on `--bg-0`..`--bg-4`, hover, `--accent-soft` (11 % on a card), the function-header row and the selected row; `--accent-2` and `--accent-ink` against each other:

| Token | Light | Dark | HC light | HC dark |
| --- | --- | --- | --- | --- |
| `--accent` | `#aa4826` 4.53 | `#f08c6b` 4.54 | `#8f3a20` 5.81 | `#f09a7c` 5.29 |
| `--accent-2` | `#993915` 7.12 | `#ff9c7a` 8.15 | `#7a3019` 9.27 | `#f5ae94` 9.01 |
| `--accent-ink` on `--accent` | `#ffffff` 5.73 | `#1f1e1d` 6.87 | `#ffffff` 7.52 | `#1f1e1d` 7.62 |

Status, on `--bg-0`..`--bg-4` and their own 10 % badge; `--edge-fall` and `--kraft` on `--bg-0`..`--bg-4` at 3:1:

| Token | Light | Dark | HC light | HC dark |
| --- | --- | --- | --- | --- |
| `--danger` | `#a91f1d` 5.79 | `#ff9da4` 5.47 | `#8e1538` 7.60 | `#ffa0c0` 6.50 |
| `--warn` | `#915b00` 4.54 | `#e0a95a` 5.19 | `#7a4f0d` 6.07 | `#f0bd70` 7.08 |
| `--ok` | `#387345` 4.53 | `#86bf8f` 5.14 | `#3a6f46` 5.05 | `#98d0a0` 6.90 |
| `--info` | `#366aa0` 4.50 | `#86aedb` 4.75 | `#2a5a8f` 6.05 | `#92c0ec` 6.47 |
| `--violet` | `#7757a3` 4.56 | `#b9a0de` 4.80 | `#6a4a96` 5.90 | `#c9b4e8` 6.55 |
| `--lib` | `#1d7087` 4.51 | `#6cc0d6` 5.29 | `#1d6074` 6.01 | `#6cc0d6` 6.06 |
| `--fmt-pe` | `#366aa0` 4.50 | `#86aedb` 4.75 | `#2a5a8f` 6.05 | `#92c0ec` 6.47 |
| `--fmt-elf` | `#95591f` 4.50 | `#e0a95a` 5.19 | `#7d4a17` 6.25 | `#f0bd70` 7.08 |
| `--fmt-macho` | `#7757a3` 4.56 | `#b9a0de` 4.80 | `#6a4a96` 5.90 | `#c9b4e8` 6.55 |
| `--edge-true` | `#387345` 4.53 | `#86bf8f` 5.14 | `#3a6f46` 5.05 | `#98d0a0` 6.90 |
| `--edge-false` | `#a91f1d` 5.79 | `#ff9da4` 5.47 | `#8e1538` 7.60 | `#ffa0c0` 6.50 |
| `--edge-uncond` | `#366aa0` 4.50 | `#86aedb` 4.75 | `#2a5a8f` 6.05 | `#92c0ec` 6.47 |
| `--edge-fall` | `#878378` 3.03 | `#84827b` 3.00 | `#6b6962` 4.68 | `#9a978d` 4.52 |
| `--kraft` | `#a87957` 3.03 | `#d4a27f` 5.10 | `#a87957` 3.23 | `#d4a27f` 5.84 |

Syntax, on `--bg-0`..`--bg-3`, hover and the selected row:

| Token | Light | Dark | HC light | HC dark |
| --- | --- | --- | --- | --- |
| `--syn-mnem` | `#1f1e1d` 13.15 | `#ece9df` 10.00 | `#1f1e1d` 12.86 | `#faf9f5` 10.96 |
| `--syn-call` | `#ae451d` 4.52 | `#e58a69` 4.72 | `#9a3a1a` 5.42 | `#ff9e76` 5.72 |
| `--syn-jump` | `#8f5b00` 4.53 | `#e3bc72` 6.77 | `#7a4f0d` 5.50 | `#f0c880` 7.30 |
| `--syn-ret` | `#a91f1d` 5.72 | `#ff9da4` 6.14 | `#8e1538` 7.01 | `#ffa0c0` 6.07 |
| `--syn-reg` | `#2f5f94` 5.21 | `#92b9df` 5.91 | `#2a5a8f` 5.49 | `#a8c8ea` 6.66 |
| `--syn-num` | `#96422d` 5.33 | `#e6aa78` 6.01 | `#8d493c` 5.15 | `#f4be8e` 6.93 |
| `--syn-sym` | `#1f6b5c` 5.01 | `#9fd0bf` 7.08 | `#14594a` 6.35 | `#aedccd` 7.65 |
| `--syn-string` | `#684900` 6.53 | `#dcc48e` 7.13 | `#6b4a0a` 6.22 | `#e8d4a0` 7.89 |
| `--syn-label` | `#aa4826` 4.53 | `#e08a6d` 4.64 | `#8f3a20` 5.81 | `#f5ae94` 6.25 |
| `--syn-addr` | `#68665c` 4.55 | `#a09e96` 4.53 | `#55534e` 5.94 | `#bcb9ae` 5.88 |
| `--syn-bytes` | `#69665b` 4.54 | `#a09e96` 4.53 | `#55534e` 5.94 | `#bcb9ae` 5.88 |
| `--syn-kw` | `#68665f` 4.54 | `#a09e95` 4.52 | `#403f3b` 8.15 | `#d6d3c9` 7.71 |
| `--syn-punct` | `#69665c` 4.54 | `#a09e96` 4.53 | `#55534e` 5.94 | `#bcb9ae` 5.88 |
| `--syn-comment` | `#69665c` 4.54 | `#a09e96` 4.53 | `#55534e` 5.94 | `#bcb9ae` 5.88 |
| `--syn-user-comment` | `#7854a7` 4.58 | `#b49ddb` 5.08 | `#6c4c9f` 5.12 | `#bbb4f1` 6.00 |

Addresses, bytes, punctuation, keywords and comments share one grey step, so comments need a non-colour cue (italic) in the views. A user comment is violet, its own colour, no longer the colour of a conditional jump. The return mnemonic uses the danger colour.

### What still falls short

Pinned in `contrast.test.mjs` with the lowest measured value, so it cannot get worse unnoticed:

- The debugger PC row paints `--warn` at 22 % (views.css). On it the lowest syntax colour measures 3.99:1 in light and 3.16:1 in dark (grey operands on the graph PC line). The fix is a lighter tint in the views, not darker tokens.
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
