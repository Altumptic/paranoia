# Brand

The Paranoia mark is a whale traced from the original drawing (`assets/brand/whale.jpg`) into a single vector path (`apps/desktop/src/brand/whale.ts`).

| Token | Hex | Use |
| --- | --- | --- |
| Clay | `#D97757` | Primary accent, app icon tile, the whale |
| Clay (deep) | `#C6613F` | Hover / pressed states on light backgrounds |
| Ivory | `#FAF9F5` | Light background, whale on the app icon |
| Graphite | `#1F1E1D` | Dark background, text on light |

Typography: **Source Serif 4** for headings and the wordmark, **Inter** for UI, **JetBrains Mono** for code.

Assets:

- `assets/brand/app-icon.svg`: the app icon (clay tile, ivory whale, swell line). PNG and ICO versions are in `apps/desktop/build/`
- `assets/brand/paranoia-mark.svg`, `paranoia-mark-ivory.svg`: the whale on its own
- `assets/brand/lockup-light.png`, `lockup-dark.png`: whale and wordmark

Regenerate the SVGs with `node scripts/brand.mjs`. The design uses flat colour only: no gradients, glows, shadows or blur. Layers are separated by 1 px borders; a focused field gets an accent border; the only soft-edged marks allowed are the 2 px accent or warning bars on the edge of a selected row. Users can change the theme, high contrast, interface size and motion (View → Preferences), not the colours or typefaces.

High contrast (`html[data-contrast="high"]`) keeps the roles: Graphite and Ivory carry text and surfaces, and Clay stays the colour of actions and selection. Because Clay text does not reach 7:1 on its own, light high contrast uses a deeper Clay (#8f3a20) and dark high contrast a lighter one (#f09a7c). Everything stays flat colour, with a 3 px accent focus outline. The ratios are measured by `apps/desktop/scripts/contrast.test.mjs`; this is not a WCAG conformance claim.

Known deviation: the standard light theme uses a slightly deeper Clay (#c96442) than the brand #D97757 so that the accent reaches 3:1 on ivory; dark uses #d97757. The unused `--accent-glow` token was removed because the brand allows no glows.
