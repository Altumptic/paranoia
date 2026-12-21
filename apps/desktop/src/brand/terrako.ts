// The Terrako mark: a sun rising over layers of earth. Geometry copied from
// assets/brand/terrako-mark.svg (512 viewBox); change it there and run scripts/brand.mjs.
export const MARK_STOPS = ["#E8865A", "#B54A22"] as const; // the icon tile's gradient: the one allowed exception to flat colour
export const MARK_TILE_RX = 116;
export const MARK_CREAM = "#FBF3EA"; // strata, dawn and horizon on the tile
export const MARK_PEACH = "#F6C6A4";
/** Arcs (strata), the half sun and the horizon bar, in 512-viewBox units. */
export const MARK_PATHS = {
  outer: "M110 318 A146 146 0 0 1 402 318",
  inner: "M164 318 A92 92 0 0 1 348 318",
  sun: "M214 318 A42 42 0 0 1 298 318 Z",
  horizon: { x: 92, y: 338, width: 328, height: 28, rx: 14 },
} as const;
/** Tight box around the tile-less mark. */
export const MARK_VIEWBOX = "84 164 344 210";
