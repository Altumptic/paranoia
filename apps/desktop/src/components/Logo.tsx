import { useId } from "react";

import { MARK_CREAM, MARK_PATHS, MARK_PEACH, MARK_STOPS, MARK_TILE_RX, MARK_VIEWBOX } from "../brand/terrako";

/**
 * The mark as a quiet, single-colour glyph for the title bar (like the small icon in an
 * editor's title bar): it takes the surrounding text colour and has no wordmark.
 */
export function Mark({ size = 18, className }: { size?: number; className?: string }) {
  return (
    <svg className={className} width={size} height={(size * 210) / 344} viewBox={MARK_VIEWBOX} role="img" aria-label="Terrako">
      <MarkShapes strata="currentColor" dawn="currentColor" dawnOpacity={0.55} />
    </svg>
  );
}

/** The app icon: terracotta tile with the mark (matches assets/brand/terrako-mark.svg). The icon tile is the one gradient in the brand. */
export function AppIcon({ size = 64, className }: { size?: number; className?: string }) {
  const id = useId().replace(/:/g, "");
  return (
    <svg className={className} width={size} height={size} viewBox="0 0 512 512" role="img" aria-label="Terrako">
      <defs>
        <linearGradient id={`g${id}`} x1="0" y1="0" x2="0" y2="1">
          <stop offset="0" stopColor={MARK_STOPS[0]} />
          <stop offset="1" stopColor={MARK_STOPS[1]} />
        </linearGradient>
        <clipPath id={`c${id}`}>
          <rect width="512" height="512" rx={MARK_TILE_RX} />
        </clipPath>
      </defs>
      <g clipPath={`url(#c${id})`}>
        <rect width="512" height="512" fill={`url(#g${id})`} />
        <MarkShapes strata={MARK_CREAM} dawn={MARK_PEACH} />
      </g>
    </svg>
  );
}

function MarkShapes({ strata, dawn, dawnOpacity }: { strata: string; dawn: string; dawnOpacity?: number }) {
  const h = MARK_PATHS.horizon;
  return (
    <>
      <path d={MARK_PATHS.outer} fill="none" stroke={strata} strokeWidth="36" />
      <path d={MARK_PATHS.inner} fill="none" stroke={dawn} strokeOpacity={dawnOpacity} strokeWidth="36" />
      <path d={MARK_PATHS.sun} fill={strata} />
      <rect x={h.x} y={h.y} width={h.width} height={h.height} rx={h.rx} fill={strata} />
    </>
  );
}
