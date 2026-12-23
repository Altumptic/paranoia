import { useId } from "react";

import { MARK_CREAM, MARK_PATHS, MARK_PEACH, MARK_STOPS, MARK_TILE_RX } from "../brand/terrako";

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

function MarkShapes({ strata, dawn }: { strata: string; dawn: string }) {
  const h = MARK_PATHS.horizon;
  return (
    <>
      <path d={MARK_PATHS.outer} fill="none" stroke={strata} strokeWidth="36" />
      <path d={MARK_PATHS.inner} fill="none" stroke={dawn} strokeWidth="36" />
      <path d={MARK_PATHS.sun} fill={strata} />
      <rect x={h.x} y={h.y} width={h.width} height={h.height} rx={h.rx} fill={strata} />
    </>
  );
}
