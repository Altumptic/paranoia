import { useMemo, useState } from "react";

import type { BinaryInfo } from "../../engine/types";
import { useT } from "../../i18n";
import { ENTROPY_HIGH, barRange, entropyBars } from "./logic";

const BARS = 64;

/**
 * Entropy along the file as plain bars: accent for high, grey for low, blue for the part of the file that
 * belongs to the highlighted section. The chart is a picture for assistive tech (role="img" with the average
 * and the highest value); the section table next to it carries the same facts in words.
 */
export function EntropyChart({ info, region }: { info: BinaryInfo; region: { name: string; offset: number; length: number } | null }) {
  const t = useT();
  const [hover, setHover] = useState<number | null>(null);
  const bars = useMemo(() => entropyBars(info.entropy_map, BARS), [info.entropy_map]);
  if (bars.length === 0) return <p className="ab-muted">{t("about.entropy.empty")}</p>;
  const range = region ? barRange(region.offset, region.length, info.file_size, bars.length) : null;
  const avg = bars.reduce((a, b) => a + b, 0) / bars.length;
  const max = Math.max(...bars);
  const fmt = (v: number) => v.toFixed(1);
  const readout =
    hover != null
      ? t("about.entropy.bar", { offset: "0x" + Math.round((hover / bars.length) * info.file_size).toString(16).toUpperCase(), value: fmt(bars[hover]) })
      : range && region
        ? t("about.entropy.region", { name: region.name })
        : "";
  return (
    <div className="ab-ent">
      <div
        className="ab-ent-bars"
        role="img"
        aria-label={t("about.entropy.chart", { avg: fmt(avg), max: fmt(max) })}
        onMouseMove={(e) => {
          const r = e.currentTarget.getBoundingClientRect();
          setHover(Math.min(bars.length - 1, Math.max(0, Math.floor(((e.clientX - r.left) / r.width) * bars.length))));
        }}
        onMouseLeave={() => setHover(null)}
      >
        {bars.map((v, i) => {
          const inRegion = range != null && i >= range[0] && i < range[1];
          const cls = inRegion ? "sel" : v >= ENTROPY_HIGH ? "hi" : "lo";
          return <i key={i} className={`${cls}${hover === i ? " hover" : ""}`} style={{ height: `${Math.max(3, (v / 8) * 100)}%` }} />;
        })}
      </div>
      <div className="ab-ent-axis" aria-hidden="true">
        <span>{t("about.entropy.start")}</span>
        <span className="ab-ent-read">{readout}</span>
        <span>{t("about.entropy.end")}</span>
      </div>
    </div>
  );
}
