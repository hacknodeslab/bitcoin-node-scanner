import type { AlignedSeries } from "./align";

/**
 * Series legend as colour chips + labels (openspec time-series-phase-2).
 * Hand-rolled like the charts themselves (design D1: no chart dependency).
 * Sits below the chart and shows each series' value on day `latestIdx`
 * (the most recent day with data), matching what the tooltip shows on hover.
 */
export function Legend({
  series,
  latestIdx,
  formatValue = (v) => String(v),
  valueAt = (k, i) => series[k].values[i],
}: {
  series: AlignedSeries[];
  /** Index into the day axis of the values to display; null hides values. */
  latestIdx: number | null;
  formatValue?: (v: number) => string;
  /** Value of series `k` on day `i`; defaults to the raw value (charts that
      display a derived value, e.g. a share of the daily total, override it). */
  valueAt?: (k: number, i: number) => number | null;
}) {
  if (series.length === 0) return null;
  return (
    <div data-testid="chart-legend" className="flex flex-wrap gap-x-[12px] gap-y-[2px] pt-[6px]">
      {series.map((s, k) => {
        const v = latestIdx !== null ? valueAt(k, latestIdx) : null;
        return (
          <div key={s.label} className="flex items-center gap-[5px] text-meta text-dim">
            <span
              className="inline-block w-[8px] h-[8px] shrink-0"
              style={{ background: s.color }}
            />
            <span className="text-text-dim">{s.label}</span>
            {latestIdx !== null && (
              <span className="text-text">{v == null ? "—" : formatValue(v)}</span>
            )}
          </div>
        );
      })}
    </div>
  );
}
