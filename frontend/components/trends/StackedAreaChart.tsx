"use client";

import type { AlignedSeries } from "./align";

const W = 720;
const PADDING = { top: 8, right: 8, bottom: 20, left: 40 };

/**
 * Stacked area chart over a day axis (openspec time-series-phase-2). A day
 * with any missing layer is a gap for the whole stack (the area breaks — the
 * net_* counters are written together, so gaps are whole days anyway).
 * Colours come from CSS custom properties; accessibility via role="img" +
 * aria-label and a visually hidden data table.
 */
export function StackedAreaChart({
  dates,
  series,
  height = 180,
  ariaLabel,
}: {
  dates: string[];
  series: AlignedSeries[];
  height?: number;
  ariaLabel: string;
}) {
  const innerW = W - PADDING.left - PADDING.right;
  const innerH = height - PADDING.top - PADDING.bottom;
  const n = dates.length;

  const totals = dates.map((_, i) =>
    series.reduce((sum, s) => sum + (s.values[i] ?? 0), 0),
  );
  const max = Math.max(1, ...totals);

  const x = (i: number) => PADDING.left + (n <= 1 ? innerW / 2 : (i / (n - 1)) * innerW);
  const y = (v: number) => PADDING.top + innerH - (v / max) * innerH;

  // For each layer, contiguous runs of complete days; each run is a polygon:
  // along the top edge, then back along the bottom edge (previous cumulative).
  function layerPath(layerIdx: number): string[] {
    const paths: string[] = [];
    let run: number[] = [];
    const flush = () => {
      if (run.length === 0) return;
      const bottom = (i: number) =>
        series.slice(0, layerIdx).reduce((sum, s) => sum + (s.values[i] ?? 0), 0);
      const top = (i: number) => bottom(i) + (series[layerIdx].values[i] ?? 0);
      if (run.length === 1) {
        // a one-day run still draws a thin sliver so it is visible
        const i = run[0];
        paths.push(
          `M ${x(i)} ${y(bottom(i))} L ${x(i)} ${y(top(i))} L ${x(i) + 1} ${y(top(i))} L ${x(i) + 1} ${y(bottom(i))} Z`,
        );
      } else {
        const pts = [
          ...run.map((i): [number, number] => [x(i), y(top(i))]),
          ...[...run].reverse().map((i): [number, number] => [x(i), y(bottom(i))]),
        ];
        paths.push(
          `M ${pts.map(([px, py]) => `${px} ${py}`).join(" L ")} Z`,
        );
      }
      run = [];
    };
    dates.forEach((_, i) => {
      const complete = series.every((s) => s.values[i] !== null);
      if (complete) run.push(i);
      else flush();
    });
    flush();
    return paths;
  }

  return (
    <div data-testid="stacked-area-chart">
      <svg role="img" aria-label={ariaLabel} viewBox={`0 0 ${W} ${height}`} className="w-full h-auto block">
        {[0, 0.5, 1].map((f) => (
          <g key={f}>
            <line
              x1={PADDING.left}
              x2={W - PADDING.right}
              y1={PADDING.top + innerH * f}
              y2={PADDING.top + innerH * f}
              stroke="var(--color-border-dim)"
              strokeWidth={1}
            />
            <text
              x={PADDING.left - 6}
              y={PADDING.top + innerH * f + 3}
              textAnchor="end"
              fontSize={9}
              fill="var(--color-dim)"
            >
              {Math.round(max * (1 - f))}
            </text>
          </g>
        ))}
        {n > 0 && (
          <>
            <text x={PADDING.left} y={height - 6} fontSize={9} fill="var(--color-dim)">
              {dates[0]}
            </text>
            <text x={W - PADDING.right} y={height - 6} textAnchor="end" fontSize={9} fill="var(--color-dim)">
              {dates[n - 1]}
            </text>
          </>
        )}
        {series.map((s, k) =>
          layerPath(k).map((d, i) => (
            <path key={`${s.label}-${i}`} d={d} fill={s.color} fillOpacity={0.75} />
          )),
        )}
      </svg>
      {/* visible legend: swatch + series name */}
      <div className="flex flex-wrap gap-x-[12px] gap-y-[2px] mt-[4px]" data-testid="chart-legend">
        {series.map((s) => (
          <span key={s.label} className="flex items-center gap-[5px] text-meta text-text-dim">
            <span className="inline-block w-[8px] h-[8px]" style={{ background: s.color }} />
            {s.label}
          </span>
        ))}
      </div>
      {/* sr-only on a wrapper, not the table: a table grows to fit its
          cells despite width:1px, and the hidden 1800px table made the
          page scroll sideways. */}
      <div className="sr-only">
        <table>
          <thead>
            <tr>
              <th>date</th>
              {series.map((s) => (
                <th key={s.label}>{s.label}</th>
              ))}
            </tr>
          </thead>
          <tbody>
            {dates.map((d, i) => (
              <tr key={d}>
                <td>{d}</td>
                {series.map((s) => (
                  <td key={s.label}>{s.values[i] ?? ""}</td>
                ))}
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}
