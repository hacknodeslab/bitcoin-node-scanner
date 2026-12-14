"use client";

import { useState } from "react";
import type { AlignedSeries } from "./align";
import { Legend } from "./Legend";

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
  normalize = false,
  formatValue = (v) => String(Math.round(v)),
}: {
  dates: string[];
  series: AlignedSeries[];
  height?: number;
  ariaLabel: string;
  /** 100% stack: layers become shares of the daily total (0–100). */
  normalize?: boolean;
  /** Formats a layer's count in the tooltip and (count mode) the legend. */
  formatValue?: (v: number) => string;
}) {
  const [hover, setHover] = useState<number | null>(null);
  const innerW = W - PADDING.left - PADDING.right;
  const innerH = height - PADDING.top - PADDING.bottom;
  const n = dates.length;

  const totals = dates.map((_, i) =>
    series.reduce((sum, s) => sum + (s.values[i] ?? 0), 0),
  );
  const rawMax = Math.max(1, ...totals);
  const max = normalize ? 100 : rawMax;

  // Per-layer values in display units: raw counts, or % of the daily total.
  // A day with any missing layer is a gap for the whole day either way.
  const display = (k: number, i: number): number | null => {
    const v = series[k].values[i];
    if (v === null) return null;
    return normalize ? (v / (totals[i] || 1)) * 100 : v;
  };

  const x = (i: number) => PADDING.left + (n <= 1 ? innerW / 2 : (i / (n - 1)) * innerW);
  const y = (v: number) => PADDING.top + innerH - (v / max) * innerH;

  // Last day with a complete stack — the legend shows each layer's value
  // (count, or share % when normalized) for that day.
  let lastIdx: number | null = null;
  for (let i = n - 1; i >= 0; i--) {
    if (series.every((s) => s.values[i] !== null)) {
      lastIdx = i;
      break;
    }
  }
  const share = (k: number, i: number): number | null => {
    const v = series[k].values[i];
    if (v === null || totals[i] === 0) return null;
    return (v / totals[i]) * 100;
  };

  // For each layer, contiguous runs of complete days; each run is a polygon:
  // along the top edge, then back along the bottom edge (previous cumulative).
  function layerPath(layerIdx: number): string[] {
    const paths: string[] = [];
    let run: number[] = [];
    const flush = () => {
      if (run.length === 0) return;
      const bottom = (i: number) =>
        series.slice(0, layerIdx).reduce((sum, _s, k) => sum + (display(k, i) ?? 0), 0);
      const top = (i: number) => bottom(i) + (display(layerIdx, i) ?? 0);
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

  const pct = (v: number) => `${v.toFixed(1)}%`;

  return (
    <div className="relative" data-testid="stacked-area-chart">
      <svg
        role="img"
        aria-label={ariaLabel}
        viewBox={`0 0 ${W} ${height}`}
        className="w-full h-auto block"
        onMouseLeave={() => setHover(null)}
        onMouseMove={(e) => {
          if (n === 0) return;
          const rect = e.currentTarget.getBoundingClientRect();
          const px = ((e.clientX - rect.left) / rect.width) * W;
          const idx = Math.round(((px - PADDING.left) / innerW) * (n - 1));
          if (!Number.isFinite(idx)) return; // jsdom: zero-size rect
          setHover(Math.max(0, Math.min(n - 1, idx)));
        }}
      >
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
              {normalize ? `${Math.round(max * (1 - f))}%` : Math.round(max * (1 - f))}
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
        {hover !== null && n > 0 && (
          <line
            data-testid="hover-guide"
            x1={x(hover)}
            x2={x(hover)}
            y1={PADDING.top}
            y2={PADDING.top + innerH}
            stroke="var(--color-muted)"
            strokeWidth={1}
          />
        )}
      </svg>
      {hover !== null && n > 0 && (
        <div
          data-testid="chart-tooltip"
          className="absolute top-0 right-0 border border-border bg-surface px-[8px] py-[6px] text-meta pointer-events-none"
        >
          <div className="text-dim">{dates[hover]}</div>
          {[...series].reverse().map((s) => {
            const k = series.indexOf(s);
            const v = s.values[hover];
            const sh = share(k, hover);
            return (
              <div key={s.label} className="flex items-center gap-[6px]">
                <span className="inline-block w-[8px] h-[8px]" style={{ background: s.color }} />
                <span className="text-text-dim">{s.label}</span>
                <span className="text-text ml-auto pl-[8px]">
                  {v === null ? "—" : formatValue(v)}
                  {sh !== null && <span className="text-dim"> · {pct(sh)}</span>}
                </span>
              </div>
            );
          })}
        </div>
      )}
      {/* visible legend: swatch + name + value on the last complete day */}
      <Legend
        series={series}
        latestIdx={lastIdx}
        formatValue={normalize ? pct : formatValue}
        valueAt={normalize ? share : undefined}
      />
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
