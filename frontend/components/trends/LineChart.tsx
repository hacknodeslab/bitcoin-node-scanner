"use client";

import { useState } from "react";
import { daysBetween, type AlignedSeries } from "./align";
import { Legend } from "./Legend";

const W = 720;
const PADDING = { top: 8, right: 8, bottom: 20, left: 40 };

export interface SeriesMarker {
  date: string;
  label: string;
  /** Text colour/stroke token; defaults to the warn tone. */
  color?: string;
}

export interface SeriesBars {
  label: string;
  values: (number | null)[];
}

/**
 * Multi-series line chart over a day axis (openspec time-series-phase-2).
 * Hand-rolled SVG (design D1: no chart dependency); colours come from CSS
 * custom properties so the active theme applies with no extra logic. Null
 * values are gaps: the line breaks, nothing is interpolated. Accessibility:
 * role="img" + aria-label, plus a visually hidden data table.
 */
export function LineChart({
  dates,
  series,
  height = 180,
  ariaLabel,
  marker,
  markers,
  formatValue = (v) => String(v),
  yMax,
  bars,
  legend = false,
}: {
  dates: string[];
  series: AlignedSeries[];
  height?: number;
  ariaLabel: string;
  marker?: SeriesMarker;
  /** Several vertical markers (e.g. fix released + disclosure, #80). */
  markers?: SeriesMarker[];
  formatValue?: (v: number) => string;
  /** Fixed top of the y-axis (percent charts pass 100). Default: data max. */
  yMax?: number;
  /** Denominator bars behind the lines, scaled to their own max (never part
      of the line scale). Rendered as muted, semi-transparent blocks. */
  bars?: SeriesBars;
  /** Render a legend with the latest value of each series below the chart. */
  legend?: boolean;
}) {
  const [hover, setHover] = useState<number | null>(null);

  const innerW = W - PADDING.left - PADDING.right;
  const innerH = height - PADDING.top - PADDING.bottom;
  const n = dates.length;
  const max = yMax ?? Math.max(1, ...series.flatMap((s) => s.values.map((v) => v ?? 0)));
  const barMax = bars ? Math.max(1, ...bars.values.map((v) => v ?? 0)) : 1;

  const x = (i: number) => PADDING.left + (n <= 1 ? innerW / 2 : (i / (n - 1)) * innerW);
  const y = (v: number) => PADDING.top + innerH - (v / max) * innerH;
  const barY = (v: number) => PADDING.top + innerH - (v / barMax) * innerH;
  const barBaseline = PADDING.top + innerH;
  const barW = n > 1 ? Math.max(4, (innerW / (n - 1)) * 0.4) : 8;

  const allMarkers = [...(marker ? [marker] : []), ...(markers ?? [])];
  const inside = allMarkers
    .map((m) => ({ m, idx: dates.indexOf(m.date) }))
    .filter((e) => e.idx >= 0);
  // Markers outside the window still get an edge indicator (chevron + label
  // at the nearest border), so "disclosed N days ago" stays visible. Several
  // markers on the same side share one indicator.
  const outside = n > 0 ? allMarkers.filter((m) => dates.indexOf(m.date) < 0) : [];
  const edges = (["left", "right"] as const)
    .map((side) => ({
      side,
      ms: outside.filter((m) => (side === "left" ? m.date < dates[0] : m.date > dates[n - 1])),
    }))
    .filter((e) => e.ms.length > 0);
  // Last day with any value — what the legend displays.
  let lastIdx: number | null = null;
  for (let i = n - 1; i >= 0; i--) {
    if (series.some((s) => s.values[i] !== null)) {
      lastIdx = i;
      break;
    }
  }

  function segments(values: (number | null)[]): string[] {
    const out: string[] = [];
    let current: string | null = null;
    values.forEach((v, i) => {
      if (v === null) {
        if (current) out.push(current);
        current = null;
        return;
      }
      current = current ? `${current} L ${x(i)} ${y(v)}` : `M ${x(i)} ${y(v)}`;
    });
    if (current) out.push(current);
    // drop degenerate single-point segments ("M x y" draws nothing —
    // isolated points are rendered as dots instead)
    return out.filter((d) => d.includes(" L "));
  }

  return (
    <div className="relative" data-testid="line-chart">
      <div>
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
            const ratio = (px - PADDING.left) / innerW;
            const idx = Math.round(ratio * (n - 1));
            if (!Number.isFinite(idx)) return; // jsdom: zero-size rect
            setHover(Math.max(0, Math.min(n - 1, idx)));
          }}
        >
          {/* y grid: min/mid/max */}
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
                {formatValue(max * (1 - f))}
              </text>
            </g>
          ))}
          {/* x labels: first/last date */}
          {n > 0 && (
            <>
              <text x={PADDING.left} y={height - 6} fontSize={9} fill="var(--color-dim)">
                {dates[0]}
              </text>
              <text
                x={W - PADDING.right}
                y={height - 6}
                textAnchor="end"
                fontSize={9}
                fill="var(--color-dim)"
              >
                {dates[n - 1]}
              </text>
            </>
          )}
          {bars && (
            <g data-testid="denominator-bars">
              {dates.map((d, i) => {
                const v = bars.values[i];
                if (v == null) return null;
                return (
                  <rect
                    key={d}
                    // kept inside the plot: with few days the bars are wide
                    // and the first/last ones would spill past the edges
                    x={Math.min(Math.max(x(i) - barW / 2, PADDING.left), W - PADDING.right - barW)}
                    y={barY(v)}
                    width={barW}
                    height={barBaseline - barY(v)}
                    fill="var(--color-muted)"
                    opacity={0.25}
                  />
                );
              })}
            </g>
          )}
          {inside.map(({ m, idx }, k) => (
            <g key={`${m.label}-${m.date}`} data-testid="series-marker">
              <line
                x1={x(idx)}
                x2={x(idx)}
                y1={PADDING.top}
                y2={PADDING.top + innerH}
                stroke={m.color ?? "var(--color-warn)"}
                strokeDasharray="4 3"
              />
              <text
                x={x(idx) + 4}
                y={PADDING.top + 9 + k * 11}
                fontSize={9}
                fill={m.color ?? "var(--color-warn)"}
              >
                {m.label}
              </text>
            </g>
          ))}
          {edges.map(({ side, ms }) => (
            <g key={side} data-testid="series-marker-edge">
              <line
                x1={side === "left" ? PADDING.left : W - PADDING.right}
                x2={side === "left" ? PADDING.left : W - PADDING.right}
                y1={PADDING.top}
                y2={PADDING.top + innerH}
                stroke="var(--color-warn)"
                strokeDasharray="4 3"
                opacity={0.6}
              />
              <text
                x={side === "left" ? PADDING.left + 4 : W - PADDING.right - 4}
                y={PADDING.top + 9}
                fontSize={9}
                fill="var(--color-warn)"
                textAnchor={side === "left" ? "start" : "end"}
              >
                {side === "left" ? "◀" : "▶"} {ms.map((m) => m.label).join(" · ")}
              </text>
            </g>
          ))}
          {series.map((s) =>
            segments(s.values).map((d, i) => (
              <path
                key={`${s.label}-${i}`}
                d={d}
                fill="none"
                stroke={s.color}
                strokeWidth={1.5}
              />
            )),
          )}
          {/* isolated points (both neighbours missing) render as dots —
              a single-point series would otherwise draw nothing */}
          {series.map((s) =>
            s.values.map((v, i) => {
              if (v === null) return null;
              const isolated = s.values[i - 1] == null && s.values[i + 1] == null;
              return isolated ? (
                <circle key={`${s.label}-dot-${i}`} cx={x(i)} cy={y(v)} r={2} fill={s.color} />
              ) : null;
            }),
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
      </div>
      {hover !== null && n > 0 && (
        <div
          data-testid="chart-tooltip"
          className="absolute top-0 right-0 border border-border bg-surface px-[8px] py-[6px] text-meta pointer-events-none"
        >
          <div className="text-dim">{dates[hover]}</div>
          {allMarkers.map((m) => (
            <div key={`${m.label}-${m.date}`} className="text-warn">
              {daysBetween(m.date, dates[hover])}d since {m.label}
            </div>
          ))}
          {series.map((s) => (
            <div key={s.label} className="flex items-center gap-[6px]">
              <span
                className="inline-block w-[8px] h-[8px]"
                style={{ background: s.color }}
              />
              <span className="text-text-dim">{s.label}</span>
              <span className="text-text ml-auto pl-[8px]">
                {s.values[hover] === null ? "—" : formatValue(s.values[hover] as number)}
              </span>
            </div>
          ))}
          {bars && (
            <div className="flex items-center gap-[6px]" data-testid="tooltip-bars">
              <span className="inline-block w-[8px] h-[8px]" style={{ background: "var(--color-muted)" }} />
              <span className="text-text-dim">{bars.label}</span>
              <span className="text-text ml-auto pl-[8px]">
                {bars.values[hover] == null ? "—" : String(Math.round(bars.values[hover] as number))}
              </span>
            </div>
          )}
        </div>
      )}
      {legend && <Legend series={series} latestIdx={lastIdx} formatValue={formatValue} />}
      {/* accessible data table */}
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
              {bars && <th>{bars.label}</th>}
            </tr>
          </thead>
          <tbody>
            {dates.map((d, i) => (
              <tr key={d}>
                <td>{d}</td>
                {series.map((s) => (
                  <td key={s.label}>{s.values[i] ?? ""}</td>
                ))}
                {bars && <td>{bars.values[i] ?? ""}</td>}
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}
