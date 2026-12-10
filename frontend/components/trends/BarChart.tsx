"use client";

const W = 720;
const PADDING = { top: 8, right: 8, bottom: 20, left: 40 };

/**
 * Bar chart over a day axis (openspec time-series-phase-2). Missing days draw
 * no bar (a gap, not a zero). Colours come from CSS custom properties;
 * accessibility via role="img" + aria-label and a visually hidden data table.
 */
export function BarChart({
  dates,
  values,
  height = 180,
  ariaLabel,
  color = "var(--color-primary)",
}: {
  dates: string[];
  values: (number | null)[];
  height?: number;
  ariaLabel: string;
  color?: string;
}) {
  const innerW = W - PADDING.left - PADDING.right;
  const innerH = height - PADDING.top - PADDING.bottom;
  const n = dates.length;
  const max = Math.max(1, ...values.map((v) => v ?? 0));
  const barW = n > 0 ? Math.max(1, (innerW / n) * 0.7) : 0;

  return (
    <div data-testid="bar-chart">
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
        {values.map((v, i) =>
          v === null ? null : (
            <rect
              key={dates[i]}
              x={PADDING.left + (innerW / n) * (i + 0.15)}
              y={PADDING.top + innerH - (v / max) * innerH}
              width={barW}
              height={(v / max) * innerH}
              fill={color}
            />
          ),
        )}
      </svg>
      {/* sr-only on a wrapper, not the table: a table grows to fit its
          cells despite width:1px, and the hidden 1800px table made the
          page scroll sideways. */}
      <div className="sr-only">
        <table>
          <thead>
            <tr>
              <th>date</th>
              <th>value</th>
            </tr>
          </thead>
          <tbody>
            {dates.map((d, i) => (
              <tr key={d}>
                <td>{d}</td>
                <td>{values[i] ?? ""}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}
