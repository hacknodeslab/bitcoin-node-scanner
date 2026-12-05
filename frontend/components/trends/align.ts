/**
 * Align same-length-in-spirit series onto a shared, sorted date axis.
 * Missing days become null (a gap — charts break the line, no interpolation),
 * per openspec time-series-phase-2.
 */

export interface AlignedSeries {
  label: string;
  color: string;
  values: (number | null)[];
}

export interface Point {
  date: string;
  value: number;
}

export function alignSeries(
  inputs: { label: string; color: string; points: Point[] }[],
): { dates: string[]; series: AlignedSeries[] } {
  const dateSet = new Set<string>();
  for (const input of inputs) {
    for (const p of input.points) dateSet.add(p.date);
  }
  const dates = [...dateSet].sort();
  const series = inputs.map((input) => {
    const byDate = new Map(input.points.map((p) => [p.date, p.value]));
    return {
      label: input.label,
      color: input.color,
      values: dates.map((d) => byDate.get(d) ?? null),
    };
  });
  return { dates, series };
}

export interface MapPoint {
  date: string;
  values: Record<string, number>;
}

/**
 * Map series (key → count per day) → aligned series for the top `topN` keys
 * by total over the window; every other key folds into "other". A key absent
 * on a day (e.g. fallen out of the top-10) is a gap for that key, not a zero.
 */
export function alignMaps(
  points: MapPoint[],
  colors: string[],
  topN = 8,
): { dates: string[]; series: AlignedSeries[] } {
  const totals = new Map<string, number>();
  for (const p of points) {
    for (const [key, count] of Object.entries(p.values)) {
      totals.set(key, (totals.get(key) ?? 0) + count);
    }
  }
  const topKeys = [...totals.entries()]
    .sort((a, b) => b[1] - a[1])
    .slice(0, topN)
    .map(([key]) => key);

  const dates = points.map((p) => p.date);
  const series: AlignedSeries[] = topKeys.map((key, i) => ({
    label: key,
    color: colors[i % colors.length],
    values: points.map((p) => p.values[key] ?? null),
  }));

  const hasOther = points.some((p) =>
    Object.keys(p.values).some((k) => !topKeys.includes(k)),
  );
  if (hasOther) {
    series.push({
      label: "other",
      color: colors[topKeys.length % colors.length],
      values: points.map((p) => {
        let sum = 0;
        let any = false;
        for (const [key, count] of Object.entries(p.values)) {
          if (!topKeys.includes(key)) {
            sum += count;
            any = true;
          }
        }
        return any ? sum : null;
      }),
    });
  }
  return { dates, series };
}

/** Whole days between two YYYY-MM-DD dates (b - a). */
export function daysBetween(a: string, b: string): number {
  const ms = Date.parse(`${b}T00:00:00Z`) - Date.parse(`${a}T00:00:00Z`);
  return Math.round(ms / 86_400_000);
}
