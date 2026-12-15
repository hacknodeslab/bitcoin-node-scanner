/**
 * Align series onto a shared, complete UTC day axis. Missing days become
 * null (a gap — charts break the line, no interpolation), and days absent
 * from every input still appear on the axis, per the time-series-phase-2
 * spec ("the line breaks on days without a snapshot").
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

/** Every UTC day from `first` to `last` (inclusive), YYYY-MM-DD. */
export function dayAxis(first: string, last: string): string[] {
  const days: string[] = [];
  const end = Date.parse(`${last}T00:00:00Z`);
  for (let t = Date.parse(`${first}T00:00:00Z`); t <= end; t += 86_400_000) {
    days.push(new Date(t).toISOString().slice(0, 10));
  }
  return days;
}

export function alignSeries(
  inputs: { label: string; color: string; points: Point[] }[],
): { dates: string[]; series: AlignedSeries[] } {
  const dateSet = new Set<string>();
  for (const input of inputs) {
    for (const p of input.points) dateSet.add(p.date);
  }
  const observed = [...dateSet].sort();
  const dates = observed.length ? dayAxis(observed[0], observed[observed.length - 1]) : [];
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
 * on a day (e.g. fallen out of the top-10, or a day without a snapshot) is a
 * gap for that key, not a zero.
 *
 * `absentAsZero` is for complete distributions (version_dist lists every
 * version of the day): on a day that has a snapshot, an absent key — and an
 * empty "other" — is 0. Days without a snapshot stay gaps. Top-N maps
 * (asn_top10, country_top10) must keep the default: there an absent key
 * means "not in that day's top", which is unknown, not zero.
 */
export function alignMaps(
  points: MapPoint[],
  colors: string[],
  topN = 8,
  { absentAsZero = false }: { absentAsZero?: boolean } = {},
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

  const byDate = new Map(points.map((p) => [p.date, p.values]));
  const observed = points.map((p) => p.date).sort();
  const dates = observed.length ? dayAxis(observed[0], observed[observed.length - 1]) : [];
  const on = (d: string, key: string): number | null => {
    const day = byDate.get(d);
    if (!day) return null;
    return day[key] ?? (absentAsZero ? 0 : null);
  };

  const series: AlignedSeries[] = topKeys.map((key, i) => ({
    label: key,
    color: colors[i % colors.length],
    values: dates.map((d) => on(d, key)),
  }));

  const hasOther = points.some((p) =>
    Object.keys(p.values).some((k) => !topKeys.includes(k)),
  );
  if (hasOther) {
    series.push({
      label: "other",
      color: colors[topKeys.length % colors.length],
      values: dates.map((d) => {
        const dayValues = byDate.get(d);
        if (!dayValues) return null;
        let sum = 0;
        let any = false;
        for (const [key, count] of Object.entries(dayValues)) {
          if (!topKeys.includes(key)) {
            sum += count;
            any = true;
          }
        }
        return any || absentAsZero ? sum : null;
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
