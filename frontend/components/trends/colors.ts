/**
 * Shared series palette for the trends charts (openspec time-series-phase-2).
 * CSS custom properties, so the active theme applies with no extra logic.
 */
export const SERIES_COLORS = [
  "var(--color-ok)",
  "var(--color-primary)",
  "var(--color-accent)",
  "var(--color-warn)",
  "var(--color-alert)",
  "var(--color-text-dim)",
  "var(--color-muted)",
  "var(--color-dim)",
  "var(--color-border)",
];

/** Preferred line tone per advisory severity (#83): the hue says how bad. */
export const SEVERITY_COLORS: Record<string, string> = {
  CRITICAL: "var(--color-alert)",
  HIGH: "var(--color-warn)",
  MEDIUM: "var(--color-primary)",
  LOW: "var(--color-ok)",
};

/**
 * Colour per id: the severity tone when it is still free, otherwise the
 * first unused series colour, so two advisories of the same severity never
 * share a line colour. `ids` must be in a stable order (the chart sorts
 * them) so colours do not jump when the selection changes order.
 */
export function assignSeverityColors(
  ids: string[],
  severityOf: (id: string) => string | null | undefined,
): Map<string, string> {
  const out = new Map<string, string>();
  const used = new Set<string>();
  for (const id of ids) {
    const preferred = SEVERITY_COLORS[(severityOf(id) ?? "").toUpperCase()];
    const color =
      preferred && !used.has(preferred)
        ? preferred
        : (SERIES_COLORS.find((c) => !used.has(c)) ?? SERIES_COLORS[used.size % SERIES_COLORS.length]);
    used.add(color);
    out.set(id, color);
  }
  return out;
}
