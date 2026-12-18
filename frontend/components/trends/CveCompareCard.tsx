"use client";

import { useCveExposureList, useVulnerabilities } from "@/lib/hooks";
import type { CveExposureOut } from "@/lib/api/types";
import { dayAxis } from "./align";
import { ChartCard } from "./ChartCard";
import { assignSeverityColors } from "./colors";
import { buildCompareCsv, downloadCsv } from "./csv";
import { LineChart } from "./LineChart";
import { useUrlParam } from "./use-url-param";

const MAX_SELECTED = 6;
const DEFAULT_SELECTED = 4;

/**
 * "compare advisories" — one exposure line per selected CVE on the
 * all-networks basis: the patch-adoption race between advisories. The
 * per-CVE card keeps the rich single-CVE header; this card is the
 * comparison. Checkbox list doubles as the legend. Selection is capped so
 * colors and tooltips stay readable.
 */
export function CveCompareCard() {
  const { catalog, error: catalogError, isLoading: catalogLoading } = useVulnerabilities();
  // Same policy as the per-CVE selector: advisories only, newest first.
  const advisoryItems = (catalog?.items ?? [])
    .filter((i) => i.source !== "nvd")
    .sort((a, b) => (b.published ?? "").localeCompare(a.published ?? ""));
  // Selection is backed by the URL (?cves=a,b,c), so a view is shareable.
  // Param present but empty = explicit "nothing selected"; absent = default.
  const [cvesParam, setCvesParam] = useUrlParam("cves");
  // Drill-down: open one advisory in the per-CVE exposure card (#83).
  const [, setFocusCve] = useUrlParam("cve");
  const openInExposureCard = (id: string) => {
    setFocusCve(id);
    const target = document.querySelector('[data-testid="cve-select"]')?.closest("section, div");
    target?.scrollIntoView?.({ behavior: "smooth", block: "start" });
  };
  const selected = cvesParam === null ? null : cvesParam.split(",").filter(Boolean);
  const cves = selected ?? advisoryItems.slice(0, DEFAULT_SELECTED).map((i) => i.cve_id);
  // Sorted before fetching: stable SWR key and stable colors regardless of
  // the order the checkboxes were toggled in.
  const sorted = [...cves].sort();
  const { exposures, error, isLoading } = useCveExposureList(sorted);

  const toggle = (id: string) => {
    const next = cves.includes(id) ? cves.filter((c) => c !== id) : [...cves, id];
    if (next.length > MAX_SELECTED) return;
    setCvesParam(next.join(","));
  };

  // Line colour follows the advisory's severity, with a distinct fallback
  // when two selected advisories share a severity (#83).
  const severityById = new Map(advisoryItems.map((i) => [i.cve_id, i.severity]));
  const colorById = assignSeverityColors(sorted, (id) => severityById.get(id));
  const lines = sorted
    .map((cve, i) => ({
      cve,
      color: colorById.get(cve) as string,
      exp: exposures?.[i] ?? null,
    }))
    .filter((l): l is { cve: string; color: string; exp: CveExposureOut } => l.exp !== null);
  const unavailable = sorted.filter((cve, i) => exposures != null && !exposures[i]);

  const allDates = [...new Set(lines.flatMap((l) => l.exp.points.map((p) => p.date)))].sort();
  const dates = allDates.length ? dayAxis(allDates[0], allDates[allDates.length - 1]) : [];
  const series = lines.map((l) => {
    const byDate = new Map(l.exp.points.map((p) => [p.date, p.affected_pct]));
    return { label: l.cve, color: l.color, values: dates.map((d) => byDate.get(d) ?? null) };
  });

  const loading = catalogLoading || (isLoading && !exposures);
  const atCap = cves.length >= MAX_SELECTED;

  return (
    <ChartCard
      title="compare advisories"
      loading={loading}
      error={catalogError ?? (error && !exposures ? error : null)}
      empty={cves.length === 0 || dates.length < 2}
      emptyHint={cves.length === 0 ? "select at least one advisory" : undefined}
      actions={
        <div
          className="flex flex-wrap items-center gap-x-[14px] gap-y-[4px]"
          data-testid="cve-compare-picker"
        >
          {advisoryItems.map((item) => {
            const active = cves.includes(item.cve_id);
            const chipColor = active ? colorById.get(item.cve_id) : undefined;
            return (
              <span key={item.cve_id} className="flex items-center gap-[3px]">
                <label
                  className="flex items-center gap-[5px] cursor-pointer text-meta"
                  title={item.severity ? `${item.severity} severity` : undefined}
                >
                  <input
                    type="checkbox"
                    checked={active}
                    onChange={() => toggle(item.cve_id)}
                    data-testid={`compare-${item.cve_id}`}
                  />
                  <span
                    className="inline-block w-[8px] h-[8px] border border-border-dim"
                    style={{ background: chipColor ?? "transparent" }}
                  />
                  {item.cve_id}
                </label>
                {active && (
                  <button
                    type="button"
                    className="text-meta text-dim hover:text-text"
                    aria-label={`Open ${item.cve_id} in the exposure card`}
                    title="open in the exposure card"
                    data-testid={`compare-open-${item.cve_id}`}
                    onClick={() => openInExposureCard(item.cve_id)}
                  >
                    ↗
                  </button>
                )}
              </span>
            );
          })}
          {atCap && <span className="text-meta text-dim">max {MAX_SELECTED}</span>}
          <button
            type="button"
            data-testid="compare-csv"
            className="bg-surface-2 border border-border text-text-dim text-meta px-[6px] py-[2px] hover:text-text"
            onClick={() => downloadCsv("advisory-comparison.csv", buildCompareCsv(lines, dates))}
          >
            csv ↓
          </button>
        </div>
      }
    >
      <LineChart
        dates={dates}
        series={series}
        height={220}
        formatValue={(v) => `${Math.round(v * 10) / 10}%`}
        ariaLabel="Share of reachable Core nodes affected per advisory CVE over time"
      />
      {unavailable.length > 0 && (
        <div className="text-meta text-warn mt-[4px]" data-testid="compare-unavailable">
          unavailable: {unavailable.join(", ")}
        </div>
      )}
      <div className="text-[10px] text-dim mt-[4px]">
        all-networks basis; advisories shipped together share ranges and draw
        overlapping lines. Curves are representative for advisories published
        after 2026-12-05.
      </div>
    </ChartCard>
  );
}
