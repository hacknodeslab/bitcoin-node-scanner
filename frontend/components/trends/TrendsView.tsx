"use client";

import { useState } from "react";
import {
  useCveExposure,
  useMapsSeries,
  useSeries,
  useVulnerabilities,
} from "@/lib/hooks";
import { Pill, type CveSeverity } from "@/components/ui/Pill";
import type { CveExposureOut } from "@/lib/api/types";
import { useRiskToken } from "@/lib/risk-token";
import { alignMaps, alignSeries, dayAxis, daysBetween } from "./align";
import { BarChart } from "./BarChart";
import { ChartCard } from "./ChartCard";
import { SERIES_COLORS } from "./colors";
import { buildExposureCsv, downloadCsv } from "./csv";
import { CveCompareCard } from "./CveCompareCard";
import { LineChart } from "./LineChart";
import { StackedAreaChart } from "./StackedAreaChart";
import { useUrlParam } from "./use-url-param";

/**
 * /trends — public aggregate time series (openspec time-series-phase-2).
 * Every card reads only aggregate series endpoints; no gated or per-node
 * data is fetched here. Each card owns its state, so a failed series never
 * blocks the rest of the view.
 */

const NET_COLORS: Record<string, string> = {
  ipv4: "var(--color-ok)",
  ipv6: "var(--color-primary)",
  onion: "var(--color-accent)",
  i2p: "var(--color-warn)",
  cjdns: "var(--color-muted)",
};

/** Count charts label the y-axis with integers; the CVE card keeps fractions. */
const formatCount = (v: number) => String(Math.round(v));

function NetworkSplitCard() {
  const ipv4 = useSeries("net_ipv4");
  const ipv6 = useSeries("net_ipv6");
  const onion = useSeries("net_onion");
  const i2p = useSeries("net_i2p");
  const cjdns = useSeries("net_cjdns");
  const all = { ipv4, ipv6, onion, i2p, cjdns };
  const loading = Object.values(all).some((r) => r.isLoading);
  const error = Object.values(all).find((r) => r.error)?.error ?? null;
  const { dates, series } = alignSeries(
    (Object.keys(all) as (keyof typeof all)[]).map((net) => ({
      label: net,
      color: NET_COLORS[net],
      points: all[net].series?.points ?? [],
    })),
  );
  return (
    <ChartCard title="network split" loading={loading} error={error} empty={dates.length < 2}>
      <StackedAreaChart
        dates={dates}
        series={series}
        ariaLabel="Reachable nodes per network over time"
      />
    </ChartCard>
  );
}

/** Implementations over reachable nodes (#132): Core and Knots apart. */
function ClientSplitCard() {
  const { maps, error, isLoading } = useMapsSeries("client_dist");
  // client_dist is a complete distribution, like version_dist.
  const { dates, series } = alignMaps(maps?.points ?? [], SERIES_COLORS, 6, { absentAsZero: true });
  return (
    <ChartCard
      title="implementations (reachable)"
      loading={isLoading}
      error={error}
      empty={dates.length < 2}
      attribution={maps?.attribution}
    >
      <StackedAreaChart
        dates={dates}
        series={series}
        normalize
        formatValue={formatCount}
        ariaLabel="Node implementations (Core, Knots, others) over reachable nodes over time"
      />
    </ChartCard>
  );
}

function VersionAdoptionCard() {
  const { maps, error, isLoading } = useMapsSeries("version_dist");
  // version_dist is a complete distribution: a version absent on a day with
  // a snapshot had 0 nodes, so the stack stays drawable on every such day.
  const { dates, series } = alignMaps(maps?.points ?? [], SERIES_COLORS, 8, { absentAsZero: true });
  // Share-of-total is the default: it surfaces "who is still on old releases"
  // at a glance, regardless of whether the denominator grows.
  const [share, setShare] = useState(true);
  return (
    <ChartCard
      title="core version adoption (reachable)"
      loading={isLoading}
      error={error}
      empty={dates.length < 2}
      attribution={maps?.attribution}
      actions={
        <div role="group" aria-label="adoption scale" data-testid="adoption-toggle" className="flex">
          {([
            [true, "%"],
            [false, "count"],
          ] as const).map(([value, label]) => (
            <button
              key={label}
              type="button"
              aria-pressed={share === value}
              data-testid={`adoption-toggle-${value ? "share" : "count"}`}
              className={`border border-border text-meta px-[6px] py-[2px] -ml-px first:ml-0 ${
                share === value ? "bg-surface-2 text-text" : "bg-surface text-text-dim hover:text-text"
              }`}
              onClick={() => setShare(value)}
            >
              {label}
            </button>
          ))}
        </div>
      }
    >
      <StackedAreaChart
        dates={dates}
        series={series}
        normalize={share}
        formatValue={formatCount}
        ariaLabel="Core version distribution over reachable nodes over time"
      />
    </ChartCard>
  );
}

function ReachableCard() {
  const reachable = useSeries("reachable_48h");
  const total = useSeries("nodes_total");
  const loading = reachable.isLoading || total.isLoading;
  const error = reachable.error ?? total.error ?? null;
  const { dates, series } = alignSeries([
    { label: "reachable 48h", color: "var(--color-ok)", points: reachable.series?.points ?? [] },
    { label: "known nodes", color: "var(--color-muted)", points: total.series?.points ?? [] },
  ]);
  return (
    <ChartCard title="reachable vs known" loading={loading} error={error} empty={dates.length < 2}>
      <LineChart
        dates={dates}
        series={series}
        formatValue={formatCount}
        ariaLabel="Nodes reachable in 48h vs total known nodes over time"
        legend
      />
    </ChartCard>
  );
}

function ExposureCountsCard() {
  const vuln = useSeries("vulnerable_count");
  const rpc = useSeries("rpc_verified_count");
  const loading = vuln.isLoading || rpc.isLoading;
  const error = vuln.error ?? rpc.error ?? null;
  const { dates, series } = alignSeries([
    { label: "vulnerable", color: "var(--color-alert)", points: vuln.series?.points ?? [] },
    { label: "rpc verified", color: "var(--color-warn)", points: rpc.series?.points ?? [] },
  ]);
  return (
    <ChartCard title="vulnerable / rpc verified" loading={loading} error={error} empty={dates.length < 2}>
      <LineChart
        dates={dates}
        series={series}
        formatValue={formatCount}
        ariaLabel="Vulnerable nodes and verified-RPC nodes over time"
        legend
      />
    </ChartCard>
  );
}

function ChurnCard() {
  const { series, error, isLoading } = useSeries("churn_new");
  const points = series?.points ?? [];
  // Full day axis: a day without a snapshot is a gap, not a bridged line.
  const dates = points.length ? dayAxis(points[0].date, points[points.length - 1].date) : [];
  const byDate = new Map(points.map((p) => [p.date, p.value]));
  return (
    <ChartCard title="new nodes per day" loading={isLoading} error={error} empty={dates.length < 2}>
      <BarChart
        dates={dates}
        values={dates.map((d) => byDate.get(d) ?? null)}
        ariaLabel="Nodes first seen each day"
      />
    </ChartCard>
  );
}

function ConcentrationCard({ name, title }: { name: "asn_top10" | "country_top10"; title: string }) {
  const { maps, error, isLoading } = useMapsSeries(name);
  const { dates, series } = alignMaps(maps?.points ?? [], SERIES_COLORS, 10);
  return (
    <ChartCard
      title={title}
      loading={isLoading}
      error={error}
      empty={dates.length < 2}
      attribution={maps?.attribution}
    >
      <LineChart dates={dates} series={series} formatValue={formatCount} ariaLabel={`${title} over time`}
        legend
      />
    </ChartCard>
  );
}

const SEVERITY_TO_CVE: Record<string, CveSeverity> = {
  CRITICAL: "critical",
  HIGH: "high",
  MEDIUM: "medium",
  LOW: "low",
};

/** Human-readable affected ranges ("28.0–28.2, 29.0–<29.2"). Legacy raw CPE
    strings from pre-structured catalog rows are skipped. Exported for tests. */
export function formatRanges(ranges: CveExposureOut["affected_ranges"]): string {
  const parts: string[] = [];
  for (const r of ranges) {
    if (typeof r === "string") continue;
    const s = (k: string) => {
      const v = r[k];
      return typeof v === "string" && v ? v : null;
    };
    const [si, sx, ei, ex, ver] = [
      s("start_inc"),
      s("start_exc"),
      s("end_inc"),
      s("end_exc"),
      s("version"),
    ];
    if (ver) parts.push(`= ${ver}`);
    else if (si && ei) parts.push(`${si}–${ei}`);
    else if (si && ex) parts.push(`${si}–<${ex}`);
    else if (sx && ei) parts.push(`>${sx}–${ei}`);
    else if (sx && ex) parts.push(`>${sx}–<${ex}`);
    else if (ei) parts.push(`≤ ${ei}`);
    else if (ex) parts.push(`< ${ex}`);
    else if (si) parts.push(`≥ ${si}`);
    else if (sx) parts.push(`> ${sx}`);
  }
  return parts.join(", ");
}

function CveExposureCard() {
  const { catalog, error: catalogError, isLoading: catalogLoading } = useVulnerabilities();
  // Selection is backed by the URL (?cve=…), so a chart view is shareable.
  const [urlCve, setUrlCve] = useUrlParam("cve");
  // The exposure endpoint serves advisories (bitcoincore/both) by default;
  // the selector matches that policy, so no option can 404. Sorted by
  // disclosure date descending, so the default selection is the most recent
  // advisory (catalog order is CVSS-based and defaults to ancient CVEs).
  const advisoryItems = (catalog?.items ?? [])
    .filter((i) => i.source !== "nvd")
    .sort((a, b) => (b.published ?? "").localeCompare(a.published ?? ""));
  // A param naming a CVE outside the advisory catalog falls back to default.
  const paramValid = urlCve && advisoryItems.some((i) => i.cve_id === urlCve) ? urlCve : null;
  const cve = paramValid ?? advisoryItems[0]?.cve_id ?? null;

  // Lines split by network (default) or by implementation (#134), backed by
  // ?split=impl. Six fixed hook calls (hooks rules): the total feeds the
  // headline; the hidden split gets a null CVE, so it does not fetch.
  const [splitParam, setSplitParam] = useUrlParam("split");
  const split = splitParam === "impl" ? "impl" : "network";
  const netCve = split === "network" ? cve : null;
  const implCve = split === "impl" ? cve : null;
  const total = useCveExposure(cve);
  const clearnet = useCveExposure(netCve, 90, "clearnet");
  const onion = useCveExposure(netCve, 90, "onion");
  const i2p = useCveExposure(netCve, 90, "i2p");
  const core = useCveExposure(implCve, 90, undefined, "core");
  const knots = useCveExposure(implCve, 90, undefined, "knots");
  const exposure = total.exposure;

  // keepPreviousData can retain the PREVIOUS CVE in any hook while the new
  // one loads. Everything on screen must describe a single CVE: the one in
  // the loaded exposure, not the one in the selector. Lines whose data still
  // belongs to another CVE are dropped until their request catches up, and
  // the header (severity, ranges, advisory) follows the displayed CVE.
  const displayedCve = exposure?.cve ?? null;
  // No hint when the new CVE's request already failed: the card shows the
  // error, not a switch in progress.
  const switching = !!cve && !!displayedCve && cve !== displayedCve && !total.error;
  const catalogItem = advisoryItems.find((i) => i.cve_id === displayedCve) ?? null;

  const splitLines =
    split === "impl"
      ? [
          { label: "core", color: "var(--color-ok)", exp: core.exposure },
          { label: "knots", color: "var(--color-accent)", exp: knots.exposure },
        ]
      : [
          { label: "clearnet", color: "var(--color-ok)", exp: clearnet.exposure },
          { label: "onion", color: "var(--color-accent)", exp: onion.exposure },
          { label: "i2p", color: "var(--color-warn)", exp: i2p.exposure },
        ];
  const lines = [
    {
      label: split === "impl" ? "all implementations" : "all networks",
      color: "var(--color-alert)",
      exp: exposure,
    },
    ...splitLines,
  ].filter((l): l is { label: string; color: string; exp: CveExposureOut } =>
    !!l.exp && l.exp.cve === displayedCve,
  );
  // Union axis: network series omit days whose snapshot lacks the per-net
  // breakdown, so each line has its own dates; the chart aligns them all.
  const allDates = [
    ...new Set(lines.flatMap((l) => l.exp.points.map((p) => p.date))),
  ].sort();
  const dates = allDates.length ? dayAxis(allDates[0], allDates[allDates.length - 1]) : [];
  const series = lines.map((l) => {
    const byDate = new Map(l.exp.points.map((p) => [p.date, p.affected_pct]));
    return { label: l.label, color: l.color, values: dates.map((d) => byDate.get(d) ?? null) };
  });
  const netUnavailable = (
    split === "impl"
      ? [
          ["core", core.error],
          ["knots", knots.error],
        ]
      : [
          ["clearnet", clearnet.error],
          ["onion", onion.error],
          ["i2p", i2p.error],
        ]
  )
    .filter(([, e]) => e)
    .map(([n]) => n as string);

  // Headline: latest non-null total point, delta vs the previous one.
  const validPts = (exposure?.points ?? []).filter((p) => p.affected_pct !== null);
  const latest = validPts[validPts.length - 1];
  const prev = validPts[validPts.length - 2];
  const delta =
    latest && prev
      ? Math.round(((latest.affected_pct as number) - (prev.affected_pct as number)) * 10) / 10
      : null;
  // Patch velocity: pp/week slope across the whole window (less noisy than
  // the day-over-day delta); fragile while the window is short.
  const firstPt = validPts[0];
  const daySpan = latest && firstPt ? Math.max(0, daysBetween(firstPt.date, latest.date)) : 0;
  const velocity =
    daySpan > 0 && latest && firstPt
      ? Math.round(
          (((latest.affected_pct as number) - (firstPt.affected_pct as number)) / daySpan) * 7 * 10,
        ) / 10
      : null;

  // Denominator bars: a falling % can be patching or a growing denominator.
  const denomByDate = new Map((exposure?.points ?? []).map((p) => [p.date, p.reachable_core]));
  const bars = { label: "reachable core", values: dates.map((d) => denomByDate.get(d) ?? null) };

  // Markers carry the real dates even when they fall outside the window:
  // LineChart draws them when visible (edge chevron otherwise), and the
  // tooltip computes days-since from the real dates. The fix ships first;
  // disclosure usually follows months later (#80).
  const disclosedDate = exposure?.published?.slice(0, 10);
  const fixDate = exposure?.fix_released?.slice(0, 10);
  // Knots shipped this fix on a base Core lists as affected (#134): from
  // `applied_from` on, fixed Knots builds leave the numerator. Marked when it
  // falls inside the window, since earlier days could not tell builds apart.
  const knotsFix = exposure?.knots_fix ?? null;
  const knotsMarker =
    knotsFix?.applied_from && dates.length > 0 && knotsFix.applied_from > dates[0]
      ? [
          {
            date: knotsFix.applied_from,
            label: "knots builds counted",
            color: "var(--color-accent)",
          },
        ]
      : [];
  const markers = [
    ...(fixDate ? [{ date: fixDate, label: "fix released", color: "var(--color-ok)" }] : []),
    ...(disclosedDate ? [{ date: disclosedDate, label: "disclosure" }] : []),
    ...knotsMarker,
  ];
  // Drill-down to the explorer filtered by this CVE (#83). Node↔CVE links are
  // per-IP exploitability data: gated, so anonymous visitors get a hint.
  const riskToken = useRiskToken();
  const affectedHref = displayedCve ? `/?q=${encodeURIComponent(`cve=${displayedCve}`)}` : null;

  const rangesText = exposure ? formatRanges(exposure.affected_ranges) : "";
  const severity = catalogItem ? SEVERITY_TO_CVE[catalogItem.severity?.toUpperCase() ?? ""] : undefined;

  // keepPreviousData keeps `exposure` populated across CVE switches; the
  // loading placeholder only shows on the first-ever load, so the chart
  // never collapses and the selector keeps its place.
  const loading = catalogLoading || (total.isLoading && !exposure);

  return (
    <ChartCard
      title="cve exposure (reachable core)"
      loading={loading}
      error={catalogError ?? total.error}
      empty={dates.length < 2 || exposure?.matchable === false}
      emptyHint={
        exposure?.matchable === false
          ? "no usable affected ranges for this CVE"
          : !cve
            ? "no advisory CVEs in the catalog"
            : undefined
      }
      actions={
        <div
          className="flex flex-col sm:flex-row sm:flex-wrap sm:items-center gap-x-[8px] gap-y-[6px]"
          data-testid="cve-exposure-actions"
        >
          <select
            aria-label="split lines by"
            data-testid="cve-split"
            className="bg-surface-2 border border-border text-text text-meta px-[6px] py-[4px] sm:py-[2px] w-full sm:w-auto max-w-full"
            value={split}
            onChange={(e) => setSplitParam(e.target.value === "impl" ? "impl" : null)}
          >
            <option value="network">by network</option>
            <option value="impl">by implementation</option>
          </select>
          <div className="flex items-center gap-[8px] w-full sm:w-auto min-w-0">
            <label htmlFor="cve-select" className="text-meta text-dim uppercase shrink-0">
              cve
            </label>
            <select
              id="cve-select"
              data-testid="cve-select"
              className="bg-surface-2 border border-border text-text text-meta px-[6px] py-[4px] sm:py-[2px] flex-1 sm:flex-initial w-full sm:w-auto min-w-0 max-w-full"
              value={cve ?? ""}
              onChange={(e) => setUrlCve(e.target.value)}
            >
              {advisoryItems.map((item) => (
                <option key={item.cve_id} value={item.cve_id}>
                  {item.cve_id}
                </option>
              ))}
            </select>
          </div>
          {exposure?.warning && (
            <span className="text-meta text-warn" data-testid="cve-warning">
              {exposure.warning}
            </span>
          )}
          {switching && (
            <span className="text-meta text-dim" data-testid="cve-switching">
              loading {cve}…
            </span>
          )}
        </div>
      }
    >
      <div className="flex flex-col sm:flex-row sm:flex-wrap sm:items-end sm:justify-between gap-x-[16px] gap-y-[8px] pb-[8px]">
        <div>
          <div className="text-[22px] leading-none" data-testid="cve-current">
            {latest ? `${latest.affected_pct}%` : "—"}
          </div>
          {latest && (
            <div className="text-meta text-dim pt-[4px]" data-testid="cve-headline">
              ≈{Math.round(((latest.affected_pct as number) / 100) * latest.reachable_core)} of{" "}
              {latest.reachable_core} reachable core nodes
              {delta !== null && prev && (
                <span className={delta > 0 ? "text-alert" : delta < 0 ? "text-ok" : ""}>
                  {" "}
                  ({delta > 0 ? "+" : ""}
                  {delta} pp vs {prev.date})
                </span>
              )}
            </div>
          )}
          {velocity !== null && (
            <div className="text-meta text-dim pt-[2px]" data-testid="cve-velocity">
              patch velocity: {velocity > 0 ? "+" : ""}
              {velocity} pp/week
              {validPts.length < 14 && (
                <span className="text-warn">
                  {" "}
                  · {validPts.length} days of history — estimate is fragile
                </span>
              )}
            </div>
          )}
        </div>
        <div className="text-meta text-dim sm:text-right w-full sm:w-auto max-w-full">
          <div
            className="flex flex-col sm:flex-row sm:flex-wrap items-start sm:items-center sm:justify-end gap-x-[8px] gap-y-[6px]"
            data-testid="cve-exposure-meta"
          >
            <div className="flex flex-wrap items-center gap-x-[8px] gap-y-[4px]">
              {severity && <Pill kind="CVE" severity={severity} />}
              {catalogItem && (
                <span className="uppercase" data-testid="cve-severity">
                  {catalogItem.severity}
                </span>
              )}
              {catalogItem?.cvss_score != null && <span>cvss {catalogItem.cvss_score}</span>}
              {exposure && <span>{exposure.source}</span>}
              {exposure?.published && <span>disclosed {exposure.published.slice(0, 10)}</span>}
              {exposure?.advisory_url && (
                <a
                  href={exposure.advisory_url}
                  target="_blank"
                  rel="noreferrer"
                  className="underline hover:text-text"
                >
                  advisory ↗
                </a>
              )}
            </div>
            <button
              type="button"
              data-testid="cve-csv"
              className="bg-surface-2 border border-border text-text-dim text-meta px-[6px] py-[4px] sm:py-[2px] w-full sm:w-auto text-center hover:text-text"
              onClick={() =>
                downloadCsv(
                  `${(displayedCve ?? "cve").toLowerCase()}-exposure.csv`,
                  buildExposureCsv(lines, dates),
                )
              }
            >
              csv ↓
            </button>
          </div>
          {rangesText && (
            <div className="pt-[2px]" data-testid="cve-ranges">
              affected: {rangesText}
            </div>
          )}
        </div>
      </div>
      <LineChart
        dates={dates}
        series={series}
        markers={markers}
        height={220}
        yMax={100}
        bars={bars}
        formatValue={(v) => `${Math.round(v * 10) / 10}%`}
        ariaLabel={`Share of reachable Core nodes affected by ${displayedCve ?? cve ?? "the selected CVE"} over time, total and per network`}
        legend
      />
      {(fixDate || disclosedDate) && (
        <div
          className="flex flex-wrap justify-between gap-x-[12px] border-t border-dashed border-border-dim mt-[6px] pt-[4px] text-[10px] text-dim"
          data-testid="cve-timeline"
        >
          {fixDate && <span className="text-ok">⚑ fix released {fixDate}</span>}
          {disclosedDate && <span className="text-warn">⚑ disclosed {disclosedDate}</span>}
          {dates.length > 0 && (
            <span>
              history {dates[0]} → {dates[dates.length - 1]}
              {[fixDate, disclosedDate].some((d) => d && d < dates[0]) &&
                " · earlier markers fall before the window"}
            </span>
          )}
          {affectedHref &&
            (riskToken ? (
              <a href={affectedHref} className="underline hover:text-text" data-testid="cve-affected-link">
                view affected nodes →
              </a>
            ) : (
              <span title="Node↔CVE links are per-IP data" data-testid="cve-affected-gated">
                affected nodes: risk token required
              </span>
            ))}
        </div>
      )}
      {netUnavailable.length > 0 && (
        <div className="text-meta text-warn mt-[4px]" data-testid="cve-net-error">
          {split === "impl" ? "implementation" : "network"} series unavailable:{" "}
          {netUnavailable.join(", ")}
        </div>
      )}
      <div className="text-[10px] text-dim mt-[4px]">
        bars = reachable core (denominator); markers = fix released and
        disclosure dates; curves are recomputed with the current catalog, so a
        range correction changes the whole curve, never one day; they are
        representative for advisories published after 2026-12-05. catalog:{" "}
        {exposure?.catalog_version ?? "—"}
        {knotsFix && (
          <span data-testid="cve-knots-fix">
            {" "}
            · Knots ≥ {knotsFix.fixed_from} ships this fix (Knots release notes)
            {knotsFix.applied_from
              ? ` and is counted as not affected from ${knotsFix.applied_from}.`
              : "; the correction is not yet applied to this history (no snapshot records Knots builds yet)."}
          </span>
        )}
      </div>
    </ChartCard>
  );
}

export function TrendsView() {
  return (
    <main className="flex-1 overflow-y-auto p-[14px]">
      {/* CVE exposure is the headline analysis: full width, on top. */}
      <div className="mb-[12px] space-y-[12px]">
        <CveExposureCard />
        <CveCompareCard />
      </div>
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-[12px]">
        <NetworkSplitCard />
        <VersionAdoptionCard />
        <ClientSplitCard />
        <ReachableCard />
        <ExposureCountsCard />
        <ChurnCard />
        <ConcentrationCard name="asn_top10" title="top asn (reachable)" />
        <ConcentrationCard name="country_top10" title="top countries (reachable)" />
      </div>
    </main>
  );
}
