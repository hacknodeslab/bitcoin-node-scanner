"use client";

import { useState } from "react";
import {
  useCveExposure,
  useMapsSeries,
  useSeries,
  useVulnerabilities,
} from "@/lib/hooks";
import { alignMaps, alignSeries, dayAxis } from "./align";
import { BarChart } from "./BarChart";
import { ChartCard } from "./ChartCard";
import { LineChart } from "./LineChart";
import { StackedAreaChart } from "./StackedAreaChart";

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
const VERSION_COLORS = [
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

function VersionAdoptionCard() {
  const { maps, error, isLoading } = useMapsSeries("version_dist");
  const { dates, series } = alignMaps(maps?.points ?? [], VERSION_COLORS, 8);
  return (
    <ChartCard
      title="core version adoption (reachable)"
      loading={isLoading}
      error={error}
      empty={dates.length < 2}
      attribution={maps?.attribution}
    >
      <LineChart
        dates={dates}
        series={series}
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
  const { dates, series } = alignMaps(maps?.points ?? [], VERSION_COLORS, 10);
  return (
    <ChartCard
      title={title}
      loading={isLoading}
      error={error}
      empty={dates.length < 2}
      attribution={maps?.attribution}
    >
      <LineChart dates={dates} series={series} formatValue={formatCount} ariaLabel={`${title} over time`} />
    </ChartCard>
  );
}

function CveExposureCard() {
  const { catalog, error: catalogError, isLoading: catalogLoading } = useVulnerabilities();
  const [selected, setSelected] = useState<string | null>(null);
  // The exposure endpoint serves advisories (bitcoincore/both) by default;
  // the selector matches that policy, so no option can 404. Sorted by
  // disclosure date descending, so the default selection is the most recent
  // advisory (catalog order is CVSS-based and defaults to ancient CVEs).
  const advisoryItems = (catalog?.items ?? [])
    .filter((i) => i.source !== "nvd")
    .sort((a, b) => (b.published ?? "").localeCompare(a.published ?? ""));
  const cve = selected ?? advisoryItems[0]?.cve_id ?? null;
  const { exposure, error, isLoading } = useCveExposure(cve);

  const points = exposure?.points ?? [];
  const dates = points.length ? dayAxis(points[0].date, points[points.length - 1].date) : [];
  const pctByDate = new Map(points.map((p) => [p.date, p.affected_pct]));
  // The marker carries the real disclosure date even when it falls outside
  // the window: LineChart only draws it when visible, and the tooltip
  // computes days-since from the real date.
  const markerDate = exposure?.published?.slice(0, 10);
  const marker = markerDate ? { date: markerDate, label: "disclosure" } : undefined;

  return (
    <ChartCard
      title="cve exposure (reachable core)"
      loading={catalogLoading || isLoading}
      error={catalogError ?? error}
      empty={dates.length < 2 || exposure?.matchable === false}
      emptyHint={
        exposure?.matchable === false
          ? "no usable affected ranges for this CVE"
          : !cve
            ? "no advisory CVEs in the catalog"
            : undefined
      }
      actions={
        <div className="flex items-center gap-[8px]">
          <label htmlFor="cve-select" className="text-meta text-dim uppercase">
            cve
          </label>
          <select
            id="cve-select"
            data-testid="cve-select"
            className="bg-surface-2 border border-border text-text text-meta px-[6px] py-[2px]"
            value={cve ?? ""}
            onChange={(e) => setSelected(e.target.value)}
          >
            {advisoryItems.map((item) => (
              <option key={item.cve_id} value={item.cve_id}>
                {item.cve_id}
              </option>
            ))}
          </select>
          {exposure?.warning && (
            <span className="text-meta text-warn" data-testid="cve-warning">
              {exposure.warning}
            </span>
          )}
        </div>
      }
    >
      <LineChart
        dates={dates}
        series={[
          {
            label: "affected %",
            color: "var(--color-alert)",
            values: dates.map((d) => pctByDate.get(d) ?? null),
          },
        ]}
        marker={marker}
        formatValue={(v) => `${Math.round(v * 10) / 10}%`}
        ariaLabel={`Share of reachable Core nodes affected by ${cve ?? "the selected CVE"} over time`}
      />
      <div className="text-[10px] text-dim mt-[4px]">
        marker = disclosure date (the fix ships earlier); curves are
        representative for advisories published after 2026-12-05. catalog:{" "}
        {exposure?.catalog_version ?? "—"}
      </div>
    </ChartCard>
  );
}

export function TrendsView() {
  return (
    <main className="flex-1 overflow-y-auto p-[14px]">
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-[12px]">
        <NetworkSplitCard />
        <VersionAdoptionCard />
        <ReachableCard />
        <ExposureCountsCard />
        <ChurnCard />
        <ConcentrationCard name="asn_top10" title="top asn (reachable)" />
        <ConcentrationCard name="country_top10" title="top countries (reachable)" />
        <CveExposureCard />
      </div>
    </main>
  );
}
