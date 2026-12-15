"use client";

import { useCallback, useEffect, useMemo, useState } from "react";
import { useSearchParams } from "next/navigation";
import { mutate } from "swr";
import { QueryBarController } from "./QueryBarController";
import { NodeTable } from "./NodeTable";
import { ExplorerFooter } from "./ExplorerFooter";
import { CommandPaletteRoot } from "./CommandPaletteRoot";
import { NodeDetailDrawer } from "./NodeDetailDrawer";
import {
  ExplorerCommandsContext,
  type ExplorerCommands,
} from "./explorer-context";
import { StatsStrip } from "./StatsStrip";
import {
  parseQueryToFilters,
  withoutGatedFilters,
  withScope,
  type ExplorerFilters,
} from "@/lib/query-grammar";
import { useNodes, useScanJob, useStats } from "@/lib/hooks";
import { useTheme } from "@/components/providers/ThemeProvider";
import { useRiskToken } from "@/lib/risk-token";

/**
 * Client-side root for the explorer. Owns:
 *   - The applied query string (lifted to NodeTable.filters via the
 *     grammar bridge and surfaced as warnings under the QueryBarController).
 *   - The selected IP — opens NodeDetailDrawer when non-null.
 *   - A small "recent nodes" useNodes call that feeds the drawer's sliver.
 *     SWR dedupes by URL key, so this overlaps with NodeTable's fetch only
 *     when the params match — for the recent-20 sliver we keep parameters
 *     fixed (sort by last_seen desc, limit 20) regardless of the table's
 *     current sort, so the sliver always reads "RECENT".
 *   - A single useScanJob instance, shared between the footer (status +
 *     manual button) and the command palette ("scan: start").
 */
export function Explorer() {
  const [appliedQuery, setAppliedQuery] = useState<string>("");
  // Honour `?ip=<addr>` deep links once on mount (used by the
  // vulnerabilities page to open the drawer for an affected node).
  // `useSearchParams` is SSR-safe and reads the URL during render, so
  // the initial state already has the right value at hydration time.
  const searchParams = useSearchParams();
  const [selectedIp, setSelectedIp] = useState<string | null>(
    searchParams.get("ip"),
  );

  // Gated risk surface (design.md D8): a session risk token unlocks badges,
  // the `risk_min` filter and the disclaimer. Without it the explorer renders
  // exactly the public dashboard.
  const riskToken = useRiskToken();
  const gated = riskToken !== null;

  // Gated query keys (risk=, exposed=, blocklist…) are dropped with a warning
  // when there is no token: the backend would 401 the whole table.
  const { filters, warnings, scope } = useMemo(() => {
    const parsed = parseQueryToFilters(appliedQuery);
    if (gated) return parsed;
    const stripped = withoutGatedFilters(parsed.filters);
    return {
      ...parsed,
      filters: stripped.filters,
      warnings: [...parsed.warnings, ...stripped.warnings],
    };
  }, [appliedQuery, gated]);
  const [riskMin, setRiskMin] = useState<number | null>(null);

  // Node query keys don't include the token, so cached responses keep the
  // previous mode's risk fields. Revalidate them whenever the token changes.
  useEffect(() => {
    mutate((key) => typeof key === "string" && key.startsWith("/api/v1/nodes"));
  }, [riskToken]);

  const scanJob = useScanJob();

  const startScan = useCallback(async () => {
    await scanJob.start();
  }, [scanJob]);

  const showScanStatus = useCallback(
    (jobId: string) => {
      scanJob.watch(jobId);
    },
    [scanJob],
  );

  const { setMode } = useTheme();

  const commands: ExplorerCommands = useMemo(
    () => ({
      setQuery: setAppliedQuery,
      startScan,
      setThemeMode: setMode,
      showScanStatus,
      setRiskMin,
    }),
    [startScan, setMode, showScanStatus],
  );

  // Merge the gated risk_min into the table params only while a token is
  // active — the endpoint 401s on risk_min without one.
  // The fresh-only default (openspec dashboard-fresh-by-default) is applied
  // here, so the table and the stats strip always share one scope.
  const tableFilters = useMemo<ExplorerFilters>(() => {
    const scoped: ExplorerFilters = scope === "fresh" ? { ...filters, fresh: true } : filters;
    return gated && riskMin !== null ? { ...scoped, risk_min: riskMin } : scoped;
  }, [filters, scope, gated, riskMin]);

  // Same SWR key as the strip's request (deduped): the table's STALE pill
  // uses the windows the counts were computed with.
  const freshRule = useStats(scope).stats?.fresh_rule;

  const toggleScope = useCallback(() => {
    setAppliedQuery((q) => withScope(q, scope === "fresh" ? "all" : "fresh"));
  }, [scope]);

  // Stable sliver feed — top 20 by last_seen, independent of the table's
  // sort/filter so opening the drawer always shows recent activity.
  const recent = useNodes({ sort_by: "last_seen", sort_dir: "desc", limit: 20 });

  return (
    <ExplorerCommandsContext.Provider value={commands}>
      <StatsStrip scope={scope} onToggleScope={toggleScope} />
      <QueryBarController
        value={appliedQuery}
        onApply={setAppliedQuery}
        warnings={warnings}
      />
      <main className="flex-1 min-h-0 flex flex-col">
        {gated ? (
          <div
            data-testid="risk-disclaimer"
            className="flex items-center gap-[14px] px-[14px] py-[6px] border-b border-border text-meta text-dim"
          >
            <span>
              risk classification — informational purposes only · signals: maxmind
              geoip, abuseipdb, public blocklists, abuse.ch
            </span>
            {riskMin !== null ? (
              <span
                data-testid="risk-min-filter"
                className="flex items-center gap-[6px] text-muted"
              >
                <span>risk score ≥ {riskMin}</span>
                <button
                  type="button"
                  onClick={() => setRiskMin(null)}
                  data-testid="risk-min-clear"
                  className="text-dim hover:text-text cursor-pointer"
                >
                  clear
                </button>
              </span>
            ) : null}
          </div>
        ) : null}
        <NodeTable
          filters={tableFilters}
          selectedIp={selectedIp}
          onSelectNode={setSelectedIp}
          freshRule={freshRule}
        />
      </main>
      <ExplorerFooter job={scanJob.job ?? null} onStart={startScan} />
      <NodeDetailDrawer
        ip={selectedIp}
        onOpenChange={(o) => {
          if (!o) setSelectedIp(null);
        }}
        sliverNodes={recent.nodes ?? []}
        onActivateIp={setSelectedIp}
      />
      <CommandPaletteRoot />
    </ExplorerCommandsContext.Provider>
  );
}
