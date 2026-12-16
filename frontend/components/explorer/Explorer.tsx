"use client";

import { useCallback, useEffect, useMemo, useRef, useState } from "react";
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
import { useScanJob, useStats } from "@/lib/hooks";
import { getNodeByIp } from "@/lib/api/endpoints";
import type { NodeOut } from "@/lib/api/types";
import { useVisitedNodes, type VisitedNode } from "@/lib/visited-nodes";
import { useTheme } from "@/components/providers/ThemeProvider";
import { useRiskToken } from "@/lib/risk-token";

/**
 * Client-side root for the explorer. Owns:
 *   - The applied query string (lifted to NodeTable.filters via the
 *     grammar bridge and surfaced as warnings under the QueryBarController).
 *   - The selected node id — opens NodeDetailDrawer when non-null. Nodes are
 *     rows keyed by (ip, port), so selection is by id, never by IP (#128).
 *   - The session history of opened nodes that feeds the drawer's sliver
 *     ("VISITED", #129). The network's most recently seen nodes are the
 *     table's default sort (last_seen desc).
 *   - A single useScanJob instance, shared between the footer (status +
 *     manual button) and the command palette ("scan: start").
 */
export function Explorer() {
  // Deep links: `?node=<id>` opens that node (vulnerabilities page);
  // `?ip=<addr>` is still honoured and resolves to the first node with that
  // IP; `?q=<query>` seeds the query bar (e.g. `cve=…` from the trends CVE
  // card, #83). `useSearchParams` is SSR-safe, so they are in the initial state.
  const searchParams = useSearchParams();
  const [appliedQuery, setAppliedQuery] = useState<string>(() => searchParams.get("q") ?? "");
  const [selectedId, setSelectedId] = useState<number | null>(() => {
    const raw = Number(searchParams.get("node"));
    return Number.isInteger(raw) && raw > 0 ? raw : null;
  });
  const ipParam = searchParams.get("ip");

  // The `?ip=` lookup is async: its result only applies while the user has
  // not picked, switched or closed a node since it started (an obsolete
  // answer must never replace a newer selection). Failures and unknown IPs
  // are shown with a retry, never swallowed.
  const ipLookupLive = useRef(false);
  const [ipLinkError, setIpLinkError] = useState<"not-found" | "failed" | null>(null);
  const resolveIpLink = useCallback(() => {
    if (!ipParam) return;
    ipLookupLive.current = true;
    getNodeByIp(ipParam)
      .then((n) => {
        if (!ipLookupLive.current) return;
        ipLookupLive.current = false;
        if (n) setSelectedId(n.id);
        else setIpLinkError("not-found");
      })
      .catch(() => {
        if (!ipLookupLive.current) return;
        ipLookupLive.current = false;
        setIpLinkError("failed");
      });
  }, [ipParam]);
  useEffect(() => {
    if (selectedId === null) resolveIpLink();
    return () => {
      ipLookupLive.current = false;
    };
    // Resolve the legacy deep link once, on mount.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);
  const retryIpLink = useCallback(() => {
    setIpLinkError(null);
    resolveIpLink();
  }, [resolveIpLink]);

  // Every explicit selection (table, sliver, close) supersedes a pending
  // `?ip=` lookup.
  const selectNode = useCallback((id: number | null) => {
    ipLookupLive.current = false;
    setIpLinkError(null);
    setSelectedId(id);
  }, []);

  const { visited, push: pushVisited } = useVisitedNodes();
  const openNode = useCallback((n: NodeOut | VisitedNode) => selectNode(n.id), [selectNode]);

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
        {ipLinkError && ipParam ? (
          <div
            role="alert"
            data-testid="ip-link-error"
            className="flex items-center gap-[14px] px-[14px] py-[6px] border-b border-border text-meta text-alert"
          >
            <span>
              {ipLinkError === "not-found"
                ? `no node with ip ${ipParam}`
                : `could not open the node for ip ${ipParam}`}
            </span>
            {ipLinkError === "failed" ? (
              <button
                type="button"
                onClick={retryIpLink}
                data-testid="ip-link-retry"
                className="text-dim hover:text-text cursor-pointer"
              >
                retry
              </button>
            ) : null}
            <button
              type="button"
              onClick={() => setIpLinkError(null)}
              data-testid="ip-link-dismiss"
              className="text-dim hover:text-text cursor-pointer"
            >
              dismiss
            </button>
          </div>
        ) : null}
        <NodeTable
          filters={tableFilters}
          selectedId={selectedId}
          onSelectNode={openNode}
          freshRule={freshRule}
        />
      </main>
      <ExplorerFooter job={scanJob.job ?? null} onStart={startScan} />
      <NodeDetailDrawer
        nodeId={selectedId}
        onOpenChange={(o) => {
          if (!o) selectNode(null);
        }}
        sliverNodes={visited}
        onActivateNode={selectNode}
        onNodeLoaded={pushVisited}
      />
      <CommandPaletteRoot />
    </ExplorerCommandsContext.Provider>
  );
}
