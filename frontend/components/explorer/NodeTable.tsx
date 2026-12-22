"use client";

import { useMemo, useState } from "react";
import { useNodes } from "@/lib/hooks";
import { useRiskToken } from "@/lib/risk-token";
import { Glyph } from "@/components/ui/Glyph";
import { Pill, type CveSeverity } from "@/components/ui/Pill";
import {
  RecordCard,
  ResponsiveRecordList,
  type RecordCardField,
} from "@/components/ui/ResponsiveRecordList";
import { TableRow } from "@/components/ui/TableRow";
import { cn } from "@/lib/utils";
import type { FreshRule, NodeOut, RiskLevel } from "@/lib/api/types";
import type { ExplorerFilters } from "@/lib/query-grammar";

const PAGE_SIZES = [25, 50, 100] as const;
type PageSize = (typeof PAGE_SIZES)[number];
const DEFAULT_PAGE_SIZE: PageSize = 25;

/**
 * STALE threshold mirrored from the backend default. The /api/v1/stats
 * endpoint exposes the real value (`stale_threshold_days`); this constant
 * keeps the per-row pill consistent with the strip's count without making
 * NodeTable depend on the stats fetch. If/when the backend gate becomes
 * configurable per-deployment, swap to a context provider that reads stats.
 */
/** Fallback until /stats reports the applied rule (src/node_freshness.py). */
export const DEFAULT_FRESH_RULE: FreshRule = { reachable_hours: 48, scanned_days: 7 };

interface ColumnDef {
  key: string;
  label: string;
  sortKey: string | null; // null → not sortable
  width: string; // tailwind grid-column track
}

const COLUMNS: ColumnDef[] = [
  { key: "ip", label: "IP", sortKey: "ip", width: "180px" },
  { key: "port", label: "PORT", sortKey: "port", width: "60px" },
  { key: "version", label: "VERSION", sortKey: "version", width: "180px" },
  { key: "country", label: "CC", sortKey: "country_name", width: "40px" },
  // Gated columns — `risk_level` and `cve_count` are only sent (and
  // sortable) when the request carries a risk token; hidden in the public view.
  { key: "risk", label: "RISK", sortKey: "risk_level", width: "80px" },
  { key: "cves", label: "CVES", sortKey: "cve_count", width: "70px" },
  { key: "flags", label: "FLAGS", sortKey: null, width: "1fr" },
];
const GATED_COLUMNS = new Set(["risk", "cves"]);
const GATED_SORT_KEYS = new Set(["risk_level", "cve_count"]);
const PUBLIC_COLUMNS = COLUMNS.filter((c) => !GATED_COLUMNS.has(c.key));

const GRID_TEMPLATE = `grid-cols-[180px_60px_180px_40px_80px_70px_1fr]`;
const GRID_TEMPLATE_PUBLIC = `grid-cols-[180px_60px_180px_40px_1fr]`;
type SortDir = "asc" | "desc";

const RISK_TO_CVE_SEVERITY: Record<RiskLevel, CveSeverity> = {
  CRITICAL: "critical",
  HIGH: "high",
  MEDIUM: "medium",
  LOW: "low",
};

/** Map a 0-100 classification score onto the CveSeverity bands. */
function riskScoreToSeverity(score: number): CveSeverity {
  if (score >= 75) return "critical";
  if (score >= 50) return "high";
  if (score >= 25) return "medium";
  return "low";
}

/** The API sends naive UTC (`2026-12-04T10:00:00`); without an offset
 * `new Date()` would read it as local time. */
export function parseUtc(ts: string): number {
  const hasOffset = /(?:Z|[+-]\d{2}:?\d{2})$/i.test(ts);
  return new Date(hasOffset ? ts : `${ts}Z`).getTime();
}

function isOlderThan(ts: string | null | undefined, ms: number, now: number): boolean {
  if (!ts) return true;
  const t = parseUtc(ts);
  if (Number.isNaN(t)) return true;
  return now - t > ms;
}

/** Stale = the complement of the fresh rule: no peer handshake
 * (`last_reachable_at`) within `reachable_hours` and no scan (`last_seen`)
 * within `scanned_days` — the same rule the STALE count uses. */
export function isStale(node: NodeOut, rule: FreshRule = DEFAULT_FRESH_RULE,
                        now: number = Date.now()): boolean {
  if (!node.last_seen && !node.last_reachable_at) return false;
  return (
    isOlderThan(node.last_reachable_at, rule.reachable_hours * 3_600_000, now) &&
    isOlderThan(node.last_seen, rule.scanned_days * 86_400_000, now)
  );
}

/** Onion v3 / I2P addresses are 60+ chars: keep the head and the suffix.
 * IPs (including long IPv6) are shown whole. */
export function shortAddress(ip: string): string {
  const lower = ip.toLowerCase();
  if (!lower.endsWith(".onion") && !lower.endsWith(".i2p")) return ip;
  const dot = ip.indexOf(".");
  return `${ip.slice(0, 12)}…${ip.slice(dot)}`;
}

function isTorNode(node: NodeOut): boolean {
  if (node.network === "onion") return true;
  if (node.hostname && node.hostname.endsWith(".onion")) return true;
  return Array.isArray(node.tags) && node.tags.some((t) => t.toLowerCase() === "tor");
}

function pillsFor(node: NodeOut, rule: FreshRule) {
  const out: React.ReactNode[] = [];
  if (node.is_example) out.push(<Pill key="example" kind="EXAMPLE" />);
  if (node.has_exposed_rpc) out.push(<Pill key="exposed" kind="EXPOSED" />);
  if (isStale(node, rule)) out.push(<Pill key="stale" kind="STALE" />);
  if (isTorNode(node)) out.push(<Pill key="tor" kind="TOR" />);
  if (node.network === "i2p") out.push(<Pill key="net" kind="TAG" label="I2P" />);
  if (node.network === "cjdns") out.push(<Pill key="net" kind="TAG" label="CJDNS" />);
  // Implementation (#132): Core is the default and gets no pill.
  if (node.client && node.client !== "core" && node.client !== "other") {
    out.push(<Pill key="client" kind="TAG" label={node.client.toUpperCase()} />);
  }
  if (node.is_vulnerable && node.risk_level) {
    out.push(
      <Pill key="cve" kind="CVE" severity={RISK_TO_CVE_SEVERITY[node.risk_level]} />,
    );
  }
  // Gated risk-classification badge — the backend only sends `risk_flags`
  // when the request carries a risk token, so the public view never renders
  // this pill.
  if (node.risk_flags && node.risk_flags.length > 0) {
    const score = node.risk_score ?? 0;
    const flagsTitle = node.risk_flags
      .map((f) => `${f.name} (${f.confidence})`)
      .join(", ");
    out.push(
      <span key="riskclass" title={flagsTitle} className="flex items-center">
        <Pill kind="RISK" severity={riskScoreToSeverity(score)} score={score} />
      </span>,
    );
  }
  return out;
}

function SortIndicator({ active, dir }: { active: boolean; dir: SortDir }) {
  if (!active) return null;
  return (
    <Glyph
      name="caret"
      className={cn("ml-[4px] text-muted", dir === "asc" ? "rotate-180" : "")}
    />
  );
}

interface HeaderCellProps {
  col: ColumnDef;
  sortBy: string | null;
  sortDir: SortDir;
  onSort: (key: string) => void;
}

function HeaderCell({ col, sortBy, sortDir, onSort }: HeaderCellProps) {
  const sortable = col.sortKey !== null;
  const active = sortable && sortBy === col.sortKey;
  if (!sortable) {
    return (
      <div role="columnheader" className="text-label uppercase text-dim tracking-[0.5px]">
        {col.label}
      </div>
    );
  }
  return (
    <div
      role="columnheader"
      aria-sort={active ? (sortDir === "asc" ? "ascending" : "descending") : "none"}
    >
      <button
        type="button"
        onClick={() => onSort(col.sortKey!)}
        className={cn(
          "flex items-center text-label uppercase tracking-[0.5px] text-left",
          active ? "text-text" : "text-dim",
        )}
        data-testid={`sort-${col.key}`}
      >
        {col.label}
        <SortIndicator active={active} dir={sortDir} />
      </button>
    </div>
  );
}

function NodeRow({
  node,
  selected,
  onSelect,
  gated,
  gridTemplate,
  freshRule,
}: {
  node: NodeOut;
  selected: boolean;
  onSelect: () => void;
  /** Render the gated RISK and CVES cells (risk token present). */
  gated: boolean;
  gridTemplate: string;
  freshRule: FreshRule;
}) {
  const portClass = node.has_exposed_rpc ? "text-alert" : "text-text";
  return (
    <TableRow
      onClick={onSelect}
      selected={selected}
      className={cn("cursor-pointer", `grid ${gridTemplate} gap-[14px]`)}
      data-example={node.is_example ? "true" : undefined}
      data-testid={`node-row-${node.ip}`}
    >
      <span className="flex items-center gap-[6px] text-body-sm">
        <Glyph name="chevron" className="text-dim" />
        <span className="truncate" title={node.ip}>{shortAddress(node.ip)}</span>
      </span>
      <span className={cn("text-body-sm", portClass)}>{node.port}</span>
      <span className="text-body-sm text-text-dim truncate">
        {node.version ?? "—"}
      </span>
      <span className="text-body-sm text-muted">{node.country_code ?? "—"}</span>
      {gated ? (
        <span className="text-body-sm text-text">{node.risk_level ?? "—"}</span>
      ) : null}
      {gated ? (
        <span
          className={cn(
            "text-body-sm",
            node.cve_count ? "text-text" : "text-muted",
          )}
          data-testid="cve-count"
        >
          {node.cve_count ? node.cve_count : "—"}
        </span>
      ) : null}
      <span className="flex flex-wrap gap-[4px]">{pillsFor(node, freshRule)}</span>
    </TableRow>
  );
}

function NodeCard({
  node,
  selected,
  onSelect,
  gated,
  freshRule,
}: {
  node: NodeOut;
  selected: boolean;
  onSelect: () => void;
  gated: boolean;
  freshRule: FreshRule;
}) {
  const portClass = node.has_exposed_rpc ? "text-alert" : "text-text";
  const pills = pillsFor(node, freshRule);
  const fields: RecordCardField[] = [
    { label: "VERSION", value: node.version ?? "—" },
    { label: "COUNTRY", value: node.country_code ?? "—" },
  ];
  if (gated) {
    fields.push(
      { label: "RISK", value: node.risk_level ?? "—", valueClassName: "text-text" },
      {
        label: "CVES",
        value: node.cve_count ? node.cve_count : "—",
        valueClassName: node.cve_count ? "text-text" : "text-muted",
      },
    );
  }
  if (pills.length > 0) {
    fields.push({
      label: "FLAGS",
      value: <span className="inline-flex flex-wrap justify-end gap-[4px]">{pills}</span>,
    });
  }

  return (
    <RecordCard
      testId={`node-card-${node.ip}`}
      dataExample={node.is_example}
      selected={selected}
      onClick={onSelect}
      header={
        <button
          type="button"
          onClick={(e) => {
            e.stopPropagation();
            onSelect();
          }}
          className="w-full flex items-center justify-between gap-[8px] text-left focus-visible:outline focus-visible:outline-1 focus-visible:outline-primary"
        >
          <span className="flex items-center gap-[6px] min-w-0 text-body-sm font-medium text-text">
            <Glyph name="chevron" className="text-dim shrink-0" />
            <span className="break-all" title={node.ip}>
              {shortAddress(node.ip)}
            </span>
            <span className="text-dim">:</span>
            <span className={cn("shrink-0", portClass)}>{node.port}</span>
          </span>
          <span className="text-label uppercase text-dim shrink-0">
            {node.has_exposed_rpc ? "ALERT" : "NODE"}
          </span>
        </button>
      }
      fields={fields}
    />
  );
}

export interface NodeTableProps {
  /** Override the SWR result — used for tests. */
  nodes?: NodeOut[];
  loading?: boolean;
  error?: Error | null;
  /** Initial sort column; defaults to last_seen desc. */
  initialSortBy?: string;
  initialSortDir?: SortDir;
  /** Filters lifted from the QueryBarController — merged into the useNodes params. */
  filters?: ExplorerFilters;
  /** Id of the node open in the drawer; that row gets the selected border.
   *  Rows are (ip, port), so selection is by id, never by IP (#128). */
  selectedId?: number | null;
  /** Click on any row → fired with that node. */
  onSelectNode?: (node: NodeOut) => void;
  /** Windows behind the STALE pill (from `/stats` → `fresh_rule`). */
  freshRule?: FreshRule;
}

interface PaginationProps {
  page: number;
  pageSize: PageSize;
  total: number | null;
  itemsOnPage: number;
  onPrev: () => void;
  onNext: () => void;
  onPageSizeChange: (size: PageSize) => void;
}

function Pagination({
  page,
  pageSize,
  total,
  itemsOnPage,
  onPrev,
  onNext,
  onPageSizeChange,
}: PaginationProps) {
  const offset = (page - 1) * pageSize;
  const totalPages = total !== null ? Math.max(1, Math.ceil(total / pageSize)) : null;
  const prevDisabled = page <= 1;
  const nextDisabled =
    total !== null
      ? offset + itemsOnPage >= total
      : itemsOnPage < pageSize;

  return (
    <div
      data-testid="pagination"
      className="flex flex-wrap items-center gap-x-[14px] gap-y-[6px] px-[14px] py-[8px] border-t border-border text-meta text-muted"
    >
      <button
        type="button"
        onClick={onPrev}
        disabled={prevDisabled}
        data-testid="pagination-prev"
        className="text-text-dim hover:text-text disabled:text-dim disabled:cursor-not-allowed cursor-pointer"
      >
        ‹ prev
      </button>
      <span data-testid="pagination-status">
        {totalPages !== null
          ? `Page ${page} of ${totalPages} · ${total} results`
          : `Page ${page}`}
      </span>
      <button
        type="button"
        onClick={onNext}
        disabled={nextDisabled}
        data-testid="pagination-next"
        className="text-text-dim hover:text-text disabled:text-dim disabled:cursor-not-allowed cursor-pointer"
      >
        next ›
      </button>
      <span className="ml-auto flex items-center gap-[6px]">
        <span className="text-dim">rows</span>
        <select
          data-testid="pagination-page-size"
          value={pageSize}
          onChange={(e) => onPageSizeChange(Number(e.target.value) as PageSize)}
          className="bg-surface-2 text-text-dim border border-border px-[6px] py-[2px] text-meta cursor-pointer"
        >
          {PAGE_SIZES.map((s) => (
            <option key={s} value={s}>
              {s}
            </option>
          ))}
        </select>
      </span>
    </div>
  );
}

export function NodeTable(props: NodeTableProps = {}) {
  const [sortBy, setSortBy] = useState<string>(props.initialSortBy ?? "last_seen");
  const [sortDir, setSortDir] = useState<SortDir>(props.initialSortDir ?? "desc");
  const [page, setPage] = useState<number>(1);
  const [pageSize, setPageSize] = useState<PageSize>(DEFAULT_PAGE_SIZE);

  // The RISK and CVES columns and their sorts are gated behind the risk
  // token; the public view renders neither.
  const gated = useRiskToken() !== null;
  const columns = gated ? COLUMNS : PUBLIC_COLUMNS;
  const gridTemplate = gated ? GRID_TEMPLATE : GRID_TEMPLATE_PUBLIC;
  // If the token is cleared while sorting by the gated column, fall back to
  // the default sort — otherwise the backend would 401 the request.
  if (!gated && GATED_SORT_KEYS.has(sortBy)) {
    setSortBy("last_seen");
    setSortDir("desc");
  }

  const filters = props.filters;
  const offset = (page - 1) * pageSize;
  const params = useMemo(
    () => ({
      ...filters,
      sort_by: sortBy,
      sort_dir: sortDir,
      limit: pageSize,
      offset,
    }),
    [filters, sortBy, sortDir, pageSize, offset],
  );
  const hook = useNodes(params);
  const hasInjected = props.nodes !== undefined;
  const nodes = hasInjected ? props.nodes : hook.nodes;
  const total = hasInjected ? null : hook.total;
  const isLoading = hasInjected ? false : (props.loading ?? hook.isLoading);
  const error = hasInjected ? null : (props.error ?? hook.error);

  // Reset to page 1 whenever the inputs that change the result set change.
  // React-recommended "store previous prop in state" pattern instead of an
  // effect — see https://react.dev/learn/you-might-not-need-an-effect.
  const [resetSig, setResetSig] = useState({ filters, sortBy, sortDir, pageSize });
  if (
    resetSig.filters !== filters ||
    resetSig.sortBy !== sortBy ||
    resetSig.sortDir !== sortDir ||
    resetSig.pageSize !== pageSize
  ) {
    setResetSig({ filters, sortBy, sortDir, pageSize });
    setPage(1);
  }

  function handleSort(key: string) {
    if (sortBy === key) {
      setSortDir((d) => (d === "asc" ? "desc" : "asc"));
    } else {
      setSortBy(key);
      setSortDir("asc");
    }
  }

  const sortOptions = columns
    .filter((c): c is ColumnDef & { sortKey: string } => c.sortKey !== null)
    .map((c) => ({ key: c.sortKey, label: c.label }));

  return (
    <div data-testid="node-table" className="flex flex-col flex-1 min-h-0">
      <ResponsiveRecordList
        items={nodes}
        getKey={(n) => n.id}
        label="Nodes table"
        bodyTestId="node-table-body"
        loading={isLoading}
        loadingMessage="· loading nodes…"
        error={error}
        errorMessage="· nodes failed to load"
        emptyMessage="· no nodes match the current filters"
        sortOptions={sortOptions}
        sortBy={sortBy}
        sortDir={sortDir}
        onSortChange={handleSort}
        onSortDirToggle={() => setSortDir((d) => (d === "asc" ? "desc" : "asc"))}
        desktopHeader={
          <div
            className={cn(
              "grid gap-[14px] px-[14px] py-[9px] border-b border-border",
              gridTemplate,
            )}
          >
            {columns.map((col) => (
              <HeaderCell
                key={col.key}
                col={col}
                sortBy={sortBy}
                sortDir={sortDir}
                onSort={handleSort}
              />
            ))}
          </div>
        }
        renderDesktopRow={(n) => (
          <NodeRow
            node={n}
            selected={props.selectedId === n.id}
            onSelect={() => props.onSelectNode?.(n)}
            gated={gated}
            gridTemplate={gridTemplate}
            freshRule={props.freshRule ?? DEFAULT_FRESH_RULE}
          />
        )}
        renderMobileCard={(n) => (
          <NodeCard
            node={n}
            selected={props.selectedId === n.id}
            onSelect={() => props.onSelectNode?.(n)}
            gated={gated}
            freshRule={props.freshRule ?? DEFAULT_FRESH_RULE}
          />
        )}
      />

      {!hasInjected ? (
        <Pagination
          page={page}
          pageSize={pageSize}
          total={total}
          itemsOnPage={nodes?.length ?? 0}
          onPrev={() => setPage((p) => Math.max(1, p - 1))}
          onNext={() => setPage((p) => p + 1)}
          onPageSizeChange={setPageSize}
        />
      ) : null}
    </div>
  );
}
