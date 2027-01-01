"use client";

import Link from "next/link";
import { useMemo, useState } from "react";
import { Glyph } from "@/components/ui/Glyph";
import { Pagination } from "@/components/ui/Pagination";
import { Pill, type CveSeverity } from "@/components/ui/Pill";
import { RecordCard, ResponsiveRecordList } from "@/components/ui/ResponsiveRecordList";
import {
  TableCell,
  TableExpandedRow,
  TableHeaderCell,
  TableRow,
  TableRowTrigger,
  type SortDirection,
} from "@/components/ui/DataTable";
import { useAffectedNodes, useVulnerabilities } from "@/lib/hooks";
import { cn } from "@/lib/utils";
import type { CVEEntryOut } from "@/lib/api/types";

const PAGE_SIZES = [25, 50, 100] as const;
type PageSize = (typeof PAGE_SIZES)[number];
const DEFAULT_PAGE_SIZE: PageSize = 25;

type SortKey = "severity" | "cvss_score" | "published" | "affected_node_count";
type SortDir = SortDirection;

const SEVERITY_RANK: Record<string, number> = {
  CRITICAL: 4,
  HIGH: 3,
  MEDIUM: 2,
  LOW: 1,
};
// Anything else (UNKNOWN, NONE, ...) sorts as 0.

const SEVERITY_TO_CVE: Record<string, CveSeverity> = {
  CRITICAL: "critical",
  HIGH: "high",
  MEDIUM: "medium",
  LOW: "low",
};

interface ColumnDef {
  key: string;
  label: string;
  sortKey: SortKey | null;
  colWidth?: string;
}

const COLUMNS: ColumnDef[] = [
  { key: "severity", label: "SEVERITY", sortKey: "severity", colWidth: "w-[131px]" },
  { key: "cve", label: "CVE", sortKey: null, colWidth: "w-[220px]" },
  { key: "cvss", label: "CVSS", sortKey: "cvss_score", colWidth: "w-[84px]" },
  { key: "published", label: "PUBLISHED", sortKey: "published", colWidth: "w-[144px]" },
  { key: "affects", label: "AFFECTS", sortKey: null },
  { key: "nodes", label: "NODES", sortKey: "affected_node_count", colWidth: "w-[91px]" },
];

const COL_WIDTHS = COLUMNS.map((c) => c.colWidth);

function compareCVEs(a: CVEEntryOut, b: CVEEntryOut, key: SortKey, dir: SortDir): number {
  const mul = dir === "asc" ? 1 : -1;
  switch (key) {
    case "severity": {
      const av = SEVERITY_RANK[a.severity?.toUpperCase() ?? ""] ?? 0;
      const bv = SEVERITY_RANK[b.severity?.toUpperCase() ?? ""] ?? 0;
      return (av - bv) * mul;
    }
    case "cvss_score": {
      const av = a.cvss_score ?? -1;
      const bv = b.cvss_score ?? -1;
      return (av - bv) * mul;
    }
    case "published": {
      const av = a.published ? Date.parse(a.published) : 0;
      const bv = b.published ? Date.parse(b.published) : 0;
      return (av - bv) * mul;
    }
    case "affected_node_count":
      return (a.affected_node_count - b.affected_node_count) * mul;
  }
}

function severityPill(severity: string): React.ReactNode {
  const norm = severity?.toUpperCase() ?? "";
  const cve = SEVERITY_TO_CVE[norm];
  if (cve) return <Pill kind="CVE" severity={cve} />;
  return <span className="text-meta text-dim uppercase tracking-[0.3px]">{severity || "—"}</span>;
}

function affectedVersionsLabel(av: CVEEntryOut["affected_versions"]): string {
  if (!av || av.length === 0) return "—";
  return av
    .map((v) => {
      if (typeof v === "string") return v;
      if (v && typeof v === "object") {
        const o = v as Record<string, unknown>;
        return (o.version as string) || JSON.stringify(o);
      }
      return String(v);
    })
    .join(", ");
}

function formatDate(iso: string | null): string {
  if (!iso) return "—";
  return iso.slice(0, 10);
}

/** Catalog id we mint for a bitcoincore.org advisory that has no CVE
    (BCADV-YYYYMMDD-xxxxx, src/advisories/service.py): no NVD page exists. */
function isSyntheticId(cveId: string): boolean {
  return cveId.startsWith("BCADV-");
}

function CveDetails({ entry }: { entry: CVEEntryOut }) {
  if (!entry.description && !entry.advisory_url) return null;
  return (
    <div className="flex flex-col gap-[6px] pb-[10px]" data-testid={`cve-details-${entry.cve_id}`}>
      {entry.description ? (
        <p className="text-body-sm text-text-dim">{entry.description}</p>
      ) : null}
      {entry.advisory_url ? (
        <a
          href={entry.advisory_url}
          target="_blank"
          rel="noreferrer"
          className="text-meta text-dim hover:text-text"
          data-testid={`cve-advisory-link-${entry.cve_id}`}
        >
          Read the advisory on bitcoincore.org ↗
        </a>
      ) : null}
    </div>
  );
}

function nvdHref(cveId: string): string {
  return `https://nvd.nist.gov/vuln/detail/${encodeURIComponent(cveId)}`;
}

function AffectedNodesPanel({ cveId }: { cveId: string }) {
  const { affected, error, isLoading } = useAffectedNodes(cveId);

  if (isLoading || !affected) {
    return <span className="text-body-sm text-muted">· loading affected nodes…</span>;
  }
  if (error) {
    return (
      <span role="alert" className="text-body-sm text-alert">
        · failed to load affected nodes
      </span>
    );
  }
  if (affected.nodes.length === 0) {
    return <span className="text-body-sm text-muted">· no nodes currently linked to this CVE</span>;
  }
  return (
    <div className="flex flex-col gap-[6px]" data-testid="affected-nodes-list">
      <div className="text-meta text-muted">
        {affected.total} node{affected.total === 1 ? "" : "s"} affected
      </div>
      <ul className="flex flex-col gap-[2px]">
        {affected.nodes.map((n) => (
          <li key={n.id} className="text-body-sm break-words">
            <Link
              href={`/?node=${n.id}`}
              className="text-text-dim hover:text-text break-all"
              data-testid={`affected-node-${n.ip}`}
            >
              {n.ip}:{n.port}
            </Link>
            <span className="ml-[8px] text-dim">
              {n.version ?? "—"} · {n.country_name ?? "—"} · {n.risk_level ?? "—"}
            </span>
          </li>
        ))}
      </ul>
    </div>
  );
}


export interface VulnerabilitiesViewProps {
  /** Override the SWR result — used for tests. */
  items?: CVEEntryOut[];
  loading?: boolean;
  error?: Error | null;
}

export function VulnerabilitiesView(props: VulnerabilitiesViewProps = {}) {
  const hook = useVulnerabilities();
  const hasInjected = props.items !== undefined;
  const items = hasInjected ? props.items : hook.catalog?.items;
  const isLoading = hasInjected ? false : (props.loading ?? hook.isLoading);
  const error = hasInjected ? null : (props.error ?? hook.error);

  const [sortBy, setSortBy] = useState<SortKey>("affected_node_count");
  const [sortDir, setSortDir] = useState<SortDir>("desc");
  const [page, setPage] = useState<number>(1);
  const [pageSize, setPageSize] = useState<PageSize>(DEFAULT_PAGE_SIZE);
  const [expanded, setExpanded] = useState<{
    id: string;
    surface: "desktop" | "mobile";
  } | null>(null);

  const sorted = useMemo(() => {
    if (!items) return null;
    const copy = items.slice();
    copy.sort((a, b) => compareCVEs(a, b, sortBy, sortDir));
    return copy;
  }, [items, sortBy, sortDir]);

  const total = sorted?.length ?? 0;
  const pageItems = useMemo(() => {
    if (!sorted) return null;
    const start = (page - 1) * pageSize;
    return sorted.slice(start, start + pageSize);
  }, [sorted, page, pageSize]);

  // Reset to page 1 when sort/pageSize/items change.
  const [resetSig, setResetSig] = useState({ sortBy, sortDir, pageSize, items });
  if (
    resetSig.sortBy !== sortBy ||
    resetSig.sortDir !== sortDir ||
    resetSig.pageSize !== pageSize ||
    resetSig.items !== items
  ) {
    setResetSig({ sortBy, sortDir, pageSize, items });
    setPage(1);
    setExpanded(null);
  }

  function handleSort(key: SortKey) {
    if (sortBy === key) {
      setSortDir((d) => (d === "asc" ? "desc" : "asc"));
    } else {
      setSortBy(key);
      setSortDir(key === "published" ? "desc" : "desc");
    }
  }

  const sortOptions = COLUMNS.filter(
    (c): c is ColumnDef & { sortKey: SortKey } => c.sortKey !== null,
  ).map((c) => ({ key: c.sortKey, label: c.label }));

  return (
    <main className="flex-1 min-h-0 flex flex-col" data-testid="vulnerabilities-view">
      <ResponsiveRecordList
        items={pageItems}
        getKey={(e) => e.cve_id}
        label="Vulnerabilities table"
        columnCount={COLUMNS.length}
        colWidths={COL_WIDTHS}
        tableMinWidthClassName="min-w-[720px]"
        bodyTestId="vulnerabilities-body"
        loading={isLoading}
        loadingMessage="· loading CVEs…"
        error={error}
        errorMessage="· CVE catalog failed to load"
        emptyMessage="· no CVEs in the catalog"
        sortOptions={sortOptions}
        sortBy={sortBy}
        sortDir={sortDir}
        onSortChange={(k) => handleSort(k as SortKey)}
        onSortDirToggle={() => setSortDir((d) => (d === "asc" ? "desc" : "asc"))}
        desktopHeader={
          <tr>
            {COLUMNS.map((col) => (
              <TableHeaderCell
                key={col.key}
                label={col.label}
                sortable={col.sortKey !== null}
                active={col.sortKey !== null && sortBy === col.sortKey}
                sortDir={sortDir}
                onSort={col.sortKey !== null ? () => handleSort(col.sortKey!) : undefined}
                sortTestId={col.sortKey !== null ? `sort-${col.key}` : undefined}
              />
            ))}
          </tr>
        }
        renderDesktopRow={(e) => {
          const isOpen = expanded?.id === e.cve_id && expanded.surface === "desktop";
          const panelId = `cve-panel-${e.cve_id}`;
          const toggleExpanded = () =>
            setExpanded(isOpen ? null : { id: e.cve_id, surface: "desktop" });
          return (
            <TableRow
              onActivate={toggleExpanded}
              selected={isOpen}
              data-testid={`cve-row-${e.cve_id}`}
            >
              <TableCell>
                <span className="flex items-center">{severityPill(e.severity)}</span>
              </TableCell>
              <TableCell>
                <span className="flex flex-wrap items-center gap-[6px] text-body-sm">
                  <TableRowTrigger
                    onClick={toggleExpanded}
                    aria-expanded={isOpen}
                    aria-controls={panelId}
                    aria-label={`${e.cve_id} details`}
                    className="shrink-0"
                    data-testid={`cve-toggle-${e.cve_id}`}
                  >
                    <Glyph
                      name="chevron"
                      className={cn("text-dim", isOpen ? "rotate-90" : "")}
                    />
                  </TableRowTrigger>
                  {/* Advisory-sourced CVEs may have no NVD entry yet — link
                      the advisory, which always has content. */}
                  <a
                    href={e.advisory_url ?? nvdHref(e.cve_id)}
                    target="_blank"
                    rel="noreferrer"
                    onClick={(ev) => ev.stopPropagation()}
                    className="hover:text-text focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-[2px] focus-visible:outline-text"
                    data-testid={`cve-link-${e.cve_id}`}
                  >
                    {e.cve_id}
                  </a>
                  {isSyntheticId(e.cve_id) && (
                    <span
                      className="text-meta text-dim uppercase tracking-[0.3px]"
                      title="Bitcoin Core security advisory with no CVE assigned. The id is ours; the advisory page on bitcoincore.org describes the issue."
                      data-testid={`cve-no-cve-${e.cve_id}`}
                    >
                      no CVE
                    </span>
                  )}
                  {e.advisory_url && e.source === "both" && (
                    <a
                      href={nvdHref(e.cve_id)}
                      target="_blank"
                      rel="noreferrer"
                      onClick={(ev) => ev.stopPropagation()}
                      className="text-meta text-dim hover:text-text focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-[2px] focus-visible:outline-text"
                      data-testid={`cve-nvd-link-${e.cve_id}`}
                    >
                      nvd ↗
                    </a>
                  )}
                </span>
              </TableCell>
              <TableCell className="text-body-sm text-text">
                {e.cvss_score !== null ? e.cvss_score.toFixed(1) : "—"}
              </TableCell>
              <TableCell className="text-body-sm text-text-dim">
                {formatDate(e.published)}
              </TableCell>
              <TableCell
                className="text-body-sm text-text-dim truncate"
                title={affectedVersionsLabel(e.affected_versions)}
              >
                {affectedVersionsLabel(e.affected_versions)}
              </TableCell>
              <TableCell className="text-body-sm text-text">{e.affected_node_count}</TableCell>
            </TableRow>
          );
        }}
        renderDesktopExpanded={(e) =>
          expanded?.id === e.cve_id && expanded.surface === "desktop" ? (
            <TableExpandedRow
              id={`cve-panel-${e.cve_id}`}
              colSpan={COLUMNS.length}
              state={SEVERITY_RANK[e.severity?.toUpperCase() ?? ""] >= 3 ? "alert" : "warn"}
            >
              <CveDetails entry={e} />
              <AffectedNodesPanel cveId={e.cve_id} />
            </TableExpandedRow>
          ) : null
        }
        renderMobileCard={(e) => {
          const isOpen = expanded?.id === e.cve_id && expanded.surface === "mobile";
          const panelId = `cve-panel-${e.cve_id}`;
          const toggleExpanded = () =>
            setExpanded(isOpen ? null : { id: e.cve_id, surface: "mobile" });
          return (
            <RecordCard
              testId={`cve-card-${e.cve_id}`}
              selected={isOpen}
              onClick={toggleExpanded}
              header={
                <div className="flex items-center justify-between gap-[8px]">
                  <div className="flex flex-wrap items-center gap-[6px] min-w-0 text-body-sm">
                    <button
                      type="button"
                      aria-expanded={isOpen}
                      aria-controls={panelId}
                      aria-label={`Toggle details for ${e.cve_id}`}
                      onClick={(ev) => {
                        ev.stopPropagation();
                        toggleExpanded();
                      }}
                      className="text-dim hover:text-text focus-visible:outline focus-visible:outline-1 focus-visible:outline-primary"
                    >
                      <Glyph
                        name="chevron"
                        className={cn("text-dim", isOpen ? "rotate-90" : "")}
                      />
                    </button>
                    <a
                      href={e.advisory_url ?? nvdHref(e.cve_id)}
                      target="_blank"
                      rel="noreferrer"
                      onClick={(ev) => ev.stopPropagation()}
                      className="text-text hover:underline break-all"
                      data-testid={`cve-card-link-${e.cve_id}`}
                    >
                      {e.cve_id}
                    </a>
                    {isSyntheticId(e.cve_id) && (
                      <span
                        className="text-meta text-dim uppercase tracking-[0.3px]"
                        title="Bitcoin Core security advisory with no CVE assigned. The id is ours; the advisory page on bitcoincore.org describes the issue."
                        data-testid={`cve-card-no-cve-${e.cve_id}`}
                      >
                        no CVE
                      </span>
                    )}
                    {e.advisory_url && e.source === "both" && (
                      <a
                        href={nvdHref(e.cve_id)}
                        target="_blank"
                        rel="noreferrer"
                        onClick={(ev) => ev.stopPropagation()}
                        className="text-meta text-dim hover:text-text"
                        data-testid={`cve-card-nvd-link-${e.cve_id}`}
                      >
                        nvd ↗
                      </a>
                    )}
                  </div>
                  <span className="shrink-0">{severityPill(e.severity)}</span>
                </div>
              }
              fields={[
                {
                  label: "CVSS",
                  value: e.cvss_score !== null ? e.cvss_score.toFixed(1) : "—",
                  valueClassName: "text-text",
                },
                { label: "PUBLISHED", value: formatDate(e.published) },
                { label: "AFFECTS", value: affectedVersionsLabel(e.affected_versions) },
                {
                  label: "NODES",
                  value: e.affected_node_count,
                  valueClassName: "text-text",
                },
              ]}
            />
          );
        }}
        renderMobileExpanded={(e) => {
          if (expanded?.id !== e.cve_id || expanded.surface !== "mobile") return null;
          const state = SEVERITY_RANK[e.severity?.toUpperCase() ?? ""] >= 3 ? "alert" : "warn";
          return (
            <div
              id={`cve-panel-${e.cve_id}`}
              data-state={state}
              className={cn(
                "bg-surface border-l-2 border-b border-border-dim",
                state === "alert" ? "border-l-alert" : "border-l-warn",
              )}
            >
              <div className="pl-[16px] pr-[10px] py-[10px] text-text-dim text-meta">
                <CveDetails entry={e} />
                <AffectedNodesPanel cveId={e.cve_id} />
              </div>
            </div>
          );
        }}
      />

      {!hasInjected && total > 0 ? (
        <Pagination
          page={page}
          pageSize={pageSize}
          total={total}
          noun="CVEs"
          pageSizes={PAGE_SIZES}
          onPrev={() => setPage((p) => Math.max(1, p - 1))}
          onNext={() => setPage((p) => p + 1)}
          onPageSizeChange={(s) => setPageSize(s as PageSize)}
        />
      ) : null}
    </main>
  );
}
