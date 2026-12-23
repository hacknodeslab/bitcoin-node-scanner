"use client";

import { useStats } from "@/lib/hooks";
import { StatTile } from "@/components/ui/StatTile";
import type { StatsOut, StatsScope } from "@/lib/api/types";

export interface StatsStripProps {
  /** Override the SWR-driven stats — used for tests and Storybook fixtures. */
  data?: StatsOut;
  /** Render the loading skeleton path even with no hook bindings. */
  loading?: boolean;
  /** Render the error message path. */
  error?: Error | null;
  /**
   * Scope requested from `/api/v1/stats` (openspec dashboard-fresh-by-default).
   * Omitted → the API default (all nodes), as in tests and fixtures.
   */
  scope?: StatsScope;
  /** Called when the STALE tile is clicked: switch between fresh and all. */
  onToggleScope?: () => void;
}

interface Tile {
  key: string;
  label: string;
  value: number;
  hint?: string;
}

function formatTimestamp(iso: string | null): string {
  if (!iso) return "—";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toISOString().replace("T", " ").slice(0, 16) + " UTC";
}

function tilesFor(stats: StatsOut, toggleable: boolean): Tile[] {
  const fresh = stats.scope === "fresh";
  return [
    { key: "TOTAL", label: fresh ? "FRESH" : "TOTAL", value: stats.total_nodes },
    { key: "EXPOSED", label: "EXPOSED", value: stats.exposed_count },
    {
      key: "STALE",
      label: "STALE",
      value: stats.stale_count,
      hint: toggleable ? (fresh ? "hidden · show all" : "show fresh only") : undefined,
    },
    { key: "TOR", label: "TOR", value: stats.tor_count },
    { key: "OK", label: "OK", value: stats.ok_count },
  ];
}

function scopeText(stats: StatsOut): string {
  if (stats.scope !== "fresh") return "all nodes";
  const rule = stats.fresh_rule;
  return rule
    ? `fresh: reachable ≤${rule.reachable_hours}h or scanned ≤${rule.scanned_days}d`
    : "fresh nodes";
}

/**
 * Five-tile strip rendering FRESH|TOTAL/EXPOSED/STALE/TOR/OK from `/api/v1/stats`.
 * In fresh scope the counts cover fresh nodes and STALE is how many are
 * hidden; clicking STALE toggles the scope (via `onToggleScope`).
 *
 * Deltas are intentionally omitted in v0: the backend does not yet emit a
 * baseline (Scan-level snapshots cover total/critical/vulnerable but not
 * exposed/stale/tor/ok). When that arrives, swap to passing
 * `direction: 'rising-bad'` for EXPOSED and `'rising-good'` for OK — the
 * StatTile primitive already supports it.
 */
export function StatsStrip(props: StatsStripProps = {}) {
  const hook = useStats(props.scope);
  // When `data` is supplied (tests, fixtures), short-circuit the hook entirely
  // so its in-flight loading/error state can't drown out the explicit prop.
  const hasInjectedData = props.data !== undefined;
  const data = hasInjectedData ? props.data : hook.stats;
  const error = hasInjectedData ? null : (props.error ?? hook.error);

  if (error) {
    return (
      <div role="alert" className="text-meta text-alert px-[14px] py-[10px]">
        · stats failed to load
      </div>
    );
  }

  // Skeleton only when there is nothing to show; during a scope switch the
  // hook keeps the previous numbers so the focused STALE toggle survives.
  if (!data || props.loading) {
    const placeholders = ["TOTAL", "EXPOSED", "STALE", "TOR", "OK"];
    return (
      <div
        className="grid grid-cols-2 md:grid-cols-5 gap-[1px] bg-border"
        data-testid="stats-strip-loading"
      >
        {placeholders.map((label, i) => {
          const isLast = i === placeholders.length - 1;
          return (
            <div
              key={label}
              data-testid={`stat-tile-${label}`}
              className={isLast ? "col-span-2 md:col-span-1" : undefined}
            >
              <StatTile label={label} value="…" compactRow={isLast} className="h-full" />
            </div>
          );
        })}
      </div>
    );
  }

  const toggle = props.onToggleScope;
  const tiles = tilesFor(data, toggle !== undefined);
  const footer =
    `${scopeText(data)} · last scan ${formatTimestamp(data.last_scan_at)}` +
    (data.commit ? ` · build ${data.commit}` : "");
  return (
    <section aria-label="Stats strip">
      <div className="grid grid-cols-2 md:grid-cols-5 gap-[1px] bg-border">
        {tiles.map((t, i) => {
          const isLast = i === tiles.length - 1;
          return t.key === "STALE" && toggle ? (
            <button
              key={t.key}
              type="button"
              onClick={toggle}
              data-testid={`stat-tile-${t.key}`}
              aria-pressed={data.scope !== "fresh"}
              title={data.scope === "fresh" ? "Show all nodes" : "Show fresh nodes only"}
              className="text-left cursor-pointer"
            >
              <StatTile
                label={t.label}
                value={t.value}
                hint={t.hint}
                className="h-full hover:bg-surface"
              />
            </button>
          ) : (
            <div
              key={t.key}
              data-testid={`stat-tile-${t.key}`}
              className={isLast ? "col-span-2 md:col-span-1" : undefined}
            >
              <StatTile
                label={t.label}
                value={t.value}
                hint={t.hint}
                compactRow={isLast}
                className="h-full"
              />
            </div>
          );
        })}
      </div>
      <div
        className="text-meta text-muted px-[10px] py-[4px] md:px-[14px] md:py-[6px]"
        data-testid="stats-strip-footer"
      >
        {footer}
      </div>
    </section>
  );
}
