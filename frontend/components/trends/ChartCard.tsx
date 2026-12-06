import { ReactNode } from "react";
import { Card, CardLabel } from "@/components/ui/Card";

/** First day of the aggregated history (openspec add-aggregated-time-series). */
export const HISTORY_START = "2026-12-05";

/**
 * Card shell for one trend chart: title, per-card loading/error/empty states
 * (a failed series never blocks the rest of the view), and the attribution
 * footer when the data requires it (docs/data-policy.md).
 */
export function ChartCard({
  title,
  loading = false,
  error = null,
  empty = false,
  emptyHint,
  attribution,
  actions,
  children,
}: {
  title: string;
  loading?: boolean;
  error?: unknown;
  empty?: boolean;
  emptyHint?: string;
  attribution?: string[];
  /** Always-rendered controls (e.g. a selector) — the loading/error/empty
      states only replace the chart body, never the actions. */
  actions?: ReactNode;
  children?: ReactNode;
}) {
  return (
    <Card data-testid={`chart-card-${title}`}>
      <CardLabel>{title}</CardLabel>
      {actions && <div className="px-[12px] pb-[6px]">{actions}</div>}
      <div className="px-[12px] pb-[8px]">
        {loading ? (
          <div className="text-meta text-dim py-[24px]" data-testid="chart-loading">
            loading…
          </div>
        ) : error ? (
          <div className="text-meta text-alert py-[24px]" data-testid="chart-error">
            could not load this series
          </div>
        ) : empty ? (
          <div className="text-meta text-dim py-[24px]" data-testid="chart-empty">
            {emptyHint ?? `no history yet — history starts ${HISTORY_START}`}
          </div>
        ) : (
          children
        )}
      </div>
      {attribution && attribution.length > 0 && (
        <div
          className="px-[12px] py-[6px] border-t border-border-dim text-[10px] text-dim"
          data-testid="chart-attribution"
        >
          {attribution.join(" · ")}
        </div>
      )}
    </Card>
  );
}
