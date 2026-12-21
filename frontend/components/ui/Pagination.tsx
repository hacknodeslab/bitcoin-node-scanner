"use client";

/**
 * Shared table pagination footer: prev/next, "Page X of Y · N <noun>" (or
 * "Page X" when total is unknown), and a rows-per-page select. Used by the
 * explorer-style tables (explorer, vulnerabilities, nostr). Page numbers are
 * 1-based; the caller owns page/pageSize state.
 */
export interface PaginationProps {
  page: number;
  pageSize: number;
  total: number | null;
  /** Number of rows currently rendered on this page (used to disable next when total is null). */
  itemsOnPage?: number;
  /** Plural noun for the total, e.g. "results", "CVEs", or "relays". */
  noun?: string;
  /** Page-size options offered in the select. */
  pageSizes?: readonly number[];
  onPrev: () => void;
  onNext: () => void;
  onPageSizeChange: (size: number) => void;
}

const DEFAULT_PAGE_SIZES = [25, 50, 100] as const;

export function Pagination({
  page,
  pageSize,
  total,
  itemsOnPage,
  noun = "results",
  pageSizes = DEFAULT_PAGE_SIZES,
  onPrev,
  onNext,
  onPageSizeChange,
}: PaginationProps) {
  const totalPages = total !== null ? Math.max(1, Math.ceil(total / pageSize)) : null;
  const nextDisabled =
    totalPages !== null
      ? page >= totalPages
      : (itemsOnPage ?? 0) < pageSize;
  return (
    <div
      data-testid="pagination"
      className="flex flex-wrap items-center gap-x-[14px] gap-y-[6px] px-[14px] py-[8px] border-t border-border text-meta text-muted"
    >
      <button
        type="button"
        onClick={onPrev}
        disabled={page <= 1}
        data-testid="pagination-prev"
        className="text-text-dim hover:text-text disabled:text-dim disabled:cursor-not-allowed cursor-pointer"
      >
        ‹ prev
      </button>
      <span data-testid="pagination-status">
        {totalPages !== null
          ? `Page ${page} of ${totalPages} · ${total} ${noun}`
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
      <label className="ml-auto flex items-center gap-[6px]">
        <span className="text-dim">rows</span>
        <select
          aria-label="Rows per page"
          data-testid="pagination-page-size"
          value={pageSize}
          onChange={(e) => onPageSizeChange(Number(e.target.value))}
          className="bg-surface-2 text-text-dim border border-border px-[6px] py-[2px] text-meta cursor-pointer"
        >
          {pageSizes.map((s) => (
            <option key={s} value={s}>
              {s}
            </option>
          ))}
        </select>
      </label>
    </div>
  );
}
