"use client";

import { Fragment, ReactNode } from "react";
import { Card, CardRow } from "@/components/ui/Card";
import { DataTable, TableBody, TableHead, TableStatusRow } from "@/components/ui/DataTable";
import { Glyph } from "@/components/ui/Glyph";
import { cn } from "@/lib/utils";

export interface RecordSortOption {
  key: string;
  label: string;
}

export interface RecordCardField {
  label: string;
  value: ReactNode;
  valueClassName?: string;
}

export interface RecordCardProps {
  header: ReactNode;
  fields: RecordCardField[];
  selected?: boolean;
  onClick?: () => void;
  className?: string;
  testId?: string;
  dataExample?: boolean;
}

/**
 * Stacked vertical record card built on `Card` and `CardRow` primitives for
 * narrow viewports (< md). Renders a header row followed by labeled key/value
 * rows so every column is readable at 320px with zero horizontal scrolling.
 */
export function RecordCard({
  header,
  fields,
  selected,
  onClick,
  className,
  testId,
  dataExample,
}: RecordCardProps) {
  return (
    <Card
      data-testid={testId}
      data-example={dataExample ? "true" : undefined}
      onClick={onClick}
      className={cn(
        "bg-bg border-border",
        onClick && "cursor-pointer hover:bg-surface",
        selected && "bg-accent-bg border-l-2 border-l-primary",
        className,
      )}
    >
      <CardRow className="px-[10px] py-[8px]">{header}</CardRow>
      {fields.map((field) => (
        <CardRow
          key={field.label}
          className="px-[10px] py-[6px] flex items-start justify-between gap-[10px]"
        >
          <span className="text-label uppercase text-dim tracking-[0.5px] shrink-0 pt-[1px]">
            {field.label}
          </span>
          <span
            className={cn(
              "text-body-sm text-text-dim text-right min-w-0 break-words",
              field.valueClassName,
            )}
          >
            {field.value}
          </span>
        </CardRow>
      ))}
    </Card>
  );
}

export interface ResponsiveRecordListProps<T> {
  /** Records to display. */
  items: T[] | null | undefined;
  /** Stable React key per record. */
  getKey: (item: T) => string | number;
  /** Accessible label for the record list region and desktop `<table>` caption. */
  label: string;
  /** Number of columns in the desktop table (used for `colSpan` on status rows). */
  columnCount?: number;
  /** Optional Tailwind width utility classes for desktop `<colgroup><col /></colgroup>`. */
  colWidths?: ReadonlyArray<string | undefined>;
  /** Optional minimum width class for the desktop `<table>` (e.g. `min-w-[722px]`). */
  tableMinWidthClassName?: string;
  /** Optional `data-testid` applied to the scrollable body container. */
  bodyTestId?: string;
  /** Loading / error / empty states (rendered once for all viewports). */
  loading?: boolean;
  loadingMessage: string;
  error?: Error | null;
  errorMessage: string;
  emptyMessage: string;
  /** Optional mobile sort controls (shown below `md` for sort parity). */
  sortOptions?: RecordSortOption[];
  sortBy?: string;
  sortDir?: "asc" | "desc";
  onSortChange?: (key: string) => void;
  onSortDirToggle?: () => void;
  /** Desktop `<tr>` header row containing `<TableHeaderCell>` elements (shown at `md` and above). */
  desktopHeader: ReactNode;
  /** Desktop `<TableRow>` (`<tr>`) renderer (shown at `md` and above). */
  renderDesktopRow: (item: T) => ReactNode;
  /** Optional desktop `<TableExpandedRow>` (`<tr>`) rendered as a sibling directly after the row in `<tbody>`. */
  renderDesktopExpanded?: (item: T) => ReactNode;
  /** Mobile stacked card renderer (shown below `md`). */
  renderMobileCard: (item: T) => ReactNode;
  /** Optional mobile expanded panel rendered directly below the mobile card. */
  renderMobileExpanded?: (item: T) => ReactNode;
  className?: string;
}

/**
 * Shared responsive data list (WCAG 2.2 Techniques C32, G206, G115, G140).
 *
 * - Below `md` (768px): renders labeled stacked cards built on `Card` /
 *   `CardRow` with an optional compact sort bar, eliminating horizontal
 *   scrolling even inside data tables.
 * - At `md` and above: renders a native semantic HTML `<table>` (`DataTable`)
 *   with `<caption>`, `<thead>`, `<tbody>`, `<th scope="col">`, `<tr>`, and `<td>`.
 *
 * Uses pure CSS media queries (`md:hidden` / `hidden md:block`) with zero JS
 * viewport-resize listeners.
 */
export function ResponsiveRecordList<T>({
  items,
  getKey,
  label,
  columnCount,
  colWidths,
  tableMinWidthClassName,
  bodyTestId,
  loading,
  loadingMessage,
  error,
  errorMessage,
  emptyMessage,
  sortOptions,
  sortBy,
  sortDir,
  onSortChange,
  onSortDirToggle,
  desktopHeader,
  renderDesktopRow,
  renderDesktopExpanded,
  renderMobileCard,
  renderMobileExpanded,
  className,
}: ResponsiveRecordListProps<T>) {
  const showMobileSort = Boolean(sortOptions && sortOptions.length > 0 && onSortChange);
  const isStatusState = Boolean(error || loading || !items || items.length === 0);
  const resolvedColSpan = columnCount ?? colWidths?.length ?? 1;

  return (
    <div
      role="region"
      aria-label={label}
      className={cn("flex-1 min-h-0 flex flex-col min-w-0", className)}
    >
      {showMobileSort ? (
        <div
          data-testid="mobile-sort-bar"
          className="md:hidden flex items-center justify-between gap-[8px] px-[10px] py-[6px] border-b border-border bg-surface text-meta"
        >
          <label className="flex items-center gap-[6px] min-w-0 flex-1">
            <span className="text-label uppercase text-dim tracking-[0.5px] shrink-0">sort</span>
            <select
              aria-label="Sort records by"
              data-testid="mobile-sort-select"
              value={sortBy ?? ""}
              onChange={(e) => onSortChange?.(e.target.value)}
              className="bg-surface-2 text-text-dim border border-border px-[6px] py-[2px] text-meta flex-1 min-w-0 max-w-full cursor-pointer"
            >
              {sortOptions!.map((opt) => (
                <option key={opt.key} value={opt.key}>
                  {opt.label}
                </option>
              ))}
            </select>
          </label>
          {onSortDirToggle && sortDir ? (
            <button
              type="button"
              onClick={onSortDirToggle}
              data-testid="mobile-sort-dir"
              aria-label={`Sort direction: ${sortDir === "asc" ? "ascending" : "descending"}`}
              className="flex items-center gap-[4px] px-[8px] py-[2px] border border-border bg-surface-2 text-text-dim hover:text-text shrink-0"
            >
              <span>{sortDir}</span>
              <Glyph
                name="caret"
                className={cn("text-muted", sortDir === "asc" ? "rotate-180" : "")}
              />
            </button>
          ) : null}
        </div>
      ) : null}

      <div
        className="flex-1 min-h-0 overflow-y-auto overflow-x-auto"
        data-testid={bodyTestId}
      >
        <div className={isStatusState ? "block" : "hidden md:block"}>
          <DataTable
            caption={label}
            colWidths={colWidths}
            className={isStatusState ? undefined : tableMinWidthClassName}
          >
            <TableHead className={isStatusState ? "hidden md:table-header-group" : undefined}>
              {desktopHeader}
            </TableHead>
            <TableBody>
              {error ? (
                <TableStatusRow colSpan={resolvedColSpan}>
                  <span role="alert" className="text-body-sm text-alert">
                    {errorMessage}
                  </span>
                </TableStatusRow>
              ) : loading || !items ? (
                <TableStatusRow colSpan={resolvedColSpan}>
                  <span className="text-body-sm text-muted">{loadingMessage}</span>
                </TableStatusRow>
              ) : items.length === 0 ? (
                <TableStatusRow colSpan={resolvedColSpan}>
                  <span className="text-body-sm text-muted">{emptyMessage}</span>
                </TableStatusRow>
              ) : (
                items.map((item) => (
                  <Fragment key={getKey(item)}>
                    {renderDesktopRow(item)}
                    {renderDesktopExpanded?.(item)}
                  </Fragment>
                ))
              )}
            </TableBody>
          </DataTable>
        </div>

        {!isStatusState && items ? (
          <div className="md:hidden">
            {items.map((item) => (
              <div key={getKey(item)} className="px-[10px] py-[6px]">
                {renderMobileCard(item)}
                {renderMobileExpanded?.(item)}
              </div>
            ))}
          </div>
        ) : null}
      </div>
    </div>
  );
}
