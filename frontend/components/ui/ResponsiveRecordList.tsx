"use client";

import { Fragment, ReactNode } from "react";
import { Card, CardRow } from "@/components/ui/Card";
import { Glyph } from "@/components/ui/Glyph";
import { DataTableRoot, TableCell, TableRow, TableRowGroup } from "@/components/ui/TableRow";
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
  /** Accessible label for the data table. */
  label: string;
  /** Number of columns in the desktop table (maps to `aria-colcount` and full-width `aria-colspan`). */
  columnCount?: number;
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
  /** Desktop CSS Grid header row (shown at `md` and above). */
  desktopHeader: ReactNode;
  /** Desktop CSS Grid row renderer (shown at `md` and above). */
  renderDesktopRow: (item: T) => ReactNode;
  /** Mobile stacked card renderer (shown below `md`). */
  renderMobileCard: (item: T) => ReactNode;
  /** Optional expanded panel rendered once directly below the active item. */
  renderExpanded?: (item: T) => ReactNode;
  className?: string;
}

/**
 * Shared responsive data list (WCAG 2.2 Techniques C32 & G206).
 *
 * - Below `md` (768px): renders labeled stacked cards built on `Card` /
 *   `CardRow` with an optional compact sort bar, eliminating horizontal
 *   scrolling even inside data tables.
 * - At `md` and above: renders the existing CSS Grid table header and rows
 *   inside a complete WAI-ARIA `table` → `rowgroup` → `row` → `columnheader` /
 *   `cell` hierarchy.
 *
 * Uses pure CSS media queries (`md:hidden` / `hidden md:block`) with zero JS
 * viewport-resize listeners.
 */
export function ResponsiveRecordList<T>({
  items,
  getKey,
  label,
  columnCount,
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
  renderMobileCard,
  renderExpanded,
  className,
}: ResponsiveRecordListProps<T>) {
  const showMobileSort = Boolean(sortOptions && sortOptions.length > 0 && onSortChange);

  return (
    <div className={cn("flex-1 min-h-0 flex flex-col min-w-0", className)}>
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

      <DataTableRoot
        aria-label={label}
        colCount={columnCount}
        className="flex-1 min-h-0 flex flex-col min-w-0"
      >
        <TableRowGroup className="hidden md:block shrink-0">{desktopHeader}</TableRowGroup>

        <TableRowGroup className="flex-1 min-h-0 overflow-y-auto" data-testid={bodyTestId}>
          {error ? (
            <TableRow>
              <TableCell colSpan={columnCount}>
                <span role="alert" className="text-body-sm text-alert">
                  {errorMessage}
                </span>
              </TableCell>
            </TableRow>
          ) : loading || !items ? (
            <TableRow>
              <TableCell colSpan={columnCount}>
                <span className="text-body-sm text-muted">{loadingMessage}</span>
              </TableCell>
            </TableRow>
          ) : items.length === 0 ? (
            <TableRow>
              <TableCell colSpan={columnCount}>
                <span className="text-body-sm text-muted">{emptyMessage}</span>
              </TableCell>
            </TableRow>
          ) : (
            items.map((item) => (
              <Fragment key={getKey(item)}>
                <div role="row" className="md:hidden">
                  <div
                    role="cell"
                    aria-colspan={columnCount}
                    className="md:hidden px-[10px] py-[6px]"
                  >
                    {renderMobileCard(item)}
                  </div>
                </div>
                <div role="none" className="hidden md:block">
                  {renderDesktopRow(item)}
                </div>
                {renderExpanded?.(item)}
              </Fragment>
            ))
          )}
        </TableRowGroup>
      </DataTableRoot>
    </div>
  );
}
