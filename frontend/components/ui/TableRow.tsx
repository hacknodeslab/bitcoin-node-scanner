import { ButtonHTMLAttributes, HTMLAttributes, MouseEvent, forwardRef } from "react";
import { Glyph } from "@/components/ui/Glyph";
import { cn } from "@/lib/utils";

const INTERACTIVE_DESCENDANT_SELECTOR =
  'a, button, input, select, textarea, summary, [role="button"], [role="link"]';

export interface DataTableRootProps extends HTMLAttributes<HTMLDivElement> {
  /** Total number of columns in the table (maps to `aria-colcount`). */
  colCount?: number;
}

/**
 * WAI-ARIA `role="table"` container for CSS Grid data tables.
 * Preserves flex/grid layout while exposing table semantics and column count
 * to assistive technologies (WCAG 2.2 SC 1.3.1 & SC 4.1.2).
 */
export const DataTableRoot = forwardRef<HTMLDivElement, DataTableRootProps>(
  function DataTableRoot({ colCount, role = "table", ...rest }, ref) {
    return (
      <div
        ref={ref}
        role={role}
        aria-colcount={colCount}
        {...rest}
      />
    );
  },
);

export type TableRowGroupProps = HTMLAttributes<HTMLDivElement>;

/**
 * WAI-ARIA `role="rowgroup"` wrapper for table header or scrollable body rows.
 */
export const TableRowGroup = forwardRef<HTMLDivElement, TableRowGroupProps>(
  function TableRowGroup({ role = "rowgroup", ...rest }, ref) {
    return <div ref={ref} role={role} {...rest} />;
  },
);

export interface TableRowProps extends HTMLAttributes<HTMLDivElement> {
  /** When true, renders the 2px primary left border for selected rows. */
  selected?: boolean;
  /**
   * Optional pointer-delegation callback for interactive rows. Clicking any
   * non-interactive cell activates the row while ignoring clicks on nested
   * links, buttons, or form controls (which handle their own activation).
   * Non-interactive rows omit this prop and remain unfocusable `role="row"` divs.
   */
  onActivate?: () => void;
}

/**
 * Dense table row (`role="row"`). 9px vertical / 14px horizontal padding (/DESIGN.md).
 * Hover does NOT change background — operators are scanning, not browsing.
 * Selection state uses a 2px `primary` left border (the only spot in this
 * file where Bitcoin orange is allowed) plus an `accent-bg` row tint.
 */
export const TableRow = forwardRef<HTMLDivElement, TableRowProps>(function TableRow(
  { className, selected, onActivate, onClick, role = "row", ...rest },
  ref,
) {
  const handleClick =
    onActivate || onClick
      ? (event: MouseEvent<HTMLDivElement>) => {
          onClick?.(event);
          if (!onActivate || event.defaultPrevented) return;
          const target = event.target as HTMLElement | null;
          if (target?.closest(INTERACTIVE_DESCENDANT_SELECTOR)) return;
          if (typeof window !== "undefined" && window.getSelection()?.toString()) return;
          onActivate();
        }
      : undefined;

  return (
    <div
      ref={ref}
      role={role}
      data-selected={selected ? "true" : undefined}
      onClick={handleClick}
      className={cn(
        "py-[9px] px-[14px] border-b border-border-dim last:border-b-0",
        onActivate ? "cursor-pointer" : null,
        selected ? "border-l-2 border-l-primary pl-[12px] bg-accent-bg" : null,
        className,
      )}
      {...rest}
    />
  );
});

export interface TableCellProps extends HTMLAttributes<HTMLDivElement> {
  /** Number of columns spanned by this cell (maps to `aria-colspan`). */
  colSpan?: number;
}

/**
 * WAI-ARIA `role="cell"` primitive for CSS Grid table cells.
 */
export const TableCell = forwardRef<HTMLDivElement, TableCellProps>(function TableCell(
  { colSpan, role = "cell", ...rest },
  ref,
) {
  return <div ref={ref} role={role} aria-colspan={colSpan} {...rest} />;
});

export interface TableHeaderCellProps extends HTMLAttributes<HTMLDivElement> {
  /** Active sort direction for sortable columns; `null` when sortable but inactive. */
  sortDirection?: "asc" | "desc" | null;
  /** When provided, renders a native sort button and exposes `aria-sort`. */
  onSort?: () => void;
  /** Optional `data-testid` applied to the inner sort button. */
  sortButtonTestId?: string;
}

/**
 * WAI-ARIA `role="columnheader"` primitive.
 * Sortable headers render a native `<button type="button">` and expose
 * `aria-sort` (`"ascending"`, `"descending"`, or `"none"`); non-sortable
 * headers omit `aria-sort`.
 */
export const TableHeaderCell = forwardRef<HTMLDivElement, TableHeaderCellProps>(
  function TableHeaderCell(
    { className, sortDirection, onSort, sortButtonTestId, children, role = "columnheader", ...rest },
    ref,
  ) {
    if (!onSort) {
      return (
        <div
          ref={ref}
          role={role}
          className={cn("text-label uppercase text-dim tracking-[0.5px]", className)}
          {...rest}
        >
          {children}
        </div>
      );
    }

    const active = sortDirection === "asc" || sortDirection === "desc";
    const ariaSort =
      sortDirection === "asc" ? "ascending" : sortDirection === "desc" ? "descending" : "none";

    return (
      <div ref={ref} role={role} aria-sort={ariaSort} className={className} {...rest}>
        <button
          type="button"
          onClick={onSort}
          className={cn(
            "flex items-center text-label uppercase tracking-[0.5px] text-left cursor-pointer",
            "focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-[2px] focus-visible:outline-text",
            active ? "text-text" : "text-dim",
          )}
          data-testid={sortButtonTestId}
        >
          {children}
          {active ? (
            <Glyph
              name="caret"
              className={cn("ml-[4px] text-muted", sortDirection === "asc" ? "rotate-180" : "")}
            />
          ) : null}
        </button>
      </div>
    );
  },
);

export type TableRowTriggerProps = ButtonHTMLAttributes<HTMLButtonElement>;

/**
 * Native `<button type="button">` trigger for interactive table rows.
 * Provides consistent keyboard activation (Enter/Space) and a high-contrast
 * `:focus-visible` outline in both dark and light themes without altering
 * surrounding grid column tracks.
 */
export const TableRowTrigger = forwardRef<HTMLButtonElement, TableRowTriggerProps>(
  function TableRowTrigger({ className, type = "button", ...rest }, ref) {
    return (
      <button
        ref={ref}
        type={type}
        className={cn(
          "inline-flex items-center min-w-0 max-w-full bg-transparent border-0 p-0 text-left cursor-pointer",
          "focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-[2px] focus-visible:outline-text",
          className,
        )}
        {...rest}
      />
    );
  },
);

export interface TableExpandedRowProps extends HTMLAttributes<HTMLDivElement> {
  /** State colour for the 2px left border. */
  state: "alert" | "warn" | "ok" | "dim";
  /** Number of table columns spanned by the expanded detail cell (`aria-colspan`). */
  colSpan?: number;
}

const STATE_BORDER: Record<TableExpandedRowProps["state"], string> = {
  alert: "border-l-alert",
  warn: "border-l-warn",
  ok: "border-l-ok",
  dim: "border-l-dim",
};

/**
 * Inline-expanded table row body (`role="row"` with inner `role="cell"`).
 * Switches background to `surface`, gains a 2px left border in the row's
 * state colour, and indents the findings body to 32px so it anchors under
 * the chevron column.
 */
export const TableExpandedRow = forwardRef<HTMLDivElement, TableExpandedRowProps>(
  function TableExpandedRow({ className, state, colSpan, children, role = "row", ...rest }, ref) {
    return (
      <div
        ref={ref}
        role={role}
        data-state={state}
        className={cn("bg-surface border-l-2", STATE_BORDER[state], className)}
        {...rest}
      >
        <div
          role="cell"
          aria-colspan={colSpan}
          className="pl-[32px] pr-[14px] py-[14px] text-text-dim text-meta"
        >
          {children}
        </div>
      </div>
    );
  },
);
