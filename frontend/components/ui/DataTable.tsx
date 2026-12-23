import {
  HTMLAttributes,
  ReactNode,
  TableHTMLAttributes,
  TdHTMLAttributes,
  ThHTMLAttributes,
  forwardRef,
} from "react";
import { Glyph } from "@/components/ui/Glyph";
import { cn } from "@/lib/utils";

export {
  TableExpandedRow,
  TableRow,
  TableRowTrigger,
  type TableExpandedRowProps,
  type TableRowProps,
  type TableRowTriggerProps,
} from "@/components/ui/TableRow";

export type SortDirection = "asc" | "desc";

export interface DataTableProps extends TableHTMLAttributes<HTMLTableElement> {
  /** Accessible table name rendered as a visually hidden `<caption>`. */
  caption?: string;
  /** Optional Tailwind width utility classes for `<colgroup><col /></colgroup>`. */
  colWidths?: ReadonlyArray<string | undefined>;
}

/**
 * Shared semantic HTML `<table>` primitive (WCAG 2.2 SC 1.3.1 G115/G140,
 * SC 4.1.2 G108). Uses `table-fixed` + `<colgroup>` so dense cells truncate
 * cleanly without expanding column tracks.
 */
export const DataTable = forwardRef<HTMLTableElement, DataTableProps>(function DataTable(
  { className, caption, colWidths, children, ...rest },
  ref,
) {
  return (
    <table
      ref={ref}
      className={cn("w-full table-fixed border-collapse text-left", className)}
      {...rest}
    >
      {caption ? <caption className="sr-only">{caption}</caption> : null}
      {colWidths && colWidths.length > 0 ? (
        <colgroup>
          {colWidths.map((widthClass, idx) => (
            <col key={idx} className={widthClass} />
          ))}
        </colgroup>
      ) : null}
      {children}
    </table>
  );
});

export type TableHeadProps = HTMLAttributes<HTMLTableSectionElement>;

/** Sticky `<thead>` group for `DataTable`. */
export const TableHead = forwardRef<HTMLTableSectionElement, TableHeadProps>(function TableHead(
  { className, ...rest },
  ref,
) {
  return <thead ref={ref} className={cn("sticky top-0 z-10 bg-bg", className)} {...rest} />;
});

export type TableBodyProps = HTMLAttributes<HTMLTableSectionElement>;

/** Semantic `<tbody>` group for `DataTable`. */
export const TableBody = forwardRef<HTMLTableSectionElement, TableBodyProps>(function TableBody(
  { className, ...rest },
  ref,
) {
  return <tbody ref={ref} className={className} {...rest} />;
});

export interface TableHeaderCellProps extends ThHTMLAttributes<HTMLTableCellElement> {
  /** Column heading label. */
  label: string;
  /** When true, renders a sort button and sets `aria-sort`. Non-sortable headers omit `aria-sort`. */
  sortable?: boolean;
  /** Whether this column is the currently active sort column. */
  active?: boolean;
  /** Current sort direction (only shown when `sortable && active`). */
  sortDir?: SortDirection;
  /** Click handler invoked when the sort button is pressed. */
  onSort?: () => void;
  /** Optional `data-testid` for the sort `<button>`. */
  sortTestId?: string;
}

/**
 * Semantic `<th scope="col">` header cell.
 * Sortable columns expose `aria-sort="ascending" | "descending" | "none"` and
 * wrap the label in a native `<button type="button">`. Non-sortable columns
 * omit `aria-sort` per WCAG 2.2 F91 / ARIA authoring practices.
 */
export const TableHeaderCell = forwardRef<HTMLTableCellElement, TableHeaderCellProps>(
  function TableHeaderCell(
    { className, label, sortable = false, active = false, sortDir, onSort, sortTestId, ...rest },
    ref,
  ) {
    const ariaSort = sortable
      ? active
        ? sortDir === "asc"
          ? "ascending"
          : "descending"
        : "none"
      : undefined;

    return (
      <th
        ref={ref}
        scope="col"
        aria-sort={ariaSort}
        className={cn(
          "py-[9px] px-[7px] first:pl-[14px] last:pr-[14px] border-b border-border bg-bg font-normal text-left align-middle",
          !sortable && "text-label uppercase text-dim tracking-[0.5px]",
          className,
        )}
        {...rest}
      >
        {sortable ? (
          <button
            type="button"
            onClick={onSort}
            data-testid={sortTestId}
            className={cn(
              "flex items-center text-label uppercase tracking-[0.5px] text-left cursor-pointer",
              "focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-[2px] focus-visible:outline-text",
              active ? "text-text" : "text-dim",
            )}
          >
            {label}
            {active && sortDir ? (
              <Glyph
                name="caret"
                className={cn("ml-[4px] text-muted", sortDir === "asc" ? "rotate-180" : "")}
              />
            ) : null}
          </button>
        ) : (
          label
        )}
      </th>
    );
  },
);

export type TableCellProps = TdHTMLAttributes<HTMLTableCellElement>;

/**
 * Dense semantic table cell (`<td>`) with 9px vertical padding, 14px outer
 * edge padding, and 14px inter-column spacing (7px per side).
 */
export const TableCell = forwardRef<HTMLTableCellElement, TableCellProps>(function TableCell(
  { className, ...rest },
  ref,
) {
  return (
    <td
      ref={ref}
      className={cn("py-[9px] px-[7px] first:pl-[14px] last:pr-[14px] align-middle", className)}
      {...rest}
    />
  );
});

export interface TableStatusRowProps {
  /** Total column count spanned by the status cell. */
  colSpan: number;
  children: ReactNode;
  className?: string;
}

/**
 * Full-width status row (`<tr><td colSpan={colSpan}>`) for loading, empty, and
 * error states inside `<tbody>`.
 */
export function TableStatusRow({ colSpan, children, className }: TableStatusRowProps) {
  return (
    <tr className={cn("border-b border-border-dim last:border-b-0", className)}>
      <td colSpan={colSpan} className="py-[9px] px-[14px]">
        {children}
      </td>
    </tr>
  );
}
