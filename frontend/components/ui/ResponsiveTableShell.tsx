import { ReactNode } from "react";
import { cn } from "@/lib/utils";

export interface ResponsiveTableShellProps {
  /** Minimum width class for the inner table track (e.g. "min-w-[722px]"). */
  minWidthClassName: string;
  /** Accessible label for the horizontally scrollable table region. */
  label: string;
  children: ReactNode;
  className?: string;
}

/**
 * Isolated horizontal-scroll container for wide CSS-Grid data tables
 * (WCAG 2.2 SC 1.4.10 two-dimensional data-table exception).
 *
 * Keeps the header row and body rows aligned inside a single `overflow-x-auto`
 * track so narrow viewports scroll the table horizontally without causing
 * page-level horizontal overflow. `tabIndex={0}` with `role="region"` and
 * `aria-label` makes the container keyboard-scrollable.
 */
export function ResponsiveTableShell({
  minWidthClassName,
  label,
  children,
  className,
}: ResponsiveTableShellProps) {
  return (
    <div
      role="region"
      aria-label={label}
      tabIndex={0}
      className={cn(
        "flex-1 min-h-0 overflow-x-auto flex flex-col focus-visible:outline focus-visible:outline-1 focus-visible:outline-primary",
        className,
      )}
    >
      <div className={cn("w-full flex flex-col flex-1 min-h-0", minWidthClassName)}>
        {children}
      </div>
    </div>
  );
}
