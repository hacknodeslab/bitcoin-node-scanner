import { ReactNode } from "react";
import { cn } from "@/lib/utils";

export interface PageShellProps {
  children: ReactNode;
  className?: string;
}

/**
 * Shared top-level page shell for all dashboard routes.
 *
 * Below `lg` (1024px), uses `min-h-[100dvh]` so narrow or short viewports
 * (such as 320×256 at 400% zoom) scroll naturally as a single document and
 * data tables never collapse to 0px. At `lg` and above, locks to `h-[100dvh]`
 * so tables scroll internally and footers remain pinned.
 */
export function PageShell({ children, className }: PageShellProps) {
  return (
    <div
      data-testid="page-shell"
      className={cn("min-h-[100dvh] lg:h-[100dvh] flex flex-col", className)}
    >
      {children}
    </div>
  );
}
