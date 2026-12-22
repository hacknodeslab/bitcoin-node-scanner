"use client";

import * as DialogPrimitive from "@radix-ui/react-dialog";
import { ReactNode } from "react";
import { cn } from "@/lib/utils";
import { DialogOverlay, DialogPortal } from "./Dialog";
import { Glyph } from "./Glyph";

export interface DrawerSliverItem {
  id: string;
  label: string;
  /** Full accessible name when `label` is visually shortened (e.g. onion addresses). */
  ariaLabel?: string;
  active?: boolean;
  onActivate?: () => void;
}

export interface DrawerProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  /** Recent nodes shown in the 180px sliver. */
  sliverItems?: DrawerSliverItem[];
  sliverLabel?: string;
  /** Drawer content (header / tabs / body / footer). */
  children: ReactNode;
  className?: string;
}

/**
 * Node detail drawer. /DESIGN.md anatomy:
 *   - 180px sliver of recent nodes at opacity 0.45
 *   - active sliver row at full opacity, `surface` bg, 2px `primary` left border
 *   - main panel flexes to fill remaining width
 *
 * Focus trap, Esc-to-close and tab cycling come from Radix Dialog.
 */
export function Drawer({
  open,
  onOpenChange,
  sliverItems,
  sliverLabel = "RECENT",
  children,
  className,
}: DrawerProps) {
  return (
    <DialogPrimitive.Root open={open} onOpenChange={onOpenChange}>
      <DialogPortal>
        <DialogOverlay />
        <DialogPrimitive.Content
          className={cn(
            "fixed z-50 inset-y-0 right-0 w-full max-w-[1200px]",
            "bg-bg md:border-l border-border outline-hidden flex flex-col md:flex-row",
            className,
          )}
        >
          {sliverItems && sliverItems.length > 0 ? (
            <aside className="w-full md:w-[180px] min-w-0 overflow-hidden border-b md:border-b-0 md:border-r border-border shrink-0 opacity-100">
              <div className="px-[12px] py-[8px] text-label uppercase text-dim border-b border-border tracking-[0.6px]">
                {sliverLabel}
              </div>
              <ul className="flex flex-row md:flex-col overflow-x-auto md:overflow-x-visible">
                {sliverItems.map((item) => {
                  const fullLabel = item.ariaLabel ?? item.label;
                  return (
                    <li
                      key={item.id}
                      className="border-r md:border-r-0 md:border-b border-border-dim shrink-0 md:shrink max-w-[200px] md:max-w-none"
                    >
                      <button
                        type="button"
                        onClick={item.onActivate}
                        aria-current={item.active ? "true" : undefined}
                        aria-label={fullLabel}
                        // Long labels (IPv6 endpoints, ~40 chars) are clipped to the
                        // 180px column with an ellipsis; the full one is the tooltip (#69).
                        title={fullLabel}
                        className={cn(
                          "block w-full text-left px-[12px] py-[8px] cursor-pointer text-body-sm truncate",
                          "focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-[-2px] focus-visible:outline-text focus-visible:opacity-100",
                          item.active
                            ? // Active row: full opacity, surface bg, 2px primary border.
                              "opacity-100 bg-surface border-b-2 md:border-b-0 md:border-l-2 border-b-primary md:border-l-primary text-text"
                            : "opacity-[0.45] text-muted",
                        )}
                      >
                        {item.label}
                      </button>
                    </li>
                  );
                })}
              </ul>
            </aside>
          ) : null}
          <div className="flex-1 min-w-0 min-h-0 flex flex-col">{children}</div>
        </DialogPrimitive.Content>
      </DialogPortal>
    </DialogPrimitive.Root>
  );
}

export function DrawerCloseButton({ className }: { className?: string }) {
  return (
    <DialogPrimitive.Close
      className={cn(
        "ml-auto text-dim text-meta cursor-pointer hover:text-text outline-hidden",
        className,
      )}
      aria-label="Close drawer"
    >
      <Glyph name="cross" />
    </DialogPrimitive.Close>
  );
}

// Re-export DialogTitle / DialogDescription for accessibility — Radix Dialog
// requires both for screen readers.
export { DialogTitle as DrawerTitle, DialogDescription as DrawerDescription } from "./Dialog";
