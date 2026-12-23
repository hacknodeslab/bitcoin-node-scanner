"use client";

import * as DialogPrimitive from "@radix-ui/react-dialog";
import { ReactNode, useId, useRef, useState } from "react";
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
  /** Recent nodes shown in the 180px sliver (md+) or collapsible switcher (< md). */
  sliverItems?: DrawerSliverItem[];
  sliverLabel?: string;
  /** Drawer content (header / tabs / body / footer). */
  children: ReactNode;
  className?: string;
}

/**
 * Node detail drawer. /DESIGN.md anatomy:
 *   - At `md` and above: 180px sliver of recent nodes at opacity 0.45 with
 *     active row at full opacity, `surface` bg, 2px `primary` left border
 *   - Below `md`: collapsible visited-nodes disclosure at the top of the
 *     drawer so the detail panel occupies the full viewport width (320px)
 *
 * Focus trap, Esc-to-close and tab cycling come from Radix Dialog. When the
 * mobile visited-nodes disclosure is open, Escape closes the disclosure first
 * and returns focus to its trigger button.
 */
export function Drawer({
  open,
  onOpenChange,
  sliverItems,
  sliverLabel = "RECENT",
  children,
  className,
}: DrawerProps) {
  const [visitedOpen, setVisitedOpen] = useState(false);
  const visitedPanelId = useId();
  const visitedToggleRef = useRef<HTMLButtonElement | null>(null);

  const hasSliver = Boolean(sliverItems && sliverItems.length > 0);

  function handleOpenChange(nextOpen: boolean) {
    if (!nextOpen) {
      setVisitedOpen(false);
    }
    onOpenChange(nextOpen);
  }

  return (
    <DialogPrimitive.Root open={open} onOpenChange={handleOpenChange}>
      <DialogPortal>
        <DialogOverlay />
        <DialogPrimitive.Content
          onEscapeKeyDown={(event) => {
            if (visitedOpen) {
              event.preventDefault();
              setVisitedOpen(false);
              visitedToggleRef.current?.focus();
            }
          }}
          className={cn(
            "fixed z-50 inset-y-0 right-0 w-full max-w-[1200px]",
            "bg-bg md:border-l border-border outline-hidden flex flex-col md:flex-row",
            className,
          )}
        >
          {hasSliver ? (
            <aside className="hidden md:block md:w-[180px] min-w-0 overflow-hidden md:border-r border-border shrink-0 opacity-100">
              <div className="px-[12px] py-[8px] text-label uppercase text-dim border-b border-border tracking-[0.6px]">
                {sliverLabel}
              </div>
              <ul className="flex flex-col">
                {sliverItems!.map((item) => {
                  const fullLabel = item.ariaLabel ?? item.label;
                  return (
                    <li key={item.id} className="border-b border-border-dim">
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
                              "opacity-100 bg-surface border-l-2 border-l-primary text-text"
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
          <div className="flex-1 min-w-0 min-h-0 flex flex-col">
            {hasSliver ? (
              <div
                className="md:hidden border-b border-border bg-surface shrink-0"
                data-testid="drawer-visited-bar"
              >
                <button
                  ref={visitedToggleRef}
                  type="button"
                  aria-expanded={visitedOpen}
                  aria-controls={visitedPanelId}
                  data-testid="drawer-visited-toggle"
                  onClick={() => setVisitedOpen((prev) => !prev)}
                  className="w-full flex items-center justify-between gap-[8px] px-[14px] py-[8px] text-left text-meta focus-visible:outline focus-visible:outline-1 focus-visible:outline-primary"
                >
                  <span className="text-label uppercase text-dim tracking-[0.6px]">
                    {sliverLabel} ({sliverItems!.length})
                  </span>
                  <Glyph
                    name="caret"
                    className={cn("text-dim shrink-0", visitedOpen ? "rotate-180" : "")}
                  />
                </button>
                {visitedOpen ? (
                  <ul
                    id={visitedPanelId}
                    data-testid="drawer-visited-panel"
                    className="border-t border-border-dim bg-bg max-h-[180px] overflow-y-auto"
                  >
                    {sliverItems!.map((item) => {
                      const fullLabel = item.ariaLabel ?? item.label;
                      return (
                        <li key={item.id} className="border-b border-border-dim last:border-b-0">
                          <button
                            type="button"
                            title={fullLabel}
                            aria-label={fullLabel}
                            aria-current={item.active ? "true" : undefined}
                            data-testid={`drawer-visited-item-${item.id}`}
                            onClick={() => {
                              item.onActivate?.();
                              setVisitedOpen(false);
                              visitedToggleRef.current?.focus();
                            }}
                            className={cn(
                              "w-full text-left px-[14px] py-[8px] text-body-sm truncate focus-visible:outline focus-visible:outline-1 focus-visible:outline-primary",
                              item.active
                                ? "bg-surface border-l-2 border-l-primary text-text"
                                : "text-muted hover:text-text",
                            )}
                          >
                            {item.label}
                          </button>
                        </li>
                      );
                    })}
                  </ul>
                ) : null}
              </div>
            ) : null}
            {children}
          </div>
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
