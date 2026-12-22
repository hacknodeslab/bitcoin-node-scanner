import { ButtonHTMLAttributes, HTMLAttributes, MouseEvent, forwardRef } from "react";
import { cn } from "@/lib/utils";

const INTERACTIVE_DESCENDANT_SELECTOR =
  'a, button, input, select, textarea, summary, [role="button"], [role="link"]';

export interface TableRowProps extends HTMLAttributes<HTMLDivElement> {
  /** When true, renders the 2px primary left border for selected rows. */
  selected?: boolean;
  /**
   * Optional pointer-delegation callback for interactive rows. Clicking any
   * non-interactive cell activates the row while ignoring clicks on nested
   * links, buttons, or form controls (which handle their own activation).
   * Non-interactive rows omit this prop and remain plain, unfocusable divs.
   */
  onActivate?: () => void;
}

/**
 * Dense table row. 9px vertical / 14px horizontal padding (/DESIGN.md).
 * Hover does NOT change background — operators are scanning, not browsing.
 * Selection state uses a 2px `primary` left border (the only spot in this
 * file where Bitcoin orange is allowed) plus an `accent-bg` row tint.
 */
export const TableRow = forwardRef<HTMLDivElement, TableRowProps>(function TableRow(
  { className, selected, onActivate, onClick, ...rest },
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
}

const STATE_BORDER: Record<TableExpandedRowProps["state"], string> = {
  alert: "border-l-alert",
  warn: "border-l-warn",
  ok: "border-l-ok",
  dim: "border-l-dim",
};

/**
 * Inline-expanded table row body. Switches background to `surface`, gains a
 * 2px left border in the row's state colour, and indents the findings body
 * to 32px so it anchors under the chevron column.
 */
export const TableExpandedRow = forwardRef<HTMLDivElement, TableExpandedRowProps>(
  function TableExpandedRow({ className, state, children, ...rest }, ref) {
    return (
      <div
        ref={ref}
        data-state={state}
        className={cn("bg-surface border-l-2", STATE_BORDER[state], className)}
        {...rest}
      >
        <div className="pl-[32px] pr-[14px] py-[14px] text-text-dim text-meta">
          {children}
        </div>
      </div>
    );
  },
);
