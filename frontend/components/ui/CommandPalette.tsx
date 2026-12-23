"use client";

import { useEffect, useId, useState, useRef, ReactNode } from "react";
import * as DialogPrimitive from "@radix-ui/react-dialog";
import { cn } from "@/lib/utils";
import { DialogOverlay, DialogPortal, DialogTitle, DialogDescription } from "./Dialog";
import { Glyph } from "./Glyph";

export interface CommandItem {
  id: string;
  label: string;
  /** Optional shortcut hint shown right-aligned (e.g. "↵", "G N"). */
  shortcut?: string;
  onRun: () => void;
  /**
   * When true, running the item transitions the palette to an
   * argument-input row (command name + input) instead of executing
   * immediately. Enter there calls `onRunArg`; Esc returns to the list.
   */
  requiresArg?: boolean;
  /** Placeholder for the argument input. */
  argPlaceholder?: string;
  /** Executor receiving the entered argument (used when `requiresArg`). */
  onRunArg?: (arg: string) => void;
}

export interface CommandGroup {
  /** Uppercase label header (e.g. "SCAN", "NODES"). */
  label: string;
  items: CommandItem[];
}

export interface CommandPaletteProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  groups: CommandGroup[];
  placeholder?: string;
  /**
   * Optional global ⌘K listener flag. When true, the component installs a
   * window-level keydown listener that toggles `open`. Disable when an
   * outer component already handles the shortcut (avoids double toggle).
   */
  installShortcut?: boolean;
}

function isTypingInInput(target: EventTarget | null): boolean {
  if (!(target instanceof HTMLElement)) return false;
  const tag = target.tagName;
  return tag === "INPUT" || tag === "TEXTAREA" || target.isContentEditable;
}

/**
 * Command palette — ⌘K overlay following /DESIGN.md anatomy:
 *   - flat alpha backdrop (no blur)
 *   - panel max-width 560px, bg, 1px border
 *   - input row: `›` prompt (primary), typed query, blinking caret, count meta
 *   - grouped items with label headers, single-line entries
 *   - focused item: surface bg + 2px primary left border (no horizontal shift)
 *   - footer: kbd hints (`↑↓ navigate`, `↵ run`, `esc close`)
 *   - argument-input mode: items with `requiresArg` swap the input row for
 *     `<command label> <arg input>`; Enter runs `onRunArg`, Esc returns to
 *     the command list (footer hints switch to `↵ run · esc back`)
 */
export function CommandPalette({
  open,
  onOpenChange,
  groups,
  placeholder = "search commands…",
  installShortcut = true,
}: CommandPaletteProps) {
  const [query, setQuery] = useState("");
  const [focusedIndex, setFocusedIndex] = useState(0);
  const [argItem, setArgItem] = useState<CommandItem | null>(null);
  const [argValue, setArgValue] = useState("");
  const inputRef = useRef<HTMLInputElement>(null);
  const idPrefix = useId();
  const listboxId = `${idPrefix}-listbox`;
  const argLabelId = `${idPrefix}-arg-label`;
  const getOptionId = (itemId: string) =>
    `${idPrefix}-opt-${itemId.replace(/[^a-zA-Z0-9_-]/g, "-")}`;

  // Filter items by case-insensitive substring match on label.
  const filtered = groups
    .map((g) => ({
      ...g,
      items: g.items.filter((i) =>
        i.label.toLowerCase().includes(query.toLowerCase().trim()),
      ),
    }))
    .filter((g) => g.items.length > 0);

  const flatItems = filtered.flatMap((g) => g.items);
  const matchCount = flatItems.length;
  const safeFocusedIndex =
    matchCount > 0 ? Math.min(Math.max(focusedIndex, 0), matchCount - 1) : -1;
  const activeItem = safeFocusedIndex >= 0 ? flatItems[safeFocusedIndex] : undefined;
  const activeOptionId = activeItem ? getOptionId(activeItem.id) : undefined;

  // Reset state during render when `open` flips to true (React's documented
  // "adjust state when props change" pattern — avoids cascading renders from
  // setState inside an effect).
  const [prevOpen, setPrevOpen] = useState(open);
  if (open !== prevOpen) {
    setPrevOpen(open);
    if (open) {
      setQuery("");
      setFocusedIndex(0);
      setArgItem(null);
      setArgValue("");
    }
  }

  // Auto-focus the active input when opening or toggling argument mode.
  useEffect(() => {
    if (open) {
      inputRef.current?.focus();
    }
  }, [open, argItem]);

  // Keep the highlighted option visible during keyboard navigation.
  useEffect(() => {
    if (!open || argItem || !activeOptionId) return;
    document.getElementById(activeOptionId)?.scrollIntoView?.({ block: "nearest" });
  }, [open, argItem, activeOptionId]);

  // Optional global ⌘K / Ctrl+K listener.
  useEffect(() => {
    if (!installShortcut) return;
    const onKey = (e: KeyboardEvent) => {
      const isToggle =
        (e.metaKey || e.ctrlKey) && (e.key === "k" || e.key === "K");
      if (!isToggle) return;
      // Don't hijack while user is typing in another input.
      if (!open && isTypingInInput(e.target)) return;
      e.preventDefault();
      onOpenChange(!open);
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [open, onOpenChange, installShortcut]);

  // Running an item either executes it (no-arg commands) or transitions
  // the palette to the argument-input row (requiresArg commands).
  const runItem = (item: CommandItem) => {
    if (item.requiresArg) {
      setArgItem(item);
      setArgValue("");
      inputRef.current?.focus();
      return;
    }
    item.onRun();
    onOpenChange(false);
  };

  const submitArg = () => {
    if (!argItem) return;
    const arg = argValue.trim();
    if (!arg) return;
    if (argItem.onRunArg) {
      argItem.onRunArg(arg);
    } else {
      argItem.onRun();
    }
    setArgItem(null);
    setArgValue("");
    onOpenChange(false);
  };

  const onKeyDown = (e: React.KeyboardEvent) => {
    if (argItem) {
      if (e.key === "Enter") {
        e.preventDefault();
        submitArg();
      }
      return;
    }
    if (e.key === "ArrowDown") {
      e.preventDefault();
      if (matchCount > 0) {
        setFocusedIndex((i) => (i + 1) % matchCount);
      }
    } else if (e.key === "ArrowUp") {
      e.preventDefault();
      if (matchCount > 0) {
        setFocusedIndex((i) => (i - 1 + matchCount) % matchCount);
      }
    } else if (e.key === "Enter") {
      e.preventDefault();
      const item = safeFocusedIndex >= 0 ? flatItems[safeFocusedIndex] : undefined;
      if (item) runItem(item);
    }
  };

  return (
    <DialogPrimitive.Root open={open} onOpenChange={onOpenChange}>
      <DialogPortal>
        <DialogOverlay />
        <DialogPrimitive.Content
          className={cn(
            "fixed z-50 left-1/2 top-[80px] -translate-x-1/2",
            "w-full max-w-[560px] bg-bg border border-border outline-hidden",
          )}
          onKeyDown={onKeyDown}
          onEscapeKeyDown={(e) => {
            // In argument-input mode, Esc returns to the command list
            // instead of closing the palette.
            if (argItem) {
              e.preventDefault();
              setArgItem(null);
              setArgValue("");
              inputRef.current?.focus();
            }
          }}
        >
          <DialogTitle className="sr-only">Command palette</DialogTitle>
          <DialogDescription className="sr-only">
            Type to filter commands. Use arrow keys to navigate, Enter to run, Esc to close.
          </DialogDescription>

          {/* Input row (query, or argument input for requiresArg commands) */}
          <div className="flex items-center gap-[10px] px-[14px] py-[12px] border-b border-border">
            <Glyph name="chevron" className="text-primary" />
            {argItem ? (
              <>
                <span
                  id={argLabelId}
                  className="text-body-sm text-dim whitespace-nowrap"
                >
                  {argItem.label}
                </span>
                <input
                  ref={inputRef}
                  type="text"
                  aria-labelledby={argLabelId}
                  value={argValue}
                  onChange={(e) => setArgValue(e.target.value)}
                  placeholder={argItem.argPlaceholder ?? "argument…"}
                  className="flex-1 bg-bg text-text outline-hidden text-body-sm placeholder:text-dim"
                />
                <span className="text-meta text-dim">arg</span>
              </>
            ) : (
              <>
                <input
                  ref={inputRef}
                  type="text"
                  role="combobox"
                  aria-label="Search commands"
                  aria-expanded={true}
                  aria-autocomplete="list"
                  aria-controls={listboxId}
                  aria-activedescendant={activeOptionId}
                  value={query}
                  onChange={(e) => {
                    setQuery(e.target.value);
                    setFocusedIndex(0);
                  }}
                  placeholder={placeholder}
                  className="flex-1 bg-bg text-text outline-hidden text-body-sm placeholder:text-dim"
                />
                <span className="text-meta text-dim">{matchCount}</span>
              </>
            )}
          </div>

          {/* Groups (hidden while the argument-input row is active) */}
          {!argItem ? (
            <div
              id={listboxId}
              role="listbox"
              aria-label="Commands"
              className="max-h-[420px] overflow-y-auto"
            >
              {filtered.length === 0 ? (
                <div
                  role="presentation"
                  className="px-[14px] py-[12px] text-meta text-dim"
                >
                  · no commands match
                </div>
              ) : (
                filtered.map((g, groupIndex) => {
                  const before = filtered
                    .slice(0, groupIndex)
                    .reduce((n, gg) => n + gg.items.length, 0);
                  return (
                    <CommandGroupBlock
                      key={g.label}
                      group={g}
                      headingId={`${idPrefix}-group-${groupIndex}`}
                      getOptionId={getOptionId}
                      indexOffset={before}
                      focusedIndex={safeFocusedIndex}
                      onHover={setFocusedIndex}
                      onRun={runItem}
                    />
                  );
                })
              )}
            </div>
          ) : null}

          {/* Footer */}
          <div className="flex justify-between items-center px-[14px] py-[8px] border-t border-border text-meta text-dim">
            <span>
              {argItem ? (
                <>
                  <Kbd>↵</Kbd> run · <Kbd>esc</Kbd> back
                </>
              ) : (
                <>
                  <Kbd>↑</Kbd>
                  <Kbd>↓</Kbd> navigate · <Kbd>↵</Kbd> run · <Kbd>esc</Kbd> close
                </>
              )}
            </span>
          </div>
        </DialogPrimitive.Content>
      </DialogPortal>
    </DialogPrimitive.Root>
  );
}

function Kbd({ children }: { children: ReactNode }) {
  return (
    <span className="bg-surface-2 text-text-dim px-[5px] py-[1px] mx-[2px]">{children}</span>
  );
}

function CommandGroupBlock({
  group,
  headingId,
  getOptionId,
  indexOffset,
  focusedIndex,
  onHover,
  onRun,
}: {
  group: CommandGroup;
  headingId: string;
  getOptionId: (itemId: string) => string;
  indexOffset: number;
  focusedIndex: number;
  onHover: (i: number) => void;
  onRun: (item: CommandItem) => void;
}) {
  return (
    <div
      role="group"
      aria-labelledby={headingId}
      className="border-t border-border-dim first:border-t-0 py-[6px]"
    >
      <div
        id={headingId}
        role="presentation"
        className="px-[14px] py-[4px] text-label uppercase text-dim tracking-[0.6px]"
      >
        {group.label}
      </div>
      {group.items.map((item, i) => {
        const absIndex = indexOffset + i;
        const focused = absIndex === focusedIndex;
        return (
          <div
            key={item.id}
            id={getOptionId(item.id)}
            role="option"
            aria-selected={focused}
            data-focused={focused ? "true" : undefined}
            onMouseEnter={() => onHover(absIndex)}
            onClick={() => onRun(item)}
            className={cn(
              "flex items-center gap-[10px] py-[7px] text-body-sm cursor-pointer",
              focused
                ? "bg-surface text-text border-l-2 border-l-primary pl-[12px] pr-[14px]"
                : "px-[14px] text-text",
            )}
          >
            <span className="flex-1 truncate">{item.label}</span>
            {item.shortcut ? (
              <span className="text-meta text-dim">{item.shortcut}</span>
            ) : null}
          </div>
        );
      })}
    </div>
  );
}
