"use client";

import { Glyph } from "@/components/ui/Glyph";

export const OPEN_COMMAND_PALETTE_EVENT = "bns:open-command-palette";

/**
 * Interactive button trigger for the command palette rendered inside TopNav.
 * Dispatches a window custom event listened to by CommandPaletteRoot so TopNav
 * remains a Server Component.
 */
export function CommandPaletteTrigger({ disabled = false }: { disabled?: boolean }) {
  return (
    <button
      type="button"
      aria-label="Open command palette"
      data-testid="command-palette-trigger"
      disabled={disabled}
      title={disabled ? "Command palette is available on Explorer" : undefined}
      onClick={() => window.dispatchEvent(new CustomEvent(OPEN_COMMAND_PALETTE_EVENT))}
      className="flex items-center gap-[6px] text-meta text-muted hover:text-text cursor-pointer disabled:text-dim disabled:cursor-not-allowed"
    >
      <Glyph name="cmd" />
      <span>K</span>
      <span className="text-dim">·</span>
      <span>palette</span>
    </button>
  );
}
