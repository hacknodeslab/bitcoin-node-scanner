"use client";

import { useEffect, useId, useRef, useState } from "react";
import Link from "next/link";
import { Brand } from "@/components/brand/Brand";
import { Glyph } from "@/components/ui/Glyph";
import { cn } from "@/lib/utils";
import { ThemeToggle } from "./ThemeToggle";

const NAV_LINKS = [
  { key: "explorer", label: "explorer", href: "/" },
  { key: "vulnerabilities", label: "vulnerabilities", href: "/vulnerabilities" },
  { key: "trends", label: "trends", href: "/trends" },
  { key: "nostr", label: "nostr", href: "/nostr" },
] as const;

/**
 * Responsive top navigation strip.
 *
 * Below `md` (768px): renders a single compact bar (<= 56px tall) with the
 * brand mark and an accessible `menu` disclosure button. Activating the button
 * reveals a stacked vertical panel with the four route links, `ThemeToggle`,
 * and the command-palette hint. Pressing Escape closes the menu and returns
 * focus to the toggle button.
 *
 * At `md` and above: renders the horizontal bar with brand and links on the
 * left, `ThemeToggle` in the middle, and the ⌘K palette hint on the right.
 */
export function TopNav({
  current,
}: {
  current?: "explorer" | "vulnerabilities" | "trends" | "nostr";
}) {
  const [menuOpen, setMenuOpen] = useState(false);
  const menuId = useId();
  const toggleRef = useRef<HTMLButtonElement | null>(null);

  useEffect(() => {
    if (!menuOpen) return;
    function onKeyDown(e: KeyboardEvent) {
      if (e.key === "Escape") {
        e.preventDefault();
        setMenuOpen(false);
        toggleRef.current?.focus();
      }
    }
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [menuOpen]);

  return (
    <header
      className="border-b border-border bg-bg md:flex md:items-center md:justify-between md:gap-[16px] md:px-[14px] md:py-[10px]"
      data-testid="top-nav"
    >
      <div className="flex items-center justify-between gap-[12px] px-[14px] py-[8px] md:p-0 shrink-0">
        <Brand hideSubtitleOnMobile />
        <button
          ref={toggleRef}
          type="button"
          aria-expanded={menuOpen}
          aria-controls={menuId}
          data-testid="top-nav-menu-toggle"
          onClick={() => setMenuOpen((open) => !open)}
          className="md:hidden px-[8px] py-[4px] border border-border bg-surface text-meta uppercase tracking-[0.5px] text-text hover:bg-surface-2 focus-visible:outline focus-visible:outline-1 focus-visible:outline-primary"
        >
          {menuOpen ? "close" : "menu"}
        </button>
      </div>

      <div
        id={menuId}
        data-testid="top-nav-menu"
        className={cn(
          menuOpen
            ? "flex flex-col gap-[10px] border-t border-border bg-surface px-[14px] py-[10px]"
            : "hidden",
          "md:flex md:flex-1 md:flex-row md:items-center md:justify-between md:gap-[16px] md:border-t-0 md:bg-transparent md:p-0",
        )}
      >
        <nav
          aria-label="Primary"
          className="flex flex-col gap-[6px] md:flex-row md:flex-wrap md:items-center md:gap-x-[12px] md:gap-y-[6px] text-meta"
          data-testid="top-nav-links"
        >
          {NAV_LINKS.map((l) => (
            <Link
              key={l.key}
              href={l.href}
              aria-current={current === l.key ? "page" : undefined}
              onClick={() => setMenuOpen(false)}
              className={cn(
                "uppercase tracking-[0.5px] py-[4px] md:py-0",
                current === l.key ? "text-text" : "text-dim hover:text-text-dim",
              )}
            >
              {l.label}
            </Link>
          ))}
        </nav>

        <div className="flex flex-wrap items-center justify-between gap-[12px] pt-[8px] border-t border-border md:pt-0 md:border-t-0 md:contents">
          <ThemeToggle />
          <div className="flex items-center gap-[6px] text-meta text-muted">
            <Glyph name="cmd" />
            <span>K</span>
            <span className="text-dim">·</span>
            <span>palette</span>
          </div>
        </div>
      </div>
    </header>
  );
}
