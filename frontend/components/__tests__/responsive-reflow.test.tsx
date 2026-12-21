/**
 * Unit tests for WCAG 2.2 SC 1.4.10 Reflow primitives and responsive class
 * contracts across PageShell, ResponsiveTableShell, TopNav, StatsStrip,
 * Drawer, VulnerabilitiesView, and NostrView.
 */
import { describe, it, expect, vi } from "vitest";
import { render, screen } from "@testing-library/react";

import { PageShell } from "../ui/PageShell";
import { ResponsiveTableShell } from "../ui/ResponsiveTableShell";
import { Drawer, DrawerTitle, DrawerDescription } from "../ui/Drawer";
import { TopNav } from "../explorer/TopNav";
import { StatsStrip } from "../explorer/StatsStrip";
import { ThemeProvider } from "../providers/ThemeProvider";
import { VulnerabilitiesView } from "../vulnerabilities/VulnerabilitiesView";
import { NostrView } from "../nostr/NostrView";
import type { StatsOut } from "@/lib/api/types";

vi.mock("@/lib/hooks", async () => {
  const actual = await vi.importActual<typeof import("@/lib/hooks")>("@/lib/hooks");
  return {
    ...actual,
    useVulnerabilities: () => ({
      catalog: undefined,
      error: null,
      isLoading: false,
      refresh: () => Promise.resolve(undefined),
    }),
    useAffectedNodes: () => ({ affected: undefined, error: null, isLoading: false }),
    useNostrStats: () => ({ stats: undefined, error: null, isLoading: false, refresh: () => Promise.resolve(undefined) }),
    useNostrRelays: () => ({ relays: undefined, total: 0, error: null, isLoading: false }),
  };
});

const STATS_FIXTURE: StatsOut = {
  total_nodes: 18420,
  by_risk_level: { LOW: 17908, MEDIUM: 200, HIGH: 100, CRITICAL: 212 },
  by_country: {},
  vulnerable_nodes_count: 312,
  exposed_count: 312,
  stale_count: 4215,
  tor_count: 6180,
  ok_count: 17908,
  stale_threshold_days: 7,
  last_scan_at: "2026-12-17T12:00:00Z",
  commit: "ec6f0a5",
  scope: "fresh",
  fresh_rule: { reachable_hours: 48, scanned_days: 7 },
};

describe("PageShell", () => {
  it("uses min-h-[100dvh] below lg and h-[100dvh] at lg+", () => {
    render(<PageShell>content</PageShell>);
    const shell = screen.getByTestId("page-shell");
    expect(shell.className).toContain("min-h-[100dvh]");
    expect(shell.className).toContain("lg:h-[100dvh]");
    expect(shell.className).toContain("flex-col");
  });
});

describe("ResponsiveTableShell", () => {
  it("renders a keyboard-scrollable region with overflow-x-auto and min-width track", () => {
    const { container } = render(
      <ResponsiveTableShell minWidthClassName="min-w-[720px]" label="Sample table">
        <div>rows</div>
      </ResponsiveTableShell>,
    );
    const region = screen.getByRole("region", { name: "Sample table" });
    expect(region.getAttribute("tabindex")).toBe("0");
    expect(region.className).toContain("overflow-x-auto");
    const inner = container.querySelector(".min-w-\\[720px\\]");
    expect(inner).toBeTruthy();
  });
});

describe("TopNav responsive wrapping", () => {
  it("applies flex-wrap to header, brand-and-links group, and nav", () => {
    render(
      <ThemeProvider>
        <TopNav current="explorer" />
      </ThemeProvider>,
    );
    const header = screen.getByTestId("top-nav");
    const nav = screen.getByTestId("top-nav-links");
    expect(header.className).toContain("flex-wrap");
    expect(nav.parentElement?.className).toContain("flex-wrap");
    expect(nav.className).toContain("flex-wrap");
  });
});

describe("StatsStrip responsive grid", () => {
  it("uses grid-cols-2 sm:grid-cols-3 md:grid-cols-5 in both loading and loaded states", () => {
    const { rerender } = render(<StatsStrip loading />);
    const loadingGrid = screen.getByTestId("stats-strip-loading");
    expect(loadingGrid.className).toContain("grid-cols-2");
    expect(loadingGrid.className).toContain("sm:grid-cols-3");
    expect(loadingGrid.className).toContain("md:grid-cols-5");

    rerender(<StatsStrip data={STATS_FIXTURE} onToggleScope={() => {}} />);
    const totalTile = screen.getByTestId("stat-tile-TOTAL");
    const loadedGrid = totalTile.parentElement!;
    expect(loadedGrid.className).toContain("grid-cols-2");
    expect(loadedGrid.className).toContain("sm:grid-cols-3");
    expect(loadedGrid.className).toContain("md:grid-cols-5");
    expect(screen.getByTestId("stat-tile-OK").className).toContain("col-span-2");
  });
});

describe("Drawer responsive stacking", () => {
  it("stacks vertically below md with a full-width horizontal sliver strip", () => {
    render(
      <Drawer
        open
        onOpenChange={() => {}}
        sliverLabel="VISITED"
        sliverItems={[
          { id: "1", label: "203.0.113.1:8333", active: true },
          { id: "2", label: "198.51.100.2:8333", active: false },
        ]}
      >
        <DrawerTitle>Detail</DrawerTitle>
        <DrawerDescription>Desc</DrawerDescription>
        <div>body</div>
      </Drawer>,
    );
    const dialog = screen.getByRole("dialog");
    expect(dialog.className).toContain("flex-col");
    expect(dialog.className).toContain("md:flex-row");

    const aside = dialog.querySelector("aside");
    expect(aside?.className).toContain("w-full");
    expect(aside?.className).toContain("md:w-[180px]");
    expect(aside?.className).toContain("border-b");
    expect(aside?.className).toContain("md:border-r");

    const list = aside?.querySelector("ul");
    expect(list?.className).toContain("overflow-x-auto");
    expect(list?.className).toContain("flex-row");
    expect(list?.className).toContain("md:flex-col");
  });
});

describe("VulnerabilitiesView and NostrView table shells and filters", () => {
  it("wraps VulnerabilitiesView grid in a keyboard-scrollable ResponsiveTableShell", () => {
    render(<VulnerabilitiesView items={[]} />);
    const region = screen.getByRole("region", { name: "Vulnerabilities table" });
    expect(region.getAttribute("tabindex")).toBe("0");
    expect(region.className).toContain("overflow-x-auto");
  });

  it("wraps NostrView filter bar and relay grid for 320px reflow", () => {
    render(
      <NostrView
        stats={{
          total: 2,
          resolved: 2,
          behind_any_cdn: 1,
          behind_cdn_pct: 50,
          counts: { cloudflare: 1, direct: 1 },
          providers: { cloudflare: 1 },
          started_at: null,
        }}
        relays={[
          {
            host: "relay.example.com",
            verdict: "cloudflare",
            providers: ["cloudflare"],
            ips: ["104.16.0.1"],
            error: null,
            last_seen: null,
          },
        ]}
      />,
    );
    const filterBar = screen.getByTestId("nostr-filters");
    expect(filterBar.className).toContain("flex-wrap");
    expect(screen.getByTestId("filter-provider").className).toContain("max-w-full");
    expect(screen.getByTestId("filter-verdict").className).toContain("max-w-full");

    const region = screen.getByRole("region", { name: "Nostr relays table" });
    expect(region.getAttribute("tabindex")).toBe("0");
    expect(region.className).toContain("overflow-x-auto");
  });
});
