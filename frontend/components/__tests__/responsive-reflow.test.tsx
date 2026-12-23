/**
 * Unit tests for WCAG 2.2 SC 1.4.10 Reflow primitives and mobile-first
 * collapsible navigation, stacked card views, and drawer visited-nodes
 * disclosure across PageShell, ResponsiveRecordList, TopNav, StatsStrip,
 * Drawer, Tabs, NodeTable, VulnerabilitiesView, and NostrView.
 */
import { describe, it, expect, vi } from "vitest";
import { fireEvent, render, screen, within } from "@testing-library/react";

import { PageShell } from "../ui/PageShell";
import { ResponsiveTableShell } from "../ui/ResponsiveTableShell";
import { RecordCard, ResponsiveRecordList } from "../ui/ResponsiveRecordList";
import { Drawer, DrawerTitle, DrawerDescription } from "../ui/Drawer";
import { Tabs, TabsList, TabsTrigger, TabsContent } from "../ui/Tabs";
import { TopNav } from "../explorer/TopNav";
import { StatsStrip } from "../explorer/StatsStrip";
import { NodeTable } from "../explorer/NodeTable";
import { ThemeProvider } from "../providers/ThemeProvider";
import { VulnerabilitiesView } from "../vulnerabilities/VulnerabilitiesView";
import { NostrView } from "../nostr/NostrView";
import type { NodeOut, StatsOut } from "@/lib/api/types";

vi.mock("@/lib/hooks", async () => {
  const actual = await vi.importActual<typeof import("@/lib/hooks")>("@/lib/hooks");
  return {
    ...actual,
    useNodes: () => ({ nodes: [], total: 0, error: null, isLoading: false }),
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

const NODE_FIXTURE: NodeOut = {
  id: 1,
  ip: "203.0.113.42",
  port: 8333,
  version: "/Satoshi:27.0.0/",
  user_agent: "/Satoshi:27.0.0/",
  protocol_version: 70016,
  services: null,
  risk_level: "LOW",
  is_vulnerable: false,
  has_exposed_rpc: true,
  is_dev_version: false,
  is_example: false,
  country_code: "DE",
  country_name: "Germany",
  city: null,
  subdivision: null,
  asn: null,
  asn_name: null,
  geo_country_code: null,
  geo_country_name: null,
  first_seen: "2026-12-01T00:00:00Z",
  last_seen: "2026-12-17T12:00:00Z",
  hostname: null,
  os_info: null,
  isp: null,
  org: null,
  open_ports: null,
  vulns: null,
  tags: null,
  cpe: null,
  cve_count: 0,
  top_cve: null,
  banner: null,
  latitude: null,
  longitude: null,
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

describe("TopNav collapsible mobile navigation", () => {
  it("toggles the mobile menu panel, supports Esc-to-close, and returns focus to the button", () => {
    render(
      <ThemeProvider>
        <TopNav current="explorer" />
      </ThemeProvider>,
    );
    const toggle = screen.getByTestId("top-nav-menu-toggle");
    const menu = screen.getByTestId("top-nav-menu");

    expect(toggle.getAttribute("aria-expanded")).toBe("false");
    expect(toggle.getAttribute("aria-controls")).toBe(menu.id);
    expect(menu.className).toContain("hidden");
    expect(menu.className).toContain("md:flex");

    // Open menu
    fireEvent.click(toggle);
    expect(toggle.getAttribute("aria-expanded")).toBe("true");
    expect(menu.className).toContain("flex-col");
    expect(within(menu).getByTestId("top-nav-links")).toBeTruthy();
    expect(within(menu).getByTestId("theme-toggle")).toBeTruthy();
    expect(menu.textContent?.toLowerCase()).toContain("palette");

    // Press Escape to close and return focus to toggle button
    fireEvent.keyDown(window, { key: "Escape" });
    expect(toggle.getAttribute("aria-expanded")).toBe("false");
    expect(menu.className).toContain("hidden");
    expect(document.activeElement).toBe(toggle);
  });
});

describe("StatsStrip compact responsive grid", () => {
  it("uses grid-cols-2 md:grid-cols-5 in both loading and loaded states", () => {
    const { rerender } = render(<StatsStrip loading />);
    const loadingGrid = screen.getByTestId("stats-strip-loading");
    expect(loadingGrid.className).toContain("grid-cols-2");
    expect(loadingGrid.className).toContain("md:grid-cols-5");

    rerender(<StatsStrip data={STATS_FIXTURE} onToggleScope={() => {}} />);
    const totalTile = screen.getByTestId("stat-tile-TOTAL");
    const loadedGrid = totalTile.parentElement!;
    expect(loadedGrid.className).toContain("grid-cols-2");
    expect(loadedGrid.className).toContain("md:grid-cols-5");
    expect(screen.getByTestId("stat-tile-OK").className).toContain("col-span-2");
    expect(screen.getByTestId("stat-tile-OK").className).toContain("md:col-span-1");
  });
});

describe("ResponsiveRecordList and stacked card views", () => {
  it("renders mobile stacked cards below md and desktop table at md+", () => {
    const onSortChange = vi.fn();
    const onSortDirToggle = vi.fn();
    render(
      <ResponsiveRecordList
        items={[{ id: "1", name: "alpha" }]}
        getKey={(i) => i.id}
        label="Demo list"
        loadingMessage="loading"
        errorMessage="error"
        emptyMessage="empty"
        sortOptions={[{ key: "name", label: "NAME" }]}
        sortBy="name"
        sortDir="asc"
        onSortChange={onSortChange}
        onSortDirToggle={onSortDirToggle}
        desktopHeader={
          <tr>
            <th scope="col">header</th>
          </tr>
        }
        renderDesktopRow={(i) => (
          <tr data-testid={`desktop-${i.id}`}>
            <td>{i.name}</td>
          </tr>
        )}
        renderMobileCard={(i) => (
          <RecordCard
            testId={`card-${i.id}`}
            header={<span>{i.name}</span>}
            fields={[{ label: "ID", value: i.id }]}
          />
        )}
      />,
    );
    expect(screen.getByTestId("desktop-1").closest("table")?.parentElement?.className).toContain(
      "hidden md:block",
    );
    expect(screen.getByTestId("card-1").closest(".md\\:hidden")).toBeTruthy();
    fireEvent.click(screen.getByTestId("mobile-sort-dir"));
    expect(onSortDirToggle).toHaveBeenCalledTimes(1);
  });

  it("renders stacked node cards in NodeTable and invokes onSelectNode", () => {
    const onSelect = vi.fn();
    render(<NodeTable nodes={[NODE_FIXTURE]} onSelectNode={onSelect} />);
    const card = screen.getByTestId("node-card-203.0.113.42");
    expect(card.textContent).toContain("203.0.113.42");
    expect(card.textContent).toContain("8333");
    expect(card.textContent).toContain("VERSION");
    expect(card.textContent).toContain("COUNTRY");
    fireEvent.click(card);
    expect(onSelect).toHaveBeenCalledWith(NODE_FIXTURE);
  });

  it("renders stacked CVE cards in VulnerabilitiesView with row expansion parity", () => {
    render(
      <VulnerabilitiesView
        items={[
          {
            cve_id: "CVE-2025-0001",
            published: "2025-05-01T00:00:00Z",
            last_modified: null,
            severity: "HIGH",
            cvss_score: 7.5,
            description: "Test advisory",
            affected_versions: ["< 28.0"],
            fetched_at: "2026-01-01T00:00:00Z",
            affected_node_count: 12,
            source: "nvd",
            advisory_url: null,
          },
        ]}
      />,
    );
    const card = screen.getByTestId("cve-card-CVE-2025-0001");
    expect(card.textContent).toContain("CVE-2025-0001");
    expect(card.textContent).toContain("CVSS");
    expect(card.textContent).toContain("7.5");
    fireEvent.click(card);
    expect(screen.getByTestId("cve-details-CVE-2025-0001")).toBeTruthy();
  });

  it("stacks NostrView FilterBar vertically below sm and renders stacked relay cards", () => {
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
    expect(filterBar.className).toContain("flex-col");
    expect(filterBar.className).toContain("sm:flex-row");
    expect(screen.getByTestId("filter-provider").className).toContain("w-full");
    expect(screen.getByTestId("filter-verdict").className).toContain("w-full");

    const card = screen.getByTestId("relay-card-relay.example.com");
    expect(card.textContent).toContain("relay.example.com");
    expect(card.textContent).toContain("PROVIDERS");
    expect(card.textContent).toContain("104.16.0.1");
  });
});

describe("Drawer visited-nodes disclosure and Tabs wrapping", () => {
  it("hides the 180px aside below md and exposes a collapsible visited-nodes switcher", () => {
    const onActivateSecond = vi.fn();
    const onOpenChange = vi.fn();
    render(
      <Drawer
        open
        onOpenChange={onOpenChange}
        sliverLabel="VISITED"
        sliverItems={[
          { id: "1", label: "203.0.113.1:8333", active: true },
          { id: "2", label: "198.51.100.2:8333", active: false, onActivate: onActivateSecond },
        ]}
      >
        <DrawerTitle>Detail</DrawerTitle>
        <DrawerDescription>Desc</DrawerDescription>
        <Tabs defaultValue="a">
          <TabsList data-testid="drawer-tabs-list">
            <TabsTrigger value="a">ports</TabsTrigger>
            <TabsTrigger value="b">vulnerabilities</TabsTrigger>
          </TabsList>
          <TabsContent value="a">body</TabsContent>
        </Tabs>
      </Drawer>,
    );

    const dialog = screen.getByRole("dialog");
    const aside = dialog.querySelector("aside");
    expect(aside?.className).toContain("hidden");
    expect(aside?.className).toContain("md:block");
    expect(aside?.className).toContain("md:w-[180px]");

    // TabsList wraps cleanly inside 320px
    expect(screen.getByTestId("drawer-tabs-list").className).toContain("flex-wrap");

    // Mobile visited-nodes disclosure
    const toggle = screen.getByTestId("drawer-visited-toggle");
    expect(toggle.getAttribute("aria-expanded")).toBe("false");
    expect(screen.queryByTestId("drawer-visited-panel")).toBeNull();

    // Expand and switch node
    fireEvent.click(toggle);
    expect(toggle.getAttribute("aria-expanded")).toBe("true");
    const panel = screen.getByTestId("drawer-visited-panel");
    expect(toggle.getAttribute("aria-controls")).toBe(panel.id);

    fireEvent.click(screen.getByTestId("drawer-visited-item-2"));
    expect(onActivateSecond).toHaveBeenCalledTimes(1);
    expect(toggle.getAttribute("aria-expanded")).toBe("false");
    expect(document.activeElement).toBe(toggle);

    // Esc closes disclosure first without closing the drawer
    fireEvent.click(toggle);
    expect(toggle.getAttribute("aria-expanded")).toBe("true");
    fireEvent.keyDown(dialog, { key: "Escape" });
    expect(toggle.getAttribute("aria-expanded")).toBe("false");
    expect(onOpenChange).not.toHaveBeenCalled();
    expect(document.activeElement).toBe(toggle);
  });
});

