/**
 * openspec dashboard-fresh-by-default: the explorer asks for fresh nodes by
 * default, and the stats strip and the node table always share one scope.
 * The data hooks are mocked so we can read the params they receive.
 */
import { describe, it, expect, vi, beforeEach } from "vitest";
import { fireEvent, render, screen } from "@testing-library/react";

import type { StatsOut } from "@/lib/api/types";

const useStats = vi.fn();
const useNodes = vi.fn();

vi.mock("@/lib/hooks", () => ({
  useStats: (scope?: string) => useStats(scope),
  useNodes: (params: unknown) => useNodes(params),
  useNodeDetail: () => ({ detail: undefined, error: undefined, isLoading: false }),
  useScanJob: () => ({ job: null, start: vi.fn(), watch: vi.fn() }),
}));
vi.mock("next/navigation", () => ({
  useSearchParams: () => new URLSearchParams(),
  useRouter: () => ({ push: vi.fn() }),
}));

import { Explorer } from "../explorer/Explorer";
import { ThemeProvider } from "../providers/ThemeProvider";

const STATS: StatsOut = {
  scope: "fresh",
  fresh_rule: { reachable_hours: 48, scanned_days: 7 },
  total_nodes: 3,
  by_risk_level: {},
  by_country: {},
  vulnerable_nodes_count: 0,
  exposed_count: 0,
  stale_count: 2,
  tor_count: 0,
  ok_count: 0,
  stale_threshold_days: 7,
  last_scan_at: null,
  commit: null,
};

function lastStatsScope() {
  return useStats.mock.calls.at(-1)?.[0];
}

/** Params of the table's request (the recent-20 sliver is sorted by last_seen, limit 20). */
function lastTableParams() {
  const calls = useNodes.mock.calls.map((c) => c[0] as Record<string, unknown>);
  return calls.filter((p) => p.limit !== 20).at(-1);
}

function renderExplorer() {
  return render(
    <ThemeProvider>
      <Explorer />
    </ThemeProvider>,
  );
}

describe("Explorer fresh scope", () => {
  beforeEach(() => {
    useStats.mockReset();
    useNodes.mockReset();
    useStats.mockImplementation((scope?: string) => ({
      stats: { ...STATS, scope }, error: null, isLoading: false,
    }));
    useNodes.mockReturnValue({ nodes: [], total: 0, error: null, isLoading: false });
  });

  it("defaults to fresh for both the strip and the table", () => {
    renderExplorer();
    expect(lastStatsScope()).toBe("fresh");
    expect(lastTableParams()?.fresh).toBe(true);
    expect(screen.getByTestId("stat-tile-TOTAL").textContent).toContain("FRESH");
  });

  it("the STALE tile switches both to all and back", () => {
    renderExplorer();
    fireEvent.click(screen.getByTestId("stat-tile-STALE"));
    expect(lastStatsScope()).toBe("all");
    expect(lastTableParams()?.fresh).toBeUndefined();
    expect(screen.getByTestId("stat-tile-TOTAL").textContent).toContain("TOTAL");

    fireEvent.click(screen.getByTestId("stat-tile-STALE"));
    expect(lastStatsScope()).toBe("fresh");
    expect(lastTableParams()?.fresh).toBe(true);
  });
});
