/**
 * TrendsView (openspec time-series-phase-2): cards render with fixture
 * series, and one failing series shows its own error state without breaking
 * the other cards. Hooks are mocked (same pattern as VulnerabilitiesView).
 */
import { describe, expect, it, vi } from "vitest";
import { render, screen } from "@testing-library/react";

import { TrendsView } from "../trends/TrendsView";
import type { MapsSeriesOut, SeriesOut } from "@/lib/api/types";

const twoDays = [
  { date: "2026-12-04", value: 10 },
  { date: "2026-12-05", value: 12 },
];

function seriesOut(metric: string): SeriesOut {
  return { metric, days: 90, points: twoDays };
}

const mapsOut: MapsSeriesOut = {
  name: "version_dist",
  days: 90,
  attribution: ["bitnod.es (ayeowch/bitnodes crawler)"],
  points: [
    { date: "2026-12-04", values: { "29.1": 3, "30.0": 2 } },
    { date: "2026-12-05", values: { "29.1": 2, "30.0": 4 } },
  ],
};

const exposureOut = {
  cve: "CVE-2025-62861",
  published: "2026-11-06T00:00:00",
  source: "bitcoincore",
  advisory_url: "https://bitcoincore.org/en/2026/11/06/disclose-cve-2025-62861/",
  affected_ranges: [],
  matchable: true,
  catalog_version: "2026-12-03T06:00:00",
  warning: null,
  points: [
    { date: "2026-12-04", affected_pct: 40.0, reachable_core: 100 },
    { date: "2026-12-05", affected_pct: 35.0, reachable_core: 110 },
  ],
};

// Set to a metric name to make that series fail, exercising partial error.
let failingMetric: string | null = null;

vi.mock("@/lib/hooks", () => ({
  useSeries: (metric: string) => {
    if (metric === failingMetric) {
      return { series: undefined, error: new Error("boom"), isLoading: false };
    }
    return { series: seriesOut(metric), error: null, isLoading: false };
  },
  useMapsSeries: () => ({ maps: mapsOut, error: null, isLoading: false }),
  useCveExposure: () => ({ exposure: exposureOut, error: null, isLoading: false }),
  useVulnerabilities: () => ({
    catalog: {
      total: 1,
      items: [
        {
          cve_id: "CVE-2025-62861",
          published: "2026-11-06T00:00:00",
          last_modified: null,
          severity: "HIGH",
          cvss_score: null,
          description: null,
          affected_versions: null,
          fetched_at: "2026-12-03T06:00:00",
          affected_node_count: 100,
        },
      ],
    },
    error: null,
    isLoading: false,
  }),
}));

describe("TrendsView", () => {
  it("renders every card with its series", () => {
    failingMetric = null;
    render(<TrendsView />);
    expect(screen.getByTestId("chart-card-network split")).not.toBeNull();
    expect(screen.getByTestId("chart-card-cve exposure (reachable core)")).not.toBeNull();
    expect(screen.getAllByTestId("chart-attribution").length).toBeGreaterThan(0);
    // charts rendered (no empty/loading/error states)
    expect(screen.queryAllByTestId("chart-empty").length).toBe(0);
    expect(screen.queryAllByTestId("chart-error").length).toBe(0);
  });

  it("a failing series degrades only its own card", () => {
    failingMetric = "churn_new";
    render(<TrendsView />);
    const errors = screen.getAllByTestId("chart-error");
    expect(errors.length).toBe(1);
    // the other cards still render their charts
    expect(screen.getByTestId("chart-card-network split")).not.toBeNull();
    expect(screen.getAllByRole("img").length).toBeGreaterThan(3);
  });
});
