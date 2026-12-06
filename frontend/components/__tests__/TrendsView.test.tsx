/**
 * TrendsView (openspec time-series-phase-2): cards render with fixture
 * series; one failing series degrades only its own card; the CVE selector
 * stays available across loading/empty/error states and only lists
 * advisory-served CVEs. Hooks are mocked (same pattern as VulnerabilitiesView).
 */
import { beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen } from "@testing-library/react";

import { TrendsView } from "../trends/TrendsView";
import type { CVEEntryOut, CveExposureOut, MapsSeriesOut, SeriesOut } from "@/lib/api/types";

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

const exposureOut: CveExposureOut = {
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

function cveItem(cve_id: string, source: string): CVEEntryOut {
  return {
    cve_id,
    published: "2026-11-06T00:00:00",
    last_modified: null,
    severity: "HIGH",
    cvss_score: null,
    description: null,
    affected_versions: null,
    fetched_at: "2026-12-03T06:00:00",
    affected_node_count: 100,
    source,
  };
}

// Mock controls, reset by beforeEach.
let failingMetric: string | null = null;
let exposureResult: { exposure?: CveExposureOut; error?: Error | null; isLoading?: boolean };
let catalogItems: CVEEntryOut[];
let catalogError: Error | null;
let catalogLoading: boolean;

vi.mock("@/lib/hooks", () => ({
  useSeries: (metric: string) => {
    if (metric === failingMetric) {
      return { series: undefined, error: new Error("boom"), isLoading: false };
    }
    return { series: seriesOut(metric), error: null, isLoading: false };
  },
  useMapsSeries: () => ({ maps: mapsOut, error: null, isLoading: false }),
  useCveExposure: () => exposureResult,
  useVulnerabilities: () => ({
    catalog: { total: catalogItems.length, items: catalogItems },
    error: catalogError,
    isLoading: catalogLoading,
  }),
}));

describe("TrendsView", () => {
  beforeEach(() => {
    failingMetric = null;
    exposureResult = { exposure: exposureOut, error: null, isLoading: false };
    catalogItems = [cveItem("CVE-2025-62861", "bitcoincore")];
    catalogError = null;
    catalogLoading = false;
  });

  it("renders every card with its series", () => {
    render(<TrendsView />);
    expect(screen.getByTestId("chart-card-network split")).not.toBeNull();
    expect(screen.getByTestId("chart-card-cve exposure (reachable core)")).not.toBeNull();
    expect(screen.getAllByTestId("chart-attribution").length).toBeGreaterThan(0);
    expect(screen.queryAllByTestId("chart-empty").length).toBe(0);
    expect(screen.queryAllByTestId("chart-error").length).toBe(0);
  });

  it("a failing series degrades only its own card", () => {
    failingMetric = "churn_new";
    render(<TrendsView />);
    const errors = screen.getAllByTestId("chart-error");
    expect(errors.length).toBe(1);
    expect(screen.getByTestId("chart-card-network split")).not.toBeNull();
    expect(screen.getAllByRole("img").length).toBeGreaterThan(3);
  });

  it("keeps the CVE selector visible when the exposure request fails", () => {
    exposureResult = { exposure: undefined, error: new Error("404"), isLoading: false };
    render(<TrendsView />);
    expect(screen.getByTestId("chart-error")).not.toBeNull();
    expect(screen.getByTestId("cve-select")).not.toBeNull();
  });

  it("keeps the CVE selector visible with insufficient history", () => {
    exposureResult = {
      exposure: { ...exposureOut, points: [exposureOut.points[0]] },
      error: null,
      isLoading: false,
    };
    render(<TrendsView />);
    expect(screen.getByTestId("chart-empty")).not.toBeNull();
    expect(screen.getByTestId("cve-select")).not.toBeNull();
  });

  it("keeps the CVE selector visible when ranges are unusable", () => {
    exposureResult = {
      exposure: { ...exposureOut, matchable: false, points: [] },
      error: null,
      isLoading: false,
    };
    render(<TrendsView />);
    const empty = screen.getByTestId("chart-empty");
    expect(empty.textContent).toContain("no usable affected ranges");
    expect(screen.getByTestId("cve-select")).not.toBeNull();
  });

  it("shows the catalog error instead of a fake empty history", () => {
    catalogError = new Error("catalog down");
    exposureResult = { exposure: undefined, error: null, isLoading: false };
    render(<TrendsView />);
    expect(screen.getByTestId("chart-error")).not.toBeNull();
    expect(screen.queryByTestId("chart-empty")).toBeNull();
  });

  it("lists only advisory-served CVEs in the selector", () => {
    catalogItems = [
      cveItem("CVE-2010-5137", "nvd"),
      cveItem("CVE-2025-62861", "bitcoincore"),
      cveItem("CVE-2025-46598", "both"),
    ];
    render(<TrendsView />);
    const select = screen.getByTestId("cve-select") as HTMLSelectElement;
    const options = [...select.options].map((o) => o.value);
    expect(options).toEqual(["CVE-2025-62861", "CVE-2025-46598"]);
    // the default selection is the first advisory entry, never the NVD-only one
    expect(select.value).toBe("CVE-2025-62861");
  });
});
