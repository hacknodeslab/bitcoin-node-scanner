/**
 * TrendsView (openspec time-series-phase-2): cards render with fixture
 * series; one failing series degrades only its own card; the CVE selector
 * stays available across loading/empty/error states and only lists
 * advisory-served CVEs. Hooks are mocked (same pattern as VulnerabilitiesView).
 */
import { beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen, within, fireEvent } from "@testing-library/react";

import { formatRanges, TrendsView } from "../trends/TrendsView";
import { buildCompareCsv, buildExposureCsv } from "../trends/csv";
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
  affected_ranges: [
    { start_inc: "28.0", end_inc: "28.2" },
    { start_inc: "29.0", end_exc: "29.2" },
  ],
  matchable: true,
  catalog_version: "2026-12-03T06:00:00",
  fix_released: "2025-10-10",
  warning: null,
  points: [
    { date: "2026-12-04", affected_pct: 40.0, reachable_core: 100 },
    { date: "2026-12-05", affected_pct: 35.0, reachable_core: 110 },
  ],
};

function cveItem(
  cve_id: string,
  source: string,
  cvss_score: number | null = null,
  published = "2026-11-06T00:00:00",
  severity = "HIGH",
): CVEEntryOut {
  return {
    cve_id,
    published,
    last_modified: null,
    severity,
    cvss_score,
    description: null,
    affected_versions: null,
    fetched_at: "2026-12-03T06:00:00",
    affected_node_count: 100,
    source,
    advisory_url: null,
  };
}

// Mock controls, reset by beforeEach.
let failingMetric: string | null = null;
let exposureResult: { exposure?: CveExposureOut; error?: Error | null; isLoading?: boolean };
let netResults: Record<
  string,
  { exposure?: CveExposureOut; error?: Error | null; isLoading?: boolean }
>;
// Per-CVE overrides for the total hook — simulates keepPreviousData retaining
// one CVE's data under another CVE's key during a selector switch.
let cveResults: Record<
  string,
  { exposure?: CveExposureOut; error?: Error | null; isLoading?: boolean }
>;
let catalogItems: CVEEntryOut[];
let catalogError: Error | null;
let catalogLoading: boolean;
// Compare-card mock controls: CVEs whose fetch fails, and the last requested list.
let compareUnavailable: string[];
let lastCompareCves: string[] | null;

vi.mock("@/lib/hooks", () => ({
  useSeries: (metric: string) => {
    if (metric === failingMetric) {
      return { series: undefined, error: new Error("boom"), isLoading: false };
    }
    return { series: seriesOut(metric), error: null, isLoading: false };
  },
  useMapsSeries: () => ({ maps: mapsOut, error: null, isLoading: false }),
  // The card calls the hook four times: total (no network) + one per network.
  useCveExposure: (cve: string | null, _days?: number, network?: string) =>
    network
      ? (netResults[network] ?? { exposure: undefined, error: null, isLoading: false })
      : ((cve && cveResults[cve]) || exposureResult),
  // One exposure per requested CVE, aligned by index; null = failed fetch.
  useCveExposureList: (cves: string[]) => {
    lastCompareCves = cves;
    return {
      exposures: cves.map((c) => (compareUnavailable.includes(c) ? null : exposureOut)),
      error: null,
      isLoading: false,
    };
  },
  useVulnerabilities: () => ({
    catalog: { total: catalogItems.length, items: catalogItems },
    error: catalogError,
    isLoading: catalogLoading,
  }),
}));

describe("TrendsView", () => {
  beforeEach(() => {
    window.history.replaceState(null, "", "/");
    failingMetric = null;
    exposureResult = { exposure: exposureOut, error: null, isLoading: false };
    netResults = {};
    cveResults = {};
    catalogItems = [cveItem("CVE-2025-62861", "bitcoincore")];
    catalogError = null;
    catalogLoading = false;
    compareUnavailable = [];
    lastCompareCves = null;
  });

  it("renders every card with its series", () => {
    render(<TrendsView />);
    expect(screen.getByTestId("chart-card-network split")).not.toBeNull();
    expect(screen.getByTestId("chart-card-cve exposure (reachable core)")).not.toBeNull();
    expect(screen.getAllByTestId("chart-attribution").length).toBeGreaterThan(0);
    expect(screen.queryAllByTestId("chart-empty").length).toBe(0);
    expect(screen.queryAllByTestId("chart-error").length).toBe(0);
  });

  it("shows the implementations card (#132)", () => {
    render(<TrendsView />);
    expect(screen.getByTestId("chart-card-implementations (reachable)")).not.toBeNull();
  });

  it("switches version adoption between share and count", () => {
    render(<TrendsView />);
    const card = screen.getByTestId("chart-card-core version adoption (reachable)");
    const share = within(card).getByTestId("adoption-toggle-share");
    const count = within(card).getByTestId("adoption-toggle-count");
    expect(share.getAttribute("aria-pressed")).toBe("true");
    expect(count.getAttribute("aria-pressed")).toBe("false");
    expect(within(card).getByText("100%")).not.toBeNull();
    fireEvent.click(count);
    expect(count.getAttribute("aria-pressed")).toBe("true");
    expect(share.getAttribute("aria-pressed")).toBe("false");
    expect(within(card).queryByText("100%")).toBeNull();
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
    // Both CVE cards read the catalog, so both surface its failure.
    expect(screen.getAllByTestId("chart-error").length).toBe(2);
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

  it("shows severity, source, disclosure date and the advisory link", () => {
    catalogItems = [cveItem("CVE-2025-62861", "bitcoincore", 7.5)];
    render(<TrendsView />);
    const card = screen.getByTestId("chart-card-cve exposure (reachable core)");
    expect(card.querySelector('[data-pill-kind="CVE"]')).not.toBeNull();
    // The pill only carries the tone; the severity must also be readable text.
    expect(screen.getByTestId("cve-severity").textContent).toBe("HIGH");
    expect(card.textContent).toContain("cvss 7.5");
    expect(card.textContent).toContain("bitcoincore");
    expect(card.textContent).toContain("disclosed 2026-11-06");
    const link = card.querySelector("a[href='https://bitcoincore.org/en/2026/11/06/disclose-cve-2025-62861/']");
    expect(link).not.toBeNull();
  });

  it("renders the affected ranges in human-readable form", () => {
    render(<TrendsView />);
    expect(screen.getByTestId("cve-ranges").textContent).toBe(
      "affected: 28.0–28.2, 29.0–<29.2",
    );
  });

  it("headlines the current value with delta and node estimate", () => {
    render(<TrendsView />);
    expect(screen.getByTestId("cve-current").textContent).toBe("35%");
    const headline = screen.getByTestId("cve-headline").textContent;
    // 35% of 110 reachable core nodes ≈ 39
    expect(headline).toContain("≈39 of 110 reachable core nodes");
    expect(headline).toContain("(-5 pp vs 2026-12-04)");
  });

  it("keeps the chart while a new CVE loads with previous data on screen", () => {
    // keepPreviousData: exposure is still populated while isLoading is true,
    // so the card must not collapse to the loading placeholder.
    exposureResult = { exposure: exposureOut, error: null, isLoading: true };
    render(<TrendsView />);
    const card = screen.getByTestId("chart-card-cve exposure (reachable core)");
    expect(card.querySelector('[data-testid="chart-loading"]')).toBeNull();
    expect(card.querySelector('[data-testid="line-chart"]')).not.toBeNull();
  });

  it("draws one line per network plus the total", () => {
    const netPoints = (pct: number) => ({
      ...exposureOut,
      points: [
        { date: "2026-12-04", affected_pct: pct, reachable_core: 50 },
        { date: "2026-12-05", affected_pct: pct - 1, reachable_core: 55 },
      ],
    });
    netResults = {
      clearnet: { exposure: netPoints(50), error: null, isLoading: false },
      onion: { exposure: netPoints(20), error: null, isLoading: false },
      i2p: { exposure: netPoints(10), error: null, isLoading: false },
    };
    render(<TrendsView />);
    const card = screen.getByTestId("chart-card-cve exposure (reachable core)");
    for (const label of ["all networks", "clearnet", "onion", "i2p"]) {
      expect(within(card).getByRole("columnheader", { name: label })).not.toBeNull();
    }
  });

  it("keeps the chart and notes it when a network series fails", () => {
    netResults = { onion: { exposure: undefined, error: new Error("boom"), isLoading: false } };
    render(<TrendsView />);
    const card = screen.getByTestId("chart-card-cve exposure (reachable core)");
    expect(card.querySelector('[data-testid="line-chart"]')).not.toBeNull();
    expect(screen.getByTestId("cve-net-error").textContent).toContain("onion");
  });

  it("identifies retained data while the newly selected CVE loads", () => {
    catalogItems = [
      cveItem("CVE-2025-62861", "bitcoincore"),
      cveItem("CVE-2025-46598", "both"),
    ];
    render(<TrendsView />);
    // Switch to the second CVE; every hook still returns A's data (what
    // keepPreviousData does while B's requests are in flight).
    fireEvent.change(screen.getByTestId("cve-select"), {
      target: { value: "CVE-2025-46598" },
    });
    expect(screen.getByTestId("cve-switching").textContent).toContain("CVE-2025-46598");
    // The header keeps identifying the CVE the retained data belongs to.
    const card = screen.getByTestId("chart-card-cve exposure (reachable core)");
    expect(
      card.querySelector("a[href='https://bitcoincore.org/en/2026/11/06/disclose-cve-2025-62861/']"),
    ).not.toBeNull();
    expect(screen.getByTestId("cve-ranges").textContent).toContain("28.0–28.2");
  });

  it("hides the switching hint when the new CVE's request fails", () => {
    catalogItems = [
      cveItem("CVE-2025-62861", "bitcoincore"),
      cveItem("CVE-2025-46598", "both"),
    ];
    // B's request fails while A's retained data is still on screen.
    cveResults = {
      "CVE-2025-46598": { exposure: exposureOut, error: new Error("404"), isLoading: false },
    };
    render(<TrendsView />);
    fireEvent.change(screen.getByTestId("cve-select"), {
      target: { value: "CVE-2025-46598" },
    });
    expect(screen.queryByTestId("cve-switching")).toBeNull();
    expect(screen.getByTestId("chart-error")).not.toBeNull();
  });

  it("drops network lines that still belong to the previous CVE", () => {
    catalogItems = [
      cveItem("CVE-2025-62861", "bitcoincore"),
      cveItem("CVE-2025-46598", "both"),
    ];
    // B's total arrives first; the network hooks still hold A's data.
    cveResults = {
      "CVE-2025-46598": {
        exposure: { ...exposureOut, cve: "CVE-2025-46598" },
        error: null,
        isLoading: false,
      },
    };
    const netA = { exposure: exposureOut, error: null, isLoading: false };
    netResults = { clearnet: netA, onion: netA, i2p: netA };
    render(<TrendsView />);
    fireEvent.change(screen.getByTestId("cve-select"), {
      target: { value: "CVE-2025-46598" },
    });
    const card = screen.getByTestId("chart-card-cve exposure (reachable core)");
    expect(within(card).getByRole("columnheader", { name: "all networks" })).not.toBeNull();
    expect(within(card).queryByRole("columnheader", { name: "clearnet" })).toBeNull();
    expect(within(card).queryByRole("columnheader", { name: "onion" })).toBeNull();
  });

  it("shows patch velocity with a fragile-estimate hint on short history", () => {
    render(<TrendsView />);
    const v = screen.getByTestId("cve-velocity").textContent;
    expect(v).toContain("pp/week");
    expect(v).toContain("2 days of history");
    expect(v).toContain("fragile");
  });

  it("draws denominator bars and a fixed 0-100 y scale", () => {
    render(<TrendsView />);
    const card = screen.getByTestId("chart-card-cve exposure (reachable core)");
    expect(within(card).getByTestId("denominator-bars")).not.toBeNull();
    expect(within(card).getByRole("columnheader", { name: "reachable core" })).not.toBeNull();
    expect(within(card).getByText("100%")).not.toBeNull();
  });

  it("offers a csv download", () => {
    render(<TrendsView />);
    expect(screen.getByTestId("cve-csv")).not.toBeNull();
  });

  it("preselects the CVE from the ?cve= URL param", () => {
    catalogItems = [
      cveItem("CVE-2025-62861", "bitcoincore"),
      cveItem("CVE-2025-46598", "both"),
    ];
    window.history.replaceState(null, "", "/trends?cve=CVE-2025-46598");
    render(<TrendsView />);
    expect((screen.getByTestId("cve-select") as HTMLSelectElement).value).toBe("CVE-2025-46598");
  });

  it("writes the selection to the URL on change", () => {
    catalogItems = [
      cveItem("CVE-2025-62861", "bitcoincore"),
      cveItem("CVE-2025-46598", "both"),
    ];
    render(<TrendsView />);
    fireEvent.change(screen.getByTestId("cve-select"), {
      target: { value: "CVE-2025-46598" },
    });
    expect(new URL(window.location.href).searchParams.get("cve")).toBe("CVE-2025-46598");
  });

  it("ignores a ?cve= param outside the advisory catalog", () => {
    window.history.replaceState(null, "", "/trends?cve=CVE-1999-9999");
    render(<TrendsView />);
    expect((screen.getByTestId("cve-select") as HTMLSelectElement).value).toBe("CVE-2025-62861");
  });
});

describe("compare advisories card", () => {
  beforeEach(() => {
    window.history.replaceState(null, "", "/");
    catalogItems = [cveItem("CVE-2025-62861", "bitcoincore")];
    compareUnavailable = [];
    lastCompareCves = null;
  });

  it("selects the four most recent advisories by default", () => {
    catalogItems = [
      cveItem("CVE-2025-0001", "bitcoincore", null, "2026-11-01T00:00:00"),
      cveItem("CVE-2025-0002", "both", null, "2026-11-02T00:00:00"),
      cveItem("CVE-2025-0003", "bitcoincore", null, "2026-11-03T00:00:00"),
      cveItem("CVE-2025-0004", "both", null, "2026-11-04T00:00:00"),
      cveItem("CVE-2025-0005", "bitcoincore", null, "2026-11-05T00:00:00"),
    ];
    render(<TrendsView />);
    // Sorted before fetching: stable key and colors regardless of toggle order.
    expect(lastCompareCves).toEqual([
      "CVE-2025-0002",
      "CVE-2025-0003",
      "CVE-2025-0004",
      "CVE-2025-0005",
    ]);
    const fifth = screen.getByTestId("compare-CVE-2025-0001") as HTMLInputElement;
    expect(fifth.checked).toBe(false);
  });

  it("adds and removes lines as checkboxes toggle", () => {
    catalogItems = [
      cveItem("CVE-2025-62861", "bitcoincore"),
      cveItem("CVE-2025-46598", "both"),
    ];
    render(<TrendsView />);
    const card = screen.getByTestId("chart-card-compare advisories");
    expect(within(card).getByRole("columnheader", { name: "CVE-2025-62861" })).not.toBeNull();
    expect(within(card).getByRole("columnheader", { name: "CVE-2025-46598" })).not.toBeNull();
    fireEvent.click(screen.getByTestId("compare-CVE-2025-62861"));
    expect(within(card).queryByRole("columnheader", { name: "CVE-2025-62861" })).toBeNull();
    expect(within(card).getByRole("columnheader", { name: "CVE-2025-46598" })).not.toBeNull();
  });

  it("caps the selection at six", () => {
    catalogItems = [1, 2, 3, 4, 5, 6, 7, 8].map((n) =>
      cveItem(`CVE-2025-000${n}`, "bitcoincore", null, `2026-11-0${n}T00:00:00`),
    );
    render(<TrendsView />);
    // Four selected by default; two more are accepted…
    fireEvent.click(screen.getByTestId("compare-CVE-2025-0004"));
    fireEvent.click(screen.getByTestId("compare-CVE-2025-0003"));
    expect(lastCompareCves?.length).toBe(6);
    // …the seventh is refused and the hint shows.
    fireEvent.click(screen.getByTestId("compare-CVE-2025-0002"));
    expect(lastCompareCves?.length).toBe(6);
    expect((screen.getByTestId("compare-CVE-2025-0002") as HTMLInputElement).checked).toBe(false);
    expect(screen.getByText("max 6")).not.toBeNull();
  });

  it("asks for a selection when every checkbox is off", () => {
    render(<TrendsView />);
    fireEvent.click(screen.getByTestId("compare-CVE-2025-62861"));
    const card = screen.getByTestId("chart-card-compare advisories");
    expect(within(card).getByTestId("chart-empty").textContent).toContain(
      "select at least one advisory",
    );
  });

  it("notes an unavailable CVE without dropping the rest", () => {
    catalogItems = [
      cveItem("CVE-2025-62861", "bitcoincore"),
      cveItem("CVE-2025-46598", "both"),
    ];
    compareUnavailable = ["CVE-2025-46598"];
    render(<TrendsView />);
    const card = screen.getByTestId("chart-card-compare advisories");
    expect(screen.getByTestId("compare-unavailable").textContent).toContain("CVE-2025-46598");
    expect(card.querySelector('[data-testid="line-chart"]')).not.toBeNull();
    expect(within(card).getByRole("columnheader", { name: "CVE-2025-62861" })).not.toBeNull();
  });

  it("offers a csv download", () => {
    render(<TrendsView />);
    expect(screen.getByTestId("compare-csv")).not.toBeNull();
  });

  it("preselects from the ?cves= URL param", () => {
    catalogItems = [
      cveItem("CVE-2025-62861", "bitcoincore"),
      cveItem("CVE-2025-46598", "both"),
    ];
    window.history.replaceState(null, "", "/trends?cves=CVE-2025-46598");
    render(<TrendsView />);
    expect(lastCompareCves).toEqual(["CVE-2025-46598"]);
    expect((screen.getByTestId("compare-CVE-2025-62861") as HTMLInputElement).checked).toBe(false);
  });

  it("an empty ?cves= param means explicitly nothing selected", () => {
    window.history.replaceState(null, "", "/trends?cves=");
    render(<TrendsView />);
    const card = screen.getByTestId("chart-card-compare advisories");
    expect(within(card).getByTestId("chart-empty").textContent).toContain(
      "select at least one advisory",
    );
  });
});

describe("cve exposure card: markers, timeline, drill-down (#80, #83)", () => {
  beforeEach(() => {
    window.history.replaceState(null, "", "/");
    window.sessionStorage.clear();
    failingMetric = null;
    exposureResult = { exposure: exposureOut, error: null, isLoading: false };
    netResults = {};
    cveResults = {};
    catalogItems = [cveItem("CVE-2025-62861", "bitcoincore")];
    catalogError = null;
    catalogLoading = false;
    compareUnavailable = [];
  });

  it("shows both dates in the timeline strip, before the window", () => {
    render(<TrendsView />);
    const strip = screen.getByTestId("cve-timeline");
    expect(strip.textContent).toContain("fix released 2025-10-10");
    expect(strip.textContent).toContain("disclosed 2026-11-06");
    expect(strip.textContent).toContain("earlier markers fall before the window");
    const card = screen.getByTestId("chart-card-cve exposure (reachable core)");
    expect(card.querySelector('[data-testid="series-marker-edge"]')?.textContent).toContain(
      "fix released · disclosure",
    );
  });

  it("affected nodes need a risk token", () => {
    render(<TrendsView />);
    expect(screen.getByTestId("cve-affected-gated")).not.toBeNull();
    expect(screen.queryByTestId("cve-affected-link")).toBeNull();
  });

  it("with a token, links to the explorer filtered by the CVE", async () => {
    const { setRiskToken } = await import("@/lib/risk-token");
    setRiskToken("risk-token");
    render(<TrendsView />);
    const link = screen.getByTestId("cve-affected-link") as HTMLAnchorElement;
    expect(link.getAttribute("href")).toBe("/?q=cve%3DCVE-2025-62861");
  });
});

describe("compare card: severity colours and drill-down (#83)", () => {
  beforeEach(() => {
    window.history.replaceState(null, "", "/");
    exposureResult = { exposure: exposureOut, error: null, isLoading: false };
    netResults = {};
    cveResults = {};
    catalogError = null;
    catalogLoading = false;
    compareUnavailable = [];
  });

  it("colours by severity with a distinct fallback for a repeated severity", () => {
    catalogItems = [
      cveItem("CVE-2025-0001", "bitcoincore", null, "2026-11-01T00:00:00", "CRITICAL"),
      cveItem("CVE-2025-0002", "bitcoincore", null, "2026-11-02T00:00:00", "LOW"),
      cveItem("CVE-2025-0003", "bitcoincore", null, "2026-11-03T00:00:00", "LOW"),
    ];
    render(<TrendsView />);
    const swatch = (id: string) =>
      (screen.getByTestId(`compare-${id}`).nextElementSibling as HTMLElement).style.background;
    expect(swatch("CVE-2025-0001")).toBe("var(--color-alert)");
    expect(swatch("CVE-2025-0002")).toBe("var(--color-ok)");
    const third = swatch("CVE-2025-0003");
    expect(third).not.toBe("var(--color-ok)");
    expect(third).not.toBe("var(--color-alert)");
  });

  it("opens a compared advisory in the exposure card", () => {
    catalogItems = [
      cveItem("CVE-2025-0001", "bitcoincore", null, "2026-11-01T00:00:00"),
      cveItem("CVE-2025-0002", "bitcoincore", null, "2026-11-02T00:00:00"),
    ];
    render(<TrendsView />);
    fireEvent.click(screen.getByTestId("compare-open-CVE-2025-0001"));
    expect(new URLSearchParams(window.location.search).get("cve")).toBe("CVE-2025-0001");
    expect((screen.getByTestId("cve-select") as HTMLSelectElement).value).toBe("CVE-2025-0001");
  });
});

describe("cve exposure card: implementation split (#134)", () => {
  beforeEach(() => {
    window.history.replaceState(null, "", "/");
    failingMetric = null;
    exposureResult = { exposure: exposureOut, error: null, isLoading: false };
    netResults = {};
    cveResults = {};
    catalogItems = [cveItem("CVE-2025-62861", "bitcoincore")];
    catalogError = null;
    catalogLoading = false;
    compareUnavailable = [];
  });

  it("switches the lines from networks to core and knots", () => {
    netResults = { clearnet: { exposure: exposureOut, error: null, isLoading: false } };
    render(<TrendsView />);
    const card = screen.getByTestId("chart-card-cve exposure (reachable core)");
    expect(within(card).getAllByText("clearnet").length).toBeGreaterThan(0);
    fireEvent.change(screen.getByTestId("cve-split"), { target: { value: "impl" } });
    expect(new URLSearchParams(window.location.search).get("split")).toBe("impl");
    expect(within(card).getAllByText("knots").length).toBeGreaterThan(0);
    expect(within(card).getAllByText("all implementations").length).toBeGreaterThan(0);
    expect(within(card).queryAllByText("clearnet")).toHaveLength(0);
  });

  it("explains the Knots correction when the CVE has one", () => {
    exposureResult = {
      exposure: {
        ...exposureOut,
        knots_fix: { fixed_from: "29.2.0/20251110", applied_from: "2026-12-05" },
      },
      error: null,
      isLoading: false,
    };
    render(<TrendsView />);
    const note = screen.getByTestId("cve-knots-fix");
    expect(note.textContent).toContain("Knots ≥ 29.2.0/20251110");
    expect(note.textContent).toContain("from 2026-12-05");
    // applied_from inside the window gets its own marker
    const card = screen.getByTestId("chart-card-cve exposure (reachable core)");
    expect(card.textContent).toContain("knots builds counted");
  });

  it("says when the Knots correction has not started yet", () => {
    exposureResult = {
      exposure: { ...exposureOut, knots_fix: { fixed_from: "29.2.0/20251110", applied_from: null } },
      error: null,
      isLoading: false,
    };
    render(<TrendsView />);
    const note = screen.getByTestId("cve-knots-fix");
    expect(note.textContent).toContain("not yet applied");
    expect(note.textContent).not.toContain("counted as not affected");
  });

  it("no Knots note for CVEs without a Knots fix", () => {
    render(<TrendsView />);
    expect(screen.queryByTestId("cve-knots-fix")).toBeNull();
  });
});

describe("csv builders", () => {
  const dates = ["2026-12-04", "2026-12-05"];
  const totalLine = { label: "all networks", exp: exposureOut };
  const clearnetLine = {
    label: "clearnet",
    exp: {
      ...exposureOut,
      points: [
        { date: "2026-12-04", affected_pct: 50.0, reachable_core: 60 },
        { date: "2026-12-05", affected_pct: 45.0, reachable_core: 66 },
      ],
    },
  };

  it("builds the exposure csv with pct columns and denominator", () => {
    expect(buildExposureCsv([totalLine, clearnetLine], dates)).toBe(
      "date,all_networks_pct,clearnet_pct,reachable_core\n" +
        "2026-12-04,40,50,100\n" +
        "2026-12-05,35,45,110",
    );
  });

  it("builds the compare csv with one column per cve", () => {
    expect(
      buildCompareCsv(
        [
          { cve: "CVE-1", exp: exposureOut },
          { cve: "CVE-2", exp: exposureOut },
        ],
        dates,
      ),
    ).toBe("date,CVE-1,CVE-2\n2026-12-04,40,40\n2026-12-05,35,35");
  });

  it("leaves gaps empty instead of inventing zeros", () => {
    const sparse = {
      label: "onion",
      exp: { ...exposureOut, points: [exposureOut.points[0]] },
    };
    expect(buildExposureCsv([sparse], dates)).toBe(
      "date,onion_pct,reachable_core\n2026-12-04,40,100\n2026-12-05,,",
    );
  });
});

describe("formatRanges", () => {
  it("formats every range shape and skips legacy CPE strings", () => {
    expect(
      formatRanges([
        { start_inc: "28.0", end_inc: "28.2" },
        { start_inc: "29.0", end_exc: "29.2" },
        { end_exc: "25.0" },
        { end_inc: "0.16.3" },
        { start_inc: "30.0" },
        { start_exc: "31.1" },
        { version: "25.1" },
        "cpe:2.3:a:bitcoin:bitcoin_core:25.1:*:*:*:*:*:*:*",
      ]),
    ).toBe("28.0–28.2, 29.0–<29.2, < 25.0, ≤ 0.16.3, ≥ 30.0, > 31.1, = 25.1");
  });

  it("returns an empty string when nothing is renderable", () => {
    expect(formatRanges([])).toBe("");
    expect(formatRanges(["cpe:2.3:a:bitcoin:bitcoin_core:25.1:*:*:*:*:*:*:*"])).toBe("");
  });
});
