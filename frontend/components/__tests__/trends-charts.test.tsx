/**
 * Trend chart components (openspec time-series-phase-2): gaps break lines
 * without interpolation, isolated points render as dots, the marker only
 * draws inside the window, and every chart carries an aria-label plus a
 * visually hidden data table.
 */
import { describe, expect, it } from "vitest";
import { fireEvent, render } from "@testing-library/react";

import { BarChart } from "../trends/BarChart";
import { LineChart } from "../trends/LineChart";
import { StackedAreaChart } from "../trends/StackedAreaChart";
import { alignMaps, type AlignedSeries } from "../trends/align";

const DATES = ["2026-12-03", "2026-12-04", "2026-12-05"];

function makeSeries(values: (number | null)[], label = "a"): AlignedSeries[] {
  return [{ label, color: "var(--ok)", values }];
}

describe("LineChart", () => {
  it("breaks the line on null values (gap, no interpolation)", () => {
    const { container } = render(
      <LineChart dates={DATES} series={makeSeries([1, 2, null])} ariaLabel="test" />,
    );
    // one contiguous run before the gap → one path; nothing after it
    expect(container.querySelectorAll("path").length).toBe(1);
  });

  it("splits into two paths around a middle gap", () => {
    const dates = ["2026-12-01", "2026-12-02", "2026-12-03", "2026-12-04", "2026-12-05"];
    const { container } = render(
      <LineChart dates={dates} series={makeSeries([1, 2, null, 4, 5])} ariaLabel="test" />,
    );
    expect(container.querySelectorAll("path").length).toBe(2);
    expect(container.querySelectorAll("circle").length).toBe(0);
  });

  it("renders an isolated point as a dot instead of an invisible segment", () => {
    const { container } = render(
      <LineChart dates={DATES} series={makeSeries([null, 2, null])} ariaLabel="test" />,
    );
    expect(container.querySelectorAll("path").length).toBe(0);
    expect(container.querySelectorAll("circle").length).toBe(1);
  });

  it("renders a single-point series without crashing", () => {
    const { container } = render(
      <LineChart dates={["2026-12-05"]} series={makeSeries([5])} ariaLabel="test" />,
    );
    expect(container.querySelectorAll("circle").length).toBe(1);
  });

  it("draws the marker only when its date is inside the window", () => {
    const inside = render(
      <LineChart
        dates={DATES}
        series={makeSeries([1, 2, 3])}
        ariaLabel="test"
        marker={{ date: "2026-12-04", label: "disclosure" }}
      />,
    );
    expect(inside.container.querySelectorAll('[data-testid="series-marker"]').length).toBe(1);

    const outside = render(
      <LineChart
        dates={DATES}
        series={makeSeries([1, 2, 3])}
        ariaLabel="test"
        marker={{ date: "2025-11-06", label: "disclosure" }}
      />,
    );
    expect(outside.container.querySelectorAll('[data-testid="series-marker"]').length).toBe(0);
  });

  it("carries an aria-label and a visually hidden data table", () => {
    const { container } = render(
      <LineChart dates={DATES} series={makeSeries([1, 2, 3])} ariaLabel="exposure over time" />,
    );
    // role/label live on the svg so the sibling table stays accessible
    const svg = container.querySelector("svg");
    expect(svg?.getAttribute("role")).toBe("img");
    expect(svg?.getAttribute("aria-label")).toBe("exposure over time");
    const table = container.querySelector("table");
    // hidden by a wrapper: an sr-only table still widens the scroll area
    expect(table?.className ?? "").not.toContain("sr-only");
    expect(table?.parentElement?.className).toContain("sr-only");
    expect(table?.textContent).toContain("2026-12-04");
  });

  it("passes the raw tick value to formatValue (fractional percentages)", () => {
    const { container } = render(
      <LineChart
        dates={DATES}
        series={makeSeries([0.1, 0.2])}
        ariaLabel="test"
        formatValue={(v) => `${Math.round(v * 10) / 10}%`}
      />,
    );
    // max snaps to 1 → ticks are 1, 0.5 and 0; the midpoint must NOT round to 1%
    const texts = [...container.querySelectorAll("text")].map((t) => t.textContent);
    expect(texts).toContain("0.5%");
    expect(texts).toContain("0%");
  });

  it("does not crash on hover with a zero-size rect (jsdom)", () => {
    const { container } = render(
      <LineChart dates={DATES} series={makeSeries([1, 2, 3])} ariaLabel="test" />,
    );
    const svg = container.querySelector("svg");
    fireEvent.mouseMove(svg as Element, { clientX: 10, clientY: 10 });
    expect(container.querySelectorAll('[data-testid="chart-tooltip"]').length).toBe(0);
  });
});

describe("StackedAreaChart", () => {
  const stacked: AlignedSeries[] = [
    { label: "ipv4", color: "var(--ok)", values: [5, null, 7] },
    { label: "onion", color: "var(--accent)", values: [3, null, 4] },
  ];

  it("renders one area per layer and breaks on incomplete days", () => {
    const { container } = render(
      <StackedAreaChart dates={DATES} series={stacked} ariaLabel="networks" />,
    );
    // day 2 is incomplete (nulls) → each layer splits into two areas
    expect(container.querySelectorAll("path").length).toBe(4);
  });

  it("carries an aria-label and a data table", () => {
    const { container } = render(
      <StackedAreaChart dates={DATES} series={stacked} ariaLabel="networks" />,
    );
    const svg = container.querySelector("svg");
    expect(svg?.getAttribute("role")).toBe("img");
    expect(svg?.getAttribute("aria-label")).toBe("networks");
    expect(container.querySelector("table")).not.toBeNull();
  });

  it("shows a visible legend pairing series names with colors", () => {
    const { container } = render(
      <StackedAreaChart dates={DATES} series={stacked} ariaLabel="networks" />,
    );
    const legend = container.querySelector('[data-testid="chart-legend"]');
    expect(legend?.textContent).toContain("ipv4");
    expect(legend?.textContent).toContain("onion");
    expect(legend?.querySelectorAll("span[style]").length).toBeGreaterThan(0);
  });
});

describe("BarChart", () => {
  it("draws no bar for missing days", () => {
    const { container } = render(
      <BarChart dates={DATES} values={[2, null, 5]} ariaLabel="churn" />,
    );
    expect(container.querySelectorAll("rect").length).toBe(2);
  });

  it("handles an empty series", () => {
    const { container } = render(<BarChart dates={[]} values={[]} ariaLabel="churn" />);
    expect(container.querySelectorAll("rect").length).toBe(0);
  });
});

describe("trends charts — legend & normalize", () => {
  it("renders a legend with the latest value of each series when legend is set", () => {
    const { container } = render(
      <LineChart
        dates={DATES}
        series={[
          { label: "total", color: "var(--ok)", values: [10, 20, 30] },
          { label: "onion", color: "var(--accent)", values: [1, 2, null] },
        ]}
        ariaLabel="test"
        legend
      />,
    );
    const legend = container.querySelector('[data-testid="chart-legend"]');
    expect(legend?.textContent).toContain("total");
    expect(legend?.textContent).toContain("30");
    // gap on the last day → dash, not a number
    expect(legend?.textContent).toContain("onion");
    expect(legend?.textContent).toContain("—");
  });

  it("marks an out-of-window marker with an edge indicator instead of nothing", () => {
    const before = render(
      <LineChart
        dates={DATES}
        series={[{ label: "a", color: "var(--ok)", values: [1, 2, 3] }]}
        ariaLabel="test"
        marker={{ date: "2026-11-01", label: "disclosure" }}
      />,
    );
    expect(before.container.querySelectorAll('[data-testid="series-marker-edge"]').length).toBe(1);

    const after = render(
      <LineChart
        dates={DATES}
        series={[{ label: "a", color: "var(--ok)", values: [1, 2, 3] }]}
        ariaLabel="test"
        marker={{ date: "2026-12-31", label: "disclosure" }}
      />,
    );
    expect(after.container.querySelectorAll('[data-testid="series-marker-edge"]').length).toBe(1);

    // no marker at all → no edge indicator
    const none = render(
      <LineChart
        dates={DATES}
        series={[{ label: "a", color: "var(--ok)", values: [1, 2, 3] }]}
        ariaLabel="test"
      />,
    );
    expect(none.container.querySelectorAll('[data-testid="series-marker-edge"]').length).toBe(0);
  });

  it("normalize stacks to 100% and labels the axis in percent", () => {
    const stacked: AlignedSeries[] = [
      { label: "28.x", color: "var(--ok)", values: [1, 3] },
      { label: "29.x", color: "var(--accent)", values: [1, 1] },
    ];
    const { container } = render(
      <StackedAreaChart dates={["2026-12-04", "2026-12-05"]} series={stacked} ariaLabel="v" normalize />,
    );
    const texts = [...container.querySelectorAll("text")].map((t) => t.textContent);
    expect(texts).toContain("100%");
    expect(texts).toContain("50%");
    // legend shows shares of the last complete day: 3/4 and 1/4
    const legend = container.querySelector('[data-testid="chart-legend"]');
    expect(legend?.textContent).toContain("75.0%");
    expect(legend?.textContent).toContain("25.0%");
  });

  it("shows a tooltip with count and share of the hovered day", () => {
    const stacked: AlignedSeries[] = [
      { label: "28.x", color: "var(--ok)", values: [1, 3] },
      { label: "29.x", color: "var(--accent)", values: [1, 1] },
    ];
    const { container, getByTestId } = render(
      <StackedAreaChart dates={["2026-12-04", "2026-12-05"]} series={stacked} ariaLabel="v" normalize />,
    );
    const svg = container.querySelector("svg") as SVGSVGElement;
    svg.getBoundingClientRect = () =>
      ({ left: 0, top: 0, width: 720, height: 180, right: 720, bottom: 180, x: 0, y: 0, toJSON: () => ({}) }) as DOMRect;
    fireEvent.mouseMove(svg, { clientX: 715, clientY: 50 });
    const tip = getByTestId("chart-tooltip");
    expect(tip.textContent).toContain("2026-12-05");
    expect(tip.textContent).toContain("3 · 75.0%");
    expect(tip.textContent).toContain("1 · 25.0%");
    expect(container.querySelector('[data-testid="hover-guide"]')).not.toBeNull();
    fireEvent.mouseLeave(svg);
    expect(container.querySelector('[data-testid="chart-tooltip"]')).toBeNull();
  });

  it("draws every observed day of a sparse version map (regression, PR #116)", () => {
    const { series, dates } = alignMaps(
      [
        { date: "2026-12-04", values: { A: 10 } },
        { date: "2026-12-05", values: { A: 9, B: 1 } },
        { date: "2026-12-06", values: { A: 10 } },
      ],
      ["var(--ok)", "var(--accent)"],
      8,
      { absentAsZero: true },
    );
    const { container } = render(
      <StackedAreaChart dates={dates} series={series} ariaLabel="v" normalize />,
    );
    // one continuous run per layer (not a one-day sliver), legend on the last day
    const legend = container.querySelector('[data-testid="chart-legend"]');
    expect(legend?.textContent).toContain("100.0%");
    const paths = [...container.querySelectorAll("path")].map((p) => p.getAttribute("d") ?? "");
    expect(paths.length).toBe(2);
    expect(paths.every((d) => (d.match(/L/g) ?? []).length >= 5)).toBe(true);
  });
});

describe("LineChart markers (#80)", () => {
  const dates = ["2026-12-04", "2026-12-05", "2026-12-06"];
  const series = [{ label: "a", color: "red", values: [1, 2, 3] }];

  it("draws every in-window marker and groups out-of-window ones per side", () => {
    const { container } = render(
      <LineChart
        dates={dates}
        series={series}
        ariaLabel="t"
        markers={[
          { date: "2025-10-10", label: "fix released" },
          { date: "2026-11-06", label: "disclosure" },
          { date: "2026-12-05", label: "catalog" },
        ]}
      />,
    );
    expect(container.querySelectorAll('[data-testid="series-marker"]').length).toBe(1);
    const edges = container.querySelectorAll('[data-testid="series-marker-edge"]');
    expect(edges.length).toBe(1);
    expect(edges[0].textContent).toContain("fix released · disclosure");
  });

  it("the tooltip counts days since each marker", () => {
    const { container, getByTestId } = render(
      <LineChart
        dates={dates}
        series={series}
        ariaLabel="t"
        markers={[
          { date: "2026-12-01", label: "fix released" },
          { date: "2026-12-04", label: "disclosure" },
        ]}
      />,
    );
    const svg = container.querySelector("svg") as SVGSVGElement;
    svg.getBoundingClientRect = () =>
      ({ left: 0, top: 0, width: 720, height: 180, right: 720, bottom: 180, x: 0, y: 0 }) as DOMRect;
    fireEvent.mouseMove(svg, { clientX: 715, clientY: 50 });
    const tip = getByTestId("chart-tooltip").textContent ?? "";
    expect(tip).toContain("since fix released");
    expect(tip).toContain("since disclosure");
  });
});
