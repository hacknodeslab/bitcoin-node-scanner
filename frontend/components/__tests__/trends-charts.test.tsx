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
import type { AlignedSeries } from "../trends/align";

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
