/**
 * align.ts: shared date axis for series with gaps (nulls, never zeros),
 * map series folded to top-N + "other", and day arithmetic for tooltips.
 */
import { describe, expect, it } from "vitest";

import { alignMaps, alignSeries, daysBetween, type MapPoint } from "../trends/align";

describe("alignSeries", () => {
  it("aligns on the sorted date union with nulls for missing days", () => {
    const { dates, series } = alignSeries([
      {
        label: "a",
        color: "red",
        points: [
          { date: "2026-12-03", value: 1 },
          { date: "2026-12-05", value: 3 },
        ],
      },
      {
        label: "b",
        color: "blue",
        points: [
          { date: "2026-12-04", value: 10 },
          { date: "2026-12-05", value: 30 },
        ],
      },
    ]);
    expect(dates).toEqual(["2026-12-03", "2026-12-04", "2026-12-05"]);
    expect(series[0].values).toEqual([1, null, 3]); // gap, not zero
    expect(series[1].values).toEqual([null, 10, 30]);
  });

  it("handles empty input", () => {
    const { dates, series } = alignSeries([]);
    expect(dates).toEqual([]);
    expect(series).toEqual([]);
  });

  it("keeps days without any observation on the axis as gaps", () => {
    // A missed daily run must show as a hole, not a bridged line (spec).
    const { dates, series } = alignSeries([
      {
        label: "a",
        color: "red",
        points: [
          { date: "2026-12-03", value: 1 },
          { date: "2026-12-05", value: 3 },
        ],
      },
    ]);
    expect(dates).toEqual(["2026-12-03", "2026-12-04", "2026-12-05"]);
    expect(series[0].values).toEqual([1, null, 3]);
  });
});

describe("alignMaps", () => {
  const points: MapPoint[] = [
    { date: "2026-12-04", values: { "30.0": 5, "29.1": 3, "28.2": 1 } },
    { date: "2026-12-05", values: { "30.0": 6, "29.2": 4 } }, // 29.1 fell off
  ];

  it("keeps top-N keys and folds the rest into other", () => {
    const { series } = alignMaps(points, ["c0", "c1", "c2"], 2);
    // window totals: 30.0=11, 29.2=4, 29.1=3, 28.2=1 → top-2 are 30.0, 29.2
    expect(series.map((s) => s.label)).toEqual(["30.0", "29.2", "other"]);
    const other = series.find((s) => s.label === "other");
    expect(other?.values).toEqual([4, null]); // 29.1+28.2 on day 1; nothing on day 2
  });

  it("a key absent on a day is a gap, not a zero", () => {
    const { series } = alignMaps(points, ["c0", "c1", "c2"], 3);
    const v291 = series.find((s) => s.label === "29.1");
    expect(v291?.values).toEqual([3, null]);
  });

  it("omits the other bucket when nothing folds into it", () => {
    const { series } = alignMaps(points, ["c0", "c1", "c2", "c3"], 10);
    expect(series.find((s) => s.label === "other")).toBeUndefined();
  });
});

describe("daysBetween", () => {
  it("computes whole days between YYYY-MM-DD dates", () => {
    expect(daysBetween("2026-11-06", "2026-12-05")).toBe(29);
    expect(daysBetween("2026-12-05", "2026-12-05")).toBe(0);
  });

  it("absentAsZero: a missing key on a snapshot day is 0, a missing day stays a gap", () => {
    const sparse: MapPoint[] = [
      { date: "2026-12-04", values: { A: 10 } },
      { date: "2026-12-05", values: { A: 9, B: 1 } },
      { date: "2026-12-06", values: { A: 10 } },
      // 2026-12-07: no snapshot
      { date: "2026-12-08", values: { A: 8, C: 2 } },
    ];
    const { dates, series } = alignMaps(sparse, ["c0", "c1"], 2, { absentAsZero: true });
    expect(dates).toEqual(["2026-12-04", "2026-12-05", "2026-12-06", "2026-12-07", "2026-12-08"]);
    const byLabel = Object.fromEntries(series.map((s) => [s.label, s.values]));
    expect(byLabel.A).toEqual([10, 9, 10, null, 8]);
    // top-2 by total: A, then B or C (tie at 1 vs 2 → C)
    expect(Object.keys(byLabel)).toEqual(["A", "C", "other"]);
    expect(byLabel.C).toEqual([0, 0, 0, null, 2]);
    expect(byLabel.other).toEqual([0, 1, 0, null, 0]);
  });

  it("default keeps top-N gap semantics", () => {
    const sparse: MapPoint[] = [
      { date: "2026-12-04", values: { A: 10 } },
      { date: "2026-12-05", values: { A: 9, B: 1 } },
    ];
    const { series } = alignMaps(sparse, ["c0", "c1"], 2);
    expect(series.find((s) => s.label === "B")?.values).toEqual([null, 1]);
  });
});
