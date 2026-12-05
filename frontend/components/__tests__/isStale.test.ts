/** The table's STALE pill uses the same rule as the STALE count
 * (openspec dashboard-fresh-by-default): not reachable within
 * reachable_hours and not scanned within scanned_days. */
import { describe, expect, it } from "vitest";
import { isStale } from "../explorer/NodeTable";
import type { NodeOut } from "@/lib/api/types";

const NOW = Date.parse("2026-12-05T12:00:00Z");
const ago = (h: number) => new Date(NOW - h * 3_600_000).toISOString().slice(0, 19);
const node = (last_seen: string | null, last_reachable_at: string | null) =>
  ({ last_seen, last_reachable_at }) as unknown as NodeOut;
const RULE = { reachable_hours: 48, scanned_days: 7 };

describe("isStale", () => {
  it("reachable 60 h ago and scanned 10 d ago is stale (both windows missed)", () => {
    expect(isStale(node(ago(240), ago(60)), RULE, NOW)).toBe(true);
  });

  it("reachable 10 h ago is fresh even with an old scan", () => {
    expect(isStale(node(ago(720), ago(10)), RULE, NOW)).toBe(false);
  });

  it("scanned 2 d ago is fresh without any sighting", () => {
    expect(isStale(node(ago(48), null), RULE, NOW)).toBe(false);
  });

  it("follows the windows it is given", () => {
    expect(isStale(node(ago(240), ago(60)), { reachable_hours: 72, scanned_days: 7 }, NOW)).toBe(false);
  });
});
