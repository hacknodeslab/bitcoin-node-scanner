import { describe, expect, it } from "vitest";
import {
  assignSeverityColors,
  SERIES_COLORS,
  SEVERITY_COLORS,
} from "@/components/trends/colors";

describe("assignSeverityColors (#83)", () => {
  it("prefers the severity tone, never repeats a colour", () => {
    const sev: Record<string, string> = {
      a: "HIGH",
      b: "HIGH",
      c: "CRITICAL",
      d: "",
      e: "LOW",
    };
    const m = assignSeverityColors(["a", "b", "c", "d", "e"], (id) => sev[id]);
    expect(m.get("a")).toBe(SEVERITY_COLORS.HIGH);
    expect(m.get("c")).toBe(SEVERITY_COLORS.CRITICAL);
    expect(new Set(m.values()).size).toBe(5);
    expect(SERIES_COLORS).toContain(m.get("b"));
  });

  it("unknown severity takes a palette colour", () => {
    const m = assignSeverityColors(["x"], () => null);
    expect(SERIES_COLORS).toContain(m.get("x"));
  });
});
