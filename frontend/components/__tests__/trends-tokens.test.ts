/**
 * Guard for issue #66: every var(--…) referenced by the trends chart
 * components must be a defined --color-* design token. An invalid var() in
 * an SVG stroke makes lines invisible and in a fill renders black — with
 * no test failure, because jsdom does not resolve custom properties.
 */
import { readFileSync, readdirSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";
import { colors } from "@/lib/design-tokens";

const TRENDS_DIR = resolve(__dirname, "..", "trends");
const DEFINED = new Set(Object.keys(colors));

describe("trends chart color tokens", () => {
  it("reference only defined --color-* tokens", () => {
    const files = readdirSync(TRENDS_DIR).filter((f) => f.endsWith(".tsx"));
    expect(files.length).toBeGreaterThan(0);
    for (const file of files) {
      const src = readFileSync(resolve(TRENDS_DIR, file), "utf8");
      const refs = [...src.matchAll(/var\(--([a-z0-9-]+)\)/gi)].map((m) => m[1]);
      for (const ref of refs) {
        expect(
          ref.startsWith("color-"),
          `${file}: var(--${ref}) lacks the color- prefix`,
        ).toBe(true);
        expect(
          DEFINED.has(ref.slice("color-".length)),
          `${file}: --${ref} is not a design token`,
        ).toBe(true);
      }
    }
  });
});
