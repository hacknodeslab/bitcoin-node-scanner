/**
 * Property-based tests (fuzzing) for the query-bar grammar.
 *
 * The query bar takes free text from the user and from shareable URLs, so the
 * parser must be total: any input yields a well-formed result, never a throw,
 * and every filter it emits is one the API accepts. fast-check generates
 * thousands of inputs per run and shrinks any failure to a minimal example.
 */
import { describe, it, expect } from "vitest";
import fc from "fast-check";
import { parseQueryToFilters, withScope, type ExplorerFilters } from "../query-grammar";
import { splitQuery } from "@/components/ui/QueryBar";
import { BLOCKLIST_IDS } from "@/lib/blocklists";

const RUNS = { numRuns: 1000 };

const RISKS = ["CRITICAL", "HIGH", "MEDIUM", "LOW"] as const;
const NETWORKS = ["ipv4", "ipv6", "onion", "i2p", "cjdns"];
const ALLOWED_KEYS = new Set([
  "risk_level", "country", "exposed", "tor", "is_example", "port", "ip",
  "blocklisted", "blocklist", "abuse_min", "reported", "network",
  "reachable_within_hours",
]);

/** Free text biased towards the grammar's own symbols, so the fuzzer reaches
 * the interesting branches more often than plain random strings would. */
const grammarish = fc
  .array(
    fc.oneof(
      { weight: 3, arbitrary: fc.string({ unit: "grapheme" }) },
      {
        weight: 4,
        arbitrary: fc.constantFrom(
          "risk", "country", "exposed", "tor", "example", "port", "ip", "network",
          "reachable", "fresh", "abuse_min", "reported", "blocklisted", "blocklist",
          "=", "\"", " ", "\t", "\n", ",", "[", "]", ":", ".", "h", "true", "false",
          "all", "1", "0", "-1", "65535", "65536", "720", "1e3", "0x10", "NaN",
          "critical", "onion", "::", "1.2.3.4", "fresh=all",
        ),
      },
    ),
    { maxLength: 30 },
  )
  .map((parts) => parts.join(""));

const anyInput = fc.oneof(fc.string({ unit: "binary" }), grammarish);

function assertWellFormed(filters: ExplorerFilters) {
  for (const key of Object.keys(filters)) {
    expect(ALLOWED_KEYS.has(key), `unexpected filter key ${key}`).toBe(true);
  }
  if (filters.risk_level !== undefined) expect(RISKS).toContain(filters.risk_level);
  if (filters.port !== undefined) {
    expect(Number.isInteger(filters.port)).toBe(true);
    expect(filters.port).toBeGreaterThanOrEqual(1);
    expect(filters.port).toBeLessThanOrEqual(65535);
  }
  if (filters.abuse_min !== undefined) {
    expect(Number.isInteger(filters.abuse_min)).toBe(true);
    expect(filters.abuse_min).toBeGreaterThanOrEqual(0);
    expect(filters.abuse_min).toBeLessThanOrEqual(100);
  }
  if (filters.reachable_within_hours !== undefined) {
    expect(Number.isInteger(filters.reachable_within_hours)).toBe(true);
    expect(filters.reachable_within_hours).toBeGreaterThanOrEqual(1);
    expect(filters.reachable_within_hours).toBeLessThanOrEqual(720);
  }
  if (filters.network !== undefined) {
    const parts = filters.network.split(",");
    expect(parts.length).toBeGreaterThan(0);
    for (const n of parts) expect(NETWORKS).toContain(n);
  }
  if (filters.blocklist !== undefined) {
    expect(BLOCKLIST_IDS as readonly string[]).toContain(filters.blocklist);
  }
  // Boolean filters the grammar only allows as `true`.
  for (const k of ["tor", "reported", "blocklisted"] as const) {
    if (filters[k] !== undefined) expect(filters[k]).toBe(true);
  }
  for (const k of ["exposed", "is_example"] as const) {
    if (filters[k] !== undefined) expect(typeof filters[k]).toBe("boolean");
  }
}

describe("query grammar — properties", () => {
  it("is total: any input parses to a well-formed result without throwing", () => {
    fc.assert(
      fc.property(anyInput, (input) => {
        const r = parseQueryToFilters(input);
        expect(["fresh", "all"]).toContain(r.scope);
        expect(Array.isArray(r.warnings)).toBe(true);
        for (const w of r.warnings) expect(typeof w).toBe("string");
        assertWellFormed(r.filters);
      }),
      RUNS,
    );
  });

  it("never invents diagnostics: at most one warning per token or bare word", () => {
    fc.assert(
      fc.property(anyInput, (input) => {
        const { tokens, bareWords } = splitQuery(input);
        const r = parseQueryToFilters(input);
        expect(r.warnings.length).toBeLessThanOrEqual(tokens.length + bareWords.length);
      }),
      RUNS,
    );
  });

  it("keys are case-insensitive", () => {
    fc.assert(
      fc.property(validQuery, ({ query }) => {
        const upper = query.replace(/(^|\s)(\w+)=/g, (_m, sp, k) => `${sp}${k.toUpperCase()}=`);
        expect(parseQueryToFilters(upper)).toEqual(parseQueryToFilters(query));
      }),
      RUNS,
    );
  });

  it("round-trips: a query built from valid filters parses back to them, with no warnings", () => {
    fc.assert(
      fc.property(validQuery, ({ query, expected, scope }) => {
        const r = parseQueryToFilters(query);
        expect(r.warnings).toEqual([]);
        expect(r.filters).toEqual(expected);
        expect(r.scope).toBe(scope);
      }),
      RUNS,
    );
  });

  it("token order does not matter when every key appears once", () => {
    fc.assert(
      fc.property(
        validQuery.chain((q) =>
          fc.shuffledSubarray(q.parts, { minLength: q.parts.length, maxLength: q.parts.length })
            .map((shuffled) => ({ q, shuffled })),
        ),
        ({ q, shuffled }) => {
          expect(parseQueryToFilters(shuffled.join(" "))).toEqual(parseQueryToFilters(q.query));
        },
      ),
      RUNS,
    );
  });

  it("a bare IP is shorthand for ip=<addr>", () => {
    fc.assert(
      fc.property(fc.oneof(fc.ipV4(), fc.ipV6()), fc.boolean(), (ip, bracket) => {
        const bare = bracket && ip.includes(":") ? `[${ip}]` : ip;
        const r = parseQueryToFilters(bare);
        expect(r.warnings).toEqual([]);
        expect(r.filters).toEqual({ ip });
      }),
      RUNS,
    );
  });

  it("withScope sets the scope of any input and leaves every other filter intact", () => {
    fc.assert(
      fc.property(anyInput, fc.constantFrom("fresh", "all") as fc.Arbitrary<"fresh" | "all">, (query, scope) => {
        const before = parseQueryToFilters(query).filters;
        const after = parseQueryToFilters(withScope(query, scope));
        expect(after.scope).toBe(scope);
        expect(after.filters).toEqual(before);
      }),
      RUNS,
    );
  });

  it("withScope does not touch fresh= text inside another token's value (regression)", () => {
    // Shrunk counterexample from the property above, before the fix.
    expect(parseQueryToFilters(withScope('country="fresh=all', "fresh")).filters).toEqual({
      country: '"fresh=all',
    });
    expect(parseQueryToFilters(withScope('country="a fresh=all"', "all")).filters).toEqual({
      country: "a fresh=all",
    });
  });

  it("withScope always yields the requested scope and is idempotent", () => {
    fc.assert(
      fc.property(validQuery, fc.constantFrom("fresh", "all") as fc.Arbitrary<"fresh" | "all">, ({ query }, scope) => {
        const once = withScope(query, scope);
        expect(parseQueryToFilters(once).scope).toBe(scope);
        expect(withScope(once, scope)).toBe(once);
      }),
      RUNS,
    );
  });
});

/** Valid queries, built from the filters they should produce (each key at most once). */
const validQuery = fc
  .record(
    {
      risk: fc.constantFrom(...RISKS, "critical", "High"),
      country: fc.stringMatching(/^[A-Z]{2}$/),
      exposed: fc.boolean(),
      tor: fc.constant(true),
      example: fc.boolean(),
      port: fc.integer({ min: 1, max: 65535 }),
      ip: fc.ipV4(),
      network: fc.uniqueArray(fc.constantFrom(...NETWORKS), { minLength: 1, maxLength: 5 }),
      reachable: fc.integer({ min: 1, max: 720 }),
      abuse_min: fc.integer({ min: 0, max: 100 }),
      reported: fc.constant(true),
      blocklisted: fc.constant(true),
      blocklist: fc.constantFrom(...BLOCKLIST_IDS),
      fresh: fc.constantFrom("true", "all", "false"),
    },
    { requiredKeys: [] },
  )
  .map((r) => {
    const parts: string[] = [];
    const expected: ExplorerFilters = {};
    let scope: "fresh" | "all" = "fresh";
    if (r.risk !== undefined) { parts.push(`risk=${r.risk}`); expected.risk_level = r.risk.toUpperCase() as ExplorerFilters["risk_level"]; }
    if (r.country !== undefined) { parts.push(`country=${r.country}`); expected.country = r.country; }
    if (r.exposed !== undefined) { parts.push(`exposed=${r.exposed}`); expected.exposed = r.exposed; }
    if (r.tor !== undefined) { parts.push("tor=true"); expected.tor = true; }
    if (r.example !== undefined) { parts.push(`example=${r.example}`); expected.is_example = r.example; }
    if (r.port !== undefined) { parts.push(`port=${r.port}`); expected.port = r.port; }
    if (r.ip !== undefined) { parts.push(`ip=${r.ip}`); expected.ip = r.ip; }
    if (r.network !== undefined) { parts.push(`network=${r.network.join(",")}`); expected.network = r.network.join(","); }
    if (r.reachable !== undefined) { parts.push(`reachable=${r.reachable}h`); expected.reachable_within_hours = r.reachable; }
    if (r.abuse_min !== undefined) { parts.push(`abuse_min=${r.abuse_min}`); expected.abuse_min = r.abuse_min; }
    if (r.reported !== undefined) { parts.push("reported=true"); expected.reported = true; }
    if (r.blocklisted !== undefined) { parts.push("blocklisted=true"); expected.blocklisted = true; }
    if (r.blocklist !== undefined) { parts.push(`blocklist=${r.blocklist}`); expected.blocklist = r.blocklist; }
    if (r.fresh !== undefined) { parts.push(`fresh=${r.fresh}`); scope = r.fresh === "true" ? "fresh" : "all"; }
    return { parts, query: parts.join(" "), expected, scope };
  });
