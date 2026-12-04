import { describe, expect, it } from "vitest";
import { shortAddress } from "../explorer/NodeTable";

describe("shortAddress", () => {
  it("shortens onion and I2P names, keeping the suffix", () => {
    expect(shortAddress("a".repeat(56) + ".onion")).toBe("aaaaaaaaaaaa….onion");
    expect(shortAddress("b".repeat(52) + ".b32.i2p")).toBe("bbbbbbbbbbbb….b32.i2p");
  });

  it("never shortens IPs, even long IPv6", () => {
    const v6 = "2a01:4f8:c17:1234:5678:9abc:def0:1";
    expect(shortAddress(v6)).toBe(v6);
    expect(shortAddress("8.8.8.8")).toBe("8.8.8.8");
  });
});

import { parseUtc } from "../explorer/NodeTable";

describe("parseUtc", () => {
  it("reads naive API timestamps as UTC", () => {
    expect(parseUtc("2026-12-04T10:00:00")).toBe(Date.UTC(2026, 11, 4, 10, 0, 0));
  });
  it("respects an explicit offset", () => {
    expect(parseUtc("2026-12-04T12:00:00+02:00")).toBe(Date.UTC(2026, 11, 4, 10, 0, 0));
    expect(parseUtc("2026-12-04T10:00:00Z")).toBe(Date.UTC(2026, 11, 4, 10, 0, 0));
  });
});
