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
