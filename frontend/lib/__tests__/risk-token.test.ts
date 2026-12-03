/**
 * Unit tests for the risk-token session store: set/get/clear roundtrip,
 * change events, SSR safety (no `window`), and the token probe used by the
 * `risk: set token` palette command before anything is persisted.
 */
import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import {
  clearRiskToken,
  getRiskToken,
  setRiskToken,
  validateRiskToken,
  RISK_TOKEN_CHANGED_EVENT,
  RISK_TOKEN_STORAGE_KEY,
} from "../risk-token";

describe("risk-token store", () => {
  beforeEach(() => {
    clearRiskToken();
  });

  afterEach(() => {
    clearRiskToken();
    vi.unstubAllGlobals();
  });

  it("set/get/clear roundtrip via sessionStorage", () => {
    expect(getRiskToken()).toBeNull();
    setRiskToken("tok-123");
    expect(getRiskToken()).toBe("tok-123");
    expect(window.sessionStorage.getItem(RISK_TOKEN_STORAGE_KEY)).toBe("tok-123");
    clearRiskToken();
    expect(getRiskToken()).toBeNull();
    expect(window.sessionStorage.getItem(RISK_TOKEN_STORAGE_KEY)).toBeNull();
  });

  it("dispatches a change event on set and on clear", () => {
    const seen: string[] = [];
    const listener = () => seen.push("changed");
    window.addEventListener(RISK_TOKEN_CHANGED_EVENT, listener);
    setRiskToken("tok-abc");
    clearRiskToken();
    window.removeEventListener(RISK_TOKEN_CHANGED_EVENT, listener);
    expect(seen).toEqual(["changed", "changed"]);
  });

  it("is SSR-safe: no-ops and reads null when window is undefined", () => {
    vi.stubGlobal("window", undefined);
    expect(getRiskToken()).toBeNull();
    expect(setRiskToken("tok-ssr")).toBe(false); // reports failure, does not throw
    expect(clearRiskToken()).toBe(false);
    expect(getRiskToken()).toBeNull();
  });

  it("reports success/failure from set and clear", () => {
    expect(setRiskToken("tok-ok")).toBe(true);
    expect(clearRiskToken()).toBe(true);
  });

  it("returns false when storage throws (privacy mode)", () => {
    const setItem = vi.spyOn(Storage.prototype, "setItem").mockImplementation(() => {
      throw new DOMException("quota", "QuotaExceededError");
    });
    const removeItem = vi.spyOn(Storage.prototype, "removeItem").mockImplementation(() => {
      throw new DOMException("blocked", "SecurityError");
    });
    expect(setRiskToken("tok-x")).toBe(false);
    expect(getRiskToken()).toBeNull();
    expect(clearRiskToken()).toBe(false);
    setItem.mockRestore();
    removeItem.mockRestore();
  });
});

describe("validateRiskToken", () => {
  let fetchMock: ReturnType<typeof vi.fn>;

  beforeEach(() => {
    fetchMock = vi.fn();
    vi.stubGlobal("fetch", fetchMock);
    clearRiskToken();
  });

  afterEach(() => {
    vi.unstubAllGlobals();
    clearRiskToken();
  });

  it("returns true on 200 and sends the candidate as X-API-Key", async () => {
    fetchMock.mockResolvedValue(
      new Response("[]", { status: 200, headers: { "content-type": "application/json" } }),
    );
    await expect(validateRiskToken("good-token")).resolves.toBe(true);
    const [url, init] = fetchMock.mock.calls[0] as [string, RequestInit];
    expect(url).toContain("/nodes?risk_min=0&limit=1");
    expect((init.headers as Record<string, string>)["X-API-Key"]).toBe("good-token");
  });

  it("returns false on 401 and does not store anything", async () => {
    fetchMock.mockResolvedValue(new Response("{}", { status: 401 }));
    await expect(validateRiskToken("bad-token")).resolves.toBe(false);
    expect(getRiskToken()).toBeNull();
  });

  it("returns false on network error", async () => {
    fetchMock.mockRejectedValue(new Error("offline"));
    await expect(validateRiskToken("any")).resolves.toBe(false);
  });
});
