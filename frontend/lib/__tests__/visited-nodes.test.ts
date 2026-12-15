import { describe, it, expect, beforeEach } from "vitest";
import {
  VISITED_KEY,
  VISITED_MAX,
  formatEndpoint,
  pushVisited,
  readVisited,
} from "../visited-nodes";

const A = { id: 1, ip: "1.1.1.1", port: 8333 };
const B = { id: 2, ip: "1.1.1.1", port: 50001 };

describe("visited nodes (#129)", () => {
  beforeEach(() => window.sessionStorage.clear());

  it("most recent first, re-opening moves up without duplicating", () => {
    let list = pushVisited([], A);
    list = pushVisited(list, B);
    list = pushVisited(list, A);
    expect(list.map((v) => v.id)).toEqual([1, 2]);
  });

  it("two ports of one IP are two entries (#128)", () => {
    expect(pushVisited([A], B)).toHaveLength(2);
  });

  it("caps the history", () => {
    let list: { id: number; ip: string; port: number }[] = [];
    for (let i = 1; i <= VISITED_MAX + 5; i++) list = pushVisited(list, { id: i, ip: "x", port: 1 });
    expect(list).toHaveLength(VISITED_MAX);
    expect(list[0].id).toBe(VISITED_MAX + 5);
  });

  it("reads only well-formed entries and survives garbage", () => {
    window.sessionStorage.setItem(VISITED_KEY, JSON.stringify([A, { id: "x" }, null]));
    expect(readVisited()).toEqual([A]);
    window.sessionStorage.setItem(VISITED_KEY, "{not json");
    expect(readVisited()).toEqual([]);
  });

  it("formats ip:port and brackets IPv6", () => {
    expect(formatEndpoint("1.1.1.1", 8333)).toBe("1.1.1.1:8333");
    expect(formatEndpoint("2001:db8::1", 8333)).toBe("[2001:db8::1]:8333");
  });
});
