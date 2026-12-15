/**
 * Legacy `?ip=` deep link (#128 review): the async lookup must not override a
 * newer selection, and its failures are shown with a retry.
 */
import { describe, it, expect, vi, beforeEach } from "vitest";
import { act, fireEvent, render, screen, waitFor } from "@testing-library/react";

const getNodeByIp = vi.fn();
// A table row the user can pick while the ?ip= lookup is still pending.
const ROW_B = {
  id: 99, ip: "198.51.100.1", port: 8333, network: "ipv4", version: "29.0.0",
  user_agent: "/Satoshi:29.0.0/", protocol_version: 70016, services: null,
  is_dev_version: false, is_example: false, country_code: "US", country_name: "United States",
  asn: null, asn_name: null, geo_country_code: null, geo_country_name: null,
  first_seen: null, last_seen: null, hostname: null, tags: null,
};
const nodeDetail = vi.fn();

vi.mock("@/lib/api/endpoints", async (orig) => ({
  ...(await orig<typeof import("@/lib/api/endpoints")>()),
  getNodeByIp: (ip: string) => getNodeByIp(ip),
}));
vi.mock("@/lib/hooks", () => ({
  useStats: () => ({ stats: undefined, error: undefined, isLoading: false }),
  useNodes: () => ({ nodes: [ROW_B], total: 1, error: undefined, isLoading: false }),
  useNodeDetail: (id: number | null) => nodeDetail(id),
  useScanJob: () => ({ job: null, start: vi.fn(), watch: vi.fn() }),
}));
vi.mock("next/navigation", () => ({
  useSearchParams: () => new URLSearchParams("ip=203.0.113.7"),
  useRouter: () => ({ push: vi.fn() }),
}));

import { Explorer } from "../explorer/Explorer";
import { ThemeProvider } from "../providers/ThemeProvider";

function renderExplorer() {
  return render(
    <ThemeProvider>
      <Explorer />
    </ThemeProvider>,
  );
}

function deferred<T>() {
  let resolve!: (v: T) => void;
  let reject!: (e: unknown) => void;
  const promise = new Promise<T>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

describe("Explorer ?ip= deep link", () => {
  beforeEach(() => {
    getNodeByIp.mockReset();
    nodeDetail.mockReset();
    nodeDetail.mockReturnValue({ detail: null, error: undefined, isLoading: false });
    window.sessionStorage.clear();
  });

  it("opens the resolved node", async () => {
    getNodeByIp.mockResolvedValue({ id: 42, ip: "203.0.113.7", port: 8333 });
    renderExplorer();
    await waitFor(() => expect(nodeDetail).toHaveBeenLastCalledWith(42));
  });

  it("a late lookup result does not replace a node the user picked meanwhile", async () => {
    const d = deferred<{ id: number; ip: string; port: number }>();
    getNodeByIp.mockReturnValue(d.promise);
    renderExplorer();
    fireEvent.click(screen.getByTestId("node-row-198.51.100.1"));
    await waitFor(() => expect(nodeDetail).toHaveBeenLastCalledWith(99));
    await act(async () => {
      d.resolve({ id: 42, ip: "203.0.113.7", port: 8333 });
      await d.promise;
    });
    expect(nodeDetail).not.toHaveBeenCalledWith(42);
    expect(nodeDetail).toHaveBeenLastCalledWith(99);
  });

  it("shows unknown IPs instead of doing nothing", async () => {
    getNodeByIp.mockResolvedValue(null);
    renderExplorer();
    expect((await screen.findByTestId("ip-link-error")).textContent).toContain("no node with ip");
  });

  it("shows a failed lookup with a retry that tries again", async () => {
    getNodeByIp.mockRejectedValueOnce(new Error("API 503")).mockResolvedValueOnce({
      id: 7,
      ip: "203.0.113.7",
      port: 8333,
    });
    renderExplorer();
    fireEvent.click(await screen.findByTestId("ip-link-retry"));
    await waitFor(() => expect(nodeDetail).toHaveBeenLastCalledWith(7));
    expect(screen.queryByTestId("ip-link-error")).toBeNull();
  });
});
