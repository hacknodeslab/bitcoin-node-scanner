/**
 * `?q=` deep link (#83): the trends CVE card links to the explorer with a
 * query; it seeds the query bar and the node request.
 */
import { describe, it, expect, vi } from "vitest";
import { render, screen } from "@testing-library/react";

const useNodes = vi.fn();

vi.mock("@/lib/hooks", () => ({
  useStats: () => ({ stats: undefined, error: undefined, isLoading: false }),
  useNodes: (params: unknown) => useNodes(params),
  useNodeDetail: () => ({ detail: null, error: undefined, isLoading: false }),
  useScanJob: () => ({ job: null, start: vi.fn(), watch: vi.fn() }),
}));
vi.mock("next/navigation", () => ({
  useSearchParams: () => new URLSearchParams("q=network%3Donion%20port%3D8333"),
  useRouter: () => ({ push: vi.fn() }),
}));

import { Explorer } from "../explorer/Explorer";
import { ThemeProvider } from "../providers/ThemeProvider";

describe("Explorer ?q= deep link", () => {
  it("seeds the query bar and the filters", () => {
    useNodes.mockReturnValue({
      nodes: [],
      total: 0,
      error: undefined,
      isLoading: false,
    });
    render(
      <ThemeProvider>
        <Explorer />
      </ThemeProvider>,
    );
    expect((screen.getByRole("textbox") as HTMLInputElement).value).toBe(
      "network=onion port=8333",
    );
    const params = useNodes.mock.calls.at(-1)?.[0] as Record<string, unknown>;
    expect(params.network).toBe("onion");
    expect(params.port).toBe(8333);
  });
});
