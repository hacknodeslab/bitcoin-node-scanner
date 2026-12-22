/**
 * CommandPaletteRoot wires `lib/commands.COMMAND_SPECS` to runtime actions
 * via the ExplorerCommandsContext. ⌘K opens the palette; clicking
 * "node: filter risk critical" should fire setQuery("risk=CRITICAL"), etc.
 */
import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { render, screen, fireEvent } from "@testing-library/react";

import { CommandPaletteRoot } from "../explorer/CommandPaletteRoot";
import { CommandPaletteTrigger } from "../explorer/CommandPaletteTrigger";
import {
  ExplorerCommandsContext,
  type ExplorerCommands,
} from "../explorer/explorer-context";
import { clearRiskToken, getRiskToken, setRiskToken } from "@/lib/risk-token";

function renderRoot(overrides?: Partial<ExplorerCommands>) {
  const setQuery = vi.fn();
  const setThemeMode = vi.fn();
  const showScanStatus = vi.fn();
  const setRiskMin = vi.fn();
  const value: ExplorerCommands = {
    setQuery,
    setThemeMode,
    showScanStatus,
    setRiskMin,
    ...overrides,
  };
  const utils = render(
    <ExplorerCommandsContext.Provider value={value}>
      <CommandPaletteRoot />
    </ExplorerCommandsContext.Provider>,
  );
  return { ...utils, setQuery, setThemeMode, showScanStatus, setRiskMin };
}

function openPalette() {
  fireEvent.keyDown(window, { key: "k", metaKey: true });
}

describe("CommandPaletteRoot", () => {
  it("⌘K opens the palette and renders the v0 command groups", () => {
    renderRoot();
    expect(screen.queryByText("stats: refresh")).toBeNull();
    openPalette();
    expect(screen.getByText("scan: status <job_id>")).toBeTruthy();
    expect(screen.getByText("stats: refresh")).toBeTruthy();
    expect(screen.getByText("node: list")).toBeTruthy();
    expect(screen.getByText("node: filter risk critical")).toBeTruthy();
    expect(screen.getByText("vuln: list")).toBeTruthy();
    expect(screen.getByText("go: explorer")).toBeTruthy();
    expect(screen.getByText("palette: close")).toBeTruthy();
  });

  it("clicking the TopNav CommandPaletteTrigger opens the palette", () => {
    render(
      <ExplorerCommandsContext.Provider
        value={{
          setQuery: vi.fn(),
          setThemeMode: vi.fn(),
          showScanStatus: vi.fn(),
          setRiskMin: vi.fn(),
        }}
      >
        <CommandPaletteTrigger />
        <CommandPaletteRoot />
      </ExplorerCommandsContext.Provider>,
    );
    expect(screen.queryByRole("combobox", { name: "Search commands" })).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "Open command palette" }));
    expect(screen.getByRole("combobox", { name: "Search commands" })).toBeTruthy();
  });

  it("clicking 'node: filter risk critical' calls setQuery('risk=CRITICAL')", () => {
    const { setQuery } = renderRoot();
    openPalette();
    fireEvent.click(screen.getByText("node: filter risk critical"));
    expect(setQuery).toHaveBeenCalledWith("risk=CRITICAL");
  });

  it("'node: filter blocklisted (any list)' sets blocklisted=true", () => {
    const { setQuery } = renderRoot();
    openPalette();
    fireEvent.click(screen.getByText("node: filter blocklisted (any list)"));
    expect(setQuery).toHaveBeenCalledWith("blocklisted=true");
  });

  it.each(["firehol_level1", "spamhaus_drop", "feodo", "tor_exit"])(
    "'node: filter blocklist %s' sets blocklist=%s",
    (id) => {
      const { setQuery } = renderRoot();
      openPalette();
      fireEvent.click(screen.getByText(`node: filter blocklist ${id}`));
      expect(setQuery).toHaveBeenCalledWith(`blocklist=${id}`);
    },
  );

  it.each([
    ["node: filter abuse score ≥ 25 (abuseipdb)", "abuse_min=25"],
    ["node: filter abuse score ≥ 75 (abuseipdb)", "abuse_min=75"],
    ["node: filter reported (abuseipdb)", "reported=true"],
  ])("'%s' sets %s", (label, query) => {
    const { setQuery } = renderRoot();
    openPalette();
    fireEvent.click(screen.getByText(label));
    expect(setQuery).toHaveBeenCalledWith(query);
  });

  it("clicking 'node: clear filters' resets the query string", () => {
    const { setQuery } = renderRoot();
    openPalette();
    fireEvent.click(screen.getByText("node: clear filters"));
    expect(setQuery).toHaveBeenCalledWith("");
  });

  it("offers no 'scan: start' — starting a scan is operator-only", () => {
    renderRoot();
    openPalette();
    expect(screen.queryByText("scan: start")).toBeNull();
    expect(screen.getByText("scan: status <job_id>")).toBeTruthy();
  });

  it("theme commands route through setThemeMode", () => {
    const { setThemeMode } = renderRoot();
    openPalette();
    fireEvent.click(screen.getByText("theme: light"));
    expect(setThemeMode).toHaveBeenCalledWith("light");

    openPalette();
    fireEvent.click(screen.getByText("theme: dark"));
    expect(setThemeMode).toHaveBeenCalledWith("dark");

    openPalette();
    fireEvent.click(screen.getByText("theme: system"));
    expect(setThemeMode).toHaveBeenCalledWith("system");
  });

  it("Esc closes the palette without firing any action", () => {
    const { setQuery } = renderRoot();
    openPalette();
    expect(screen.getByText("stats: refresh")).toBeTruthy();
    fireEvent.keyDown(document.activeElement!, { key: "Escape" });
    // Palette closes; nothing was clicked.
    expect(setQuery).not.toHaveBeenCalled();
  });

  it("selecting a requiresArg command transitions to the argument-input row", () => {
    renderRoot();
    openPalette();
    fireEvent.click(screen.getByText("node: filter country <code>"));
    // Arg row shows the command name + input; the command list is hidden.
    expect(screen.getByPlaceholderText("country code (e.g. US)…")).toBeTruthy();
    expect(screen.queryByText("stats: refresh")).toBeNull();
  });

  it("Enter in the argument-input row executes with the entered argument", () => {
    const { setQuery } = renderRoot();
    openPalette();
    fireEvent.click(screen.getByText("node: filter country <code>"));
    const input = screen.getByPlaceholderText("country code (e.g. US)…");
    fireEvent.change(input, { target: { value: "DE" } });
    fireEvent.keyDown(input, { key: "Enter" });
    expect(setQuery).toHaveBeenCalledWith("country=DE");
  });

  it("Esc in the argument-input row returns to the command list without executing", () => {
    const { setQuery } = renderRoot();
    openPalette();
    fireEvent.click(screen.getByText("node: filter country <code>"));
    const input = screen.getByPlaceholderText("country code (e.g. US)…");
    fireEvent.change(input, { target: { value: "DE" } });
    fireEvent.keyDown(input, { key: "Escape" });
    // Back to the list view; the palette stays open and nothing ran.
    expect(screen.getByText("stats: refresh")).toBeTruthy();
    expect(setQuery).not.toHaveBeenCalled();
  });

  it("'scan: status <job_id>' routes the job id to showScanStatus", () => {
    const { showScanStatus } = renderRoot();
    openPalette();
    fireEvent.click(screen.getByText("scan: status <job_id>"));
    const input = screen.getByPlaceholderText("job id…");
    fireEvent.change(input, { target: { value: "job-42" } });
    fireEvent.keyDown(input, { key: "Enter" });
    expect(showScanStatus).toHaveBeenCalledWith("job-42");
  });

  it("Enter with an empty argument does not execute", () => {
    const { setQuery } = renderRoot();
    openPalette();
    fireEvent.click(screen.getByText("node: filter country <code>"));
    fireEvent.keyDown(document.activeElement!, { key: "Enter" });
    expect(setQuery).not.toHaveBeenCalled();
  });
});

describe("CommandPaletteRoot — risk commands", () => {
  let fetchMock: ReturnType<typeof vi.fn>;

  beforeEach(() => {
    fetchMock = vi.fn();
    vi.stubGlobal("fetch", fetchMock);
    clearRiskToken();
  });

  afterEach(() => {
    clearRiskToken();
    vi.unstubAllGlobals();
  });

  function enterArg(label: string, placeholder: string, value: string) {
    openPalette();
    fireEvent.click(screen.getByText(label));
    const input = screen.getByPlaceholderText(placeholder);
    fireEvent.change(input, { target: { value } });
    fireEvent.keyDown(input, { key: "Enter" });
  }

  it("'risk: set token' validates first, then stores the token on 200", async () => {
    fetchMock.mockResolvedValue(
      new Response("[]", { status: 200, headers: { "content-type": "application/json" } }),
    );
    renderRoot();
    enterArg("risk: set token <token>", "risk token…", "good-token");
    await vi.waitFor(() => expect(getRiskToken()).toBe("good-token"));
    // The probe carries the candidate — never a previously stored token.
    const [url, init] = fetchMock.mock.calls[0] as [string, RequestInit];
    expect(url).toContain("/nodes?risk_min=0&limit=1");
    expect((init.headers as Record<string, string>)["X-API-Key"]).toBe("good-token");
    const notice = await screen.findByTestId("palette-notice");
    expect(notice.getAttribute("data-tone")).toBe("ok");
  });

  it("'risk: set token' does NOT persist the token when validation returns 401", async () => {
    fetchMock.mockResolvedValue(new Response("{}", { status: 401 }));
    renderRoot();
    enterArg("risk: set token <token>", "risk token…", "bad-token");
    const notice = await screen.findByTestId("palette-notice");
    expect(notice.getAttribute("data-tone")).toBe("error");
    expect(getRiskToken()).toBeNull();
  });

  it("'risk: clear token' clears the stored token", () => {
    setRiskToken("to-clear");
    renderRoot();
    openPalette();
    fireEvent.click(screen.getByText("risk: clear token"));
    expect(getRiskToken()).toBeNull();
  });

  it("'risk: min <score>' sets the filter via setRiskMin when a token is active", () => {
    setRiskToken("tok");
    const { setRiskMin } = renderRoot();
    enterArg("risk: min <score>", "min score 0-100…", "60");
    expect(setRiskMin).toHaveBeenCalledWith(60);
  });

  it("'risk: min <score>' without a token reports the error and sets nothing", async () => {
    const { setRiskMin } = renderRoot();
    enterArg("risk: min <score>", "min score 0-100…", "60");
    expect(setRiskMin).not.toHaveBeenCalled();
    const notice = await screen.findByTestId("palette-notice");
    expect(notice.getAttribute("data-tone")).toBe("error");
  });

  it("'risk: set token' shows a storage error when sessionStorage is blocked", async () => {
    fetchMock.mockResolvedValue(new Response("[]", { status: 200 }));
    const setItem = vi.spyOn(Storage.prototype, "setItem").mockImplementation(() => {
      throw new DOMException("quota", "QuotaExceededError");
    });
    renderRoot();
    enterArg("risk: set token <token>", "risk token…", "good-token");
    const notice = await screen.findByTestId("palette-notice");
    expect(notice.getAttribute("data-tone")).toBe("error");
    expect(getRiskToken()).toBeNull();
    setItem.mockRestore();
  });

  it("a clear during a pending validation wins: the late 200 stores nothing", async () => {
    let resolveFetch!: (r: Response) => void;
    fetchMock.mockImplementation(
      () => new Promise<Response>((res) => { resolveFetch = res; }),
    );
    renderRoot();
    enterArg("risk: set token <token>", "risk token…", "good-token");
    // Clear while the validation request is still in flight.
    openPalette();
    fireEvent.click(screen.getByText("risk: clear token"));
    resolveFetch(new Response("[]", { status: 200 }));
    await vi.waitFor(() => {
      // give the async handler a chance to (not) run
      expect(fetchMock).toHaveBeenCalled();
    });
    await new Promise((r) => setTimeout(r, 0));
    expect(getRiskToken()).toBeNull();
  });

  it("'risk: min <score>' rejects non-integer input without calling setRiskMin", async () => {
    const { setRiskMin } = renderRoot();
    enterArg("risk: min <score>", "min score 0-100…", "abc");
    expect(setRiskMin).not.toHaveBeenCalled();
    const notice = await screen.findByTestId("palette-notice");
    expect(notice.getAttribute("data-tone")).toBe("error");
  });

  it("'risk: min clear' clears the filter via setRiskMin(null)", () => {
    const { setRiskMin } = renderRoot();
    openPalette();
    fireEvent.click(screen.getByText("risk: min clear"));
    expect(setRiskMin).toHaveBeenCalledWith(null);
  });
});
