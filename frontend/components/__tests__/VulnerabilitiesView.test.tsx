/**
 * VulnerabilitiesView renders the CVE catalog as a sortable table, with each
 * row expandable to show its affected nodes. Catalog data is injected via
 * the `items` prop (same pattern as StatsStrip); the affected-nodes hook is
 * mocked so the expansion path is deterministic.
 */
import { describe, it, expect, vi } from "vitest";
import { fireEvent, render, screen, within } from "@testing-library/react";

import { VulnerabilitiesView } from "../vulnerabilities/VulnerabilitiesView";
import type { CVEEntryOut } from "@/lib/api/types";

vi.mock("@/lib/hooks", async () => {
  const actual = await vi.importActual<typeof import("@/lib/hooks")>("@/lib/hooks");
  return {
    ...actual,
    useAffectedNodes: (cveId: string | null) => {
      if (!cveId) return { affected: undefined, error: null, isLoading: false };
      return {
        affected: {
          cve_id: cveId,
          total: 2,
          nodes: [
            {
              id: 1,
              ip: "10.0.0.1",
              port: 8333,
              version: "/Satoshi:25.0/",
              risk_level: "HIGH",
              country_name: "Germany",
              last_seen: null,
            },
            {
              id: 2,
              ip: "10.0.0.2",
              port: 8333,
              version: "/Satoshi:25.0/",
              risk_level: "HIGH",
              country_name: "France",
              last_seen: null,
            },
          ],
        },
        error: null,
        isLoading: false,
      };
    },
    // Keep `useVulnerabilities` from firing an SWR request the test
    // doesn't need (the view reads from injected `items` instead).
    useVulnerabilities: () => ({
      catalog: undefined,
      error: null,
      isLoading: false,
      refresh: () => Promise.resolve(undefined),
    }),
  };
});

const FIXTURE: CVEEntryOut[] = [
  {
    cve_id: "CVE-2023-AAAA",
    published: "2023-01-15T00:00:00Z",
    last_modified: null,
    severity: "MEDIUM",
    cvss_score: 5.5,
    description: null,
    affected_versions: null,
    fetched_at: "2026-01-01T00:00:00Z",
    affected_node_count: 3,
    source: "nvd",
    advisory_url: null,
  },
  {
    cve_id: "CVE-2023-BBBB",
    published: "2023-02-15T00:00:00Z",
    last_modified: null,
    severity: "CRITICAL",
    cvss_score: 9.8,
    description: null,
    affected_versions: null,
    fetched_at: "2026-01-01T00:00:00Z",
    affected_node_count: 25,
    source: "nvd",
    advisory_url: null,
  },
  {
    cve_id: "CVE-2023-CCCC",
    published: "2023-03-15T00:00:00Z",
    last_modified: null,
    severity: "LOW",
    cvss_score: 2.1,
    description: null,
    affected_versions: null,
    fetched_at: "2026-01-01T00:00:00Z",
    affected_node_count: 0,
    source: "nvd",
    advisory_url: null,
  },
];

function cveEntry(
  cve_id: string,
  source: string,
  advisory_url: string | null,
): CVEEntryOut {
  return {
    cve_id,
    published: "2026-11-10T00:00:00Z",
    last_modified: null,
    severity: "HIGH",
    cvss_score: 7.5,
    description: null,
    affected_versions: null,
    fetched_at: "2026-01-01T00:00:00Z",
    affected_node_count: 0,
    source,
    advisory_url,
  };
}

describe("VulnerabilitiesView", () => {
  it("renders one row per CVE in the catalog", () => {
    render(<VulnerabilitiesView items={FIXTURE} />);
    expect(screen.getByTestId("cve-row-CVE-2023-AAAA")).toBeTruthy();
    expect(screen.getByTestId("cve-row-CVE-2023-BBBB")).toBeTruthy();
    expect(screen.getByTestId("cve-row-CVE-2023-CCCC")).toBeTruthy();
  });

  it("sorts by affected node count descending by default", () => {
    render(<VulnerabilitiesView items={FIXTURE} />);
    const rows = screen.getAllByTestId(/^cve-row-/);
    // BBBB (25) > AAAA (3) > CCCC (0)
    expect(rows[0]).toHaveAttribute("data-testid", "cve-row-CVE-2023-BBBB");
    expect(rows[1]).toHaveAttribute("data-testid", "cve-row-CVE-2023-AAAA");
    expect(rows[2]).toHaveAttribute("data-testid", "cve-row-CVE-2023-CCCC");
  });

  it("renders an empty state when the catalog has no entries", () => {
    render(<VulnerabilitiesView items={[]} />);
    expect(screen.getByText(/no CVEs in the catalog/i)).toBeTruthy();
  });

  it("expanding a row reveals its affected nodes (links into the explorer)", () => {
    render(<VulnerabilitiesView items={FIXTURE} />);
    // Affected-nodes list is hidden before expansion
    expect(screen.queryByTestId("affected-nodes-list")).toBeNull();

    fireEvent.click(screen.getByTestId("cve-row-CVE-2023-BBBB"));

    const list = screen.getByTestId("affected-nodes-list");
    expect(list).toBeTruthy();

    const link = within(list).getByTestId("affected-node-10.0.0.1") as HTMLAnchorElement;
    // #128: deep link by node id, not by IP (a host can have several ports)
    expect(link.getAttribute("href")).toBe("/?node=1");
  });

  it("links advisory-sourced CVEs to the advisory, never to a dead NVD page", () => {
    const items = [
      cveEntry("CVE-2025-62860", "bitcoincore",
               "https://bitcoincore.org/en/2026/11/10/disclose-cve-2025-62860/"),
      cveEntry("CVE-2026-117348", "both",
               "https://bitcoincore.org/en/2026/11/10/disclose-cve-2026-117348/"),
      cveEntry("CVE-2018-17144", "nvd", null),
    ];
    render(<VulnerabilitiesView items={items} />);

    const advisoryOnly = screen.getByTestId("cve-link-CVE-2025-62860") as HTMLAnchorElement;
    expect(advisoryOnly.href).toContain("bitcoincore.org");
    expect(screen.queryByTestId("cve-nvd-link-CVE-2025-62860")).toBeNull();

    // Entries in both sources keep the NVD page as a secondary link.
    expect((screen.getByTestId("cve-link-CVE-2026-117348") as HTMLAnchorElement).href)
      .toContain("bitcoincore.org");
    expect((screen.getByTestId("cve-nvd-link-CVE-2026-117348") as HTMLAnchorElement).href)
      .toContain("nvd.nist.gov");

    expect((screen.getByTestId("cve-link-CVE-2018-17144") as HTMLAnchorElement).href)
      .toContain("nvd.nist.gov");
  });

  it("marks advisories without a CVE and shows their description and advisory link", () => {
    const url = "https://bitcoincore.org/en/2024/10/08/disclose-large-inv-to-send/";
    const items = [
      { ...cveEntry("BCADV-20241008-f9553", "bitcoincore", url),
        description: "Disclosure of DoS due to inv-to-send sets growing too large." },
      cveEntry("CVE-2018-17144", "nvd", null),
    ];
    render(<VulnerabilitiesView items={items} />);

    expect(screen.getByTestId("cve-no-cve-BCADV-20241008-f9553")).toBeTruthy();
    expect(screen.queryByTestId("cve-no-cve-CVE-2018-17144")).toBeNull();

    fireEvent.click(screen.getByTestId("cve-row-BCADV-20241008-f9553"));
    const details = screen.getByTestId("cve-details-BCADV-20241008-f9553");
    expect(details.textContent).toContain("inv-to-send");
    expect((within(details).getByTestId("cve-advisory-link-BCADV-20241008-f9553") as HTMLAnchorElement).href)
      .toBe(url);
  });

  it("exposes a native disclosure button with aria-expanded and aria-controls while keeping links as siblings", () => {
    const items = [
      cveEntry(
        "CVE-2026-117348",
        "both",
        "https://bitcoincore.org/en/2026/11/10/disclose-cve-2026-117348/",
      ),
    ];
    render(<VulnerabilitiesView items={items} />);

    const toggle = screen.getByRole("button", { name: "CVE-2026-117348 details" });
    expect(toggle.tagName).toBe("BUTTON");
    expect(toggle.getAttribute("type")).toBe("button");
    expect(toggle.getAttribute("aria-expanded")).toBe("false");
    const panelId = toggle.getAttribute("aria-controls");
    expect(panelId).toBe("cve-panel-CVE-2026-117348");
    expect(document.getElementById(panelId!)).toBeNull();

    // External advisory and NVD links must stay outside the disclosure button.
    const advisoryLink = screen.getByTestId("cve-link-CVE-2026-117348");
    const nvdLink = screen.getByTestId("cve-nvd-link-CVE-2026-117348");
    expect(toggle.contains(advisoryLink)).toBe(false);
    expect(toggle.contains(nvdLink)).toBe(false);
    expect(advisoryLink.closest("button")).toBeNull();
    expect(nvdLink.closest("button")).toBeNull();

    // Clicking the advisory link must NOT expand the row.
    fireEvent.click(advisoryLink);
    expect(toggle.getAttribute("aria-expanded")).toBe("false");

    // Activating the disclosure button expands the controlled TableExpandedRow.
    fireEvent.click(toggle);
    expect(toggle.getAttribute("aria-expanded")).toBe("true");
    const panel = document.getElementById(panelId!);
    expect(panel).toBeTruthy();
    expect(panel?.contains(screen.getByTestId("affected-nodes-list"))).toBe(true);

    // Clicking again collapses it.
    fireEvent.click(toggle);
    expect(toggle.getAttribute("aria-expanded")).toBe("false");
    expect(document.getElementById(panelId!)).toBeNull();
  });

  it("exposes a complete ARIA table hierarchy with aria-colspan=6 on expanded and empty rows", () => {
    const { rerender } = render(<VulnerabilitiesView items={FIXTURE} />);
    const table = screen.getByRole("table", { name: "Vulnerabilities table" });
    expect(table.getAttribute("aria-colcount")).toBe("6");

    const headers = table.querySelectorAll('[role="columnheader"]');
    expect(headers).toHaveLength(6);
    // Default sort is NODES (index 5) descending; CVE (1) and AFFECTS (4) are non-sortable.
    expect(headers[0].getAttribute("aria-sort")).toBe("none");
    expect(headers[1].getAttribute("aria-sort")).toBeNull();
    expect(headers[4].getAttribute("aria-sort")).toBeNull();
    expect(headers[5].getAttribute("aria-sort")).toBe("descending");

    const row = screen.getByTestId("cve-row-CVE-2023-BBBB");
    expect(row.getAttribute("role")).toBe("row");
    expect(row.querySelectorAll('[role="cell"]')).toHaveLength(6);

    // Expanding places TableExpandedRow directly under the body rowgroup with role="row" > role="cell"[aria-colspan="6"].
    fireEvent.click(row);
    const body = screen.getByTestId("vulnerabilities-body");
    expect(body.getAttribute("role")).toBe("rowgroup");
    const expanded = document.getElementById("cve-panel-CVE-2023-BBBB")!;
    expect(expanded.parentElement).toBe(body);
    expect(expanded.getAttribute("role")).toBe("row");
    const expandedCell = expanded.firstElementChild as HTMLElement;
    expect(expandedCell.getAttribute("role")).toBe("cell");
    expect(expandedCell.getAttribute("aria-colspan")).toBe("6");

    // Empty state renders a spanning cell with aria-colspan="6".
    rerender(<VulnerabilitiesView items={[]} />);
    const emptyCell = screen.getByTestId("vulnerabilities-body").querySelector('[role="row"] > [role="cell"]');
    expect(emptyCell?.getAttribute("aria-colspan")).toBe("6");
  });
});
