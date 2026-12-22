/**
 * NodeDetailDrawer composition tests. The component pulls detail via
 * useNodeDetail; tests inject `detailOverride` so SWR doesn't run.
 */
import { describe, it, expect, vi } from "vitest";
import { render, screen, fireEvent } from "@testing-library/react";

import { NodeDetailDrawer } from "../explorer/NodeDetailDrawer";
import type { NodeDetailOut } from "@/lib/api/types";

const NODE: NodeDetailOut = {
  id: 1,
  ip: "1.2.3.4",
  port: 8333,
  version: "0.21.0",
  user_agent: "/Satoshi:0.21.0/",
  protocol_version: 70015,
  services: null,
  risk_level: "MEDIUM",
  is_vulnerable: false,
  has_exposed_rpc: false,
  is_dev_version: false,
  is_example: false,
  country_code: "DE",
  country_name: "Germany",
  city: null,
  subdivision: null,
  asn: "AS3320",
  asn_name: null,
  geo_country_code: null,
  geo_country_name: null,
  latitude: null,
  longitude: null,
  first_seen: null,
  last_seen: "2026-04-26T10:00:00Z",
  banner: null,
  hostname: null,
  os_info: null,
  isp: null,
  org: null,
  open_ports: [
    { port: 8333, service: "bitcoin" },
    { port: 22, service: "ssh" },
  ],
  vulns: null,
  tags: ["bitcoin"],
  cpe: null,
  cve_count: 0,
  top_cve: null,
  cves: [],
};

const EXPOSED_NODE: NodeDetailOut = {
  ...NODE,
  ip: "2.2.2.2",
  port: 8332,
  has_exposed_rpc: true,
  risk_level: "CRITICAL",
  is_vulnerable: true,
  cve_count: 2,
  cves: [
    {
      cve_id: "CVE-2024-1234",
      severity: "HIGH",
      cvss_score: 7.5,
      description: null,
      detected_at: null,
      detected_version: null,
      resolved_at: null,
    },
    {
      cve_id: "CVE-2024-5678",
      severity: "CRITICAL",
      cvss_score: 9.8,
      description: null,
      detected_at: null,
      detected_version: null,
      resolved_at: null,
    },
  ],
};

const HOOK_LOADED = (node: NodeDetailOut | null) => ({
  detail: node ? { node, geo: null } : null,
  isLoading: false,
  error: null,
});

const HOOK_LOADING = {
  detail: null,
  isLoading: true,
  error: null,
};

const HOOK_ERROR = {
  detail: null,
  isLoading: false,
  error: new Error("boom"),
};

describe("NodeDetailDrawer", () => {
  it("does not render content when ip is null", () => {
    const { container } = render(
      <NodeDetailDrawer
        nodeId={null}
        onOpenChange={() => {}}
        detailOverride={HOOK_LOADED(null)}
      />,
    );
    // The Drawer primitive uses a Radix portal; nothing should mount when closed.
    expect(container.querySelector("[data-testid='drawer-header']")).toBeNull();
  });

  it("renders header with IP, port and last_seen", () => {
    render(
      <NodeDetailDrawer
        nodeId={NODE.id}
        onOpenChange={() => {}}
        detailOverride={HOOK_LOADED(NODE)}
      />,
    );
    const header = screen.getByTestId("drawer-header");
    expect(header.textContent).toContain("1.2.3.4");
    expect(header.textContent).toContain("8333");
    expect(header.textContent).toContain("2026-04-26");
    expect(header.textContent).toContain("AS3320");
  });

  it("EXPOSED node colours the port in alert", () => {
    render(
      <NodeDetailDrawer
        nodeId={EXPOSED_NODE.id}
        onOpenChange={() => {}}
        detailOverride={HOOK_LOADED(EXPOSED_NODE)}
      />,
    );
    const port = screen.getByTestId("drawer-port");
    expect(port.className).toMatch(/text-alert/);
    expect(port.textContent).toBe("8332");
  });

  it("renders tab counts: ports + vulnerabilities (alert when nonzero)", () => {
    render(
      <NodeDetailDrawer
        nodeId={EXPOSED_NODE.id}
        onOpenChange={() => {}}
        detailOverride={HOOK_LOADED(EXPOSED_NODE)}
      />,
    );
    expect(screen.getByTestId("tab-count-ports").textContent).toBe("2");
    const vulns = screen.getByTestId("tab-count-vulns");
    expect(vulns.textContent).toBe("2");
    expect(vulns.className).toMatch(/text-alert/);
  });

  it("vulnerabilities count uses dim tone when zero", () => {
    render(
      <NodeDetailDrawer
        nodeId={NODE.id}
        onOpenChange={() => {}}
        detailOverride={HOOK_LOADED(NODE)}
      />,
    );
    const vulns = screen.getByTestId("tab-count-vulns");
    expect(vulns.textContent).toBe("0");
    expect(vulns.className).not.toMatch(/text-alert/);
  });

  it("renders the open-ports card by default", () => {
    render(
      <NodeDetailDrawer
        nodeId={NODE.id}
        onOpenChange={() => {}}
        detailOverride={HOOK_LOADED(NODE)}
      />,
    );
    const card = screen.getByTestId("card-ports");
    expect(card.textContent).toContain("bitcoin");
    expect(card.textContent).toContain("ssh");
  });

  it("loading state renders status line; error state renders alert", () => {
    const { rerender } = render(
      <NodeDetailDrawer
        nodeId={1}
        onOpenChange={() => {}}
        detailOverride={HOOK_LOADING}
      />,
    );
    expect(screen.getByText(/loading detail/)).toBeTruthy();

    rerender(
      <NodeDetailDrawer
        nodeId={1}
        onOpenChange={() => {}}
        detailOverride={HOOK_ERROR}
      />,
    );
    expect(screen.getByRole("alert").textContent).toContain("failed to load");
  });

  it("sliver lists visited nodes as ip:port and a click swaps the active node (#128/#129)", () => {
    const onActivateNode = vi.fn();
    // Same IP, two ports: two distinguishable entries, only the open one active.
    const visited = [
      { id: 1, ip: "1.2.3.4", port: 8333 },
      { id: 7, ip: "1.2.3.4", port: 50001 },
      { id: 9, ip: "2001:db8::1", port: 8333 },
    ];
    render(
      <NodeDetailDrawer
        nodeId={NODE.id}
        onOpenChange={() => {}}
        detailOverride={HOOK_LOADED(NODE)}
        sliverNodes={visited}
        onActivateNode={onActivateNode}
      />,
    );
    expect(screen.getByText("VISITED")).toBeTruthy();
    expect(screen.getByText("1.2.3.4:8333")).toBeTruthy();
    expect(screen.getByText("[2001:db8::1]:8333")).toBeTruthy();
    // #69: long IPv6 rows are clipped to the column, full text on hover.
    const v6 = screen.getByText("[2001:db8::1]:8333");
    expect(v6.className).toContain("truncate");
    expect(v6.getAttribute("title")).toBe("[2001:db8::1]:8333");
    expect(v6.closest("aside")?.className).toContain("overflow-hidden");
    fireEvent.click(screen.getByText("1.2.3.4:50001"));
    expect(onActivateNode).toHaveBeenCalledWith(7);
  });

  it("sliver items render native buttons inside li with aria-current on the active node and full endpoint accessible names", () => {
    const onActivateNode = vi.fn();
    const onionIp = "abcdefghijklmnop1234567890abcdefghijklmnopqrstuvwxyz1234.onion";
    const visited = [
      { id: 1, ip: "1.2.3.4", port: 8333 },
      { id: 8, ip: onionIp, port: 8333 },
    ];
    render(
      <NodeDetailDrawer
        nodeId={NODE.id}
        onOpenChange={() => {}}
        detailOverride={HOOK_LOADED(NODE)}
        sliverNodes={visited}
        onActivateNode={onActivateNode}
      />,
    );

    const activeBtn = screen.getByRole("button", { name: "1.2.3.4:8333" });
    const onionBtn = screen.getByRole("button", { name: `${onionIp}:8333` });

    expect(activeBtn.tagName).toBe("BUTTON");
    expect(activeBtn.getAttribute("type")).toBe("button");
    expect(activeBtn.closest("li")).toBeTruthy();
    expect(activeBtn.getAttribute("aria-current")).toBe("true");
    expect(onionBtn.getAttribute("aria-current")).toBeNull();
    expect(onionBtn.closest("li")).toBeTruthy();

    fireEvent.click(onionBtn);
    expect(onActivateNode).toHaveBeenCalledWith(8);
  });

  it("reports the loaded node to the visited history", () => {
    const onNodeLoaded = vi.fn();
    render(
      <NodeDetailDrawer
        nodeId={NODE.id}
        onOpenChange={() => {}}
        detailOverride={HOOK_LOADED(NODE)}
        onNodeLoaded={onNodeLoaded}
      />,
    );
    expect(onNodeLoaded).toHaveBeenCalledWith({ id: NODE.id, ip: NODE.ip, port: NODE.port });
  });

  it("renders EXAMPLE badge in the header when node.is_example is true", () => {
    const exampleNode: NodeDetailOut = { ...NODE, ip: "192.0.2.7", is_example: true };
    render(
      <NodeDetailDrawer
        nodeId={exampleNode.id}
        onOpenChange={() => {}}
        detailOverride={HOOK_LOADED(exampleNode)}
      />,
    );
    const header = screen.getByTestId("drawer-header");
    expect(header.dataset.example).toBe("true");
    expect(screen.getByText("EXAMPLE")).toBeTruthy();
  });

  it("does not render EXAMPLE badge when node.is_example is false", () => {
    render(
      <NodeDetailDrawer
        nodeId={NODE.id}
        onOpenChange={() => {}}
        detailOverride={HOOK_LOADED(NODE)}
      />,
    );
    const header = screen.getByTestId("drawer-header");
    expect(header.dataset.example).toBeUndefined();
    expect(screen.queryByText("EXAMPLE")).toBeNull();
  });

  it("renders DEV pill when is_dev_version is true", () => {
    const dev: NodeDetailOut = { ...NODE, is_dev_version: true };
    render(
      <NodeDetailDrawer
        nodeId={dev.id}
        onOpenChange={() => {}}
        detailOverride={HOOK_LOADED(dev)}
      />,
    );
    expect(screen.getByText("DEV")).toBeTruthy();
  });

  it("does not render DEV pill when is_dev_version is false", () => {
    render(
      <NodeDetailDrawer
        nodeId={NODE.id}
        onOpenChange={() => {}}
        detailOverride={HOOK_LOADED(NODE)}
      />,
    );
    expect(screen.queryByText("DEV")).toBeNull();
  });

  it("renders one Pill per tag, including reserved TOR/BITCOIN", () => {
    const torNode: NodeDetailOut = { ...NODE, tags: ["bitcoin", "tor"] };
    render(
      <NodeDetailDrawer
        nodeId={torNode.id}
        onOpenChange={() => {}}
        detailOverride={HOOK_LOADED(torNode)}
      />,
    );
    const header = screen.getByTestId("drawer-header");
    expect(header.querySelector('[data-pill-kind="BITCOIN"]')).toBeTruthy();
    expect(header.querySelector('[data-pill-kind="TOR"]')).toBeTruthy();
  });

  it("renders a generic TAG pill for unknown tag names", () => {
    const node: NodeDetailOut = { ...NODE, tags: ["custom-fork"] };
    render(
      <NodeDetailDrawer
        nodeId={node.id}
        onOpenChange={() => {}}
        detailOverride={HOOK_LOADED(node)}
      />,
    );
    const header = screen.getByTestId("drawer-header");
    const tag = header.querySelector('[data-pill-kind="TAG"]');
    expect(tag).toBeTruthy();
    expect(tag?.textContent).toBe("CUSTOM-FORK");
  });

  it("renders a RISK pill whose label is the severity uppercased", () => {
    render(
      <NodeDetailDrawer
        nodeId={EXPOSED_NODE.id}
        onOpenChange={() => {}}
        detailOverride={HOOK_LOADED(EXPOSED_NODE)}
      />,
    );
    const header = screen.getByTestId("drawer-header");
    const risk = header.querySelector('[data-pill-kind="RISK"]');
    expect(risk).toBeTruthy();
    expect(risk?.textContent).toBe("CRITICAL");
  });

  it("subtitle shows version + locality and omits the MaxMind suffix when countries match", () => {
    const node: NodeDetailOut = {
      ...NODE,
      version: "Satoshi:29.0.0",
      city: "Reston",
      subdivision: "Virginia",
      country_code: "US",
      country_name: "United States",
      geo_country_code: "US",
      geo_country_name: "United States",
    };
    render(
      <NodeDetailDrawer
        nodeId={node.id}
        onOpenChange={() => {}}
        detailOverride={HOOK_LOADED(node)}
      />,
    );
    const subtitle = screen.getByTestId("drawer-subtitle").textContent ?? "";
    expect(subtitle).toContain("Satoshi:29.0.0");
    expect(subtitle).toContain("Reston, Virginia, United States");
    expect(subtitle).not.toContain("MM:");
  });

  it("subtitle appends the MaxMind suffix when Shodan and MaxMind disagree", () => {
    const node: NodeDetailOut = {
      ...NODE,
      version: "Satoshi:29.0.0",
      country_code: "DE",
      country_name: "Germany",
      geo_country_code: "FR",
      geo_country_name: "France",
    };
    render(
      <NodeDetailDrawer
        nodeId={node.id}
        onOpenChange={() => {}}
        detailOverride={HOOK_LOADED(node)}
      />,
    );
    const subtitle = screen.getByTestId("drawer-subtitle").textContent ?? "";
    expect(subtitle).toContain("(MM: France)");
  });

  it("first-seen segment is omitted when first_seen is null", () => {
    render(
      <NodeDetailDrawer
        nodeId={NODE.id}
        onOpenChange={() => {}}
        detailOverride={HOOK_LOADED(NODE)}
      />,
    );
    expect(screen.queryByTestId("drawer-first-seen")).toBeNull();
    expect(screen.getByTestId("drawer-last-seen").textContent).toContain("2026-04-26");
  });

  it("first-seen segment renders alongside last-seen when present", () => {
    const node: NodeDetailOut = {
      ...NODE,
      first_seen: "2025-11-12T08:30:00Z",
    };
    render(
      <NodeDetailDrawer
        nodeId={node.id}
        onOpenChange={() => {}}
        detailOverride={HOOK_LOADED(node)}
      />,
    );
    expect(screen.getByTestId("drawer-first-seen").textContent).toContain("2025-11-12");
    expect(screen.getByTestId("drawer-last-seen").textContent).toContain("2026-04-26");
  });

  it("renders a banner card with the raw banner inside a <pre>", () => {
    const node: NodeDetailOut = {
      ...NODE,
      banner: "Bitcoin:\n  User-Agent: /Satoshi:29.3.0/\n  Lastblock: 942053",
    };
    render(
      <NodeDetailDrawer
        nodeId={node.id}
        onOpenChange={() => {}}
        detailOverride={HOOK_LOADED(node)}
      />,
    );
    const banner = screen.getByTestId("card-banner");
    const pre = screen.getByTestId("banner-pre");
    expect(banner).toBeTruthy();
    expect(pre.tagName).toBe("PRE");
    expect(pre.textContent).toContain("/Satoshi:29.3.0/");
    expect(pre.textContent).toContain("Lastblock: 942053");
  });

  it("does not render a banner card when banner is null", () => {
    render(
      <NodeDetailDrawer
        nodeId={NODE.id}
        onOpenChange={() => {}}
        detailOverride={HOOK_LOADED(NODE)}
      />,
    );
    expect(screen.queryByTestId("card-banner")).toBeNull();
  });

  it("host card renders only the rows whose source field is non-null", () => {
    const node: NodeDetailOut = {
      ...NODE,
      asn: "AS22773",
      asn_name: "Cox Communications",
      country_name: "United States",
      city: "Reston",
      subdivision: "Virginia",
      geo_country_code: null,
      geo_country_name: null,
      isp: null,
      org: null,
      hostname: null,
      latitude: null,
      longitude: null,
    };
    render(
      <NodeDetailDrawer
        nodeId={node.id}
        onOpenChange={() => {}}
        detailOverride={HOOK_LOADED(node)}
        initialTab="host"
      />,
    );
    const host = screen.getByTestId("card-host");
    expect(host.textContent).toContain("AS22773");
    expect(host.textContent).toContain("Cox Communications");
    expect(host.textContent).toContain("Reston, Virginia, United States");
    expect(host.querySelector('[data-testid="host-row-isp"]')).toBeNull();
    expect(host.querySelector('[data-testid="host-row-org"]')).toBeNull();
    expect(host.querySelector('[data-testid="host-row-hostname"]')).toBeNull();
    expect(host.querySelector('[data-testid^="host-row-geo-maxmind"]')).toBeNull();
  });

  it("host card renders the empty-state message when every source field is null", () => {
    const node: NodeDetailOut = {
      ...NODE,
      asn: null,
      asn_name: null,
      country_code: null,
      country_name: null,
      city: null,
      subdivision: null,
      geo_country_code: null,
      geo_country_name: null,
      isp: null,
      org: null,
      hostname: null,
      latitude: null,
      longitude: null,
    };
    render(
      <NodeDetailDrawer
        nodeId={node.id}
        onOpenChange={() => {}}
        detailOverride={HOOK_LOADED(node)}
        initialTab="host"
      />,
    );
    const host = screen.getByTestId("card-host");
    expect(host.textContent).toContain("· no host metadata available");
  });

  it("host, sightings and reputation are separate tabs; host has no count", () => {
    render(
      <NodeDetailDrawer
        nodeId={NODE.id}
        onOpenChange={() => {}}
        detailOverride={HOOK_LOADED(NODE)}
      />,
    );
    const labels = screen.getAllByRole("tab").map((t) => t.textContent?.trim().toLowerCase());
    expect(labels.slice(2)).toEqual(["host", "sightings", "reputation"]);
    expect(screen.queryByTestId("tab-count-host")).toBeNull();
  });

  it("host tab holds only host metadata", () => {
    render(
      <NodeDetailDrawer
        nodeId={NODE.id}
        onOpenChange={() => {}}
        detailOverride={HOOK_LOADED({
          ...NODE,
          sightings: [{ source: "bitnodes", first_seen: "2026-12-01T00:00:00", last_seen: "2026-12-15T00:00:00" }],
        })}
        initialTab="host"
      />,
    );
    expect(screen.getByTestId("card-host")).toBeTruthy();
    expect(screen.queryByTestId("card-sightings")).toBeNull();
    expect(screen.queryByTestId("card-reputation")).toBeNull();
  });

  describe("sightings tab", () => {
    it("lists each source", () => {
      render(
        <NodeDetailDrawer
          nodeId={NODE.id}
          onOpenChange={() => {}}
          detailOverride={HOOK_LOADED({
            ...NODE,
            sightings: [{ source: "bitnodes", first_seen: "2026-12-01T00:00:00", last_seen: "2026-12-15T00:00:00" }],
          })}
          initialTab="sightings"
        />,
      );
      expect(screen.getByTestId("sighting-bitnodes")).toBeTruthy();
    });

    it("shows an empty state when no source saw the node", () => {
      render(
        <NodeDetailDrawer
          nodeId={NODE.id}
          onOpenChange={() => {}}
          detailOverride={HOOK_LOADED({ ...NODE, sightings: [] })}
          initialTab="sightings"
        />,
      );
      expect(screen.getByTestId("card-sightings").textContent).toContain("no P2P sightings");
    });
  });

  it("L402 button click reaches fetchL402Example and surfaces the challenge note", async () => {
    const fetchMock = vi.fn().mockResolvedValue(
      new Response(JSON.stringify({ error: "l402_pending" }), {
        status: 402,
        headers: {
          "content-type": "application/json",
          "www-authenticate": 'L402 macaroon="m", invoice="i"',
        },
      }),
    );
    vi.stubGlobal("fetch", fetchMock);

    render(
      <NodeDetailDrawer
        nodeId={NODE.id}
        onOpenChange={() => {}}
        detailOverride={HOOK_LOADED(NODE)}
      />,
    );
    fireEvent.click(screen.getByTestId("drawer-l402-button"));
    const note = await screen.findByTestId("drawer-l402-note");
    expect(note.textContent).toContain("l402 not yet available");

    vi.unstubAllGlobals();
  });

  describe("reputation card", () => {
    const REP = {
      abuse_confidence_score: 82,
      abuse_total_reports: 41,
      abuse_last_reported_at: "2026-09-30T10:00:00",
      blocklists: ["feodo", "spamhaus_drop"],
      reputation_enriched_at: "2026-10-01T10:00:00",
      stale: false,
      sources: { abuseipdb: "ok", blocklists: "ok" },
    };

    function renderWith(reputation: NodeDetailOut["reputation"]) {
      render(
        <NodeDetailDrawer
          nodeId={NODE.id}
          onOpenChange={() => {}}
          detailOverride={HOOK_LOADED({ ...NODE, reputation })}
          initialTab="reputation"
        />,
      );
    }

    it("is absent when the node was never enriched", () => {
      renderWith(null);
      expect(screen.queryByTestId("card-reputation")).toBeNull();
      expect(screen.getByTestId("card-reputation-empty").textContent).toContain("not enriched yet");
    });

    it("is absent when every source failed (row exists but carries no data)", () => {
      renderWith({
        abuse_confidence_score: null,
        abuse_total_reports: null,
        abuse_last_reported_at: null,
        blocklists: null,
        reputation_enriched_at: null,
        stale: true,
        sources: { abuseipdb: "error", blocklists: "error" },
      });
      expect(screen.queryByTestId("card-reputation")).toBeNull();
      expect(screen.getByTestId("card-reputation-empty").textContent).toContain("not enriched yet");
    });

    it("renders an alert pill for a high abuse score", () => {
      renderWith(REP);
      const pill = screen
        .getByTestId("reputation-row-abuse-score")
        .querySelector('[data-pill-kind="ABUSE"]')!;
      expect(pill.textContent).toBe("82");
      expect(pill.className).toContain("text-alert");
      expect(pill.className).toContain("bg-alert-bg");
    });

    it("renders a warn pill for a medium score", () => {
      renderWith({ ...REP, abuse_confidence_score: 30 });
      const warn = screen.getByTestId("card-reputation").querySelector('[data-pill-kind="ABUSE"]')!;
      expect(warn.className).toContain("text-warn");
    });

    it("renders an ok pill below 25", () => {
      renderWith({ ...REP, abuse_confidence_score: 3 });
      const ok = screen.getByTestId("card-reputation").querySelector('[data-pill-kind="ABUSE"]')!;
      expect(ok.className).toContain("text-ok");
    });

    it("renders one BLOCKLIST pill per hit", () => {
      renderWith(REP);
      const pills = screen
        .getByTestId("reputation-row-blocklists")
        .querySelectorAll('[data-pill-kind="BLOCKLIST"]');
      expect(Array.from(pills).map((p) => p.textContent)).toEqual(["feodo", "spamhaus_drop"]);
    });

    it("links each blocklist pill to its public lookup page in a new tab", () => {
      renderWith({ ...REP, blocklists: ["spamhaus_drop", "tor_exit", "firehol_level1"] });
      const spamhaus = screen.getByTestId("blocklist-link-spamhaus_drop");
      expect(spamhaus.getAttribute("href")).toBe(
        "https://check.spamhaus.org/results/?query=1.2.3.4",
      );
      expect(spamhaus.getAttribute("target")).toBe("_blank");
      expect(spamhaus.getAttribute("rel")).toBe("noopener noreferrer");
      expect(screen.getByTestId("blocklist-link-tor_exit").getAttribute("href")).toBe(
        "https://metrics.torproject.org/rs.html#search/1.2.3.4",
      );
      expect(screen.getByTestId("blocklist-link-firehol_level1").getAttribute("href")).toBe(
        "https://iplists.firehol.org/?ipset=firehol_level1",
      );
    });

    it("renders an unknown list id as a plain pill without a link", () => {
      renderWith({ ...REP, blocklists: ["some_future_list"] });
      const row = screen.getByTestId("reputation-row-blocklists");
      expect(row.querySelector("a")).toBeNull();
      expect(row.querySelector('[data-pill-kind="BLOCKLIST"]')!.textContent).toBe("some_future_list");
    });

    it("blocklist-only enrichment shows only BLOCKLISTS and ENRICHED rows", () => {
      renderWith({
        ...REP,
        abuse_confidence_score: null,
        abuse_total_reports: null,
        abuse_last_reported_at: null,
        blocklists: [],
      });
      const card = screen.getByTestId("card-reputation");
      expect(card.querySelector('[data-testid="reputation-row-abuse-score"]')).toBeNull();
      expect(card.querySelector('[data-testid="reputation-row-reports"]')).toBeNull();
      expect(screen.getByTestId("reputation-row-blocklists").textContent).toContain("none");
      expect(screen.getByTestId("reputation-row-enriched")).toBeTruthy();
    });

    it("shows the stale hint when the data is stale", () => {
      renderWith({ ...REP, stale: true });
      const row = screen.getByTestId("reputation-row-enriched");
      expect(row.textContent).toContain("· data may be stale");
      expect(row.querySelector(".text-warn")).not.toBeNull();
    });

    it("omits the stale hint for fresh data", () => {
      renderWith(REP);
      expect(screen.getByTestId("reputation-row-enriched").textContent).not.toContain("stale");
    });
  });

  describe("public mode (gated fields absent)", () => {
    // Anonymous responses omit the Shodan/reputation fields entirely.
    const PUBLIC_NODE: NodeDetailOut = {
      ...NODE,
      banner: undefined,
      open_ports: undefined,
      vulns: undefined,
      cpe: undefined,
      os_info: undefined,
      isp: undefined,
      org: undefined,
      cves: undefined,
      cve_count: undefined,
      top_cve: undefined,
      reputation: undefined,
      risk_level: undefined,
      is_vulnerable: undefined,
      city: undefined,
      subdivision: undefined,
      latitude: undefined,
      longitude: undefined,
    };

    it("shows country and ASN but no precise location or risk pill", () => {
      const node: NodeDetailOut = {
        ...PUBLIC_NODE,
        asn: "AS22773",
        asn_name: "Cox Communications",
        country_name: "United States",
      };
      render(
        <NodeDetailDrawer
          nodeId={node.id}
          onOpenChange={() => {}}
          detailOverride={HOOK_LOADED(node)}
          initialTab="host"
        />,
      );
      const host = screen.getByTestId("card-host");
      expect(host.textContent).toContain("AS22773");
      expect(host.textContent).toContain("United States");
      expect(host.textContent).not.toContain("LAT/LON");
      expect(document.querySelector('[data-pill-kind="RISK"]')).toBeNull();
    });

    it("ports tab shows the risk-token note instead of the ports grid", () => {
      render(
        <NodeDetailDrawer
          nodeId={PUBLIC_NODE.id}
          onOpenChange={() => {}}
          detailOverride={HOOK_LOADED(PUBLIC_NODE)}
        />,
      );
      const card = screen.getByTestId("card-ports");
      expect(card.textContent).toContain("require a risk token");
      expect(card.textContent).not.toContain("bitcoin");
    });

    it("tab counts show a dash for gated fields, never a false zero", () => {
      render(
        <NodeDetailDrawer
          nodeId={PUBLIC_NODE.id}
          onOpenChange={() => {}}
          detailOverride={HOOK_LOADED(PUBLIC_NODE)}
        />,
      );
      expect(screen.getByTestId("tab-count-ports").textContent).toBe("—");
      expect(screen.getByTestId("tab-count-vulns").textContent).toBe("—");
    });

    it("sightings tab says the field is gated, not empty", () => {
      render(
        <NodeDetailDrawer
          nodeId={PUBLIC_NODE.id}
          onOpenChange={() => {}}
          detailOverride={HOOK_LOADED({ ...PUBLIC_NODE, sightings: undefined })}
          initialTab="sightings"
        />,
      );
      const card = screen.getByTestId("card-sightings");
      expect(card.textContent).toContain("require a risk token");
      expect(card.textContent).not.toContain("no P2P sightings");
    });

    it("hides the banner and reputation cards", () => {
      render(
        <NodeDetailDrawer
          nodeId={PUBLIC_NODE.id}
          onOpenChange={() => {}}
          detailOverride={HOOK_LOADED(PUBLIC_NODE)}
          initialTab="reputation"
        />,
      );
      expect(screen.queryByTestId("card-banner")).toBeNull();
      expect(screen.queryByTestId("card-reputation")).toBeNull();
      expect(screen.getByTestId("card-reputation-empty").textContent).toContain("risk token");
    });
  });

  describe("token mode, host never Shodan-scanned", () => {
    // With a token the fields are present but null: the node is known only
    // from peer sightings, so there is no host-scan data to show.
    const UNSCANNED_NODE: NodeDetailOut = {
      ...NODE,
      open_ports: null,
      vulns: null,
      cpe: null,
      isp: null,
      org: null,
    };

    it("ports tab says so instead of claiming zero open ports", () => {
      render(
        <NodeDetailDrawer
          nodeId={UNSCANNED_NODE.id}
          onOpenChange={() => {}}
          detailOverride={HOOK_LOADED(UNSCANNED_NODE)}
        />,
      );
      expect(screen.getByTestId("card-ports").textContent).toContain(
        "not scanned by Shodan yet",
      );
      expect(screen.getByTestId("tab-count-ports").textContent).toBe("—");
    });

    it("a scanned host with no recorded ports still shows the empty state", () => {
      render(
        <NodeDetailDrawer
          nodeId={UNSCANNED_NODE.id}
          onOpenChange={() => {}}
          detailOverride={HOOK_LOADED({ ...UNSCANNED_NODE, open_ports: [] })}
        />,
      );
      expect(screen.getByTestId("card-ports").textContent).toContain(
        "no open ports recorded",
      );
      expect(screen.getByTestId("tab-count-ports").textContent).toBe("0");
    });
  });
});
