/**
 * Typed wrappers for `/api/v1/*` endpoints. The wrappers are thin — they
 * forward to `request<T>` with a fixed path and pass query params through.
 */
import { request, requestWithHeaders, setCsrfToken, fetchProtected } from "./client";
import type {
  AffectedNodesOut,
  CsrfTokenOut,
  CveExposureOut,
  MapsSeriesOut,
  NodeDetailOut,
  NodeGeoOut,
  NodeListParams,
  NodeOut,
  NostrRelayListParams,
  NostrRelayOut,
  NostrStatsOut,
  ProtectedResult,
  ScanJobOut,
  SeriesOut,
  SnapshotsExportOut,
  StatsOut,
  StatsScope,
  VulnerabilitiesOut,
} from "./types";

export async function fetchCsrfToken(): Promise<string> {
  const r = await request<CsrfTokenOut>("GET", "/csrf-token");
  setCsrfToken(r.csrfToken);
  return r.csrfToken;
}

export function getStats(scope?: StatsScope): Promise<StatsOut> {
  return request<StatsOut>("GET", "/stats", scope ? { query: { scope } } : {});
}

export function listNodes(params: NodeListParams = {}): Promise<NodeOut[]> {
  return request<NodeOut[]>("GET", "/nodes", { query: { ...params } });
}

/**
 * Same as `listNodes` but returns the parsed `X-Total-Count` header so the
 * caller can render pagination metadata. Total is `null` when the header
 * is absent or unparseable, so callers can degrade gracefully.
 */
export async function listNodesWithTotal(
  params: NodeListParams = {},
): Promise<{ nodes: NodeOut[]; total: number | null }> {
  const { data, headers } = await requestWithHeaders<NodeOut[]>("GET", "/nodes", {
    query: { ...params },
  });
  const raw = headers.get("X-Total-Count");
  const parsed = raw === null ? NaN : Number.parseInt(raw, 10);
  return { nodes: data, total: Number.isFinite(parsed) ? parsed : null };
}

export function listCountries(): Promise<string[]> {
  return request<string[]>("GET", "/nodes/countries");
}

export function getNodeGeo(nodeId: number): Promise<NodeGeoOut> {
  return request<NodeGeoOut>("GET", `/nodes/${nodeId}/geo`);
}

export function getNodeDetail(nodeId: number): Promise<NodeDetailOut> {
  return request<NodeDetailOut>("GET", `/nodes/${nodeId}`);
}

/**
 * Resolves a node by its IP via the `ip=` filter on the node list. Returns
 * the first match or null. (`GET /nodes/by-ip/{ip}` doesn't exist yet —
 * parity debt tracked in D10 — but the list filter is enough and scales.)
 */
export async function getNodeByIp(ip: string): Promise<NodeOut | null> {
  const matches = await listNodes({ ip, limit: 1 });
  return matches[0] ?? null;
}

export function triggerScan(): Promise<ScanJobOut> {
  return request<ScanJobOut>("POST", "/scans");
}

export function getScanJob(jobId: string): Promise<ScanJobOut> {
  return request<ScanJobOut>("GET", `/scans/${jobId}`);
}

export function getVulnerabilities(): Promise<VulnerabilitiesOut> {
  return request<VulnerabilitiesOut>("GET", "/vulnerabilities");
}

export function getAffectedNodes(cveId: string): Promise<AffectedNodesOut> {
  return request<AffectedNodesOut>(
    "GET",
    `/vulnerabilities/${encodeURIComponent(cveId)}/nodes`,
  );
}

export function getNostrStats(): Promise<NostrStatsOut> {
  return request<NostrStatsOut>("GET", "/nostr/stats");
}

/**
 * Paginated Nostr relay list, scoped server-side to the latest scan. Returns
 * the parsed `X-Total-Count` header so the caller can render pagination (null
 * when the header is absent/unparseable).
 */
export async function getNostrRelays(
  params: NostrRelayListParams = {},
): Promise<{ relays: NostrRelayOut[]; total: number | null }> {
  const { data, headers } = await requestWithHeaders<NostrRelayOut[]>("GET", "/nostr/relays", {
    query: { ...params },
  });
  const raw = headers.get("X-Total-Count");
  const parsed = raw === null ? NaN : Number.parseInt(raw, 10);
  return { relays: data, total: Number.isFinite(parsed) ? parsed : null };
}

/**
 * L402-aware example endpoint hit. Drawer's L402 button binds to this in v0;
 * subsequent changes will introduce real premium content endpoints that
 * surface the same discriminated `ProtectedResult`.
 */
export function fetchL402Example(): Promise<ProtectedResult<unknown>> {
  return fetchProtected<unknown>("/l402/example");
}

/* --- time-series-phase-2: aggregated series ------------------------------ */

export function getSeries(metric: string, days = 90): Promise<SeriesOut> {
  return request<SeriesOut>("GET", "/stats/series", {
    query: { metric, days },
  });
}

export function getSeriesMaps(
  name: string,
  days = 90,
  network?: string,
): Promise<MapsSeriesOut> {
  return request<MapsSeriesOut>("GET", "/stats/series/maps", {
    query: { name, days, ...(network ? { network } : {}) },
  });
}

export function getCveExposure(
  cve: string,
  days = 90,
  network?: string,
  client?: "core" | "knots",
): Promise<CveExposureOut> {
  return request<CveExposureOut>("GET", "/stats/series/cve-exposure", {
    query: { cve, days, ...(network ? { network } : {}), ...(client ? { client } : {}) },
  });
}

export function getSnapshotsExport(days = 90): Promise<SnapshotsExportOut> {
  return request<SnapshotsExportOut>("GET", "/stats/snapshots", {
    query: { days },
  });
}
