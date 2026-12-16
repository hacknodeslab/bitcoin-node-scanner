/**
 * TypeScript shapes matching the FastAPI response models in `src/web/routers/`.
 * Keep these in sync with the Pydantic models. A future change can autogenerate
 * them from `/openapi.json`; for now, hand-maintained.
 */

export type RiskLevel = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW";

/** One risk-classification flag, e.g. `blocklisted` with confidence `high`. */
export interface RiskFlagOut {
  name: string;
  confidence: string;
  detail: string | null;
}

export interface CVESummary {
  cve_id: string;
  severity: string;
  cvss_score: number | null;
}

export interface CVELink {
  cve_id: string;
  severity: string;
  cvss_score: number | null;
  description: string | null;
  detected_at: string | null;
  detected_version: string | null;
  resolved_at: string | null;
}

/** Address network of a node (peer sightings). */
export type NodeNetwork = "ipv4" | "ipv6" | "onion" | "i2p" | "cjdns";

/** One peer source's first/last P2P handshake with a node. */
export interface SightingOut {
  source: string;
  first_seen: string;
  last_seen: string;
}

export interface NodeOut {
  id: number;
  /** IPv4, IPv6, or an onion v3 / I2P b32 address. */
  ip: string;
  port: number;
  network?: NodeNetwork | null;
  version: string | null;
  user_agent: string | null;
  /** Implementation from the user-agent: core | knots | btcd | bcoin | other (#132). */
  client?: "core" | "knots" | "btcd" | "bcoin" | "other" | null;
  protocol_version: number | null;
  services: string | null;
  /**
   * Gated per-IP risk summary and precise location — present only with a
   * risk token (`RISK_ACCESS_TOKENS`). Absent on the public dashboard.
   */
  risk_level?: RiskLevel | null;
  is_vulnerable?: boolean;
  city?: string | null;
  subdivision?: string | null;
  latitude?: number | null;
  longitude?: number | null;
  is_dev_version: boolean;
  is_example: boolean;
  country_code: string | null;
  country_name: string | null;
  asn: string | null;
  asn_name: string | null;
  geo_country_code: string | null;
  geo_country_name: string | null;
  first_seen: string | null;
  last_seen: string | null;
  /** Newest P2P handshake seen by a peer source; null if only Shodan saw it. */
  last_reachable_at?: string | null;
  hostname: string | null;
  tags: string[] | null;
  /**
   * Gated Shodan enrichment — present only when the request's `X-API-Key`
   * belongs to the backend `RISK_ACCESS_TOKENS`. Absent on the public
   * dashboard; do not assume they exist.
   */
  banner?: string | null;
  os_info?: string | null;
  isp?: string | null;
  org?: string | null;
  open_ports?: unknown[] | null;
  vulns?: string[] | null;
  cpe?: string[] | null;
  /**
   * Gated exploitability fields — present only when the request's
   * `X-API-Key` belongs to the backend `RISK_ACCESS_TOKENS`. Absent on the
   * public dashboard; do not assume they exist.
   */
  has_exposed_rpc?: boolean;
  cve_count?: number;
  top_cve?: CVESummary | null;
  /**
   * Gated risk-classification fields — present only when the request's
   * `X-API-Key` belongs to the backend `RISK_ACCESS_TOKENS`. Absent on the
   * public dashboard; do not assume they exist.
   */
  risk_flags?: RiskFlagOut[] | null;
  risk_score?: number | null;
  risk_details?: Record<string, unknown> | null;
  risk_updated_at?: string | null;
}

/** Passive IP reputation (AbuseIPDB score + public blocklist hits). */
export interface ReputationOut {
  abuse_confidence_score: number | null;
  abuse_total_reports: number | null;
  abuse_last_reported_at: string | null;
  /** Matched blocklist ids; `[]` = checked and clean, null = never checked. */
  blocklists: string[] | null;
  reputation_enriched_at: string | null;
  stale: boolean;
  sources: Record<string, string>;
}

export interface NodeDetailOut extends NodeOut {
  /** Gated with the other exploitability fields — absent without a risk token. */
  cves?: CVELink[];
  /** null when the IP has never been enriched. */
  reputation?: ReputationOut | null;
  /** Per-source P2P sightings, newest first. */
  sightings?: SightingOut[];
}

export interface NodeGeoOut {
  id: number;
  ip: string;
  country_code: string | null;
  country_name: string | null;
  geo_country_code: string | null;
  geo_country_name: string | null;
  asn: string | null;
  asn_name: string | null;
  /** Gated precise location (risk token only). */
  city?: string | null;
  subdivision?: string | null;
  latitude?: number | null;
  longitude?: number | null;
}

/** `fresh`: only nodes reachable within `fresh_rule.reachable_hours` or scanned within `fresh_rule.scanned_days`. */
export type StatsScope = "fresh" | "all";

/** The fresh rule's windows (src/node_freshness.py). */
export interface FreshRule {
  reachable_hours: number;
  scanned_days: number;
}

export interface StatsOut {
  /** Scope the node counts were computed in (stale_count is the nodes left out either way). */
  scope?: StatsScope;
  fresh_rule?: FreshRule;
  total_nodes: number;
  by_risk_level: Partial<Record<RiskLevel, number>>;
  by_country: Record<string, number>;
  vulnerable_nodes_count: number;
  exposed_count: number;
  stale_count: number;
  tor_count: number;
  ok_count: number;
  stale_threshold_days: number;
  /** Nodes per network (ipv4/ipv6/onion/i2p/cjdns). */
  by_network?: Record<string, number>;
  /** Nodes a peer source saw answer within `reachable_window_hours`. */
  reachable_count?: number;
  reachable_window_hours?: number;
  last_scan_at: string | null;
  commit: string | null;
}

export type ScanStatus = "pending" | "running" | "completed" | "failed";

export interface ScanJobOut {
  job_id: string;
  status: ScanStatus;
  started_at: string | null;
  finished_at: string | null;
  result_summary: Record<string, unknown> | null;
}

export interface CVEEntryOut {
  cve_id: string;
  published: string | null;
  last_modified: string | null;
  severity: string;
  cvss_score: number | null;
  description: string | null;
  affected_versions: string[] | null;
  fetched_at: string;
  affected_node_count: number;
  /** nvd | bitcoincore | both — matches the cve-exposure advisories-only default. */
  source: string;
  /** bitcoincore.org advisory page when advisory-sourced; the NVD detail
      page may not exist for those entries. */
  advisory_url: string | null;
}

export interface VulnerabilitiesOut {
  total: number;
  items: CVEEntryOut[];
}

export interface AffectedNodeOut {
  id: number;
  ip: string;
  port: number;
  version: string | null;
  risk_level: RiskLevel | null;
  country_name: string | null;
  last_seen: string | null;
}

export interface AffectedNodesOut {
  cve_id: string;
  total: number;
  nodes: AffectedNodeOut[];
}

export interface NostrRelayOut {
  host: string;
  verdict: string;
  providers: string[];
  ips: string[];
  error: string | null;
  last_seen: string | null;
}

export interface NostrStatsOut {
  total: number;
  resolved: number;
  behind_any_cdn: number;
  behind_cdn_pct: number;
  /** Counts keyed by verdict (provider name, '+'-joined combo, direct, dns_error, skipped). */
  counts: Record<string, number>;
  /** Per-provider counts, derived server-side (combos counted once per provider). */
  providers: Record<string, number>;
  started_at: string | null;
}

export interface NostrRelayListParams {
  verdict?: string;
  provider?: string;
  behind_cdn?: boolean;
  limit?: number;
  offset?: number;
}

export interface CsrfTokenOut {
  csrfToken: string;
}

export interface NodeListParams {
  risk_level?: RiskLevel;
  country?: string;
  exposed?: boolean;
  tor?: boolean;
  is_example?: boolean;
  sort_by?: string;
  sort_dir?: "asc" | "desc";
  limit?: number;
  offset?: number;
  port?: number;
  ip?: string;
  /** Only nodes whose IP is on at least one public blocklist (true only). Gated: 401 without a risk token. */
  blocklisted?: boolean;
  /** Only nodes whose IP is on this blocklist id. Gated: 401 without a risk token. */
  blocklist?: string;
  /** Only nodes whose IP has an AbuseIPDB confidence score >= this (0-100). Gated: 401 without a risk token. */
  abuse_min?: number;
  /** Only nodes whose IP has at least one AbuseIPDB report (true only). Gated: 401 without a risk token. */
  reported?: boolean;
  /** Comma-separated networks: ipv4, ipv6, onion, i2p, cjdns. */
  network?: string;
  /** Comma-separated implementations: core, knots, btcd, bcoin, other (#132). */
  client?: string;
  /** Only nodes with an active link to this CVE / advisory id (#83). Gated: 401 without a risk token. */
  cve?: string;
  /** Only nodes a peer source saw answer within this many hours (1-720). */
  reachable_within_hours?: number;
  /** Only fresh nodes (reachable within PEER_FRESH_HOURS or scanned within STALE_THRESHOLD_DAYS). `true` only. */
  fresh?: true;
  /**
   * Gated: only nodes whose risk-classification score is >= this (0-100).
   * Returns 401 unless the request carries a risk token.
   */
  risk_min?: number;
}

/**
 * Discriminated result of `fetchProtected`. Callers branch on `kind`:
 *   - `ok`: 2xx response, `data` is the parsed JSON body
 *   - `l402-challenge`: 402 with `WWW-Authenticate: L402 macaroon=..., invoice=...`
 */
export type ProtectedResult<T> =
  | { kind: "ok"; data: T }
  | { kind: "l402-challenge"; macaroon: string; invoice: string };

/* --- time-series-phase-2: aggregated series ------------------------------ */

/** GET /stats/series — one typed counter per day. */
export interface SeriesPoint {
  date: string; // YYYY-MM-DD (UTC)
  value: number;
}

export interface SeriesOut {
  metric: string;
  days: number;
  points: SeriesPoint[];
}

/** GET /stats/series/maps — one payload map (key → count) per day. */
export interface MapSeriesPoint {
  date: string;
  values: Record<string, number>;
}

export interface MapsSeriesOut {
  name: string;
  days: number;
  attribution: string[];
  points: MapSeriesPoint[];
}

/** GET /stats/series/cve-exposure — affected share of reachable Core nodes. */
export interface CveExposurePoint {
  date: string;
  /** null when the day has no reachable Core node with a known version. */
  affected_pct: number | null;
  reachable_core: number;
}

export interface CveExposureOut {
  cve: string;
  published: string | null;
  source: string;
  advisory_url: string | null;
  /** First Bitcoin Core release with the fix, from the advisory timeline (#80). */
  fix_released?: string | null;
  /** Structured ranges; legacy catalog rows may hold raw CPE 2.3 strings. */
  affected_ranges: (Record<string, unknown> | string)[];
  matchable: boolean;
  /** max(cve_entries.fetched_at): pins the catalog the series derives from. */
  catalog_version: string | null;
  warning: string | null;
  /** Implementation the series is restricted to (#134); null = all. */
  client?: "core" | "knots" | null;
  /** Knots fixed this CVE on a base Core lists as affected (#134). */
  knots_fix?: { fixed_from: string; applied_from: string | null } | null;
  points: CveExposurePoint[];
}

/** GET /stats/snapshots — bulk export of full daily rows (aggregates only). */
export interface SnapshotRowOut {
  date: string;
  nodes_total: number;
  fresh_7d: number;
  reachable_48h: number;
  net_ipv4: number;
  net_ipv6: number;
  net_onion: number;
  net_i2p: number;
  net_cjdns: number;
  risk_critical: number;
  risk_high: number;
  risk_medium: number;
  risk_low: number;
  vulnerable_count: number;
  rpc_verified_count: number;
  dev_version_count: number;
  blocklisted_count: number;
  churn_new: number;
  payload: Record<string, unknown>;
}

export interface SnapshotsExportOut {
  snapshots: SnapshotRowOut[];
  attribution: string[];
}
