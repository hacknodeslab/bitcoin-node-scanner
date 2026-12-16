/**
 * Bridge between the query-bar grammar (key=value tokens) and the
 * NodeListParams shape consumed by `useNodes`.
 *
 * The grammar is closed: only `risk`, `country`, `exposed`, `tor`, `example`,
 * `port`, `ip`, `blocklisted`, `blocklist`, `abuse_min`, `reported`,
 * `network` (ipv4|ipv6|onion|i2p|cjdns, comma-separated), `client`
 * (core|knots|btcd|bcoin|other, comma-separated), `cve` (a CVE or BCADV id;
 * gated) and `reachable`
 * (hours, 1-720) and `fresh` (`true` = the default fresh-only scope, `all` /
 * `false` = every node) are accepted. A bare IP is shorthand for `ip=<addr>`; other bare words warn. Unknown keys produce diagnostics but are not silently
 * dropped — `tokensToFilters` returns a `warnings` array so the UI can
 * surface them inline if it wants.
 */
import { looksLikeIp, rawQueryPieces, splitQuery, type QueryToken } from "@/components/ui/QueryBar";
import type { NodeListParams, RiskLevel } from "@/lib/api/types";
import { BLOCKLIST_IDS, isBlocklistId } from "@/lib/blocklists";

export type ExplorerFilters = Pick<
  NodeListParams,
  | "risk_level"
  | "country"
  | "exposed"
  | "tor"
  | "is_example"
  | "port"
  | "ip"
  | "blocklisted"
  | "blocklist"
  | "abuse_min"
  | "reported"
  | "network"
  | "client"
  | "cve"
  | "reachable_within_hours"
  // Merged in by the Explorer from the parsed `scope` (fresh by default).
  | "fresh"
  // Not part of the query-bar grammar — merged in by the Explorer from the
  // `risk: min <score>` palette command's lifted state.
  | "risk_min"
>;

export type Scope = "fresh" | "all";

export interface ParseResult {
  filters: ExplorerFilters;
  warnings: string[];
  /** `fresh` unless the query says `fresh=all` (openspec dashboard-fresh-by-default).
   * With several `fresh=` tokens the last valid one wins; invalid ones only warn. */
  scope: Scope;
}

const VALID_RISK = new Set<RiskLevel>(["CRITICAL", "HIGH", "MEDIUM", "LOW"]);
const VALID_NETWORKS = ["ipv4", "ipv6", "onion", "i2p", "cjdns"];
const VALID_CLIENTS = ["core", "knots", "btcd", "bcoin", "other"];
const CVE_ID_RE = /^(CVE-\d{4}-\d{4,7}|BCADV-\d{8}-[0-9a-f]{5})$/i;
const OVERLAY_ADDR_RE = /^([a-z2-7]{56}\.onion|[a-z2-7]{52,56}\.b32\.i2p)$/i;

function parseBool(value: string): boolean | "invalid" {
  const v = value.toLowerCase();
  if (v === "true" || v === "1" || v === "yes") return true;
  if (v === "false" || v === "0" || v === "no") return false;
  return "invalid";
}

export function tokensToFilters(tokens: QueryToken[]): ParseResult {
  const filters: ExplorerFilters = {};
  const warnings: string[] = [];
  let scope: Scope = "fresh";

  for (const t of tokens) {
    switch (t.key.toLowerCase()) {
      case "risk": {
        const v = t.value.toUpperCase() as RiskLevel;
        if (!VALID_RISK.has(v)) {
          warnings.push(`risk=${t.value}: must be CRITICAL|HIGH|MEDIUM|LOW`);
          break;
        }
        filters.risk_level = v;
        break;
      }
      case "country":
        filters.country = t.value;
        break;
      case "exposed": {
        const b = parseBool(t.value);
        if (b === "invalid") {
          warnings.push(`exposed=${t.value}: must be true|false`);
          break;
        }
        filters.exposed = b;
        break;
      }
      case "tor": {
        const b = parseBool(t.value);
        if (b === "invalid") {
          warnings.push(`tor=${t.value}: must be true|false`);
          break;
        }
        if (b === false) {
          warnings.push("tor=false is not supported in v0; omit the filter or use tor=true");
          break;
        }
        filters.tor = true;
        break;
      }
      case "example": {
        const b = parseBool(t.value);
        if (b === "invalid") {
          warnings.push(`example=${t.value}: must be true|false`);
          break;
        }
        filters.is_example = b;
        break;
      }
      case "port": {
        const n = Number(t.value);
        if (!Number.isInteger(n) || n < 1 || n > 65535) {
          warnings.push(`port=${t.value}: must be an integer between 1 and 65535`);
          break;
        }
        filters.port = n;
        break;
      }
      case "ip": {
        const ip = t.value.replace(/^\[|\]$/g, "");
        if (OVERLAY_ADDR_RE.test(ip)) {
          filters.ip = ip.toLowerCase();
          break;
        }
        if (!looksLikeIp(ip)) {
          warnings.push(`ip=${t.value}: must be an IPv4, IPv6, onion or I2P address (exact match)`);
          break;
        }
        filters.ip = ip;
        break;
      }
      case "network": {
        const nets = t.value.toLowerCase().split(",").map((v) => v.trim()).filter(Boolean);
        const bad = nets.filter((n) => !VALID_NETWORKS.includes(n));
        if (nets.length === 0 || bad.length > 0) {
          warnings.push(`network=${t.value}: must be ${VALID_NETWORKS.join("|")} (comma-separated)`);
          break;
        }
        filters.network = nets.join(",");
        break;
      }
      case "client": {
        const clients = t.value.toLowerCase().split(",").map((v) => v.trim()).filter(Boolean);
        const bad = clients.filter((c) => !VALID_CLIENTS.includes(c));
        if (clients.length === 0 || bad.length > 0) {
          warnings.push(`client=${t.value}: must be ${VALID_CLIENTS.join("|")} (comma-separated)`);
          break;
        }
        filters.client = clients.join(",");
        break;
      }
      case "cve": {
        const id = t.value.trim();
        if (!CVE_ID_RE.test(id)) {
          warnings.push(`cve=${t.value}: must be CVE-YYYY-NNNN or BCADV-YYYYMMDD-xxxxx`);
          break;
        }
        // CVE ids are uppercase; BCADV hashes keep their lowercase suffix.
        filters.cve = id.toUpperCase().startsWith("BCADV-")
          ? `BCADV-${id.slice(6, 14)}-${id.slice(15).toLowerCase()}`
          : id.toUpperCase();
        break;
      }
      case "reachable": {
        const n = Number(t.value.replace(/h$/i, ""));
        if (!Number.isInteger(n) || n < 1 || n > 720) {
          warnings.push(`reachable=${t.value}: hours, an integer between 1 and 720`);
          break;
        }
        filters.reachable_within_hours = n;
        break;
      }
      case "fresh": {
        const v = t.value.toLowerCase();
        if (v === "true") {
          scope = "fresh";
        } else if (v === "all" || v === "false") {
          scope = "all";
        } else {
          warnings.push(`fresh=${t.value}: must be true (default) or all`);
        }
        break;
      }
      case "abuse_min": {
        const n = Number(t.value);
        if (!Number.isInteger(n) || n < 0 || n > 100) {
          warnings.push(`abuse_min=${t.value}: must be an integer between 0 and 100`);
          break;
        }
        filters.abuse_min = n;
        break;
      }
      case "reported": {
        const b = parseBool(t.value);
        if (b === "invalid") {
          warnings.push(`reported=${t.value}: must be true`);
          break;
        }
        if (b === false) {
          warnings.push("reported=false is not supported; omit the filter or use reported=true");
          break;
        }
        filters.reported = true;
        break;
      }
      case "blocklisted": {
        const b = parseBool(t.value);
        if (b === "invalid") {
          warnings.push(`blocklisted=${t.value}: must be true`);
          break;
        }
        if (b === false) {
          warnings.push("blocklisted=false is not supported; omit the filter or use blocklisted=true");
          break;
        }
        filters.blocklisted = true;
        break;
      }
      case "blocklist": {
        const id = t.value.toLowerCase();
        if (!isBlocklistId(id)) {
          warnings.push(`blocklist=${t.value}: must be ${BLOCKLIST_IDS.join("|")}`);
          break;
        }
        filters.blocklist = id;
        break;
      }
      default:
        warnings.push(`unknown key: ${t.key}`);
    }
  }

  return { filters, warnings, scope };
}

/**
 * The query with its `fresh=` tokens replaced so it shows `scope`: `fresh=all`
 * is appended for all, nothing for the default fresh scope.
 */
export function withScope(query: string, scope: Scope): string {
  // Drop `fresh=` tokens using the same tokenizer as the parser, so text that
  // merely contains "fresh=" inside another token's value (e.g.
  // `country="a fresh=all"`) is left alone — found by the property tests.
  const rest = rawQueryPieces(query)
    .filter((p) => p.key?.toLowerCase() !== "fresh")
    .map((p) => p.raw)
    .join(" ");
  if (scope === "fresh") return rest;
  return rest ? `${rest} fresh=all` : "fresh=all";
}

export function parseQueryToFilters(input: string): ParseResult {
  const { tokens, bareWords } = splitQuery(input);
  const result = tokensToFilters(tokens);
  for (const word of bareWords) {
    result.warnings.push(`"${word}" ignored: use key=value (e.g. ip=1.2.3.4 or risk=high)`);
  }
  return result;
}

/**
 * Filters the backend only accepts with a risk token (401 otherwise), keyed by
 * the query-bar key that sets each one.
 */
const GATED_FILTER_KEYS: ReadonlyArray<[keyof ExplorerFilters, string]> = [
  ["risk_level", "risk"],
  ["exposed", "exposed"],
  ["blocklisted", "blocklisted"],
  ["blocklist", "blocklist"],
  ["abuse_min", "abuse_min"],
  ["reported", "reported"],
  ["cve", "cve"],
];

/**
 * Without a risk token, drop the gated filters (the request would 401) and
 * explain each one with a warning instead of failing the whole table.
 */
export function withoutGatedFilters(filters: ExplorerFilters): {
  filters: ExplorerFilters;
  warnings: string[];
} {
  const out: ExplorerFilters = { ...filters };
  const warnings: string[] = [];
  for (const [field, key] of GATED_FILTER_KEYS) {
    if (out[field] !== undefined) {
      delete out[field];
      warnings.push(`${key}= requires a risk access token; filter ignored`);
    }
  }
  return { filters: out, warnings };
}
