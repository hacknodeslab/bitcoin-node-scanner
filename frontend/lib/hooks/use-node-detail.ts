"use client";

import useSWR from "swr";
import { ApiError } from "../api/client";
import { getNodeDetail, getNodeGeo } from "../api/endpoints";
import type { NodeDetailOut, NodeGeoOut } from "../api/types";

export interface NodeDetail {
  node: NodeDetailOut;
  geo: NodeGeoOut | null;
}

/**
 * Drawer detail loader, keyed by the node's numeric id (#128). A host with
 * several services is several node rows `(ip, port)`, so an IP does not
 * identify one node. Fetches `/nodes/{id}` (CVE links, gated fields) and
 * `/nodes/{id}/geo`. Returns `null` for `node` when the id is unknown (404).
 */
async function fetchDetail(id: number): Promise<NodeDetail | null> {
  try {
    const [node, geo] = await Promise.all([
      getNodeDetail(id),
      getNodeGeo(id).catch(() => null),
    ]);
    return { node, geo };
  } catch (err) {
    if (err instanceof ApiError && err.status === 404) return null;
    throw err;
  }
}

export function useNodeDetail(id: number | null) {
  const { data, error, isLoading } = useSWR<NodeDetail | null>(
    // Starts with /api/v1/nodes so the risk-token revalidation in Explorer
    // refreshes it too.
    id !== null ? `/api/v1/nodes/${id}/detail` : null,
    id !== null ? () => fetchDetail(id) : null,
  );

  return { detail: data ?? null, error, isLoading };
}
