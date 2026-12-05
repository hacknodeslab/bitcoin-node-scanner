"use client";

import useSWR from "swr";
import { getStats } from "../api/endpoints";
import type { StatsOut, StatsScope } from "../api/types";

/**
 * Aggregate stats. Refreshes every 30s while the tab is foreground; SWR's
 * `refreshWhenHidden: false` (default) gates the interval on visibility,
 * so the hook honours the spec's "background tab pauses refresh" rule
 * without manual `document.visibilityState` plumbing.
 */
export function useStats(scope?: StatsScope) {
  // The scope is part of the SWR key so fresh and all are cached apart.
  const { data, error, isLoading, mutate } = useSWR<StatsOut>(
    scope ? `/api/v1/stats?scope=${scope}` : "/api/v1/stats",
    () => getStats(scope),
    {
      refreshInterval: 30_000,
      revalidateOnFocus: true,
      refreshWhenHidden: false,
      // Keep the other scope's numbers on screen while the new one loads,
      // so the STALE toggle is not unmounted (and keeps keyboard focus).
      keepPreviousData: true,
    },
  );

  return { stats: data, error, isLoading, refresh: mutate };
}
