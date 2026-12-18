"use client";

import useSWR from "swr";
import { getCveExposure, getSeries, getSeriesMaps } from "../api/endpoints";
import type { CveExposureOut, MapsSeriesOut, SeriesOut } from "../api/types";

/**
 * Aggregated daily series (openspec time-series-phase-2). All three endpoints
 * are public aggregates; data changes once per day after the ingestion run,
 * so there is no refresh interval and no focus revalidation either — a window
 * focus (e.g. clicking a selector) must not refetch every card at once.
 */
const NO_FOCUS = { revalidateOnFocus: false } as const;

export function useSeries(metric: string, days = 90) {
  const { data, error, isLoading } = useSWR<SeriesOut>(
    `/api/v1/stats/series?metric=${metric}&days=${days}`,
    () => getSeries(metric, days),
    NO_FOCUS,
  );
  return { series: data, error, isLoading };
}

export function useMapsSeries(name: string, days = 90, network?: string) {
  const { data, error, isLoading } = useSWR<MapsSeriesOut>(
    `/api/v1/stats/series/maps?name=${name}&days=${days}${network ? `&network=${network}` : ""}`,
    () => getSeriesMaps(name, days, network),
    NO_FOCUS,
  );
  return { maps: data, error, isLoading };
}

export function useCveExposure(
  cve: string | null,
  days = 90,
  network?: string,
  client?: "core" | "knots",
) {
  const { data, error, isLoading } = useSWR<CveExposureOut>(
    cve
      ? `/api/v1/stats/series/cve-exposure?cve=${cve}&days=${days}${network ? `&network=${network}` : ""}${client ? `&client=${client}` : ""}`
      : null,
    () => getCveExposure(cve as string, days, network, client),
    // keepPreviousData: switching CVE keeps the previous chart on screen
    // instead of collapsing to the loading placeholder (no layout jump).
    { ...NO_FOCUS, keepPreviousData: true },
  );
  return { exposure: data, error, isLoading };
}

export function useCveExposureList(cves: string[], days = 90) {
  const { data, error, isLoading } = useSWR<(CveExposureOut | null)[]>(
    cves.length
      ? `/api/v1/stats/series/cve-exposure?multi=${cves.join(",")}&days=${days}`
      : null,
    // One failing CVE must not blank the rest: allSettled + null per failure.
    () =>
      Promise.allSettled(cves.map((c) => getCveExposure(c, days))).then((rs) =>
        rs.map((r) => (r.status === "fulfilled" ? r.value : null)),
      ),
    { ...NO_FOCUS, keepPreviousData: true },
  );
  return { exposures: data, error, isLoading };
}
