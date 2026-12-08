"use client";

import { useCallback, useSyncExternalStore } from "react";

/**
 * Two-way binding between a value and a URL query param, built on
 * useSyncExternalStore (window.location is an external system): the server
 * snapshot is null so hydration renders the default, and the client
 * snapshot reads the param on every render. Writes go through
 * history.replaceState (no navigation or refetch) and then notify
 * subscribers, since the URL does not emit change events by itself. An
 * empty-string write is kept as an explicit empty value; null deletes the
 * param.
 */
const listeners = new Set<() => void>();

function subscribe(cb: () => void) {
  listeners.add(cb);
  return () => {
    listeners.delete(cb);
  };
}

function notify() {
  listeners.forEach((l) => l());
}

export function useUrlParam(param: string) {
  const value = useSyncExternalStore(
    subscribe,
    () => new URLSearchParams(window.location.search).get(param),
    () => null,
  );
  const set = useCallback(
    (v: string | null) => {
      const url = new URL(window.location.href);
      if (v !== null) url.searchParams.set(param, v);
      else url.searchParams.delete(param);
      window.history.replaceState(null, "", url);
      notify();
    },
    [param],
  );
  return [value, set] as const;
}
