/**
 * Risk-token session store.
 *
 * The risk-classification surface (badges, `risk_min` filter, gated fields on
 * `/api/v1/nodes`) is unlocked by entering a token that the backend keeps in
 * `RISK_ACCESS_TOKENS`. The token lives in sessionStorage — never in the
 * bundle, never in localStorage — so it dies with the tab and is not
 * persisted across sessions (design.md D5/D8).
 *
 * `setRiskToken`/`clearRiskToken` dispatch a `bns:risk-token-changed`
 * CustomEvent so React components can re-render on change via
 * `useSyncExternalStore` (`useRiskToken`). All helpers are SSR-safe: they
 * no-op and read `null` when `window` is unavailable.
 */
import { useSyncExternalStore } from "react";
import { API_BASE_URL } from "./api/config";

export const RISK_TOKEN_STORAGE_KEY = "bns:risk-token";
export const RISK_TOKEN_CHANGED_EVENT = "bns:risk-token-changed";

function getStorage(): Storage | null {
  if (typeof window === "undefined") return null;
  try {
    return window.sessionStorage;
  } catch {
    return null;
  }
}

function notifyChanged(): void {
  if (typeof window === "undefined") return;
  window.dispatchEvent(new CustomEvent(RISK_TOKEN_CHANGED_EVENT));
}

export function getRiskToken(): string | null {
  const storage = getStorage();
  if (!storage) return null;
  try {
    return storage.getItem(RISK_TOKEN_STORAGE_KEY);
  } catch {
    return null;
  }
}

export function setRiskToken(token: string): boolean {
  const storage = getStorage();
  if (!storage) return false;
  try {
    storage.setItem(RISK_TOKEN_STORAGE_KEY, token);
    notifyChanged();
    return true;
  } catch {
    // Quota / privacy-mode failures: report failure so callers don't claim
    // gated mode is on.
    return false;
  }
}

export function clearRiskToken(): boolean {
  const storage = getStorage();
  if (!storage) return false;
  try {
    storage.removeItem(RISK_TOKEN_STORAGE_KEY);
    notifyChanged();
    return true;
  } catch {
    // Mirror setRiskToken: report storage failures.
    return false;
  }
}

/**
 * Cheap token probe: `GET /nodes?risk_min=0&limit=1` returns 200 when the
 * candidate belongs to `RISK_ACCESS_TOKENS`, 401 otherwise. Uses a manual
 * fetch (not the API client) so the candidate is never read from storage —
 * callers store it only after this returns true.
 */
export async function validateRiskToken(candidate: string): Promise<boolean> {
  try {
    const r = await fetch(`${API_BASE_URL}/nodes?risk_min=0&limit=1`, {
      headers: { Accept: "application/json", "X-API-Key": candidate },
    });
    return r.status === 200;
  } catch {
    return false;
  }
}

function subscribe(onChange: () => void): () => void {
  if (typeof window === "undefined") return () => {};
  window.addEventListener(RISK_TOKEN_CHANGED_EVENT, onChange);
  return () => window.removeEventListener(RISK_TOKEN_CHANGED_EVENT, onChange);
}

/** React hook: current risk token, re-rendering on set/clear. */
export function useRiskToken(): string | null {
  return useSyncExternalStore(subscribe, getRiskToken, () => null);
}
