"use client";

import { useCallback, useState } from "react";

/**
 * Session history of the nodes opened in the explorer drawer (#129), most
 * recent first. Keyed by node id: two ports of one IP are two entries (#128).
 * Lives in sessionStorage — per tab, never sent anywhere.
 */
export interface VisitedNode {
  id: number;
  ip: string;
  port: number;
}

export const VISITED_KEY = "bns:visited";
export const VISITED_MAX = 20;

function isVisited(v: unknown): v is VisitedNode {
  if (typeof v !== "object" || v === null) return false;
  const o = v as Record<string, unknown>;
  return Number.isInteger(o.id) && typeof o.ip === "string" && Number.isInteger(o.port);
}

export function readVisited(): VisitedNode[] {
  try {
    const raw = window.sessionStorage.getItem(VISITED_KEY);
    const parsed: unknown = raw ? JSON.parse(raw) : [];
    return Array.isArray(parsed) ? parsed.filter(isVisited).slice(0, VISITED_MAX) : [];
  } catch {
    return [];
  }
}

/** New list with `node` on top, without duplicates, capped at VISITED_MAX. */
export function pushVisited(list: VisitedNode[], node: VisitedNode): VisitedNode[] {
  const entry = { id: node.id, ip: node.ip, port: node.port };
  return [entry, ...list.filter((v) => v.id !== node.id)].slice(0, VISITED_MAX);
}

export function useVisitedNodes() {
  // Lazy read: sessionStorage does not exist during SSR. The list is only
  // rendered inside the drawer, which is closed on the server, so the client
  // value cannot cause a hydration mismatch.
  const [visited, setVisited] = useState<VisitedNode[]>(() =>
    typeof window === "undefined" ? [] : readVisited(),
  );

  const push = useCallback((node: VisitedNode) => {
    setVisited((prev) => {
      const next = pushVisited(prev, node);
      try {
        window.sessionStorage.setItem(VISITED_KEY, JSON.stringify(next));
      } catch {
        // Storage disabled or full: keep the in-memory history.
      }
      return next;
    });
  }, []);

  return { visited, push };
}

/** `ip:port`, bracketing IPv6 (`[2001:db8::1]:8333`). */
export function formatEndpoint(ip: string, port: number): string {
  return ip.includes(":") ? `[${ip}]:${port}` : `${ip}:${port}`;
}
