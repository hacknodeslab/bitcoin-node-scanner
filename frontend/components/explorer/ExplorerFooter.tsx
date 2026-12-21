"use client";

import { useState } from "react";
import { mutate } from "swr";
import { Glyph } from "@/components/ui/Glyph";
import type { ScanJobOut } from "@/lib/api/types";

export interface ExplorerFooterProps {
  /** Watched scan job (e.g. via `scan: status <job_id>`), or test fixture. */
  job?: ScanJobOut | null;
}

const TERMINAL = new Set<string>(["completed", "failed"]);

function statusToneClass(status: string | null | undefined): string {
  switch (status) {
    case "pending":
      return "text-warn";
    case "running":
      return "text-text";
    case "completed":
      return "text-ok";
    case "failed":
      return "text-alert";
    default:
      return "text-dim";
  }
}

function statusLabel(status: string | null | undefined): string {
  switch (status) {
    case "pending":
      return "queued";
    case "running":
      return "scanning…";
    case "completed":
      return "done";
    case "failed":
      return "failed";
    default:
      return "idle";
  }
}

/**
 * Footer strip with kbd hints on the left and optional read-only job status.
 *
 * Triggering scans is an operator-only API action gated by ADMIN_API_KEY
 * (never exposed in the public frontend bundle), so the public footer does
 * not render a scan trigger button. When watching a job via `scan: status`,
 * completion refreshes /api/v1/stats and /api/v1/nodes automatically.
 */
export function ExplorerFooter(props: ExplorerFooterProps = {}) {
  const job = props.job ?? null;
  const status = job?.status ?? null;

  // Render-time refresh on terminal-status transition. Pure-state pattern so
  // we don't need an effect for what is really a derived signal.
  const [lastTerminalSeen, setLastTerminalSeen] = useState<string | null>(null);
  if (status && TERMINAL.has(status) && status !== lastTerminalSeen) {
    setLastTerminalSeen(status);
    if (status === "completed") {
      mutate("/api/v1/stats");
      mutate((key) => typeof key === "string" && key.startsWith("/api/v1/nodes"));
    }
  }

  return (
    <footer
      className="border-t border-border text-meta text-muted"
      data-testid="explorer-footer"
    >
      {/* Top row: kbd hints + optional watched job status. */}
      <div className="flex flex-wrap items-center gap-x-[14px] gap-y-[4px] px-[14px] py-[8px]" data-testid="footer-actions">
        <span className="flex items-center gap-[4px]">
          <span className="text-dim">/</span>
          <span>focus query</span>
        </span>
        <Glyph name="sep" className="text-dim" />
        <span className="flex items-center gap-[4px]">
          <Glyph name="cmd" />
          <span>K</span>
          <span>palette</span>
        </span>

        {status ? (
          <span
            data-testid="scan-status"
            className={`flex items-center gap-[6px] ${statusToneClass(status)}`}
          >
            <Glyph name="dot" />
            <span>{statusLabel(status)}</span>
          </span>
        ) : null}
      </div>

      {/* Bottom row: data sources + research-only disclaimer. Stacks below sm. */}
      <div
        className="flex flex-col sm:flex-row sm:items-center gap-[6px] sm:gap-[14px] px-[14px] py-[6px] border-t border-border text-dim"
        data-testid="footer-meta"
      >
        <span data-testid="footer-sources" className="flex flex-wrap items-center gap-x-[10px] gap-y-[6px]">
          <span className="text-dim">sources</span>
          <a
            href="https://www.shodan.io"
            target="_blank"
            rel="noreferrer noopener"
            className="hover:text-text"
          >
            Shodan
          </a>
          <a
            href="https://nvd.nist.gov"
            target="_blank"
            rel="noreferrer noopener"
            className="hover:text-text"
          >
            NVD
          </a>
          <a
            href="https://www.maxmind.com"
            target="_blank"
            rel="noreferrer noopener"
            className="hover:text-text"
          >
            MaxMind GeoIP
          </a>
          {/* AbuseIPDB contributor badge: grants the "supporter" role (5k
              checks/day) when loaded from our domain. Do not add a
              referrer-stripping policy — AbuseIPDB grants via Referer. */}
          <a
            href="https://www.abuseipdb.com/user/356087"
            target="_blank"
            rel="noopener"
            title="AbuseIPDB Contributor"
            className="flex items-center"
            data-testid="abuseipdb-badge"
          >
            {/* eslint-disable-next-line @next/next/no-img-element -- external contributor badge SVG, must not be optimized/proxied */}
            <img
              src="https://www.abuseipdb.com/contributor/356087.svg?theme=dark"
              alt="AbuseIPDB Contributor Badge"
              width={80}
              height={20}
              className="h-[20px] w-auto"
            />
          </a>
        </span>
        <span
          data-testid="footer-disclaimer"
          className="sm:ml-auto sm:text-right"
        >
          For security research and educational purposes only. Information is provided as-is; do not use for unauthorized access.
        </span>
      </div>
    </footer>
  );
}
