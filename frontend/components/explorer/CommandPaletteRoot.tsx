"use client";

import { useEffect, useMemo, useState } from "react";
import { useRouter } from "next/navigation";
import { mutate } from "swr";
import {
  CommandPalette,
  type CommandGroup,
  type CommandItem,
} from "@/components/ui/CommandPalette";
import { COMMAND_SPECS, type CommandSpec } from "@/lib/commands";
import { clearRiskToken, getRiskToken, setRiskToken, validateRiskToken } from "@/lib/risk-token";
import { cn } from "@/lib/utils";
import { OPEN_COMMAND_PALETTE_EVENT } from "./CommandPaletteTrigger";
import { useExplorerCommands } from "./explorer-context";

const GROUP_ORDER = ["SCAN", "STATS", "NODES", "VULNERABILITIES", "RISK", "NAV"] as const;

// Bumped on every token clear: a late validateRiskToken 200 from before the
// clear must not re-store the token and undo it. Module-level (not a ref):
// the command closures read it at event time and the react-hooks/refs rule
// forbids ref access from render-created closures.
let riskTokenEpoch = 0;

interface PaletteNotice {
  text: string;
  tone: "ok" | "error";
}

/**
 * Mounts the global ⌘K listener and wires each shipped command spec to a
 * runtime action. Lives inside `Explorer` so it can read the
 * ExplorerCommandsContext for state setters; SWR keys are mutated directly
 * (no context plumbing needed for the read-only surface).
 *
 * Argument-taking specs (`scan: status <job_id>`, `node: filter country
 * <code>`) resolve through `argActionFor` and run in the palette's
 * argument-input mode; drawer-bound commands (`drawer: ...`) remain absent
 * from COMMAND_SPECS — see lib/commands.ts for the parity-debt list.
 */
export function CommandPaletteRoot() {
  const [open, setOpen] = useState(false);
  const [notice, setNotice] = useState<PaletteNotice | null>(null);
  const cmds = useExplorerCommands();
  const router = useRouter();

  // Open when the TopNav CommandPaletteTrigger button is activated.
  useEffect(() => {
    const onOpen = () => setOpen(true);
    window.addEventListener(OPEN_COMMAND_PALETTE_EVENT, onOpen);
    return () => window.removeEventListener(OPEN_COMMAND_PALETTE_EVENT, onOpen);
  }, []);

  // Transient result line (token validation, filter clears) — the palette
  // closes on submit, so feedback surfaces as a small floating note instead.
  useEffect(() => {
    if (!notice) return;
    const t = setTimeout(() => setNotice(null), 4000);
    return () => clearTimeout(t);
  }, [notice]);

  const groups: CommandGroup[] = useMemo(() => {
    function actionFor(spec: CommandSpec): () => void | Promise<void> {
      switch (spec.id) {
        case "stats.refresh":
          return () => {
            mutate("/api/v1/stats");
          };
        case "node.list":
        case "node.clearFilters":
          return () => {
            cmds.setQuery("");
            mutate((key) => typeof key === "string" && key.startsWith("/api/v1/nodes"));
          };
        case "node.filter.risk.critical":
          return () => cmds.setQuery("risk=CRITICAL");
        case "node.filter.risk.high":
          return () => cmds.setQuery("risk=HIGH");
        case "node.filter.risk.medium":
          return () => cmds.setQuery("risk=MEDIUM");
        case "node.filter.risk.low":
          return () => cmds.setQuery("risk=LOW");
        case "node.filter.port.8333":
            return () => cmds.setQuery("port=8333");
        case "node.filter.blocklisted":
          return () => cmds.setQuery("blocklisted=true");
        case "node.filter.abuse.25":
          return () => cmds.setQuery("abuse_min=25");
        case "node.filter.abuse.75":
          return () => cmds.setQuery("abuse_min=75");
        case "node.filter.reported":
          return () => cmds.setQuery("reported=true");
        case "vuln.list":
          return () => router.push("/vulnerabilities");
        case "nav.explorer":
          // SPA root is the explorer in v0; future nav targets land here.
          return () => {};
        case "nav.paletteClose":
          return () => setOpen(false);
        case "risk.clearToken":
          return () => {
            riskTokenEpoch += 1;
            if (clearRiskToken()) {
              setNotice({ text: "· risk token cleared — gated mode off", tone: "ok" });
            } else {
              setNotice({ text: "· could not clear risk token (storage blocked)", tone: "error" });
            }
          };
        case "risk.minClear":
          return () => {
            cmds.setRiskMin(null);
            setNotice({ text: "· risk min filter cleared", tone: "ok" });
          };
        case "theme.dark":
          return () => cmds.setThemeMode("dark");
        case "theme.light":
          return () => cmds.setThemeMode("light");
        case "theme.system":
          return () => cmds.setThemeMode("system");
        default:
          if (spec.id.startsWith("node.filter.blocklist.")) {
            const list = spec.id.slice("node.filter.blocklist.".length);
            return () => cmds.setQuery(`blocklist=${list}`);
          }
          return () => {};
      }
    }

    function argActionFor(spec: CommandSpec): (arg: string) => void {
      switch (spec.id) {
        case "scan.status":
          // Surface the job in the footer's existing status indicator via
          // the shared useScanJob instance (no new page needed).
          return (arg) => cmds.showScanStatus(arg.trim());
        case "node.filter.country":
          return (arg) => cmds.setQuery(`country=${arg.trim()}`);
        case "risk.setToken":
          // Validate BEFORE storing: the candidate probes the gated filter on
          // /nodes with a manual fetch; only a 200 makes it into sessionStorage.
          return (arg) => {
            const candidate = arg.trim();
            const epoch = riskTokenEpoch;
            void (async () => {
              const ok = await validateRiskToken(candidate);
              // A clear happened while validating: keep the cleared state.
              if (epoch !== riskTokenEpoch) return;
              if (!ok) {
                setNotice({ text: "· invalid risk token — not stored", tone: "error" });
              } else if (setRiskToken(candidate)) {
                setNotice({ text: "· risk token set — gated mode on", tone: "ok" });
              } else {
                setNotice({ text: "· token valid but storage blocked — not stored", tone: "error" });
              }
            })();
          };
        case "risk.min":
          return (arg) => {
            const n = Number(arg.trim());
            if (!Number.isInteger(n) || n < 0 || n > 100) {
              setNotice({ text: "· risk min: must be an integer 0-100", tone: "error" });
              return;
            }
            // Without a token the backend never receives risk_min — say so
            // instead of pretending the filter is active.
            if (!getRiskToken()) {
              setNotice({ text: "· risk min needs a token first (risk: set token <t>)", tone: "error" });
              return;
            }
            cmds.setRiskMin(n);
            setNotice({ text: `· risk min set to ${n}`, tone: "ok" });
          };
        default:
          return () => {};
      }
    }

    const byGroup = new Map<string, CommandItem[]>();
    for (const spec of COMMAND_SPECS) {
      const item: CommandItem = {
        id: spec.id,
        label: spec.label,
        shortcut: spec.shortcut,
        onRun: actionFor(spec),
      };
      if (spec.requiresArg) {
        item.requiresArg = true;
        item.argPlaceholder = spec.argPlaceholder;
        item.onRunArg = argActionFor(spec);
      }
      const list = byGroup.get(spec.group) ?? [];
      list.push(item);
      byGroup.set(spec.group, list);
    }

    return GROUP_ORDER.filter((g) => byGroup.has(g)).map((g) => ({
      label: g,
      items: byGroup.get(g)!,
    }));
  }, [cmds, router]);

  return (
    <>
      <CommandPalette
        open={open}
        onOpenChange={setOpen}
        groups={groups}
        installShortcut
      />
      {notice ? (
        <div
          role="status"
          data-testid="palette-notice"
          data-tone={notice.tone}
          className={cn(
            "fixed bottom-[44px] left-1/2 -translate-x-1/2 z-50",
            "px-[14px] py-[8px] bg-bg border border-border text-body-sm",
            notice.tone === "ok" ? "text-ok" : "text-alert",
          )}
        >
          {notice.text}
        </div>
      ) : null}
    </>
  );
}
