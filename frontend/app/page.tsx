import { Suspense } from "react";
import { TopNav } from "@/components/explorer/TopNav";
import { Explorer } from "@/components/explorer/Explorer";
import { PageShell } from "@/components/ui/PageShell";

/**
 * Explorer view. The page is a server component composing the static top
 * nav above the client-side `Explorer`, which owns the applied query (and
 * with it the fresh/all scope shared by the stats strip and the node table),
 * the scan-job hook, the node table, the footer, and the ⌘K command palette. Keeping the footer + palette inside Explorer lets
 * them share the single useScanJob instance via context.
 *
 * Live consumers: Explorer → StatsStrip (`useStats`) + NodeTable
 * (`useNodes`) + QueryBarController (`parseQueryToFilters`) +
 * ExplorerFooter (`useScanJob`) + CommandPaletteRoot (⌘K listener).
 */
export default function ExplorerPage() {
  return (
    <PageShell>
      <TopNav current="explorer" />
      {/* Explorer reads `?ip=` via useSearchParams, which Next.js requires
          to live inside a Suspense boundary so prerendering can bail out. */}
      <Suspense fallback={null}>
        <Explorer />
      </Suspense>
    </PageShell>
  );
}
