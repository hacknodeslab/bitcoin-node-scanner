import { TopNav } from "@/components/explorer/TopNav";
import { PageShell } from "@/components/ui/PageShell";
import { TrendsView } from "@/components/trends/TrendsView";

/**
 * Public aggregate time series (openspec time-series-phase-2): network split,
 * version adoption, exposure over time, concentration and churn. Static
 * TopNav above the client-side TrendsView, which owns fetching via SWR.
 */
export default function TrendsPage() {
  return (
    <PageShell>
      <TopNav current="trends" />
      <TrendsView />
    </PageShell>
  );
}
