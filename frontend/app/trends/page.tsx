import { TopNav } from "@/components/explorer/TopNav";
import { TrendsView } from "@/components/trends/TrendsView";

/**
 * Public aggregate time series (openspec time-series-phase-2): network split,
 * version adoption, exposure over time, concentration and churn. Static
 * TopNav above the client-side TrendsView, which owns fetching via SWR.
 */
export default function TrendsPage() {
  return (
    <div className="h-[100dvh] flex flex-col">
      <TopNav current="trends" />
      <TrendsView />
    </div>
  );
}
