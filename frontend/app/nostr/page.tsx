import { TopNav } from "@/components/explorer/TopNav";
import { PageShell } from "@/components/ui/PageShell";
import { NostrView } from "@/components/nostr/NostrView";

/**
 * Nostr relay CDN-recon panel. Composes the static TopNav above the
 * client-side `NostrView`, which owns filter/pagination state and fetches
 * the latest scan's relays + stats via SWR.
 */
export default function NostrPage() {
  return (
    <PageShell>
      <TopNav current="nostr" />
      <NostrView />
    </PageShell>
  );
}
