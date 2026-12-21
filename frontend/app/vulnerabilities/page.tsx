import { TopNav } from "@/components/explorer/TopNav";
import { PageShell } from "@/components/ui/PageShell";
import { VulnerabilitiesView } from "@/components/vulnerabilities/VulnerabilitiesView";

/**
 * CVE catalog view. The page composes the static TopNav above the
 * client-side `VulnerabilitiesView`, which owns sort/pagination/expand
 * state and fetches the catalog via SWR.
 */
export default function VulnerabilitiesPage() {
  return (
    <PageShell>
      <TopNav current="vulnerabilities" />
      <VulnerabilitiesView />
    </PageShell>
  );
}
