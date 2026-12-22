"use client";

import { FindingList } from "@/components/FindingList";
import { Loaded, PageHeader } from "@/components/ui";
import { useApi } from "@/lib/api";
import type { Finding } from "@/lib/types";

export default function FindingsPage() {
  const findings = useApi<Finding[]>("/v1/findings?limit=1000");
  return (
    <>
      <PageHeader title="Findings">
        Problems in the latest scan of each repository. Dismiss a false positive and it stays dismissed in later scans.
      </PageHeader>
      <Loaded state={findings}>{(items) => <FindingList findings={items} onChange={findings.reload} />}</Loaded>
    </>
  );
}
