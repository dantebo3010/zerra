"use client";

import Link from "next/link";
import { useSearchParams } from "next/navigation";
import { Suspense, useState } from "react";
import { Eclipse } from "@/components/Eclipse";
import { FindingList } from "@/components/FindingList";
import { ScanTable } from "@/components/ScanTable";
import { Empty, ErrorNote, Loaded, PageHeader } from "@/components/ui";
import { api, useAction, useApi } from "@/lib/api";
import { plural, repoName, when } from "@/lib/format";
import type { Finding, PolicyResult, Scan } from "@/lib/types";

type FullScan = Pick<Scan, "repo_url" | "security_score" | "started_at" | "duration_seconds"> & {
  findings: Finding[];
  warnings: string[];
};

function Exports({ scanId }: { scanId: string }) {
  const { busy, error, run } = useAction();
  const save = (format: string) =>
    run(format, async () => {
      const report = await api(`/v1/scans/${encodeURIComponent(scanId)}/${format}`);
      const link = document.createElement("a");
      link.href = URL.createObjectURL(new Blob([JSON.stringify(report, null, 2)], { type: "application/json" }));
      link.download = `zerra-${scanId}.${format === "sbom" ? "cdx.json" : "sarif"}`;
      link.click();
      setTimeout(() => URL.revokeObjectURL(link.href), 1000);
    });

  return (
    <div className="flex flex-wrap items-center gap-2">
      <button type="button" className="button" disabled={!!busy} onClick={() => save("sarif")}>
        Download SARIF
      </button>
      <button type="button" className="button" disabled={!!busy} onClick={() => save("sbom")}>
        Download SBOM
      </button>
      {error && <ErrorNote>{error}</ErrorNote>}
    </div>
  );
}

function PolicyCheck({ scanId }: { scanId: string }) {
  const [result, setResult] = useState<PolicyResult>();
  const { busy, error, run } = useAction();

  async function check() {
    const path = `/v1/policy/evaluate/${encodeURIComponent(scanId)}`;
    setResult((await run("check", () => api<{ policy_result: PolicyResult }>(path, "POST")))?.policy_result);
  }

  return (
    <section className="panel space-y-3 p-5 text-sm">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <h2 className="heading text-lg">
          {!result ? "Would this pass your policy?" : result.passed ? "Passes your policy" : "Blocked by your policy"}
        </h2>
        <button type="button" className="button" disabled={!!busy} onClick={check}>
          Check policy
        </button>
      </div>
      {error && <ErrorNote>{error}</ErrorNote>}
      {result && !result.passed && (
        <ul className="list-disc space-y-1 pl-5">
          {result.violations.map((violation) => (
            <li key={violation.rule + violation.message}>{violation.message}</li>
          ))}
        </ul>
      )}
    </section>
  );
}

function ScanDetail({ id }: { id: string }) {
  const path = `/v1/scans/${encodeURIComponent(id)}`;
  const scan = useApi<FullScan>(path);
  // The scan is a snapshot. This list also knows what was dismissed since.
  const findings = useApi<Finding[]>(`${path}/findings`);
  return (
    <>
      <Link href="/dashboard/scans" className="text-sm font-semibold underline">
        All scans
      </Link>
      <div className="mt-5">
        <Loaded state={scan}>
          {(data) => (
            <div className="space-y-8">
              <header className="flex flex-wrap items-center gap-6">
                <Eclipse grade={data.security_score} className="size-24" />
                <div className="space-y-2">
                  <h1 className="display text-3xl">{repoName(data.repo_url)}</h1>
                  <p className="text-sm text-soft">
                    {plural(data.findings.length, "problem")}, scanned {when(data.started_at)}
                    {data.duration_seconds !== null && ` in ${data.duration_seconds.toFixed(1)} s`}
                  </p>
                  {data.warnings.map((warning) => (
                    <p key={warning} className="text-sm font-medium">
                      {warning}
                    </p>
                  ))}
                  <Exports scanId={id} />
                </div>
              </header>
              <PolicyCheck scanId={id} />
              <Loaded state={findings}>
                {(items) => <FindingList findings={items} onChange={findings.reload} />}
              </Loaded>
            </div>
          )}
        </Loaded>
      </div>
    </>
  );
}

function Scans() {
  const id = useSearchParams().get("id");
  const scans = useApi<Scan[]>("/v1/scans");
  if (id) return <ScanDetail id={id} />;
  return (
    <>
      <PageHeader title="Scans">Open a scan to see its problems, check it against your policy or export it.</PageHeader>
      <Loaded state={scans}>
        {(items) =>
          items.length ? (
            <ScanTable scans={items} />
          ) : (
            <Empty title="No scans yet">Add a repository to run the first one.</Empty>
          )
        }
      </Loaded>
    </>
  );
}

export default function ScansPage() {
  return (
    <Suspense>
      <Scans />
    </Suspense>
  );
}
