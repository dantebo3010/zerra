"use client";

import Link from "next/link";
import { Eclipse } from "@/components/Eclipse";
import { ScanTable } from "@/components/ScanTable";
import { TrendChart } from "@/components/TrendChart";
import { Empty, Loaded, SeverityCounts } from "@/components/ui";
import { useApi } from "@/lib/api";
import { plural } from "@/lib/format";
import type { Scan, Stats, Trend } from "@/lib/types";

export default function OverviewPage() {
  const stats = useApi<Stats>("/v1/dashboard/stats");
  const trends = useApi<Trend[]>("/v1/dashboard/trends");
  const scans = useApi<Scan[]>("/v1/scans");

  return (
    <Loaded state={stats}>
      {(data) =>
        data.total_scans === 0 ? (
          <Empty title="Nothing has been scanned yet">
            <p>Add a repository and Zerra will scan it and list what it finds.</p>
            <Link className="button button-primary mt-4" href="/dashboard/repositories">
              Add a repository
            </Link>
          </Empty>
        ) : (
          <div className="space-y-12">
            <header className="flex flex-wrap items-center gap-x-8 gap-y-5">
              <Eclipse grade={data.overall_grade} className="size-36" />
              <div className="space-y-4">
                <h1 className="display text-4xl sm:text-5xl">{plural(data.total_findings, "open problem")}</h1>
                <SeverityCounts
                  counts={{
                    critical: data.total_critical,
                    high: data.total_high,
                    medium: data.total_medium,
                    low: data.total_low,
                  }}
                />
                <p className="text-sm text-soft">
                  In {plural(data.total_repos, "repository", "repositories")}. The grade is that of the weakest one.
                </p>
                {data.average_days_open !== null && (
                  <p className="text-sm text-soft">
                    Problems are fixed or dismissed after{" "}
                    <strong className="text-ink">
                      {data.average_days_open < 1 ? "less than a day" : plural(data.average_days_open, "day")}
                    </strong>{" "}
                    on average.
                  </p>
                )}
                <Link href="/dashboard/findings" className="button button-primary">
                  Review findings
                </Link>
              </div>
            </header>

            {trends.data && trends.data.length > 1 && (
              <section>
                <h2 className="heading mb-4 text-xl">Problems over time</h2>
                <div className="panel p-5">
                  <TrendChart scans={trends.data} />
                </div>
              </section>
            )}

            <section>
              <h2 className="heading mb-4 text-xl">Latest scans</h2>
              <Loaded state={scans}>{(items) => <ScanTable scans={items.slice(0, 5)} />}</Loaded>
            </section>
          </div>
        )
      }
    </Loaded>
  );
}
