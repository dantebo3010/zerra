import Link from "next/link";
import { plural, repoName, when } from "@/lib/format";
import type { Scan } from "@/lib/types";
import { Eclipse } from "./Eclipse";

export function ScanTable({ scans }: { scans: Scan[] }) {
  return (
    <div className="panel overflow-x-auto">
      <table className="table">
        <thead>
          <tr>
            <th>Grade</th>
            <th>Project</th>
            <th>Problems</th>
            <th>Critical</th>
            <th>High</th>
            <th>Medium</th>
            <th>Low</th>
            <th>Scanned</th>
          </tr>
        </thead>
        <tbody>
          {scans.map((scan) => (
            <tr key={scan.id}>
              <td>
                {scan.status === "completed" ? (
                  <Eclipse grade={scan.security_score} className="size-10" />
                ) : (
                  <span className="capitalize">{scan.status}</span>
                )}
              </td>
              <td>
                <Link className="font-semibold underline" href={`/dashboard/scans?id=${encodeURIComponent(scan.id)}`}>
                  {repoName(scan.repo_url)}
                </Link>
                {scan.pull_request && <span className="text-soft"> pull request {scan.pull_request}</span>}
              </td>
              <td className="tabular-nums">{plural(scan.findings_count, "problem")}</td>
              <td className="tabular-nums">{scan.critical_count}</td>
              <td className="tabular-nums">{scan.high_count}</td>
              <td className="tabular-nums">{scan.medium_count}</td>
              <td className="tabular-nums">{scan.low_count}</td>
              <td className="whitespace-nowrap text-soft">{when(scan.started_at)}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
