import { repoName, when } from "@/lib/format";
import { SEVERITIES, type Trend } from "@/lib/types";
import { SeverityDot } from "./ui";

const HEIGHT = 160;
const FILL = { critical: "bg-critical", high: "bg-high", medium: "bg-medium", low: "bg-low" };

const total = (scan: Trend) => SEVERITIES.reduce((sum, severity) => sum + scan[`${severity}_count`], 0);

/** Problems in each full scan, stacked by severity with the worst at the base. */
export function TrendChart({ scans }: { scans: Trend[] }) {
  const recent = scans.slice(-30);
  const top = Math.max(...recent.map(total), 1);
  return (
    <figure>
      <ul className="mb-5 flex flex-wrap gap-x-5 gap-y-1 text-sm text-soft">
        {SEVERITIES.map((severity) => (
          <li key={severity} className="inline-flex items-center gap-1.5 capitalize">
            <SeverityDot severity={severity} />
            {severity}
          </li>
        ))}
      </ul>
      <div className="flex gap-3">
        <div className="flex flex-col justify-between text-right text-xs text-soft tabular-nums" style={{ height: HEIGHT }}>
          <span>{top}</span>
          <span>0</span>
        </div>
        <ul className="flex grow items-end gap-1 border-t border-b border-line" style={{ height: HEIGHT }}>
          {recent.map((scan) => (
            <li key={scan.id} tabIndex={0} className="group relative flex h-full max-w-12 grow flex-col justify-end">
              <span className="sr-only">
                {when(scan.started_at)}: {total(scan)} problems
              </span>
              <div aria-hidden className="mx-auto flex w-full max-w-6 flex-col-reverse gap-0.5 overflow-hidden rounded-t">
                {SEVERITIES.filter((severity) => scan[`${severity}_count`] > 0).map((severity) => (
                  <div
                    key={severity}
                    className={FILL[severity]}
                    style={{ height: (scan[`${severity}_count`] / top) * (HEIGHT - 8) }}
                  />
                ))}
              </div>
              <div
                aria-hidden
                className="pointer-events-none absolute bottom-full left-0 z-10 mb-1 hidden w-56 rounded-lg bg-ink p-3 text-xs leading-relaxed text-white group-hover:block group-focus:block"
              >
                <strong className="block truncate">{repoName(scan.repo_url)}</strong>
                {when(scan.started_at)}
                {SEVERITIES.map((severity) => (
                  <span key={severity} className="flex justify-between capitalize">
                    {severity} <span className="tabular-nums">{scan[`${severity}_count`]}</span>
                  </span>
                ))}
              </div>
            </li>
          ))}
        </ul>
      </div>
      <figcaption className="mt-2 text-xs text-soft">Full scans in the last 30 days, oldest first.</figcaption>
    </figure>
  );
}
