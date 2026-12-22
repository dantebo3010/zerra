"use client";

import { Check, Copy } from "lucide-react";
import { useState, type ReactNode } from "react";
import { HOSTED } from "@/lib/hosted";
import { GITHUB } from "@/lib/format";
import { SEVERITIES, type Counts, type Severity } from "@/lib/types";

const FILL: Record<Severity, string> = {
  critical: "bg-critical",
  high: "bg-high",
  medium: "bg-medium",
  low: "bg-low",
  info: "bg-line",
};

export function SeverityDot({ severity }: { severity: Severity }) {
  return <span aria-hidden className={`inline-block size-3 shrink-0 rounded-full ${FILL[severity]}`} />;
}

export function SeverityLabel({ severity }: { severity: Severity }) {
  return (
    <span className="inline-flex items-center gap-1.5 text-sm font-semibold capitalize">
      <SeverityDot severity={severity} />
      {severity}
    </span>
  );
}

export function SeverityCounts({ counts }: { counts: Counts }) {
  return (
    <ul className="flex flex-wrap gap-x-5 gap-y-1.5">
      {SEVERITIES.map((severity) => (
        <li key={severity} className="inline-flex items-center gap-1.5 text-sm">
          <SeverityDot severity={severity} />
          <strong className="tabular-nums">{counts[severity]}</strong>
          <span className="text-soft">{severity}</span>
        </li>
      ))}
    </ul>
  );
}

export function PageHeader({ title, children }: { title: string; children?: ReactNode }) {
  return (
    <header className="mb-8 max-w-[68ch]">
      <h1 className="display text-4xl">{title}</h1>
      {children && <p className="mt-3 leading-relaxed text-soft">{children}</p>}
    </header>
  );
}

export function ErrorNote({ children }: { children: ReactNode }) {
  return (
    <p role="alert" className="rounded-lg border-2 border-high bg-white px-4 py-3 text-sm font-medium">
      {children}
    </p>
  );
}

export function Empty({ title, children }: { title: string; children?: ReactNode }) {
  return (
    <div className="panel px-6 py-10">
      <p className="heading text-lg">{title}</p>
      {children && <div className="mt-2 max-w-[60ch] text-sm leading-relaxed text-soft">{children}</div>}
    </div>
  );
}

/** Shows loading and error states, then the data. */
export function Loaded<T>({
  state,
  children,
}: {
  state: { data?: T; error?: string; loading: boolean; reload: () => void };
  children: (data: T) => ReactNode;
}) {
  if (state.error) {
    return (
      <div className="space-y-3">
        <ErrorNote>{state.error}</ErrorNote>
        <button type="button" className="button" onClick={state.reload}>
          Try again
        </button>
      </div>
    );
  }
  if (state.data === undefined) {
    return (
      <p role="status" className="panel animate-pulse px-6 py-10 text-sm text-soft">
        Loading
      </p>
    );
  }
  return children(state.data);
}

/** Replaces its children on the public website, where only sample data exists. */
export function SelfHostedOnly({ what, children }: { what: string; children: ReactNode }) {
  if (!HOSTED) return children;
  return (
    <Empty title={`${what} on your own copy of Zerra`}>
      <p>
        This website shows a sample project and cannot change anything. Install Zerra to use this with your repositories.
      </p>
      <a className="button button-sun mt-4 text-ink" href={`${GITHUB}#quick-start`}>
        Install Zerra
      </a>
    </Empty>
  );
}

export function Command({ children }: { children: string }) {
  const [copied, setCopied] = useState(false);
  const copy = () =>
    navigator.clipboard.writeText(children).then(() => {
      setCopied(true);
      setTimeout(() => setCopied(false), 1600);
    });
  return (
    <div className="flex items-start gap-2 rounded-xl bg-ink py-3 pr-2 pl-4 text-white">
      <pre className="grow overflow-x-auto py-1.5 font-code text-[13px] leading-relaxed">{children}</pre>
      <button
        type="button"
        onClick={copy}
        className="grid size-9 shrink-0 place-items-center rounded-lg hover:bg-white/15"
        aria-label={copied ? "Copied" : "Copy command"}
      >
        {copied ? <Check size={16} /> : <Copy size={16} />}
      </button>
    </div>
  );
}
