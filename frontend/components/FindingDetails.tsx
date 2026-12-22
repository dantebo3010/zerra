import type { ReactNode } from "react";
import { kindOf } from "@/lib/format";
import type { Finding } from "@/lib/types";
import { SeverityDot } from "./ui";

function Diff({ before, after }: { before: string; after: string }) {
  const lines = [
    ...before.split("\n").map((text) => ({ sign: "-", text, tone: "bg-coral/15" })),
    ...after.split("\n").map((text) => ({ sign: "+", text, tone: "bg-sun/40" })),
  ];
  return (
    <pre className="overflow-x-auto rounded-lg border border-line font-code text-[13px] leading-6">
      {lines.map((line, index) => (
        <div key={index} className={`min-w-max px-3 ${line.tone}`}>
          <span className="inline-block w-5 select-none">{line.sign}</span>
          {line.text}
        </div>
      ))}
    </pre>
  );
}

/** One finding that opens to show the code, the reason and the fix. */
export function FindingDetails({
  finding,
  open,
  onToggle,
  children,
}: {
  finding: Finding;
  open?: boolean;
  onToggle?: (open: boolean) => void;
  children?: ReactNode;
}) {
  const fix = finding.fix_suggestion;
  return (
    <details
      open={open}
      onToggle={(event) => onToggle?.(event.currentTarget.open)}
      className="group border-b border-line last:border-b-0"
    >
      <summary className="flex list-none items-start gap-3 px-4 py-3 hover:bg-paper [&::-webkit-details-marker]:hidden">
        <span className="mt-1">
          <SeverityDot severity={finding.severity} />
          <span className="sr-only">{finding.severity}</span>
        </span>
        <span className="min-w-0 grow">
          <span className="block text-sm font-semibold">{finding.title}</span>
          <span className="mt-0.5 block truncate text-[13px] text-soft">
            {finding.file_path}
            {finding.line_start && `, line ${finding.line_start}`}
          </span>
        </span>
        {fix?.auto_applicable && (
          <span className="shrink-0 rounded-md bg-sun px-2 py-0.5 text-xs font-semibold">Fix ready</span>
        )}
      </summary>
      <div className="space-y-4 px-4 pt-1 pb-5 pl-10 text-sm leading-relaxed">
        <p>{finding.description}</p>
        {finding.code_snippet && !fix && (
          <pre className="overflow-x-auto rounded-lg border border-line px-3 py-2 font-code text-[13px]">
            {finding.code_snippet}
          </pre>
        )}
        {fix && (
          <>
            <Diff before={fix.original_code} after={fix.fixed_code} />
            <p>
              {fix.explanation}
              {!fix.auto_applicable && " Zerra will not apply this one for you, because it needs a human decision."}
            </p>
          </>
        )}
        {!fix && finding.metadata.fix_hint && (
          <p>
            <strong>How to fix it: </strong>
            {finding.metadata.fix_hint}
          </p>
        )}
        <p className="text-[13px] text-soft">
          {kindOf(finding.vulnerability_type)} check
          {finding.cwe_id && `, ${finding.cwe_id}`}
          {finding.owasp_category && `, OWASP ${finding.owasp_category}`}
          {finding.references[0] && (
            <>
              {". "}
              <a className="underline" href={finding.references[0]} target="_blank" rel="noreferrer">
                Read about this weakness
              </a>
            </>
          )}
        </p>
        {children}
      </div>
    </details>
  );
}
