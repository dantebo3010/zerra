"use client";

import { useState } from "react";
import { api, useAction } from "@/lib/api";
import { kindOf, repoName } from "@/lib/format";
import { HOSTED } from "@/lib/hosted";
import { SEVERITIES, type Finding, type Fix } from "@/lib/types";
import { FindingDetails } from "./FindingDetails";
import { Empty, ErrorNote, SeverityDot } from "./ui";

interface PullRequestResult {
  message?: string;
  pr_url?: string;
}

const isDismissed = (finding: Finding) => finding.status === "false_positive" || finding.status === "ignored";

function Actions({ finding, onChange }: { finding: Finding; onChange: () => void }) {
  const [reason, setReason] = useState("");
  const [note, setNote] = useState<PullRequestResult>();
  const [suggestion, setSuggestion] = useState<Fix>();
  const { busy, error, run } = useAction();
  const path = `/v1/findings/${encodeURIComponent(finding.id)}`;

  async function openPullRequest() {
    setNote(await run("pr", () => api<PullRequestResult>(`${path}/create-pr`, "POST", {})));
  }

  async function askModel() {
    const result = await run("ai", () => api<{ fix: Fix | null; message?: string }>(`${path}/llm-fix`, "POST", {}));
    if (result?.fix) setSuggestion(result.fix);
    else setNote(result);
  }

  async function setDismissed(dismissed: boolean) {
    const done = await run("dismiss", () =>
      dismissed ? api(`${path}/dismiss`, "POST", { reason }) : api(`${path}/restore`, "POST"),
    );
    if (done) onChange();
  }

  if (isDismissed(finding)) {
    return (
      <>
        <button type="button" className="button" disabled={!!busy} onClick={() => setDismissed(false)}>
          Restore finding
        </button>
        {error && <ErrorNote>{error}</ErrorNote>}
      </>
    );
  }

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center gap-2">
        {finding.fix_suggestion?.auto_applicable ? (
          <button type="button" className="button button-primary" disabled={!!busy} onClick={openPullRequest}>
            {busy === "pr" ? "Opening pull request" : "Open pull request"}
          </button>
        ) : (
          // A built-in suggestion is already on screen when there is one.
          !finding.fix_suggestion && (
            <button type="button" className="button" disabled={!!busy} onClick={askModel}>
              {busy === "ai" ? "Asking the model" : "Suggest a fix with AI"}
            </button>
          )
        )}
        <input
          aria-label="Reason for dismissing"
          placeholder="Why is this not a problem?"
          className="field w-64"
          value={reason}
          maxLength={500}
          onChange={(event) => setReason(event.target.value)}
        />
        <button
          type="button"
          className="button"
          disabled={!!busy || reason.trim().length < 10}
          title="Give a reason of at least 10 characters"
          onClick={() => setDismissed(true)}
        >
          Dismiss finding
        </button>
      </div>
      {error && <ErrorNote>{error}</ErrorNote>}
      {note?.pr_url ? (
        <p>
          <a className="font-semibold underline" href={note.pr_url} target="_blank" rel="noreferrer">
            View the pull request
          </a>
        </p>
      ) : (
        note?.message && <p className="font-medium">{note.message}</p>
      )}
      {suggestion && (
        <div className="space-y-2">
          <p>{suggestion.explanation}</p>
          <pre className="overflow-x-auto rounded-lg border border-line p-3 font-code text-[13px]">
            {suggestion.fixed_code}
          </pre>
          <p className="text-soft">A model wrote this. Read it before you use it.</p>
        </div>
      )}
    </div>
  );
}

export function FindingList({ findings, onChange }: { findings: Finding[]; onChange: () => void }) {
  const [hidden, setHidden] = useState<string[]>([]);
  const [kind, setKind] = useState("");
  const [text, setText] = useState("");
  const [status, setStatus] = useState("open");

  const matching = findings.filter(
    (finding) =>
      (status === "dismissed") === isDismissed(finding) &&
      (!kind || finding.vulnerability_type === kind) &&
      `${finding.title} ${finding.file_path} ${finding.cwe_id} ${finding.rule_id} ${finding.repo_url}`
        .toLowerCase()
        .includes(text.trim().toLowerCase()),
  );
  const shown = matching.filter((finding) => !hidden.includes(finding.severity));
  const kinds = [...new Set(findings.map((finding) => finding.vulnerability_type))];
  const projects = new Map<string, Finding[]>();
  for (const finding of shown) {
    const project = finding.repo_url ?? "";
    projects.set(project, [...(projects.get(project) ?? []), finding]);
  }

  return (
    <>
      <div className="mb-5 flex flex-wrap items-center gap-2">
        {SEVERITIES.map((severity) => {
          const on = !hidden.includes(severity);
          return (
            <button
              key={severity}
              type="button"
              aria-pressed={on}
              onClick={() => setHidden(on ? [...hidden, severity] : hidden.filter((item) => item !== severity))}
              className="button capitalize aria-[pressed=false]:border-line aria-[pressed=false]:text-soft"
            >
              <SeverityDot severity={on ? severity : "info"} />
              {severity}
              <span className="tabular-nums">{matching.filter((finding) => finding.severity === severity).length}</span>
            </button>
          );
        })}
        <select aria-label="Check" className="field w-auto" value={kind} onChange={(event) => setKind(event.target.value)}>
          <option value="">All checks</option>
          {kinds.map((value) => (
            <option key={value} value={value}>
              {kindOf(value)}
            </option>
          ))}
        </select>
        <select
          aria-label="Status"
          className="field w-auto"
          value={status}
          onChange={(event) => setStatus(event.target.value)}
        >
          <option value="open">Open</option>
          <option value="dismissed">Dismissed</option>
        </select>
        <input
          type="search"
          aria-label="Search findings"
          placeholder="Search by title, file, rule or CWE"
          className="field w-64"
          value={text}
          onChange={(event) => setText(event.target.value)}
        />
      </div>

      {shown.length === 0 ? (
        <Empty title={findings.length === 0 ? "No problems found" : "No findings match these filters"}>
          {findings.length > 0 && <p>Change the severity, check or status, or clear the search.</p>}
        </Empty>
      ) : (
        <div className="space-y-8">
          {[...projects].map(([project, items]) => (
            <section key={project}>
              {project && <h2 className="heading mb-3 text-lg">{repoName(project)}</h2>}
              <div className="panel overflow-hidden">
                {items.map((finding) => (
                  <FindingDetails key={finding.id} finding={finding}>
                    {!HOSTED && <Actions finding={finding} onChange={onChange} />}
                  </FindingDetails>
                ))}
              </div>
            </section>
          ))}
        </div>
      )}
    </>
  );
}
